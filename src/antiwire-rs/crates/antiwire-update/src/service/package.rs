//! Installing a Linux package: the new one, and the running version's for a
//! rollback.

use std::path::Path;
use std::sync::Arc;

use semver::Version;
use tracing::warn;

use super::stage::{empty_dir, replace_dir, request_and_launch};
use super::{UpdateService, off_runtime};
use crate::apply::sha256_hex;
use crate::launcher::HelperLauncher;
use crate::manifest;
use crate::package::{InstalledPackage, PackageFile, PackageFormat, PackageManifest, PackagePlan};
use crate::trust::Trust;
use crate::version::product_version;
use crate::{UpdateError, UpdatePaths};

impl UpdateService {
    /// Downloads the new release's package and the running version's package,
    /// writes the [`PackagePlan`], and starts the helper.
    pub(super) async fn install_package(
        &self,
        paths: &UpdatePaths,
        trust: &Trust,
        manifest: &PackageManifest,
        format: PackageFormat,
    ) -> Result<(), UpdateError> {
        let version = &manifest.version;
        let platform = manifest::current_platform();
        let package = manifest.package_for(&platform, format)?;
        let incoming = paths.incoming(version);
        empty_dir(incoming.clone()).await?;
        let downloading = self.downloading(package.size);
        self.download_asset(trust, version, package.into(), &incoming)
            .await?;

        // Without it a failed install cannot go back, but the user asked for the
        // update and the new package is verified, so the install goes ahead.
        let rollback = match self
            .rollback_package(paths, trust, &platform, format, &incoming)
            .await
        {
            Ok(name) if name != package.name => Some(name),
            Ok(_) => None,
            Err(error) => {
                warn!(error = %error, "no package of the running version; the update has no rollback");
                None
            }
        };
        drop(downloading);
        let installed = InstalledPackage {
            version: version.clone(),
            file: package.clone(),
        };
        let plan = PackagePlan {
            format,
            package: package.name.clone(),
            rollback,
        };

        let verified = paths.verified(version);
        let paths = paths.clone();
        let version = version.clone();
        let launcher = Arc::clone(&self.launcher);
        off_runtime(verified.clone(), move || {
            installed.store(&incoming)?;
            plan.store(&incoming)?;
            replace_dir(&incoming, &verified)?;
            stage_package_and_launch(&paths, &version, launcher.as_ref())
        })
        .await
    }

    /// Puts the running version's package in `dir`: the copy kept by the last
    /// update when it still matches, or a download from the running version's
    /// release. Returns its file name.
    async fn rollback_package(
        &self,
        paths: &UpdatePaths,
        trust: &Trust,
        platform: &str,
        format: PackageFormat,
        dir: &Path,
    ) -> Result<String, UpdateError> {
        let running = product_version();
        let kept = {
            let (paths, running, platform, dir) = (
                paths.clone(),
                running.clone(),
                platform.to_owned(),
                dir.to_path_buf(),
            );
            off_runtime(paths.installed_packages(), move || {
                Ok(copy_installed_package(
                    &paths, &running, &platform, format, &dir,
                ))
            })
            .await?
        };
        if let Some(name) = kept {
            return Ok(name);
        }
        // A package kept before records were kept is still checked against
        // the release, if that is still published.
        let manifest: PackageManifest = self
            .fetch_signed(trust, &trust.package_manifest_url(&running))
            .await?;
        if manifest.version != running {
            return Err(UpdateError::BadManifest(format!(
                "the {running} release's package manifest names {}",
                manifest.version
            )));
        }
        let file = manifest.package_for(platform, format)?;
        let kept = paths.installed_packages().join(&file.name);
        let reused = {
            let (kept, destination, expected) = (kept.clone(), dir.join(&file.name), file.clone());
            off_runtime(kept.clone(), move || {
                if !kept_package_matches(&kept, &expected) {
                    return Ok(false);
                }
                std::fs::copy(&kept, &destination)
                    .map_err(|error| UpdateError::io("copy", &kept, error))?;
                Ok(true)
            })
            .await?
        };
        if !reused {
            let _downloading = self.downloading(file.size);
            self.download_asset(trust, &running, file.into(), dir)
                .await?;
        }
        Ok(file.name.clone())
    }
}

/// Whether the package kept by the last update is the one `file` describes.
pub(super) fn kept_package_matches(kept: &Path, file: &PackageFile) -> bool {
    std::fs::metadata(kept).is_ok_and(|metadata| metadata.is_file() && metadata.len() == file.size)
        && sha256_hex(kept).is_ok_and(|hash| hash == file.sha256)
}

/// Copies the package the last update kept into `dir`, when its record says it
/// is `running`'s package for `platform` in `format` and it still hashes to
/// what the record says. Returns its file name.
///
/// This needs no network, so it works after that version's release is gone.
pub(super) fn copy_installed_package(
    paths: &UpdatePaths,
    running: &Version,
    platform: &str,
    format: PackageFormat,
    dir: &Path,
) -> Option<String> {
    let kept = paths.installed_packages();
    let record = InstalledPackage::load(&kept).ok()?;
    let file = &record.file;
    if record.version != *running || file.platform != platform || file.format != format {
        return None;
    }
    let source = kept.join(&file.name);
    if !kept_package_matches(&source, file) {
        return None;
    }
    match std::fs::copy(&source, dir.join(&file.name)) {
        Ok(_) => Some(file.name.clone()),
        Err(error) => {
            warn!(error = %error, "the kept package could not be copied");
            None
        }
    }
}

/// Records the request for the verified package and starts the helper from
/// this daemon's own executable, which the package manager owns. Unlike a
/// tree install there is nothing to copy: the helper installs the package.
fn stage_package_and_launch(
    paths: &UpdatePaths,
    version: &Version,
    launcher: &dyn HelperLauncher,
) -> Result<(), UpdateError> {
    let daemon_exe = std::env::current_exe()
        .map_err(|error| UpdateError::io("locate", "the daemon executable", error))?;
    stage_package_request(paths, version, &daemon_exe, launcher)
}

pub(super) fn stage_package_request(
    paths: &UpdatePaths,
    version: &Version,
    daemon_exe: &Path,
    launcher: &dyn HelperLauncher,
) -> Result<(), UpdateError> {
    // A package install writes no install state of its own, so the running
    // version is what a rollback returns to.
    request_and_launch(paths, version, daemon_exe, launcher, |state| {
        state.current = Some(product_version());
    })
}
