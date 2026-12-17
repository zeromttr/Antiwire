//! Carrying out an install the client asked for: the request, the downloads, and
//! the handoff to the helper.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use antiwire_downloader::{DownloadConfig, DownloadError};
use data_encoding::HEXLOWER;
use semver::Version;
use tracing::{info, warn};

use super::stage::{empty_dir, replace_dir, stage_and_launch};
use super::{
    INSTALL_STATE_LOCK, Release, UpdateService, UpdateSupport, off_runtime,
    recover_interrupted_install, update_install_state,
};
use crate::apply::remove_dir_if_present;
use crate::manifest::{self, Manifest, ManifestFile};
use crate::package::PackageFile;
use crate::state::InstallState;
use crate::status::InstallStage;
use crate::trust::Trust;
use crate::{UpdateError, UpdatePaths};

/// How long after launching the helper this daemon waits to be stopped by it
/// before treating the install as abandoned. Longer than the helper's stop
/// budget (`service_control::STOP_TIMEOUT`).
const HANDOFF_TIMEOUT: Duration = Duration::from_secs(3 * 60);

/// A release file the daemon downloads: a tree file or a package.
pub(super) struct Asset<'a> {
    name: &'a str,
    sha256: &'a str,
    size: u64,
}

impl<'a> From<&'a ManifestFile> for Asset<'a> {
    fn from(file: &'a ManifestFile) -> Self {
        Self {
            name: &file.name,
            sha256: &file.sha256,
            size: file.size,
        }
    }
}

impl<'a> From<&'a PackageFile> for Asset<'a> {
    fn from(file: &'a PackageFile) -> Self {
        Self {
            name: &file.name,
            sha256: &file.sha256,
            size: file.size,
        }
    }
}

/// Ends [`InstallStage::Downloading`] when dropped, however the downloads ended.
pub(super) struct Downloading<'a>(&'a UpdateService);

impl Drop for Downloading<'_> {
    fn drop(&mut self) {
        self.0.inner.lock().stage = InstallStage::Installing;
    }
}

impl UpdateService {
    /// Reports that `size` bytes are being downloaded, on top of any reported
    /// already, until the result is dropped.
    pub(super) fn downloading(&self, size: u64) -> Downloading<'_> {
        let stage = &mut self.inner.lock().stage;
        let (downloaded, total) = match *stage {
            InstallStage::Downloading { downloaded, total } => (downloaded, total),
            InstallStage::Installing => (0, 0),
        };
        *stage = InstallStage::Downloading {
            downloaded,
            total: total.saturating_add(size),
        };
        Downloading(self)
    }

    pub(super) fn downloaded(&self, size: u64) {
        if let InstallStage::Downloading { downloaded, .. } = &mut self.inner.lock().stage {
            *downloaded += size;
        }
    }

    /// Starts installing `version`, which must equal the available release.
    ///
    /// Returns as soon as the request is accepted. Download, verification, and
    /// the helper launch continue in a background task that reports through
    /// [`Self::status`].
    ///
    /// # Errors
    ///
    /// [`UpdateError::Unsupported`], [`UpdateError::VersionMismatch`],
    /// [`UpdateError::AlreadyInstalling`], or the error that kept the install
    /// state from being read.
    pub fn request_install(self: &Arc<Self>, version: &str) -> Result<(), UpdateError> {
        let (paths, trust) = match &self.support {
            UpdateSupport::Supported { paths, trust }
            | UpdateSupport::Package { paths, trust, .. } => (paths.clone(), trust.clone()),
            UpdateSupport::Unsupported { reason, .. } => {
                return Err(UpdateError::Unsupported(reason.clone()));
            }
        };

        let channel = (self.channel)();
        let release = {
            // `prune_old_versions` holds the helper's lock; wait it out.
            let _writing = INSTALL_STATE_LOCK.lock();
            let mut inner = self.inner.lock();
            let requested = Version::parse(version).ok();
            let fresh = inner.checked_channel == Some(channel);
            let release = match (&inner.available, requested) {
                (Some(available), Some(requested))
                    if fresh && *available.version() == requested =>
                {
                    available.clone()
                }
                _ => {
                    return Err(UpdateError::VersionMismatch {
                        requested: version.to_owned(),
                    });
                }
            };
            if inner.installing || self.swap_in_flight(&mut inner) {
                return Err(UpdateError::AlreadyInstalling);
            }
            // What this daemon remembers can be out of date.
            inner.swapping = InstallState::load(&paths.install_state())?.in_flight();
            if inner.swapping || (self.helper_lock)().is_none() {
                return Err(UpdateError::AlreadyInstalling);
            }
            inner.installing = true;
            // It adds a tree, which an interrupted install leaves.
            inner.pruned = false;
            release
        };

        self.inner.lock().last_error = None;

        let service = Arc::clone(self);
        tokio::spawn(async move {
            service.run_install(paths, trust, release).await;
        });
        Ok(())
    }

    /// Installs `release` and waits for the helper to take over. Stops, leaving
    /// what it downloaded for the next attempt to remove, when the daemon
    /// shuts down.
    pub(super) async fn run_install(
        self: Arc<Self>,
        paths: UpdatePaths,
        trust: Trust,
        release: Release,
    ) {
        let version = release.version().clone();
        let installed = tokio::select! {
            biased;
            () = self.stopping.cancelled() => {
                info!(version = %version, "update install stopped by shutdown");
                return;
            }
            installed = self.install_release(&paths, &trust, &release) => installed,
        };
        match installed {
            Ok(()) => {
                info!(version = %version, "update handed to the apply helper");
                // The helper stops this daemon within its stop budget. Still
                // being alive well after that means it never took over.
                tokio::select! {
                    () = tokio::time::sleep(HANDOFF_TIMEOUT) => {}
                    () = self.stopping.cancelled() => return,
                }
                let service = Arc::clone(&self);
                let reconciled =
                    tokio::task::spawn_blocking(move || service.reconcile_after_handoff(&paths))
                        .await;
                if let Err(error) = reconciled {
                    warn!(error = %error, "the update handoff could not be checked");
                    self.inner.lock().installing = false;
                }
            }
            Err(error) => {
                warn!(version = %version, error = %error, "update install failed");
                // The helper did not start, so nothing reads the download. A
                // verified copy is as large as the release, and only a later
                // successful update would otherwise remove it.
                let downloads = [paths.incoming(&version), paths.verified(&version)];
                let removed = off_runtime(paths.incoming(&version), move || {
                    for download in downloads {
                        if let Err(cleanup) = remove_dir_if_present(&download) {
                            warn!(error = %cleanup, "the failed update's download could not be removed");
                        }
                    }
                    Ok(())
                })
                .await;
                if let Err(error) = removed {
                    warn!(error = %error, "the failed update's download cleanup did not finish");
                }
                self.record_failure(&paths, &error).await;
                self.inner.lock().installing = false;
            }
        }
    }

    /// Clears the last failure from the install state, then downloads,
    /// verifies and stages `release` and starts the helper.
    async fn install_release(
        &self,
        paths: &UpdatePaths,
        trust: &Trust,
        release: &Release,
    ) -> Result<(), UpdateError> {
        let path = paths.install_state();
        off_runtime(path.clone(), move || {
            update_install_state(&path, |state| state.last_error = None)
        })
        .await?;
        match (release, &self.support) {
            (Release::Tree(manifest), UpdateSupport::Supported { .. }) => {
                self.install(paths, trust, manifest).await
            }
            (Release::Package(manifest), UpdateSupport::Package { format, .. }) => {
                self.install_package(paths, trust, manifest, *format).await
            }
            _ => Err(UpdateError::BadManifest(
                "the release does not match how Antiwire was installed".to_owned(),
            )),
        }
    }

    async fn install(
        &self,
        paths: &UpdatePaths,
        trust: &Trust,
        manifest: &Manifest,
    ) -> Result<(), UpdateError> {
        let version = &manifest.version;
        let files = manifest.files_for(&manifest::current_platform())?;
        let incoming = paths.incoming(version);
        empty_dir(incoming.clone()).await?;
        let downloading = self.downloading(files.daemon.size.saturating_add(files.client.size));
        self.download_asset(trust, version, files.daemon.into(), &incoming)
            .await?;
        self.download_asset(trust, version, files.client.into(), &incoming)
            .await?;
        drop(downloading);

        let verified = paths.verified(version);
        let paths = paths.clone();
        let manifest = manifest.clone();
        let launcher = Arc::clone(&self.launcher);
        off_runtime(verified.clone(), move || {
            replace_dir(&incoming, &verified)?;
            stage_and_launch(&paths, &manifest, &verified, launcher.as_ref())
        })
        .await
    }

    pub(super) async fn download_asset(
        &self,
        trust: &Trust,
        version: &Version,
        file: Asset<'_>,
        incoming: &Path,
    ) -> Result<(), UpdateError> {
        let digest: [u8; 32] = HEXLOWER
            .decode(file.sha256.as_bytes())
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or_else(|| {
                UpdateError::BadManifest(format!("the hash of {} is malformed", file.name))
            })?;
        let destination = incoming.join(file.name);
        let config = DownloadConfig {
            max_bytes: file.size,
            ..DownloadConfig::default()
        };
        self.download
            .download_verified_file(
                &trust.asset_url(version, file.name),
                &destination,
                &config,
                &digest,
                |size| self.downloaded(size),
            )
            .await
            .map_err(|error| match error {
                DownloadError::HashMismatch => UpdateError::HashMismatch {
                    name: file.name.to_owned(),
                },
                other => UpdateError::Download(other.to_string()),
            })?;

        let actual = tokio::fs::metadata(&destination)
            .await
            .map_err(|error| UpdateError::io("read", &destination, error))?
            .len();
        if actual != file.size {
            return Err(UpdateError::Download(format!(
                "{} is {actual} bytes, the manifest says {}",
                file.name, file.size
            )));
        }
        Ok(())
    }

    /// Ends `Installing` once the helper has had time to stop this daemon.
    ///
    /// A request the helper never took, because it refused it or exited first,
    /// is cleared and reported. A request it took without stopping this daemon
    /// means the helper died or hung. The swap is handed to the
    /// recovery helper, which leaves it alone while the helper still holds its
    /// lock, and this daemon follows the swap as it would one it started
    /// during ([`Self::follow_swap`]).
    ///
    /// Reads and writes files and may start a process, so it runs off the
    /// async workers.
    pub(super) fn reconcile_after_handoff(&self, paths: &UpdatePaths) {
        let path = paths.install_state();
        let state = {
            let _writing = INSTALL_STATE_LOCK.lock();
            InstallState::load(&path).map(|mut state| {
                if !state.in_flight() && state.pending.take().is_some() {
                    state.last_error = Some(
                        "the update helper did not start the install; press Install to try again"
                            .to_owned(),
                    );
                    if let Err(error) = state.store(&path) {
                        warn!(error = %error, "install state could not be cleared");
                    }
                }
                state
            })
        };
        let state = match state {
            Ok(state) => state,
            Err(error) => {
                warn!(error = %error, "install state could not be read");
                let mut inner = self.inner.lock();
                inner.last_error = Some(error.to_string());
                inner.installing = false;
                return;
            }
        };
        if state.in_flight() {
            recover_interrupted_install(paths.data_dir(), self.launcher.as_ref());
            let mut inner = self.inner.lock();
            inner.swapping = true;
            inner.installing = false;
            return;
        }
        let mut inner = self.inner.lock();
        inner.last_error = state.last_error;
        inner.installing = false;
    }

    async fn record_failure(&self, paths: &UpdatePaths, error: &UpdateError) {
        let message = error.to_string();
        self.inner.lock().last_error = Some(message.clone());
        let path = paths.install_state();
        let recorded = off_runtime(path.clone(), move || {
            update_install_state(&path, |state| state.last_error = Some(message))
        })
        .await;
        if let Err(write) = recorded {
            warn!(error = %write, "install failure could not be recorded");
        }
    }
}
