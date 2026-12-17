//! Putting a verified version in its tree and starting the helper from it.

use std::path::{Path, PathBuf};

use semver::Version;
use tracing::warn;

use super::{off_runtime, update_install_state};
#[cfg(unix)]
use crate::apply::mark_executable;
use crate::apply::{remove_dir_if_present, sha256_hex};
#[cfg(any(windows, target_os = "macos"))]
use crate::commands;
use crate::error::IoResultExt as _;
use crate::launcher::HelperLauncher;
use crate::manifest::{self, Manifest, ManifestFile};
use crate::state::{InstallState, PendingInstall};
use crate::{UpdateError, UpdatePaths};

/// Copies the verified files into the version tree, records the request, and
/// starts the helper from the new tree.
///
/// Nothing is recorded or staged unless both copies hash to the manifest. A
/// version that does not get as far as a running helper leaves no tree behind.
pub(crate) fn stage_and_launch(
    paths: &UpdatePaths,
    manifest: &Manifest,
    verified: &Path,
    launcher: &dyn HelperLauncher,
) -> Result<(), UpdateError> {
    let version = &manifest.version;
    let files = manifest.files_for(&manifest::current_platform())?;
    let daemon_exe = paths.daemon_exe(version);
    let client_exe = paths.client_exe(version);

    let staged = stage_daemon(
        &verified.join(&files.daemon.name),
        &daemon_exe,
        files.daemon,
    )
    .and_then(|()| {
        stage_client(
            &verified.join(&files.client.name),
            &client_exe,
            files.client,
        )
    })
    .and_then(|()| request_and_launch(paths, version, &daemon_exe, launcher, |_| {}));
    if staged.is_err()
        && let Err(error) = remove_dir_if_present(&paths.version_root(version))
    {
        warn!(error = %error, "the failed update's files could not be removed");
    }
    staged
}

/// Records the request for `version`, with `also` applied to the install
/// state in the same write, and starts the helper from `daemon_exe`. A helper
/// that cannot be started leaves no request behind.
pub(super) fn request_and_launch(
    paths: &UpdatePaths,
    version: &Version,
    daemon_exe: &Path,
    launcher: &dyn HelperLauncher,
    also: impl FnOnce(&mut InstallState),
) -> Result<(), UpdateError> {
    let request = PendingInstall::requested(version.clone());
    let request_id = request.request_id.clone();
    update_install_state(&paths.install_state(), |state| {
        also(state);
        state.pending = Some(request);
    })?;

    if let Err(error) = launcher.launch_apply(daemon_exe, paths.data_dir(), version, &request_id) {
        if let Err(clear) = update_install_state(&paths.install_state(), |state| {
            state.pending = None;
        }) {
            warn!(error = %clear, "pending install could not be cleared");
        }
        return Err(UpdateError::io("start", daemon_exe, error));
    }
    Ok(())
}

/// Copies `source`, then hashes the copy. The caller removes one that fails.
fn copy_verified(
    source: &Path,
    destination: &Path,
    file: &ManifestFile,
) -> Result<(), UpdateError> {
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent).at("create", parent)?;
    }
    std::fs::copy(source, destination).at("copy", source)?;
    check_hash(destination, file)
}

fn check_hash(path: &Path, file: &ManifestFile) -> Result<(), UpdateError> {
    if sha256_hex(path)? == file.sha256 {
        return Ok(());
    }
    Err(UpdateError::HashMismatch {
        name: file.name.clone(),
    })
}

/// Puts the daemon into the version tree, executable, since the helper is
/// started from it. The download is written without the execute bit, and on
/// Unix the copy keeps the download's mode, so macOS would refuse to run it.
fn stage_daemon(source: &Path, destination: &Path, file: &ManifestFile) -> Result<(), UpdateError> {
    copy_verified(source, destination, file)?;
    #[cfg(unix)]
    mark_executable(destination)?;
    Ok(())
}

/// Puts the client into the version tree: on Windows the Electron app
/// directory unpacked from its zip, on macOS the `Antiwire.app` bundle
/// unpacked from its zip, elsewhere a copy of the executable.
fn stage_client(source: &Path, destination: &Path, file: &ManifestFile) -> Result<(), UpdateError> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        unpack_client(source, destination, file)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        copy_verified(source, destination, file)
    }
}

/// Unpacks the client zip, a directory of files, so `destination` is in place. It
/// unpacks beside its target first, so a failed unpack never leaves a
/// half-written client there.
///
/// The `tar` that ships with Windows (bsdtar) reads zip and refuses absolute and
/// `..` member paths. On macOS `ditto` keeps the bundle's symlinks, permissions
/// and code signature, which a plain copy does not.
#[cfg(any(windows, target_os = "macos"))]
fn unpack_client(
    archive: &Path,
    destination: &Path,
    file: &ManifestFile,
) -> Result<(), UpdateError> {
    // The archive was hashed on download; hash again so nothing swapped it
    // inside the data directory since.
    check_hash(archive, file)?;
    let (Some(target), Some(client)) = (destination.parent(), destination.file_name()) else {
        return Err(UpdateError::BadManifest(
            "the client has no install directory".to_owned(),
        ));
    };
    let staging = target.with_extension("unpacking");
    remove_dir_if_present(&staging)?;
    std::fs::create_dir_all(&staging).at("create", &staging)?;
    #[cfg(windows)]
    let mut command = {
        let mut tar =
            antiwire_system_program::system_command("tar").at("locate system tar for", archive)?;
        tar.arg("-x").arg("-f").arg(archive).arg("-C").arg(&staging);
        tar
    };
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut ditto = std::process::Command::new(commands::DITTO);
        ditto.arg("-x").arg("-k").arg(archive).arg(&staging);
        ditto
    };
    let output = commands::run(&mut command, commands::LONG)?;
    let client = staging.join(client);
    let unpacked = if cfg!(windows) {
        client.is_file()
    } else {
        client.join("Contents").is_dir()
    };
    if !output.status.success() || !unpacked {
        warn!(status = %output.status, error = %commands::stderr(&output), "unpacking failed");
        return Err(UpdateError::BadManifest(format!(
            "{} does not unpack to {}",
            file.name,
            destination.display()
        )));
    }
    replace_dir(&staging, target)
}

/// Removes whatever an earlier attempt left in `dir` and creates it empty.
pub(super) async fn empty_dir(dir: PathBuf) -> Result<(), UpdateError> {
    off_runtime(dir.clone(), move || {
        remove_dir_if_present(&dir)?;
        std::fs::create_dir_all(&dir).map_err(|error| UpdateError::io("create", &dir, error))
    })
    .await
}

/// The move is retried: on Windows a scanner reading new files holds it up.
pub(super) fn replace_dir(from: &Path, to: &Path) -> Result<(), UpdateError> {
    remove_dir_if_present(to)?;
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| UpdateError::io("create", parent, error))?;
    }
    antiwire_secrets::rename_retrying(from, to).at("move", from)
}
