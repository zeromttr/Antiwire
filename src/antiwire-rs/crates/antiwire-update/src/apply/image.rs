//! The daemon image and the client on Windows and macOS: putting a version in
//! place, putting the previous one back, and removing what older versions left.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use antiwire_secrets::rename_retrying;
use semver::Version;

use super::InstallTarget;
#[cfg(unix)]
use super::files::mark_executable;
use super::files::{
    child_paths, clean_staging, remove_dir_if_present, remove_file_if_present, sha256_hex,
    with_suffix,
};
use crate::error::IoResultExt as _;
use crate::service_control::{DaemonService, StoppedGuard};
use crate::{UpdateError, UpdatePaths};

/// The swap of the daemon image, on Windows and macOS: the new version's daemon
/// takes the place of the one the service runs.
pub(crate) struct ImageInstall;

impl InstallTarget for ImageInstall {
    type Staged = ();

    fn stage(&self, paths: &UpdatePaths, version: &Version) -> Result<(), UpdateError> {
        let new_exe = paths.daemon_exe(version);
        if new_exe.is_file() {
            Ok(())
        } else {
            let missing = io::Error::from(io::ErrorKind::NotFound);
            Err(UpdateError::io("find", &new_exe, missing))
        }
    }

    fn change(
        &self,
        paths: &UpdatePaths,
        version: &Version,
        (): &(),
        service: &dyn DaemonService,
        _stopped: StoppedGuard,
    ) -> Result<(), UpdateError> {
        let live = paths.live_daemon_exe();
        install_live(&paths.daemon_exe(version), &live)?;
        service.set_image(&live, paths.data_dir())
    }

    /// Windows repoints the `current` junction the Start Menu shortcut goes
    /// through. macOS replaces `/Applications/Antiwire.app`. A failure leaves the
    /// client that was there in place.
    #[cfg(any(windows, target_os = "macos"))]
    fn publish(&self, paths: &UpdatePaths, version: &Version) -> Result<(), UpdateError> {
        #[cfg(windows)]
        return point_current_link(&paths.current_link(), &paths.version_root(version));
        #[cfg(target_os = "macos")]
        return publish_app_bundle(&paths.client_exe(version), &paths.published_app());
    }

    fn clean_up(&self, paths: &UpdatePaths, version: &Version) {
        prune(paths, version, None);
        clean_staging(paths, version);
    }

    /// Also true when the live executable is not `current`: a version from
    /// before the live path rolled back by itself, and left that file behind.
    fn previous_image_versioned(&self, paths: &UpdatePaths, current: &Version) -> bool {
        let live = paths.live_daemon_exe();
        let own = paths.daemon_exe(current);
        !live.is_file() || (own.is_file() && !same_contents(&live, &own))
    }

    fn point_back(
        &self,
        paths: &UpdatePaths,
        current: &Version,
        versioned: bool,
        service: &dyn DaemonService,
    ) -> Result<(), UpdateError> {
        let live = paths.live_daemon_exe();
        let own = paths.daemon_exe(current);
        if !versioned {
            restore_live(&live, &own)?;
            return service.set_image(&live, paths.data_dir());
        }
        if !own.is_file() {
            return Err(missing_rollback(&own));
        }
        service.set_image(&own, paths.data_dir())?;
        remove_files(live_leftovers(&live).into_iter().chain([live]));
        Ok(())
    }
}

fn missing_rollback(exe: &Path) -> UpdateError {
    UpdateError::NoRollback(format!("{} is missing", exe.display()))
}

/// What [`install_live`] can leave beside the daemon executable `live`.
pub(super) fn live_leftovers(live: &Path) -> [PathBuf; 2] {
    [with_suffix(live, NEW), with_suffix(live, OLD)]
}

/// Puts a copy of the daemon `exe` at `live`, and keeps the one it replaces as
/// `{live}.old`.
pub(super) fn install_live(exe: &Path, live: &Path) -> Result<(), UpdateError> {
    swap_beside(live, remove_file_if_present, |staged| {
        fs::copy(exe, staged).at("copy", exe)?;
        #[cfg(unix)]
        mark_executable(staged)?;
        fs::OpenOptions::new()
            .write(true)
            .open(staged)
            .and_then(|copy| copy.sync_all())
            .at("flush", staged)
    })
}

/// Makes `live` the previous version's daemon again, of which `own` is the copy
/// in its version tree. `{live}.old` is normally that daemon too, but an install
/// cut short can have left another's, or replaced nothing yet.
///
/// # Errors
///
/// [`UpdateError::NoRollback`] when neither is there.
fn restore_live(live: &Path, own: &Path) -> Result<(), UpdateError> {
    let replaced = with_suffix(live, OLD);
    let has_own = own.is_file();
    if has_own && same_contents(live, own) {
        // It was not replaced.
    } else if replaced.is_file() && (!has_own || same_contents(&replaced, own)) {
        rename_retrying(&replaced, live).at("restore", live)?;
    } else if has_own {
        install_live(own, live)?;
    } else {
        return Err(missing_rollback(own));
    }
    remove_files(live_leftovers(live));
    Ok(())
}

/// Whether `a` and `b` are both files and hold the same bytes.
pub(super) fn same_contents(a: &Path, b: &Path) -> bool {
    matches!((sha256_hex(a), sha256_hex(b)), (Ok(a), Ok(b)) if a == b)
}

/// Removes what versions before `current` left in the install directory. Returns
/// whether everything is gone. The caller holds the helper's lock.
///
/// Keeps the tree of `running`, the calling daemon's executable, and the one the
/// Windows shortcut still leads to when its junction could not be repointed.
pub(crate) fn prune(paths: &UpdatePaths, current: &Version, running: Option<&Path>) -> bool {
    let mut keep = vec![paths.version_root(current)];
    // `{install}/versions/{version}/daemon/antiwire-daemon`
    keep.extend(running.and_then(|exe| exe.ancestors().nth(2).map(Path::to_path_buf)));
    #[cfg(windows)]
    if let Ok(linked) = fs::canonicalize(paths.current_link()) {
        keep.extend(
            linked
                .file_name()
                .map(|name| paths.versions_dir().join(name)),
        );
    }
    let mut gone = remove_files(live_leftovers(&paths.live_daemon_exe()));
    for tree in child_paths(&paths.versions_dir()) {
        if keep.contains(&tree) || !tree.is_dir() {
            continue;
        }
        if let Err(error) = remove_unused_tree(paths, &tree) {
            tracing::info!(error = %error, "an old version is still in use and was kept");
            gone = false;
        }
    }
    gone
}

/// Removes the version tree `tree`, or nothing of it while its client, which loads
/// some files late, runs. Windows does not delete an executable that runs, so the
/// client's goes first. On macOS the client runs from `/Applications`.
fn remove_unused_tree(paths: &UpdatePaths, tree: &Path) -> Result<(), UpdateError> {
    let name = tree.file_name().and_then(|name| name.to_str());
    if cfg!(windows)
        && let Some(version) = name.and_then(|name| Version::parse(name).ok())
    {
        remove_file_if_present(&paths.client_exe(&version))?;
    }
    remove_dir_if_present(tree)
}

/// Best-effort removal of `files`. Returns whether all of them are gone.
fn remove_files(files: impl IntoIterator<Item = PathBuf>) -> bool {
    let mut gone = true;
    for file in files {
        if let Err(error) = remove_file_if_present(&file) {
            tracing::warn!(error = %error, "a replaced daemon was not removed");
            gone = false;
        }
    }
    gone
}

/// Repoints the junction `link` at `target`.
///
/// The new junction is made beside the old one, so a failure leaves the old one
/// in place. Removing a junction removes only the link.
#[cfg(windows)]
pub(super) fn point_current_link(link: &Path, target: &Path) -> Result<(), UpdateError> {
    replace_beside(link, remove_link_if_present, |staged| {
        crate::junction::create(staged, target).at("link", staged)
    })
}

/// Removes the junction or empty directory at `path`, if there is one.
#[cfg(windows)]
fn remove_link_if_present(path: &Path) -> Result<(), UpdateError> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(UpdateError::io("remove", path, error)),
    }
}

/// Replaces the app bundle at `app` with a copy of `bundle`.
///
/// The copy is made beside `app` with `ditto`, which keeps the bundle's
/// symlinks and code signature. A running copy keeps its open files.
#[cfg(target_os = "macos")]
pub(super) fn publish_app_bundle(bundle: &Path, app: &Path) -> Result<(), UpdateError> {
    use crate::commands;

    replace_beside(app, remove_dir_if_present, |staged| {
        let mut ditto = std::process::Command::new(commands::DITTO);
        let copied = commands::run(ditto.arg(bundle).arg(staged), commands::LONG)?;
        if copied.status.success() {
            return Ok(());
        }
        let problem = format!("{}: {}", copied.status, commands::stderr(&copied));
        Err(UpdateError::io("copy", bundle, io::Error::other(problem)))
    })
}

/// [`swap_beside`], which then removes the replaced one.
#[cfg(any(windows, target_os = "macos", test))]
pub(super) fn replace_beside(
    live: &Path,
    remove: fn(&Path) -> Result<(), UpdateError>,
    make: impl FnOnce(&Path) -> Result<(), UpdateError>,
) -> Result<(), UpdateError> {
    swap_beside(live, remove, make)?;
    if let Err(error) = remove(&with_suffix(live, OLD)) {
        tracing::warn!(error = %error, "the replaced client was not removed");
    }
    Ok(())
}

/// Suffixes [`swap_beside`] gives the replacement, and the live one it replaced.
pub(super) const NEW: &str = ".new";
pub(super) const OLD: &str = ".old";

/// Replaces `live` with what `make` creates beside it, and keeps the old one as
/// `{live}.old`. `live` is missing only between two renames; the next swap undoes
/// one cut short there.
///
/// # Errors
///
/// When `live` was not replaced.
fn swap_beside(
    live: &Path,
    remove: fn(&Path) -> Result<(), UpdateError>,
    make: impl FnOnce(&Path) -> Result<(), UpdateError>,
) -> Result<(), UpdateError> {
    // Not `exists`, which follows a junction to a target that may be gone.
    let present = |path: &Path| fs::symlink_metadata(path).is_ok();
    let staged = with_suffix(live, NEW);
    let replaced = with_suffix(live, OLD);
    if !present(live) && present(&replaced) {
        rename_retrying(&replaced, live).at("restore", live)?;
    }
    remove(&staged)?;
    remove(&replaced)?;

    let swapped = make(&staged).and_then(|()| {
        let replacing = present(live);
        if replacing {
            rename_retrying(live, &replaced).at("move", live)?;
        }
        let moved = rename_retrying(&staged, live).at("move", &staged);
        if moved.is_err()
            && replacing
            && let Err(restore) = rename_retrying(&replaced, live)
        {
            tracing::error!(path = %live.display(), error = %restore, "could not be put back");
        }
        moved
    });
    if swapped.is_err()
        && let Err(error) = remove(&staged)
    {
        tracing::warn!(error = %error, "an unused copy was not removed");
    }
    swapped
}
