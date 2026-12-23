//! File operations the steps of an install share.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use digest_io::IoWrapper;
use semver::Version;
use sha2::{Digest, Sha256};

use crate::error::IoResultExt as _;
use crate::{UpdateError, UpdatePaths};

/// Sets the mode the installer gives a daemon executable
/// (`packaging/macos/install.sh`).
#[cfg(unix)]
pub(crate) fn mark_executable(path: &Path) -> Result<(), UpdateError> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).at("mark executable", path)
}

pub(crate) fn sha256_hex(path: &Path) -> Result<String, UpdateError> {
    let mut file = fs::File::open(path).at("open", path)?;
    let mut hasher = IoWrapper(Sha256::new());
    io::copy(&mut file, &mut hasher).at("read", path)?;
    Ok(HEXLOWER.encode(&hasher.0.finalize()))
}

/// Best-effort removal of every download, verified copy, and database backup
/// once an install has committed.
pub(crate) fn clean_staging(paths: &UpdatePaths, version: &Version) {
    for staging in [
        paths.incoming(version),
        paths.verified(version),
        paths.db_backup(version),
    ] {
        if let Some(parent) = staging.parent() {
            for path in child_paths(parent) {
                remove_entry(&path);
            }
        }
    }
}

/// What `dir` holds: nothing when it is missing or, with a warning, unreadable.
pub(super) fn child_paths(dir: &Path) -> Vec<PathBuf> {
    list_dir(dir).unwrap_or_else(|error| {
        tracing::warn!(error = %error, "could not list update files");
        Vec::new()
    })
}

/// What `dir` holds: nothing when it is missing.
pub(super) fn list_dir(dir: &Path) -> Result<Vec<PathBuf>, UpdateError> {
    match fs::read_dir(dir) {
        Ok(entries) => entries
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<io::Result<_>>()
            .at("list", dir),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(UpdateError::io("list", dir, error)),
    }
}

fn remove_entry(path: &Path) {
    let removed = if path.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    if let Err(error) = removed {
        tracing::warn!(path = %path.display(), error = %error, "could not remove an old update file");
    }
}

/// Removes a file, treating one that is already gone as success.
pub(crate) fn remove_file_if_present(path: &Path) -> Result<(), UpdateError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(UpdateError::io("remove", path, error)),
    }
}

/// Removes a directory tree, treating one that is already gone as success.
pub(crate) fn remove_dir_if_present(path: &Path) -> Result<(), UpdateError> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(UpdateError::io("remove", path, error)),
    }
}

pub(super) fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}
