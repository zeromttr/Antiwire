//! The copy of the database a swap takes, and puts back when it fails.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use antiwire_platform::DataPaths;
use antiwire_secrets::{rename_retrying, restrict_private_file, write_private_stream};
use semver::Version;

use super::files::{list_dir, remove_dir_if_present, remove_file_if_present, with_suffix};
use crate::error::IoResultExt as _;
use crate::{UpdateError, UpdatePaths};

/// Suffix of a backup that is still being written.
pub(super) const PARTIAL: &str = ".partial";

/// File names of the database and its SQLite sidecars.
fn database_files(data_dir: &Path) -> Vec<OsString> {
    let database = DataPaths::new(data_dir).database();
    let base = database.file_name().unwrap_or(database.as_os_str());
    ["", "-wal", "-shm"]
        .iter()
        .map(|suffix| {
            let mut name = base.to_os_string();
            name.push(suffix);
            name
        })
        .collect()
}

/// Copies `from`, if it exists, to a private `to` that appears only once it is
/// flushed. Returns whether there was a file to copy.
fn copy_private(from: &Path, to: &Path) -> Result<bool, UpdateError> {
    let mut source = match fs::File::open(from) {
        Ok(source) => source,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(UpdateError::io("open", from, error)),
    };
    let copy = |file: &mut fs::File| io::copy(&mut source, file).map(drop);
    write_private_stream(to, restrict_private_file, copy).at("copy", from)?;
    Ok(true)
}

/// Copies the database into `db-backup/{version}`, if there is one.
///
/// The copy is written under a partial name and renamed into place only when
/// complete. The final directory therefore exists only for a whole copy, which
/// is how rollback tells a usable backup from none.
///
/// The directory is restricted to the owner and administrators before anything
/// is copied into it, since the data directory lets every local account read.
pub(super) fn backup_database(paths: &UpdatePaths, version: &Version) -> Result<(), UpdateError> {
    let database = DataPaths::new(paths.data_dir()).database();
    if !database.try_exists().at("read", &database)? {
        return Ok(());
    }
    let target = paths.db_backup(version);
    let partial = with_suffix(&target, PARTIAL);
    fs::create_dir_all(&partial).at("create", &partial)?;
    let copied = antiwire_secrets::restrict_dir_to_owner_and_admins(&partial)
        .at("restrict", &partial)
        .and_then(|()| copy_database(paths.data_dir(), |name| partial.join(name)))
        .and_then(|_| rename_retrying(&partial, &target).at("rename", &partial));
    if copied.is_err() {
        let _ = fs::remove_dir_all(&partial);
    }
    copied
}

/// Copies the database and whichever sidecars it has from `dir`, each to the
/// path `to` gives for its name, and returns the names of the files copied.
///
/// # Errors
///
/// When a file cannot be copied, or `dir` has no database.
fn copy_database(
    dir: &Path,
    to: impl Fn(&OsString) -> PathBuf,
) -> Result<Vec<OsString>, UpdateError> {
    let mut copied = Vec::new();
    for name in database_files(dir) {
        let from = dir.join(&name);
        if copy_private(&from, &to(&name))? {
            copied.push(name);
        } else if copied.is_empty() {
            let missing = io::Error::from(io::ErrorKind::NotFound);
            return Err(UpdateError::io("copy", from, missing));
        }
    }
    Ok(copied)
}

/// Puts the database back exactly as the copy taken before the swap holds it,
/// if there is one. A sidecar the copy lacks did not exist before the swap, so
/// it is removed. The copy is kept.
///
/// Every file is copied beside its live one first, so a failed copy leaves the
/// live database as it was. The old sidecars go before the database is replaced,
/// because SQLite would replay another database's write-ahead log into it.
pub(super) fn restore_backup(paths: &UpdatePaths, version: &Version) -> Result<(), UpdateError> {
    let backup = paths.db_backup(version);
    if !backup.try_exists().at("read", &backup)? {
        return Ok(());
    }
    let data_dir = paths.data_dir();
    let names = database_files(data_dir);
    let staged = |name: &OsString| with_suffix(&data_dir.join(name), ".restoring");

    let restored = copy_database(&backup, staged).and_then(|saved| {
        for sidecar in &names[1..] {
            remove_file_if_present(&data_dir.join(sidecar))?;
        }
        for name in &saved {
            let live = data_dir.join(name);
            rename_retrying(&staged(name), &live).at("restore", &live)?;
        }
        // A rename is durable only once its directory is synced: fsync(2).
        #[cfg(unix)]
        fs::File::open(data_dir)
            .and_then(|dir| dir.sync_all())
            .at("sync", data_dir)?;
        Ok(())
    });
    if restored.is_err() {
        for name in &names {
            let _ = fs::remove_file(staged(name));
        }
    }
    DataPaths::new(data_dir).secure_database();
    restored
}

/// Moves every complete backup an earlier install left to
/// `db-recovery/{version}.unrestored-{n}`, so that neither the next install nor
/// an uninstall, which deletes `updates/`, can lose it. A partial copy is
/// removed. Only the data directory of `paths` is used.
///
/// # Errors
///
/// When a backup may still be in `updates/`.
pub fn set_aside_backups(paths: &UpdatePaths) -> Result<(), UpdateError> {
    let recovery = paths.db_recovery();
    for backup in list_dir(&paths.db_backups())? {
        if backup.to_string_lossy().ends_with(PARTIAL) {
            remove_dir_if_present(&backup)?;
            continue;
        }
        let kept = recovery.join(backup.file_name().unwrap_or_default());
        let free = (1..=u32::MAX)
            .map(|n| with_suffix(&kept, &format!(".unrestored-{n}")))
            .find(|aside| !aside.exists());
        if let Some(aside) = free {
            fs::create_dir_all(&recovery).at("create", &recovery)?;
            rename_retrying(&backup, &aside).at("set aside", &backup)?;
            tracing::warn!(kept = %aside.display(), "kept a backup that was never restored");
        }
    }
    Ok(())
}
