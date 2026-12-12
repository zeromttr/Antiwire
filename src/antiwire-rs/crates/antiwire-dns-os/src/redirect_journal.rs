//! A copy of the DNS redirect snapshot that does not depend on the database.
//!
//! Recovery can still read this snapshot if the database is missing or damaged.
//!
//! The data directory is writable by ordinary users, and a privileged process
//! applies whatever DNS servers this file names. So it carries the same
//! owner-and-administrators ACL as the database (`0600` on unix), and a reader
//! trusts it only when a privileged account owns it.

use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

const FILE_NAME: &str = "dns-redirect-state.json";

/// Far larger than any real snapshot. A bigger file is not one this module wrote.
const MAX_BYTES: u64 = 1024 * 1024;

fn journal_path(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE_NAME)
}

/// A completion replaces the snapshot atomically after journal-only recovery.
/// The explicit tag distinguishes completion from a truncated snapshot.
#[derive(Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(tag = "antiwire_dns_v1", deny_unknown_fields)]
pub enum Entry {
    Pending { generation: i64, snapshot: String },
    Restored { generation: i64 },
}

impl Entry {
    #[must_use]
    pub const fn generation(&self) -> i64 {
        match self {
            Self::Pending { generation, .. } | Self::Restored { generation } => *generation,
        }
    }

    #[must_use]
    pub fn decode(raw: String) -> Self {
        serde_json::from_str(&raw).unwrap_or(Self::Pending {
            generation: 0,
            snapshot: raw,
        })
    }

    /// # Errors
    /// Reports encoding, privacy and durable replacement failures.
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        write(dir, &serde_json::to_string(self)?)
    }
}

/// Replaces the journal with `snapshot`.
///
/// The file is restricted to its owner and administrators while still empty,
/// then written and renamed into place (see
/// [`antiwire_secrets::write_private_file`]), so the snapshot is never readable
/// under the data directory's inherited permissions and a reader never sees a
/// partial one.
///
/// # Errors
///
/// Returns the I/O error when the file cannot be written, restricted, or moved
/// into place. Nothing is left at the staging path on failure.
pub fn write(data_dir: &Path, snapshot: &str) -> io::Result<()> {
    if snapshot.len() as u64 > MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized DNS journal",
        ));
    }
    antiwire_secrets::write_private_file(
        &journal_path(data_dir),
        snapshot.as_bytes(),
        |staging, _| antiwire_secrets::restrict_to_owner_and_admins(staging),
    )?;
    #[cfg(unix)]
    File::open(data_dir)?.sync_all()?;
    Ok(())
}

/// The journaled snapshot, or None only if the file is missing.
///
/// # Errors
/// Rejects untrusted ownership, oversized contents and all I/O failures.
pub fn read(data_dir: &Path) -> io::Result<Option<String>> {
    let file = match File::open(journal_path(data_dir)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if file.metadata()?.is_dir() {
        return Err(io::ErrorKind::IsADirectory.into());
    }
    if !antiwire_secrets::is_privileged_owner(&file)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "untrusted DNS journal owner",
        ));
    }
    let mut contents = String::new();
    file.take(MAX_BYTES + 1).read_to_string(&mut contents)?;
    if contents.len() as u64 > MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized DNS journal",
        ));
    }
    Ok(Some(contents))
}

/// Deletes the journal only after a confirmed restore.
///
/// # Errors
/// Reports deletion and directory synchronization failures.
pub fn remove(data_dir: &Path) -> io::Result<()> {
    match fs::remove_file(journal_path(data_dir)) {
        Ok(()) => {
            #[cfg(unix)]
            File::open(data_dir)?.sync_all()?;
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_and_versioned_records_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = Entry::decode("[1]".into());
        assert_eq!(
            legacy,
            Entry::Pending {
                generation: 0,
                snapshot: "[1]".into()
            }
        );
        for record in [
            Entry::Restored { generation: 7 },
            Entry::Pending {
                generation: 8,
                snapshot: "[2]".into(),
            },
        ] {
            record.save(dir.path()).unwrap();
            let raw = fs::read_to_string(journal_path(dir.path())).unwrap();
            assert_eq!(Entry::decode(raw), record);
        }
    }

    #[test]
    fn write_replaces_the_journal_and_remove_deletes_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "[1]").expect("first write");
        write(dir.path(), "[2]").expect("second write");
        assert_eq!(
            fs::read_to_string(journal_path(dir.path())).expect("journal"),
            "[2]"
        );
        assert_eq!(
            fs::read_dir(dir.path()).expect("list").count(),
            1,
            "no staging file is left behind"
        );

        remove(dir.path()).expect("remove");
        assert!(!journal_path(dir.path()).exists());
        remove(dir.path()).expect("remove");
    }

    /// Tests run as an ordinary user, so the file they write is exactly the kind
    /// an unprivileged process could plant. It must not be trusted.
    #[test]
    fn a_journal_an_ordinary_user_owns_is_not_trusted() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "[]").expect("write");
        let file = File::open(journal_path(dir.path())).expect("open");
        let privileged = antiwire_secrets::is_privileged_owner(&file).expect("owner");
        if privileged {
            assert_eq!(read(dir.path()).unwrap().as_deref(), Some("[]"));
        } else {
            assert_eq!(
                read(dir.path()).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn a_missing_journal_reads_as_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(read(dir.path()).unwrap(), None);
    }
}
