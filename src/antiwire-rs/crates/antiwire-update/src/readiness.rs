//! The daemon's announcement that it is serving: `daemon-ready` in the data
//! directory, holding its process id.
//!
//! launchd, and systemd for a `Type=simple` unit, report a daemon running as
//! soon as its process exists: before it has migrated the database or listens
//! for clients. So the update helper also waits for this file to name that
//! process, and the daemon finishes an update whose helper is gone only once it
//! does. A killed daemon leaves the file behind, so it counts only for a process
//! that still runs.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::UpdateError;
use crate::apply::remove_file_if_present;
use crate::error::IoResultExt as _;

fn marker(data_dir: &Path) -> PathBuf {
    data_dir.join("daemon-ready")
}

/// This process's announcement. Dropping it withdraws it.
pub struct Announcement {
    marker: PathBuf,
}

impl Announcement {
    /// Announces that this process is serving.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn publish(data_dir: &Path) -> Result<Self, UpdateError> {
        let marker = marker(data_dir);
        let mut file = atomic_write_file::AtomicWriteFile::open(&marker).at("open", &marker)?;
        write!(file, "{}", std::process::id()).at("write", &marker)?;
        file.commit().at("commit", &marker)?;
        Ok(Self { marker })
    }
}

impl Drop for Announcement {
    fn drop(&mut self) {
        if let Err(error) = remove_file_if_present(&self.marker) {
            tracing::warn!(error = %error, "the readiness announcement was not withdrawn");
        }
    }
}

/// The process that announced it is serving, if any.
pub(crate) fn announced(data_dir: &Path) -> Option<u32> {
    let pid = std::fs::read_to_string(marker(data_dir)).ok()?;
    pid.trim().parse().ok()
}

/// Removes an announcement that is not `running`'s, so one left by a killed
/// daemon is never taken for that of a new process given the same id.
///
/// # Errors
///
/// When the file cannot be removed.
pub fn discard_stale(data_dir: &Path, running: Option<u32>) -> Result<(), UpdateError> {
    if running.is_some() && announced(data_dir) == running {
        return Ok(());
    }
    remove_file_if_present(&marker(data_dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_announcement_names_this_process_until_it_is_dropped() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(announced(dir.path()), None);
        let announcement = Announcement::publish(dir.path()).expect("publish");
        assert_eq!(announced(dir.path()), Some(std::process::id()));
        drop(announcement);
        assert!(!marker(dir.path()).exists());
    }

    #[test]
    fn only_the_running_process_keeps_its_announcement() {
        let dir = tempfile::tempdir().expect("tempdir");
        for (running, kept) in [(Some(42), Some(42)), (Some(43), None), (None, None)] {
            std::fs::write(marker(dir.path()), "42").expect("left by a killed daemon");
            discard_stale(dir.path(), running).expect("discard");
            assert_eq!(announced(dir.path()), kept, "{running:?}");
        }
        discard_stale(dir.path(), None).expect("nothing to remove");
    }

    #[test]
    fn an_unreadable_announcement_names_nobody() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(marker(dir.path()), "not a pid").expect("write");
        assert_eq!(announced(dir.path()), None);
    }
}
