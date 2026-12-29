//! The redirect a daemon that is gone left behind.

use std::path::Path;

use crate::os::redirect_journal;
use antiwire_store::Store;
use tracing::{info, warn};

use crate::backend::RedirectBackend;
use crate::{RedirectError, record};

/// What [`restore_orphaned`] found and restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrphanedRedirect {
    /// Neither copy records a redirect.
    Clean,
    /// System DNS was restored, and its record, the journal and boot
    /// recovery cleared.
    Restored,
    /// The database could not be read, and system DNS was restored from the
    /// journal beside it. A trusted completion replaces the snapshot.
    RestoredFromJournal,
}

/// Restores the redirect a daemon that is no longer running left behind.
///
/// The record is read from `store`, or, when there is none or it cannot be
/// read, from the journal in `data_dir`, the daemon's data directory. A
/// confirmed restore clears the record first, then the journal and boot
/// recovery, as a running daemon's own restore does.
///
/// Blocking: it rewrites adapter DNS and may wait on OS tools. The reaper and
/// the boot heal run it on threads of their own.
///
/// # Errors
///
/// - [`RedirectError::RestoreNotConfirmed`]: the restore ran and was not
///   confirmed. Everything is kept for a retry.
/// - [`RedirectError::RecordNotCleared`]: DNS was restored, but its record
///   could not be cleared. Boot recovery remains armed.
/// - [`RedirectError::NoRecord`]: the database could not be read and there is
///   no journal beside it, so there is nothing to restore from.
pub fn restore_orphaned(
    store: Option<&Store>,
    data_dir: &Path,
) -> Result<OrphanedRedirect, RedirectError> {
    restore_orphaned_with(store, data_dir, RedirectBackend::OS)
}

/// [`restore_orphaned`] through `backend`, which tests replace.
fn restore_orphaned_with(
    store: Option<&Store>,
    data_dir: &Path,
    backend: RedirectBackend,
) -> Result<OrphanedRedirect, RedirectError> {
    let row = record::database(store);
    // Only a readable database can be cleared after journal recovery.
    let store = store.filter(|_| row.is_ok());
    if let Err(RedirectError::RecordUnreadable(error)) = &row {
        warn!(%error,"DNS database record unavailable, checking journal");
    }
    let Some((generation, snapshot)) = record::load(row, data_dir, backend.valid)? else {
        (backend.disarm_boot_recovery)();
        return Ok(OrphanedRedirect::Clean);
    };
    if !(backend.restore)(&snapshot) {
        warn!("DNS restore was not confirmed; recovery state kept");
        return Err(RedirectError::RestoreNotConfirmed);
    }
    let outcome = if let Some(store) = store {
        record::clear(store, data_dir).map_err(RedirectError::RecordNotCleared)?;
        OrphanedRedirect::Restored
    } else {
        redirect_journal::Entry::Restored { generation }
            .save(data_dir)
            .map_err(|e| RedirectError::RecordNotCleared(e.into()))?;
        OrphanedRedirect::RestoredFromJournal
    };
    (backend.disarm_boot_recovery)();
    info!("DNS restored");
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::test_support::{restoring, temp_store};

    fn journal_exists(data_dir: &Path) -> bool {
        data_dir.join("dns-redirect-state.json").exists()
    }

    #[test]
    fn a_recorded_redirect_is_restored_and_its_record_cleared() {
        static DISARMED: AtomicUsize = AtomicUsize::new(0);
        let (dir, store) = temp_store();
        record::save(&store, dir.path(), "adapters").expect("record");
        assert!(journal_exists(dir.path()));
        let backend = RedirectBackend {
            restore: |snapshot| snapshot == "adapters",
            disarm_boot_recovery: || {
                DISARMED.fetch_add(1, Ordering::SeqCst);
            },
            ..RedirectBackend::INERT
        };

        let restored = restore_orphaned_with(Some(&store), dir.path(), backend);

        assert_eq!(restored.ok(), Some(OrphanedRedirect::Restored));
        assert_eq!(store.get_dns_redirect().expect("record"), None);
        assert!(!journal_exists(dir.path()));
        assert_eq!(DISARMED.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn an_unconfirmed_restore_keeps_everything_for_a_retry() {
        let (dir, store) = temp_store();
        record::save(&store, dir.path(), "adapters").expect("record");

        let restored = restore_orphaned_with(Some(&store), dir.path(), restoring(|_| false));

        let error = restored.expect_err("the restore was not confirmed");
        assert!(matches!(error, RedirectError::RestoreNotConfirmed));
        assert!(error.is_retryable());
        assert!(store.get_dns_redirect().expect("record").is_some());
        assert!(journal_exists(dir.path()));
    }

    #[test]
    fn a_process_exit_without_destructors_preserves_the_restore_record() {
        const CHILD: &str = "ANTIWIRE_TEST_REDIRECT_CHILD";
        if let Some(path) = std::env::var_os(CHILD) {
            let dir = Path::new(&path);
            let store = Store::open(dir.join("db.sqlite")).unwrap();
            record::save(&store, dir, "wifi+vpn").unwrap();
            std::process::exit(33);
        }
        let dir = antiwire_store::test_support::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "orphan::tests::a_process_exit_without_destructors_preserves_the_restore_record",
            ])
            .env(CHILD, dir.path())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(33));
        let store = Store::open_for_recovery(dir.path().join("db.sqlite")).unwrap();
        assert!(journal_exists(dir.path()));
        let outcome =
            restore_orphaned_with(Some(&store), dir.path(), restoring(|s| s == "wifi+vpn"))
                .unwrap();
        assert_eq!(outcome, OrphanedRedirect::Restored);
        assert!(!journal_exists(dir.path()));
    }

    #[test]
    fn recovery_never_creates_a_missing_database() {
        let (dir, store) = temp_store();
        let path = store.path().to_path_buf();
        record::save(&store, dir.path(), "original").unwrap();
        drop(store);
        std::fs::rename(&path, dir.path().join("lost")).unwrap();
        assert!(Store::open_for_recovery(&path).is_err());
        assert!(!path.exists());
        assert!(journal_exists(dir.path()));
    }

    #[test]
    fn an_inaccessible_journal_never_means_clean() {
        let (dir, store) = temp_store();
        std::fs::create_dir(dir.path().join("dns-redirect-state.json")).unwrap();
        for db in [None, Some(store.as_ref())] {
            let error =
                restore_orphaned_with(db, dir.path(), restoring(|_| panic!("no usable snapshot")))
                    .unwrap_err();
            assert!(matches!(error, RedirectError::Journal(_)));
            assert!(error.is_retryable());
            assert!(journal_exists(dir.path()));
        }
    }

    #[test]
    fn without_a_database_the_journal_is_restored() {
        let (dir, store) = temp_store();
        record::save(&store, dir.path(), "adapters").expect("record");
        let journaled = redirect_journal::read(dir.path());
        drop(store);

        let restored = restore_orphaned_with(None, dir.path(), restoring(|_| true));

        if matches!(journaled, Ok(Some(_))) {
            assert_eq!(restored.ok(), Some(OrphanedRedirect::RestoredFromJournal));
            assert_eq!(
                restore_orphaned_with(None, dir.path(), restoring(|_| panic!("already restored")))
                    .unwrap(),
                OrphanedRedirect::Clean
            );
        } else {
            // The journal is trusted only when a privileged account owns it,
            // which a test run by an ordinary user may not satisfy.
            assert!(matches!(restored, Err(RedirectError::Journal(_))));
        }
    }

    #[test]
    fn an_unavailable_database_with_no_journal_remains_unknown() {
        let dir = tempfile::tempdir().expect("tempdir");
        let restored = restore_orphaned_with(
            None,
            dir.path(),
            restoring(|_| panic!("nothing to restore from")),
        );
        let error = restored.expect_err("nothing records a redirect");
        assert!(matches!(error, RedirectError::NoRecord));
        assert!(error.is_retryable());
    }
}
