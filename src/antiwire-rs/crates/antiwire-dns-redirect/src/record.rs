//! The redirect's record on disk: the adapters' original DNS, which a restore
//! writes back.
//!
//! The database holds it, and a journal file in the daemon's data directory
//! holds a copy, for recovery to restore from when the database cannot be
//! opened.

use std::path::Path;

use crate::RedirectError;
use antiwire_dns_os::redirect_journal::{self, Entry};
use antiwire_store::{Store, StoreError};

type Snapshot = (i64, String);
type DatabaseRecord = Result<Option<Snapshot>, RedirectError>;

pub(crate) fn database(store: Option<&Store>) -> DatabaseRecord {
    store
        .ok_or(RedirectError::NoRecord)?
        .dns_redirect_record()
        .map_err(RedirectError::RecordUnreadable)
}

pub(crate) fn load(
    row: DatabaseRecord,
    dir: &Path,
    valid: fn(&str) -> bool,
) -> Result<Option<Snapshot>, RedirectError> {
    select(
        row,
        redirect_journal::read(dir).map(|s| s.map(Entry::decode)),
        valid,
    )
}

fn select(
    row: DatabaseRecord,
    journal: std::io::Result<Option<Entry>>,
    valid: fn(&str) -> bool,
) -> Result<Option<Snapshot>, RedirectError> {
    let usable = |s: &str| !s.trim().is_empty() && valid(s);
    let database = match row {
        Ok(Some((_, ref value))) if !usable(value) => Err(RedirectError::InvalidSnapshot),
        other => other,
    };
    let entry = match journal {
        Ok(Some(entry)) => entry,
        Ok(None) => return database,
        Err(error) if matches!(database, Ok(Some(_))) => {
            tracing::warn!(%error,"DNS fallback unavailable; using database snapshot");
            return database;
        }
        Err(error) => return Err(RedirectError::Journal(error)),
    };
    if let Ok(Some((generation, _))) = &database {
        if *generation > entry.generation()
            || (*generation == entry.generation() && matches!(entry, Entry::Pending { .. }))
        {
            return database;
        }
    }
    match entry {
        Entry::Restored { .. } => Ok(None),
        Entry::Pending {
            generation,
            snapshot,
        } if usable(&snapshot) => Ok(Some((generation, snapshot))),
        Entry::Pending { .. } if matches!(database, Ok(Some(_))) => database,
        Entry::Pending { .. } => Err(RedirectError::InvalidSnapshot),
    }
}

/// Both copies must be committed before an adapter changes. The new journal
/// atomically supersedes any previous confirmation before the OS write.
pub(crate) fn save(store: &Store, dir: &Path, snapshot: &str) -> Result<(), StoreError> {
    let previous = redirect_journal::read(dir)
        .ok()
        .flatten()
        .map_or(0, |s| Entry::decode(s).generation());
    let generation = store.save_dns_redirect(snapshot, previous)?;
    Entry::Pending {
        generation,
        snapshot: snapshot.into(),
    }
    .save(dir)?;
    Ok(())
}

pub(crate) fn clear(store: &Store, dir: &Path) -> Result<(), StoreError> {
    store.clear_dns_redirect()?;
    redirect_journal::remove(dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_records_are_blocked_without_claiming_a_restore() {
        for error in [
            RedirectError::InvalidSnapshot,
            RedirectError::Journal(std::io::ErrorKind::InvalidData.into()),
        ] {
            assert!(!error.is_retryable());
            assert!(!error.dns_restored());
        }
    }

    fn pending(generation: i64) -> Entry {
        Entry::Pending {
            generation,
            snapshot: "journal".into(),
        }
    }
    #[test]
    fn reconcile_missing_corrupt_and_rolled_back_databases() {
        for row in [
            Err(RedirectError::NoRecord),
            Ok(None),
            Ok(Some((9, "{".into()))),
            Err(RedirectError::RecordUnreadable(StoreError::Database(
                "unavailable".into(),
            ))),
            Ok(Some((1, "old".into()))),
        ] {
            assert_eq!(
                select(row, Ok(Some(pending(2))), |s| s != "{").unwrap(),
                Some((2, "journal".into()))
            );
        }
        let db = Ok(Some((3, "current".into())));
        assert_eq!(
            select(db, Ok(Some(pending(2))), |_| true).unwrap(),
            Some((3, "current".into()))
        );
    }

    #[test]
    fn verification_accepts_completion_until_a_newer_redirect_exists() {
        let done = || Ok(Some(Entry::Restored { generation: 2 }));
        assert_eq!(
            select(Err(RedirectError::NoRecord), done(), |_| true).unwrap(),
            None
        );
        assert_eq!(
            select(Ok(Some((2, "old".into()))), done(), |_| true).unwrap(),
            None
        );
        assert_eq!(
            select(Ok(Some((3, "new".into()))), done(), |_| true).unwrap(),
            Some((3, "new".into()))
        );
        assert!(matches!(
            select(
                Err(RedirectError::NoRecord),
                Ok(Some(Entry::decode("{".into()))),
                |_| false
            ),
            Err(RedirectError::InvalidSnapshot)
        ));
    }
}
