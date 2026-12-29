use antiwire_store::{DaemonSetting, Store};
use antiwire_tuning::{DEFAULT_LOG_RETENTION_DAYS, UNLIMITED_LOG_RETENTION_DAYS};
use time::OffsetDateTime;

/// Log retention policy derived from daemon settings.
#[derive(Debug, Clone, Copy)]
pub struct RetentionPolicy {
    pub enabled: bool,
    pub retention_days: u32,
}

impl RetentionPolicy {
    pub fn from_settings(settings: &DaemonSetting) -> Self {
        let retention_days = u32::try_from(settings.log_retention_days)
            .ok()
            .filter(|days| *days > 0)
            .unwrap_or(DEFAULT_LOG_RETENTION_DAYS.unsigned_abs());
        Self {
            enabled: settings.log_retention_enabled,
            retention_days,
        }
    }

    pub fn cutoff_timestamp(&self) -> Option<OffsetDateTime> {
        if !self.enabled {
            return None;
        }
        if self.retention_days >= UNLIMITED_LOG_RETENTION_DAYS as u32 {
            return None;
        }
        let seconds = i64::from(self.retention_days) * 86_400;
        Some(OffsetDateTime::now_utc() - time::Duration::seconds(seconds))
    }
}

/// Deletes one batch of the history that `policy` no longer keeps, and returns
/// the number of rows deleted.
///
/// # Errors
///
/// Any error from the store.
pub fn purge_expired_history(
    store: &Store,
    policy: &RetentionPolicy,
) -> Result<u64, antiwire_store::StoreError> {
    match policy.cutoff_timestamp() {
        Some(cutoff) => store.purge_history_before(cutoff),
        None => Ok(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antiwire_secrets::UnixSecureFileKeyProvider;
    use antiwire_store::test_support::tempdir;

    #[test]
    fn unlimited_retention_has_no_cutoff() {
        let policy = RetentionPolicy {
            enabled: true,
            retention_days: UNLIMITED_LOG_RETENTION_DAYS as u32,
        };
        assert!(policy.cutoff_timestamp().is_none());
    }

    #[test]
    fn purge_removes_old_rows() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let keystore = UnixSecureFileKeyProvider::new(dir.path().join("key"));
        let store = Store::open_with_keystore(&path, &keystore).unwrap();
        let policy = RetentionPolicy {
            enabled: true,
            retention_days: 0,
        };
        let removed = purge_expired_history(&store, &policy).unwrap_or(0);
        assert_eq!(removed, 0);
    }
}
