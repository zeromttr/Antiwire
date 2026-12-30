use std::sync::Arc;

use antiwire_store::{Store, StoreError};
use antiwire_tuning::{LOG_RETENTION_PURGE_BATCH_SIZE, LOG_RETENTION_PURGE_INTERVAL};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::retention::{RetentionPolicy, purge_expired_history};

/// Runs `work` on the blocking pool: SQLite calls must not hold a runtime
/// worker. `None` when the blocking task panicked or was cancelled.
async fn on_store<T: Send + 'static>(
    store: &Arc<Store>,
    work: impl FnOnce(&Store) -> T + Send + 'static,
) -> Option<T> {
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || work(&store))
        .await
        .inspect_err(|err| warn!(error = %err, "retention worker failed"))
        .ok()
}

/// Repeats `pass` until it says no work is left, or fails. Every pass is one
/// bounded piece of work, and writers and shutdown can run between them.
/// Returns false when told to stop.
async fn drain(
    store: &Arc<Store>,
    stop_rx: &mut watch::Receiver<bool>,
    pass: fn(&Store) -> Result<bool, StoreError>,
) -> bool {
    loop {
        match on_store(store, pass).await {
            Some(Ok(true)) => {}
            Some(Ok(false)) | None => return true,
            Some(Err(err)) => {
                warn!(error = %err, "retention pass failed");
                return true;
            }
        }
        tokio::select! {
            () = tokio::task::yield_now() => {}
            _ = stop_rx.changed() => return false,
        }
    }
}

/// Deletes one batch of expired history by the saved retention policy.
fn purge_expired(store: &Store) -> Result<bool, StoreError> {
    let policy = RetentionPolicy::from_settings(&store.get_settings()?);
    let removed = purge_expired_history(store, &policy)?;
    if removed > 0 {
        info!(removed, "purged expired history");
    }
    Ok(removed >= u64::from(LOG_RETENTION_PURGE_BATCH_SIZE))
}

/// Background task that purges old logs and returns the space deleted rows left.
pub struct RetentionScheduler {
    stop_tx: watch::Sender<bool>,
    handle: Option<JoinHandle<()>>,
}

impl RetentionScheduler {
    pub fn start(store: Arc<Store>) -> Self {
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let handle = tokio::spawn(async move {
            let mut log_ticker = tokio::time::interval(LOG_RETENTION_PURGE_INTERVAL);
            loop {
                tokio::select! {
                    _ = log_ticker.tick() => {
                        // Space is returned even when nothing expired: a migration or
                        // a purge at shutdown leaves its own.
                        if !drain(&store, &mut stop_rx, purge_expired).await
                            || !drain(&store, &mut stop_rx, Store::reclaim_space).await
                        {
                            return;
                        }
                    }
                    changed = stop_rx.changed() => {
                        if changed.is_ok() && *stop_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        Self {
            stop_tx,
            handle: Some(handle),
        }
    }

    pub fn stop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

impl Drop for RetentionScheduler {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antiwire_secrets::UnixSecureFileKeyProvider;
    use antiwire_store::NewConnectionLog;
    use antiwire_store::test_support::tempdir;
    use std::time::Duration;

    #[tokio::test]
    async fn scheduler_starts_and_stops_cleanly() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let keystore = UnixSecureFileKeyProvider::new(dir.path().join("key"));
        let store = Arc::new(Store::open_with_keystore(&path, &keystore).unwrap());

        let mut scheduler = RetentionScheduler::start(Arc::clone(&store));
        tokio::time::sleep(Duration::from_millis(50)).await;
        scheduler.stop();
    }

    /// A purge at shutdown and a migration leave free pages behind, and the
    /// next start may find nothing else to delete.
    #[tokio::test]
    async fn scheduler_returns_space_when_nothing_has_expired() {
        let dir = tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path().join("db.sqlite")).unwrap());
        let now = time::OffsetDateTime::now_utc();
        let blocks: Vec<_> = (0..2_000)
            .map(|index| {
                NewConnectionLog::blocked_query(
                    store.reserve_connection_row(),
                    0,
                    String::new(),
                    format!("{index}.{}.example", "long".repeat(50)),
                    now,
                    String::new(),
                    None,
                )
            })
            .collect();
        store.insert_connection_logs(&blocks).unwrap();
        let full = store.disk_size_bytes().unwrap();
        while store
            .purge_history_before(now + time::Duration::hours(1))
            .unwrap()
            > 0
        {}

        let mut scheduler = RetentionScheduler::start(Arc::clone(&store));
        tokio::time::timeout(Duration::from_secs(10), async {
            while store.disk_size_bytes().unwrap() > full * 3 / 4 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the freed space must be returned");
        scheduler.stop();
    }
}
