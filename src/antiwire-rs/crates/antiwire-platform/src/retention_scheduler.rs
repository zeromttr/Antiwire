use std::sync::Arc;

use antiwire_store::Store;
use antiwire_tuning::{LOG_RETENTION_PURGE_BATCH_SIZE, LOG_RETENTION_PURGE_INTERVAL};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::retention::{RetentionPolicy, purge_connection_logs};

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

/// Background task that purges old logs.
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
                        let settings = match on_store(&store, Store::get_settings).await {
                            Some(Ok(settings)) => settings,
                            Some(Err(err)) => {
                                warn!(error = %err, "retention scheduler could not load settings");
                                continue;
                            }
                            None => continue,
                        };
                        let policy = RetentionPolicy::from_settings(&settings);
                        if !policy.enabled {
                            continue;
                        }
                        loop {
                            let purged =
                                on_store(&store, move |store| purge_connection_logs(store, &policy))
                                    .await;
                            let removed = match purged {
                                Some(Ok(removed)) => removed,
                                Some(Err(err)) => { warn!(error = %err, "retention purge failed"); break; }
                                None => break,
                            };
                            if removed > 0 { tracing::info!(removed, "purged expired history"); }
                            if removed < u64::from(LOG_RETENTION_PURGE_BATCH_SIZE) { break; }
                            tokio::select! {
                                () = tokio::task::yield_now() => {}
                                _ = stop_rx.changed() => return,
                            }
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
    use std::time::Duration;
    use tempfile::tempdir;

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
}
