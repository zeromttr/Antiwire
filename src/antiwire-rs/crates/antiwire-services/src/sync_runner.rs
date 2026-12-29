//! One kind of download sync: one at a time, backed off after failures, and
//! reported to the user when it fails.

use std::future::Future;
use std::ops::Range;
use std::sync::Arc;

use antiwire_events::{Alert, AlertKind, AlertPublisher, Severity};
use antiwire_store::{Store, StoreError, SyncedData};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use antiwire_tuning::Backoff;

use crate::context::ServiceContext;

/// Who asked for a sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trigger {
    /// The user: waits for a running sync, and ignores any backoff.
    Manual,
    /// A schedule or a settings change: skipped while a sync runs or while
    /// failures defer it.
    Automatic,
}

/// What became of a sync that did not fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SyncOutcome {
    Ran,
    /// Another sync was running, so this one was dropped.
    Coalesced,
    /// Recent failures defer automatic syncs until then.
    Deferred(OffsetDateTime),
    /// Shutdown began first.
    Cancelled,
}

/// How a failed sync is told to the user and backed off.
pub(crate) struct FailurePolicy {
    pub(crate) kind: AlertKind,
    pub(crate) title: &'static str,
    /// Leads the alert's message, followed by the error.
    pub(crate) summary: &'static str,
    pub(crate) backoff: Backoff,
}

/// Runs one kind of sync, and keeps when it last brought data.
pub(crate) struct SyncRunner {
    data: SyncedData,
    store: Arc<Store>,
    gate: Mutex<()>,
    backoff: SyncBackoff,
    policy: FailurePolicy,
    alerts: AlertPublisher,
    shutdown: CancellationToken,
}

impl SyncRunner {
    pub(crate) fn new(data: SyncedData, policy: FailurePolicy, context: &ServiceContext) -> Self {
        Self {
            data,
            store: Arc::clone(&context.store),
            gate: Mutex::new(()),
            backoff: SyncBackoff::new(policy.backoff),
            policy,
            alerts: context.alerts.clone(),
            shutdown: context.shutdown.clone(),
        }
    }

    /// Runs `sync` as `trigger` asks. A failure defers automatic syncs and
    /// raises an alert; a success clears the deferral.
    ///
    /// # Errors
    ///
    /// What `sync` returned.
    pub(crate) async fn run<Fut>(
        &self,
        trigger: Trigger,
        sync: impl FnOnce() -> Fut,
    ) -> Result<SyncOutcome, String>
    where
        Fut: Future<Output = Result<(), String>>,
    {
        let _gate = match trigger {
            // A manual sync waits its turn, but not past shutdown.
            Trigger::Manual => tokio::select! {
                gate = self.gate.lock() => gate,
                () = self.shutdown.cancelled() => return Ok(SyncOutcome::Cancelled),
            },
            Trigger::Automatic => match self.gate.try_lock() {
                Ok(gate) => gate,
                Err(_) => return Ok(SyncOutcome::Coalesced),
            },
        };
        if trigger == Trigger::Automatic
            && let Some(resume) = self.backoff.deferred_until(OffsetDateTime::now_utc())
        {
            return Ok(SyncOutcome::Deferred(resume));
        }
        match self.shutdown.run_until_cancelled(sync()).await {
            None => Ok(SyncOutcome::Cancelled),
            Some(Ok(())) => {
                self.backoff.reset();
                Ok(SyncOutcome::Ran)
            }
            Some(Err(error)) => {
                let resume = self.backoff.register_failure(OffsetDateTime::now_utc());
                tracing::warn!(%error, %resume, "{}; automatic retry deferred", self.policy.summary);
                self.alerts.publish(Alert::new(
                    self.policy.kind,
                    Severity::Warning,
                    self.policy.title,
                    format!("{}: {error}", self.policy.summary),
                ));
                Err(error)
            }
        }
    }

    /// Whether failures defer automatic syncs at `now`.
    pub(crate) fn deferred(&self, now: OffsetDateTime) -> bool {
        self.backoff.deferred_until(now).is_some()
    }

    /// Records that the data was synced now. A sync that brought only part of
    /// it still says so, and then fails, so this is not for [`Self::run`] to do.
    ///
    /// # Errors
    ///
    /// Why it could not be saved.
    pub(crate) async fn record(&self) -> Result<(), String> {
        let (store, data) = (Arc::clone(&self.store), self.data);
        tokio::task::spawn_blocking(move || store.record_sync(data, OffsetDateTime::now_utc()))
            .await
            .map_err(|error| format!("saving the sync time did not finish: {error}"))?
            .map_err(|error| error.to_string())
    }

    /// When the data was last synced, or `None` if it never was. Blocking.
    ///
    /// # Errors
    ///
    /// A store failure reading it.
    pub(crate) fn last_synced(&self) -> Result<Option<OffsetDateTime>, StoreError> {
        self.store.last_synced(self.data)
    }

    /// Whether the data is `max_age` old at `now`, or was never synced. A time
    /// that cannot be read is logged, and does not start a download. Blocking.
    pub(crate) fn is_stale(&self, max_age: time::Duration, now: OffsetDateTime) -> bool {
        match self.last_synced() {
            Ok(last) => last.is_none_or(|last| now - last >= max_age),
            Err(error) => {
                tracing::warn!(%error, data = ?self.data, "could not read when data was last synced");
                false
            }
        }
    }
}

/// How long automatic syncs wait after failures.
///
/// The first failure defers automatic retries by the base delay; each further
/// failure doubles the deferral, up to the cap. Manual syncs ignore
/// the deferral; a successful sync resets it. Every method takes the current
/// time, so the schedule is testable without a clock.
///
/// Goes by the system clock, because the monotonic one stops while a Linux or
/// macOS computer sleeps. A clock set back to before the failure no longer says
/// how long ago that was, so it ends the deferral rather than prolong it.
struct SyncBackoff {
    delays: Backoff,
    state: parking_lot::Mutex<BackoffState>,
}

#[derive(Default)]
struct BackoffState {
    consecutive_failures: u32,
    /// From the last failure until automatic syncs resume.
    deferred: Option<Range<OffsetDateTime>>,
}

impl SyncBackoff {
    fn new(delays: Backoff) -> Self {
        Self {
            delays,
            state: parking_lot::Mutex::new(BackoffState::default()),
        }
    }

    /// Records a failure at `now`, and returns when automatic syncs resume.
    fn register_failure(&self, now: OffsetDateTime) -> OffsetDateTime {
        let mut state = self.state.lock();
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        let resume = now + self.delays.delay(state.consecutive_failures);
        state.deferred = Some(now..resume);
        resume
    }

    /// When automatic syncs resume, if they are deferred at `now`.
    fn deferred_until(&self, now: OffsetDateTime) -> Option<OffsetDateTime> {
        let state = self.state.lock();
        let deferred = state.deferred.as_ref()?;
        deferred.contains(&now).then_some(deferred.end)
    }

    /// Clears the deferral after a successful sync.
    fn reset(&self) {
        *self.state.lock() = BackoffState::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use time::macros::datetime;

    #[test]
    fn each_failure_doubles_the_deferral_up_to_the_cap() {
        let backoff = SyncBackoff::new(Backoff::new(
            Duration::from_secs(600),
            Duration::from_secs(1800),
        ));
        let now = datetime!(2026-01-01 00:00:00 UTC);

        assert_eq!(backoff.deferred_until(now), None);
        let first = backoff.register_failure(now);
        assert_eq!(first, now + time::Duration::minutes(10));
        assert_eq!(
            backoff.register_failure(now),
            now + time::Duration::minutes(20)
        );
        assert_eq!(
            backoff.register_failure(now),
            now + time::Duration::minutes(30),
            "capped"
        );

        assert!(backoff.deferred_until(now).is_some());
        assert_eq!(
            backoff.deferred_until(now + time::Duration::minutes(31)),
            None,
            "the deferral lifts on its own"
        );
        assert_eq!(
            backoff.deferred_until(now - time::Duration::hours(8)),
            None,
            "a clock set back does not prolong it"
        );
        backoff.reset();
        assert_eq!(backoff.deferred_until(now), None);
        assert_eq!(
            backoff.register_failure(now),
            first,
            "a success starts over"
        );
    }

    /// A runner with the directory its store is in, which has to outlive it.
    fn runner() -> (SyncRunner, ServiceContext, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("temp dir");
        let context = crate::test_support::temp_context(dir.path(), 4);
        let runner = SyncRunner::new(
            SyncedData::HostsBlocklists,
            FailurePolicy {
                kind: AlertKind::HostsSyncFailed,
                title: "Sync Failed",
                summary: "Failed to sync",
                backoff: Backoff::new(Duration::from_secs(600), Duration::from_secs(3600)),
            },
            &context,
        );
        (runner, context, dir)
    }

    #[tokio::test]
    async fn data_is_stale_until_it_is_synced_and_again_once_it_is_old() {
        let (runner, _context, _dir) = runner();
        let day = time::Duration::days(1);
        assert!(runner.is_stale(day, OffsetDateTime::now_utc()), "never");

        runner.record().await.expect("record");

        let now = OffsetDateTime::now_utc();
        assert!(!runner.is_stale(day, now), "just synced");
        assert!(runner.is_stale(day, now + day), "old");
    }

    #[tokio::test]
    async fn a_failure_alerts_and_defers_automatic_syncs_but_not_manual_ones() {
        let (runner, context, _dir) = runner();
        let mut alerts = context.alerts.subscribe();

        let error = runner
            .run(Trigger::Automatic, || async {
                Err("mirror down".to_owned())
            })
            .await
            .expect_err("fails");
        assert_eq!(error, "mirror down");
        let alert = alerts.recv().await.expect("alert");
        assert_eq!(alert.kind, AlertKind::HostsSyncFailed);
        assert_eq!(alert.message, "Failed to sync: mirror down");

        let deferred = runner
            .run(Trigger::Automatic, || async { Ok(()) })
            .await
            .expect("deferred");
        assert!(matches!(deferred, SyncOutcome::Deferred(_)));

        let manual = runner
            .run(Trigger::Manual, || async { Ok(()) })
            .await
            .expect("manual");
        assert_eq!(manual, SyncOutcome::Ran);
        assert!(
            !runner.deferred(OffsetDateTime::now_utc()),
            "a success clears it"
        );
    }

    #[tokio::test]
    async fn an_automatic_sync_is_dropped_while_another_runs() {
        let (runner, _context, _dir) = runner();
        let (release, wait) = tokio::sync::oneshot::channel::<()>();

        let running = runner.run(Trigger::Manual, || async {
            let _ = wait.await;
            Ok(())
        });
        let duplicate = async {
            tokio::task::yield_now().await;
            let outcome = runner.run(Trigger::Automatic, || async { Ok(()) }).await;
            let _ = release.send(());
            outcome
        };
        let (first, second) = tokio::join!(running, duplicate);

        assert_eq!(first.expect("first"), SyncOutcome::Ran);
        assert_eq!(second.expect("second"), SyncOutcome::Coalesced);
    }

    #[tokio::test]
    async fn shutdown_cancels_a_running_sync() {
        let (runner, context, _dir) = runner();
        context.shutdown.cancel();

        let outcome = runner
            .run(Trigger::Manual, std::future::pending)
            .await
            .expect("cancelled");

        assert_eq!(outcome, SyncOutcome::Cancelled);
    }
}
