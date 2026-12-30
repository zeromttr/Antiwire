//! Keeps the history of the programs that the flow layer sees use the network.

use std::sync::Arc;

use antiwire_flow::ProgramObserver;
use antiwire_services::{ApplicationHistoryService, SignerChangeService};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::worker::Worker;

/// Programs waiting to be recorded. One that does not fit is reported again at its next
/// connection.
const QUEUE_CAPACITY: usize = 256;

/// Records each program on a thread of its own, and has it compared with what is expected of its
/// application: its signature is checked, which reads the whole file, and neither traffic nor
/// the move of a rule may wait for that.
pub(crate) struct ApplicationRecorder {
    worker: Worker<Use>,
}

/// A program that used the network.
struct Use {
    app_id: i32,
    path: String,
    seen_at: OffsetDateTime,
}

impl ApplicationRecorder {
    pub(crate) fn spawn(
        history: Arc<ApplicationHistoryService>,
        changes: Arc<SignerChangeService>,
        shutdown: CancellationToken,
    ) -> Self {
        let worker = Worker::spawn("antiwire-apps", QUEUE_CAPACITY, move |uses| {
            if let Err(error) = changes.tell_missed() {
                warn!(%error, "could not tell of the changes of signer found earlier");
            }
            for Use {
                app_id,
                path,
                seen_at,
            } in uses
            {
                // The program is reported again after the next start.
                if shutdown.is_cancelled() {
                    break;
                }
                let recorded = history
                    .record_use(app_id, &path, seen_at)
                    .and_then(|check| changes.observe(app_id, &path, &check, seen_at));
                if let Err(error) = recorded {
                    warn!(%error, path, "could not record the use of a program");
                }
            }
        });
        Self { worker }
    }

    /// Waits for the program being recorded. Call after cancelling the token given to
    /// [`Self::spawn`].
    pub(crate) async fn shutdown(&self) {
        self.worker.shutdown().await;
    }
}

impl ProgramObserver for ApplicationRecorder {
    fn program_seen(&self, app_id: i32, path: &str) -> bool {
        self.worker.submit(Use {
            app_id,
            path: path.to_owned(),
            seen_at: OffsetDateTime::now_utc(),
        })
    }
}

#[cfg(test)]
mod tests {
    use antiwire_enforce::EnforcementClient;
    use antiwire_enforce::test_support::FakeFirewall;
    use antiwire_events::{AlertPublisher, NotificationHub};
    use antiwire_policy::{AppIdentity, RuleEngine};
    use antiwire_services::{ProgramChecks, RuleService};
    use antiwire_store::Store;
    use parking_lot::RwLock;

    use super::*;

    /// The test's own executable stands in for a program.
    #[tokio::test]
    async fn a_program_seen_has_its_history_kept_until_shutdown() {
        let dir = antiwire_store::test_support::tempdir().expect("tempdir");
        let store = Arc::new(Store::open(dir.path().join("history.libsql")).expect("store"));
        let program = std::env::current_exe().expect("this program");
        let path = program.to_str().expect("a readable path");
        let long_ago = OffsetDateTime::UNIX_EPOCH;
        let app_id = store
            .record_application_sighting(&AppIdentity::program(path, "program"), long_ago)
            .expect("application")
            .app_id;
        let checks = Arc::new(ProgramChecks::new(CancellationToken::new()));
        let history = Arc::new(ApplicationHistoryService::new(
            Arc::clone(&store),
            Arc::clone(&checks),
        ));
        let alerts = AlertPublisher::unsaved(NotificationHub::new(), None);
        let rules = RuleService::new(
            Arc::clone(&store),
            Arc::new(RwLock::new(RuleEngine::new())),
            EnforcementClient::with_filter(FakeFirewall::default()).expect("firewall worker"),
            alerts.clone(),
            Arc::clone(&checks),
        );
        let changes = Arc::new(SignerChangeService::new(
            Arc::clone(&store),
            Arc::new(rules),
            alerts,
            checks,
        ));
        let last_seen = || {
            let history = history.of(app_id).expect("read").expect("application");
            history.locations[0].last_seen
        };

        let recorder = ApplicationRecorder::spawn(
            Arc::clone(&history),
            Arc::clone(&changes),
            CancellationToken::new(),
        );
        assert!(recorder.program_seen(app_id, path));
        recorder.shutdown().await;
        assert!(last_seen() > long_ago);
        assert_eq!(
            store.accepted_signature(app_id).expect("read").is_some(),
            antiwire_services::SIGNATURES_SUPPORTED,
            "the signature it has is the one expected from now on"
        );
        assert!(!recorder.program_seen(app_id, path));

        let before = last_seen();
        let stopping = CancellationToken::new();
        stopping.cancel();
        let recorder = ApplicationRecorder::spawn(Arc::clone(&history), changes, stopping);
        recorder.program_seen(app_id, path);
        recorder.shutdown().await;
        assert_eq!(last_seen(), before, "nothing is begun while stopping");
    }
}
