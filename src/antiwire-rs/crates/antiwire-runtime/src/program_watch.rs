//! Takes the programs that the flow layer sees use the network to the services.

use std::sync::Arc;
use std::sync::mpsc::Receiver;

use antiwire_flow::ProgramObserver;
use antiwire_services::{ProgramUseService, RuleService, SignerChangeService};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::worker::Worker;

/// Programs waiting for each of the threads. One that does not fit is reported again at its next
/// connection.
const QUEUE_CAPACITY: usize = 256;

/// Has each program recorded on a thread of its own, one at a time: that can read the whole file,
/// and traffic may not wait for it.
///
/// At shutdown the programs still queued are dropped. They are reported again after the next
/// start, and rules that were to follow an update do so at the next one.
pub(crate) struct ProgramWatch {
    /// For the programs that an application was updated to. Its rules follow, which must not wait
    /// until every other program was read.
    updates: Worker<Program>,
    others: Worker<Program>,
}

/// A program that used the network.
struct Program {
    app_id: i32,
    path: String,
    updated_from: Option<String>,
    seen_at: OffsetDateTime,
}

impl ProgramWatch {
    /// Before the first program, sees to what `rules` and `changes` have left from earlier runs
    /// of the daemon.
    pub(crate) fn spawn(
        uses: &Arc<ProgramUseService>,
        rules: Arc<RuleService>,
        changes: Arc<SignerChangeService>,
        shutdown: &CancellationToken,
    ) -> Self {
        Self {
            // A rule needs its signer on record to follow its program.
            updates: Self::worker("antiwire-app-updates", uses, shutdown, move |shutdown| {
                if let Err(error) = rules.record_missing_signers(|| shutdown.is_cancelled()) {
                    warn!(%error, "could not record who signed the programs of the allow rules");
                }
            }),
            others: Self::worker("antiwire-apps", uses, shutdown, move |_| {
                if let Err(error) = changes.tell_missed() {
                    warn!(%error, "could not tell of the changes of signer found earlier");
                }
            }),
        }
    }

    fn worker(
        name: &'static str,
        uses: &Arc<ProgramUseService>,
        shutdown: &CancellationToken,
        first: impl FnOnce(&CancellationToken) + Send + 'static,
    ) -> Worker<Program> {
        let uses = Arc::clone(uses);
        let shutdown = shutdown.clone();
        Worker::spawn(name, QUEUE_CAPACITY, move |programs: Receiver<Program>| {
            first(&shutdown);
            for program in programs {
                if shutdown.is_cancelled() {
                    break;
                }
                let updated_from = program.updated_from.as_deref();
                uses.record(program.app_id, &program.path, updated_from, program.seen_at);
            }
        })
    }

    /// Takes no more programs, and waits for those being recorded. Call after cancelling the
    /// token given to [`Self::spawn`].
    pub(crate) async fn shutdown(&self) {
        tokio::join!(self.updates.shutdown(), self.others.shutdown());
    }
}

impl ProgramObserver for ProgramWatch {
    fn program_seen(&self, app_id: i32, path: &str, updated_from: Option<&str>) -> bool {
        let queue = match updated_from {
            Some(_) => &self.updates,
            None => &self.others,
        };
        let is_taken = queue.submit(Program {
            app_id,
            path: path.to_owned(),
            updated_from: updated_from.map(str::to_owned),
            seen_at: OffsetDateTime::now_utc(),
        });
        if let Some(previous) = updated_from
            && !is_taken
        {
            warn!(
                previous,
                path, "too many programs are waiting; the rules did not follow this update"
            );
        }
        is_taken
    }
}

#[cfg(test)]
mod tests {
    use antiwire_enforce::EnforcementClient;
    use antiwire_enforce::test_support::FakeFirewall;
    use antiwire_events::{AlertPublisher, NotificationHub};
    use antiwire_policy::{AppIdentity, RuleDirection, RuleEngine, TargetType, Verdict};
    use antiwire_services::{ApplicationHistoryService, NewRule, ProgramChecks};
    use antiwire_store::Store;
    use parking_lot::RwLock;

    use super::*;

    /// The test's own executable stands in for a program.
    #[tokio::test]
    async fn a_program_seen_is_recorded_and_its_rules_follow_until_shutdown() {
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
        let enforce =
            EnforcementClient::with_filter(FakeFirewall::default()).expect("firewall worker");
        enforce.start().expect("start");
        let rules = Arc::new(RuleService::new(
            Arc::clone(&store),
            Arc::new(RwLock::new(RuleEngine::new())),
            enforce,
            alerts.clone(),
            Arc::clone(&checks),
        ));
        let changes = Arc::new(SignerChangeService::new(
            Arc::clone(&store),
            Arc::clone(&rules),
            alerts.clone(),
            checks,
        ));
        let uses = Arc::new(ProgramUseService::new(
            Arc::clone(&rules),
            Arc::clone(&history),
            Arc::clone(&changes),
            alerts,
        ));
        let last_seen = || {
            let history = history.of(app_id).expect("read").expect("application");
            history.locations[0].last_seen
        };
        let watch = |shutdown: &CancellationToken| {
            ProgramWatch::spawn(&uses, Arc::clone(&rules), Arc::clone(&changes), shutdown)
        };

        let running = watch(&CancellationToken::new());
        assert!(running.program_seen(app_id, path, None));
        running.shutdown().await;
        assert!(last_seen() > long_ago);
        assert_eq!(
            store.accepted_signature(app_id).expect("read").is_some(),
            antiwire_services::SIGNATURES_SUPPORTED,
            "the signature it has is the one expected from now on"
        );
        assert!(!running.program_seen(app_id, path, None));

        let (v1, v2) = (r"c:\apps\app-1.0\app.exe", r"c:\apps\app-2.0\app.exe");
        rules
            .add_rule(&NewRule {
                target_type: TargetType::App,
                target: v1.to_owned(),
                verdict: Verdict::Block,
                direction: RuleDirection::Both,
            })
            .expect("block");
        let target = || store.list_rules().expect("rules")[0].target_value.clone();

        let before = last_seen();
        let stopping = CancellationToken::new();
        stopping.cancel();
        let stopped = watch(&stopping);
        stopped.program_seen(app_id, path, None);
        stopped.program_seen(app_id, v2, Some(v1));
        stopped.shutdown().await;
        assert_eq!(last_seen(), before, "nothing is begun while stopping");
        assert_eq!(target(), v1);

        let running = watch(&CancellationToken::new());
        running.program_seen(app_id, v2, Some(v1));
        running.shutdown().await;
        assert_eq!(target(), v2);
    }
}
