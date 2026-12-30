//! Takes the programs that the flow layer sees use the network, and what they come from, to the
//! services.

use std::sync::Arc;
use std::sync::mpsc::Receiver;

use antiwire_flow::ProgramObserver;
use antiwire_services::{
    OriginSignatureService, ProgramUseService, RuleService, SignerChangeService,
};
use antiwire_store::Origin;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::worker::Worker;

/// Programs or origins waiting for each of the threads. One that does not fit is reported again at
/// its next connection.
const QUEUE_CAPACITY: usize = 256;

/// Has each program and origin recorded on a thread of its own, one at a time: that can read whole
/// files, and traffic may not wait for it.
///
/// At shutdown those still queued are dropped. They are reported again after the next start, and
/// rules that were to follow an update do so at the next one.
pub(crate) struct ProgramWatch {
    /// For the programs that an application was updated to. Its rules follow, which must not wait
    /// until every other program was read.
    updates: Worker<Program>,
    others: Worker<Program>,
    /// Nothing waits for who signed what a program comes from, and nothing is to wait behind it.
    origins: Worker<Arc<Origin>>,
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
        origins: OriginSignatureService,
        shutdown: &CancellationToken,
    ) -> Self {
        let record = |uses: &Arc<ProgramUseService>| {
            let uses = Arc::clone(uses);
            move |program: Program| {
                let updated_from = program.updated_from.as_deref();
                uses.record(program.app_id, &program.path, updated_from, program.seen_at);
            }
        };
        Self {
            updates: Self::worker(
                "antiwire-app-updates",
                shutdown,
                record(uses),
                move |shutdown| {
                    // A rule needs its signer on record to follow its program.
                    if let Err(error) = rules.record_missing_signers(|| shutdown.is_cancelled()) {
                        warn!(%error, "could not record who signed the programs of the allow rules");
                    }
                },
            ),
            others: Self::worker("antiwire-apps", shutdown, record(uses), move |_| {
                if let Err(error) = changes.tell_missed() {
                    warn!(%error, "could not tell of the changes of signer found earlier");
                }
            }),
            origins: Self::worker(
                "antiwire-origins",
                shutdown,
                move |origin: Arc<Origin>| {
                    if let Err(error) = origins.record(&origin) {
                        warn!(%error, "could not record who signed what a program comes from");
                    }
                },
                |_| {},
            ),
        }
    }

    /// A thread that does `first`, and then has each item it is given `record`ed.
    fn worker<T: Send + 'static>(
        name: &'static str,
        shutdown: &CancellationToken,
        record: impl Fn(T) + Send + 'static,
        first: impl FnOnce(&CancellationToken) + Send + 'static,
    ) -> Worker<T> {
        let shutdown = shutdown.clone();
        Worker::spawn(name, QUEUE_CAPACITY, move |items: Receiver<T>| {
            first(&shutdown);
            for item in items {
                if shutdown.is_cancelled() {
                    break;
                }
                record(item);
            }
        })
    }

    /// Takes nothing more, and waits for what is being recorded. Call after cancelling the token
    /// given to [`Self::spawn`].
    pub(crate) async fn shutdown(&self) {
        tokio::join!(
            self.updates.shutdown(),
            self.others.shutdown(),
            self.origins.shutdown()
        );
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

    fn origin_seen(&self, origin: &Arc<Origin>) -> bool {
        self.origins.submit(Arc::clone(origin))
    }
}

#[cfg(test)]
mod tests {
    use antiwire_enforce::EnforcementClient;
    use antiwire_enforce::test_support::FakeFirewall;
    use antiwire_events::{AlertPublisher, NotificationHub};
    use antiwire_policy::{AppIdentity, RuleDirection, RuleEngine, TargetType, Verdict};
    use antiwire_services::{ApplicationHistoryService, NewRule, ProgramChecks};
    use antiwire_store::{
        ConnectionLogQuery, NewConnectionLog, OriginSignatures, Script, ScriptKind, Store,
    };
    use parking_lot::RwLock;

    use super::*;

    /// What a [`ProgramWatch`] reports to.
    struct Services {
        store: Arc<Store>,
        checks: Arc<ProgramChecks>,
        rules: Arc<RuleService>,
        history: Arc<ApplicationHistoryService>,
        changes: Arc<SignerChangeService>,
        uses: Arc<ProgramUseService>,
    }

    impl Services {
        fn new(store: &Arc<Store>) -> Self {
            let checks = Arc::new(ProgramChecks::new(CancellationToken::new()));
            let history = Arc::new(ApplicationHistoryService::new(
                Arc::clone(store),
                Arc::clone(&checks),
            ));
            let alerts = AlertPublisher::unsaved(NotificationHub::new(), None);
            let enforce =
                EnforcementClient::with_filter(FakeFirewall::default()).expect("firewall worker");
            enforce.start().expect("start");
            let rules = Arc::new(RuleService::new(
                Arc::clone(store),
                Arc::new(RwLock::new(RuleEngine::new())),
                enforce,
                alerts.clone(),
                Arc::clone(&checks),
            ));
            let changes = Arc::new(SignerChangeService::new(
                Arc::clone(store),
                Arc::clone(&rules),
                alerts.clone(),
                Arc::clone(&checks),
            ));
            let uses = Arc::new(ProgramUseService::new(
                Arc::clone(&rules),
                Arc::clone(&history),
                Arc::clone(&changes),
                alerts,
            ));
            Self {
                store: Arc::clone(store),
                checks,
                rules,
                history,
                changes,
                uses,
            }
        }

        fn watch(&self, shutdown: &CancellationToken) -> ProgramWatch {
            ProgramWatch::spawn(
                &self.uses,
                Arc::clone(&self.rules),
                Arc::clone(&self.changes),
                OriginSignatureService::new(Arc::clone(&self.store), Arc::clone(&self.checks)),
                shutdown,
            )
        }
    }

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
        let services = Services::new(&store);
        let Services { rules, history, .. } = &services;
        let last_seen = || {
            let history = history.of(app_id).expect("read").expect("application");
            history.locations[0].last_seen
        };

        let running = services.watch(&CancellationToken::new());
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
        let stopped = services.watch(&stopping);
        stopped.program_seen(app_id, path, None);
        stopped.program_seen(app_id, v2, Some(v1));
        stopped.shutdown().await;
        assert_eq!(last_seen(), before, "nothing is begun while stopping");
        assert_eq!(target(), v1);

        let running = services.watch(&CancellationToken::new());
        running.program_seen(app_id, v2, Some(v1));
        running.shutdown().await;
        assert_eq!(target(), v2);
    }

    /// The test's own executable stands in for the program.
    #[tokio::test]
    async fn who_signed_what_an_origin_names_is_recorded_until_shutdown() {
        let dir = antiwire_store::test_support::tempdir().expect("tempdir");
        let store = Arc::new(Store::open(dir.path().join("scripts.libsql")).expect("store"));
        let services = Services::new(&store);
        let program = std::env::current_exe().expect("this program");
        let origin = Arc::new(Origin {
            program: program.to_str().expect("a readable path").to_owned(),
            script: Some(Script {
                runtime: "bun".to_owned(),
                kind: ScriptKind::Task,
                name: "dev".to_owned(),
                path: String::new(),
            }),
            parents: Vec::new(),
        });
        let now = OffsetDateTime::now_utc();
        let none = String::new;
        let log = NewConnectionLog::blocked_query(
            1,
            1,
            none(),
            none(),
            now,
            none(),
            Some(origin.clone()),
        );
        store.insert_connection_logs(&[log]).expect("a connection");
        let signatures = || {
            let page = store.query_connection_logs(&ConnectionLogQuery::default());
            let recorded = page.expect("read").logs.remove(0).origin;
            recorded.expect("its origin").signatures.clone()
        };
        let stopping = CancellationToken::new();
        stopping.cancel();
        let stopped = services.watch(&stopping);
        stopped.origin_seen(&origin);
        stopped.shutdown().await;
        assert_eq!(signatures(), OriginSignatures::default());

        let running = services.watch(&CancellationToken::new());
        assert!(running.origin_seen(&origin));
        running.shutdown().await;
        assert_eq!(
            signatures().program.is_some(),
            antiwire_services::SIGNATURES_SUPPORTED
        );
        assert!(!running.origin_seen(&origin));
    }
}
