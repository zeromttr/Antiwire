//! Moves an application's rules to its new executable when the flow layer
//! sees it move to a new version.

use std::sync::Arc;

use antiwire_events::{Alert, AlertKind, AlertPublisher, Severity};
use antiwire_flow::AppRuleRetargeter;
use antiwire_services::RuleService;
use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// Version moves waiting for the retarget worker. A move that does not fit is
/// dropped with a warning; the next move of the same application catches its
/// rules again by family.
const RETARGET_QUEUE_CAPACITY: usize = 256;

/// Re-points rules through the rule service when the flow layer sees a move.
///
/// Work happens on a thread of its own, one move at a time and in the order
/// they were seen: checking a signature reads the whole executable from disk, and
/// the flow layer reports moves from its hot path. Before the first move, the thread
/// records the signer of each allow rule that has none on record, so a rule from before
/// signers were recorded can follow its application as well.
///
/// At shutdown the moves still queued are dropped, as a full queue drops them:
/// the firewall is being reverted, and the next move of the same application
/// catches its rules again.
pub(crate) struct RuleRetargeter {
    /// `None` once [`Self::shutdown`] has run.
    moves: Mutex<Option<std::sync::mpsc::SyncSender<(String, String)>>>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl RuleRetargeter {
    pub(crate) fn spawn(
        service: Arc<RuleService>,
        alerts: AlertPublisher,
        shutdown: CancellationToken,
    ) -> Self {
        let (moves, pending) =
            std::sync::mpsc::sync_channel::<(String, String)>(RETARGET_QUEUE_CAPACITY);
        let spawned = std::thread::Builder::new()
            .name("antiwire-retarget".to_owned())
            .spawn(move || {
                if let Err(error) = service.record_missing_signers(|| shutdown.is_cancelled()) {
                    warn!(%error, "could not record who signed the programs of the allow rules");
                }
                for (previous_path, new_path) in pending {
                    if shutdown.is_cancelled() {
                        break;
                    }
                    retarget_after_move(&service, &alerts, &previous_path, &new_path);
                }
            });
        let worker = match spawned {
            Ok(worker) => Some(worker),
            Err(error) => {
                warn!(%error, "could not start the rule retarget worker; rules will not follow version moves");
                None
            }
        };
        Self {
            moves: Mutex::new(Some(moves)),
            worker: Mutex::new(worker),
        }
    }

    /// Takes no more moves, and waits for the worker to finish the one it is
    /// applying. Call after cancelling the token given to [`Self::spawn`].
    pub(crate) async fn shutdown(&self) {
        // Ends the worker's loop once it has seen every move already sent.
        self.moves.lock().take();
        let Some(worker) = self.worker.lock().take() else {
            return;
        };
        match tokio::task::spawn_blocking(move || worker.join()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => warn!("the rule retarget worker panicked"),
            Err(error) => warn!(%error, "could not wait for the rule retarget worker"),
        }
    }
}

impl AppRuleRetargeter for RuleRetargeter {
    fn retarget_app_rules(&self, previous_path: &str, new_path: &str) {
        let moves = self.moves.lock();
        let Some(moves) = moves.as_ref() else {
            return;
        };
        if moves
            .try_send((previous_path.to_owned(), new_path.to_owned()))
            .is_err()
        {
            warn!(
                previous_path,
                new_path, "rule retarget worker unavailable; this version move was not applied"
            );
        }
    }
}

/// Moves an application's rules after a version move, telling the user when allow rules stay
/// behind and why.
fn retarget_after_move(
    service: &RuleService,
    alerts: &AlertPublisher,
    previous_path: &str,
    new_path: &str,
) {
    let outcome = match service.retarget_app_rules(previous_path, new_path) {
        Ok(outcome) => outcome,
        Err(error) => {
            warn!(
                %error,
                previous_path,
                new_path,
                "failed to re-point application rules after a version move"
            );
            return;
        }
    };
    if outcome.moved > 0 {
        info!(
            count = outcome.moved,
            previous_path, new_path, "re-pointed application rules after a version move"
        );
    }
    // The latest rule is the one that was in effect.
    if let Some(reason) = outcome.held_allows.last() {
        warn!(
            count = outcome.held_allows.len(),
            previous_path, new_path, "allow rules not moved: the new executable {reason}"
        );
        alerts.publish(Alert::new(
            AlertKind::ApplicationRulesNotMoved,
            Severity::Warning,
            "Allow Rules Not Applied to a New Version",
            format!(
                "'{new_path}' {reason}. The allow rules given to an earlier version, such as \
                 '{previous_path}', were not moved to it. Review the application's rules if you \
                 trust the new version."
            ),
        ));
    }
}
