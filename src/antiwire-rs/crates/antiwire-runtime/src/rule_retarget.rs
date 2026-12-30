//! Moves an application's rules to its new executable when the flow layer
//! sees it move to a new version.

use std::sync::Arc;
use std::sync::mpsc::Receiver;

use antiwire_events::{Alert, AlertKind, AlertPublisher, Severity};
use antiwire_flow::AppRuleRetargeter;
use antiwire_services::{RuleService, SignerChangeService};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::worker::Worker;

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
    worker: Worker<Move>,
}

/// An application that runs from another path than before.
struct Move {
    app_id: i32,
    previous_path: String,
    new_path: String,
}

impl RuleRetargeter {
    pub(crate) fn spawn(
        service: Arc<RuleService>,
        changes: Arc<SignerChangeService>,
        alerts: AlertPublisher,
        shutdown: CancellationToken,
    ) -> Self {
        let worker = Worker::spawn(
            "antiwire-retarget",
            RETARGET_QUEUE_CAPACITY,
            move |moves: Receiver<Move>| {
                if let Err(error) = service.record_missing_signers(|| shutdown.is_cancelled()) {
                    warn!(%error, "could not record who signed the programs of the allow rules");
                }
                for moved in moves {
                    if shutdown.is_cancelled() {
                        break;
                    }
                    retarget_after_move(&service, &changes, &alerts, &moved);
                }
            },
        );
        Self { worker }
    }

    /// Takes no more moves, and waits for the worker to finish the one it is
    /// applying. Call after cancelling the token given to [`Self::spawn`].
    pub(crate) async fn shutdown(&self) {
        self.worker.shutdown().await;
    }
}

impl AppRuleRetargeter for RuleRetargeter {
    fn retarget_app_rules(&self, app_id: i32, previous_path: &str, new_path: &str) {
        if !self.worker.submit(Move {
            app_id,
            previous_path: previous_path.to_owned(),
            new_path: new_path.to_owned(),
        }) {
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
    changes: &SignerChangeService,
    alerts: &AlertPublisher,
    moved: &Move,
) {
    let Move {
        app_id,
        previous_path,
        new_path,
    } = moved;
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
        // The alert about another signer says what became of the allow rules as well.
        let is_told = outcome.found.as_ref().is_some_and(|found| {
            changes.is_change(*app_id, found).unwrap_or_else(|error| {
                warn!(%error, "could not read who is expected to sign an application");
                false
            })
        });
        if is_told {
            return;
        }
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
