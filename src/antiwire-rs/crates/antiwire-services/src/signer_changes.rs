//! Programs that are not signed by whoever had signed their application.

mod alert;
mod block;
mod judge;
mod program;
mod review;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::Arc;

use antiwire_code_signing::{Finding, SignatureVerifier, UnknownReason, Verification};
use antiwire_events::AlertPublisher;
use antiwire_store::{AcceptedBy, NewSignerChange, SignerChange, Store, StoreError};
use antiwire_tuning::{
    CHECKED_PROGRAMS_CACHE_CAP, UNCHECKED_PROGRAM_CHECKS, UNCHECKED_PROGRAM_PERIOD,
};
use moka::sync::Cache;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;

use crate::bounded_verifier::BoundedVerifier;
use crate::recorded_signature::{Conclusion, finding_on_record};
use crate::rule_service::{ProgramAllows, RuleService};
use alert::Consequences;
use block::Blocking;
use judge::{Judgement, judge};
use program::{InstalledPrograms, Programs};

pub use review::{SignerChangeReview, SignerDecision, SignerDecisionError};

/// Remembers whose signature each application is expected to carry, and tells the user of a
/// program that carries another. Blocks it as well, where the settings ask for that.
///
/// What is expected is what an application had when it was first seen, or what the user accepted
/// since. A program is never trusted for being seen twice.
pub struct SignerChangeService {
    store: Arc<Store>,
    rules: Arc<RuleService>,
    alerts: AlertPublisher,
    signatures: Arc<dyn SignatureVerifier>,
    programs: Arc<dyn Programs>,
    /// The programs of an application with a signer that could not be checked, by path.
    unchecked: Cache<String, Unchecked>,
}

/// How long a program could not be checked, and how often that was tried.
#[derive(Clone, Copy)]
struct Unchecked {
    since: OffsetDateTime,
    checks: u32,
}

impl SignerChangeService {
    /// A check that is being made when `shutdown` is cancelled is given up on.
    #[must_use]
    pub fn new(
        store: Arc<Store>,
        rules: Arc<RuleService>,
        alerts: AlertPublisher,
        shutdown: CancellationToken,
    ) -> Self {
        let signatures = Arc::new(BoundedVerifier::new(shutdown));
        Self::with_programs(
            store,
            rules,
            alerts,
            signatures,
            Arc::new(InstalledPrograms),
        )
    }

    fn with_programs(
        store: Arc<Store>,
        rules: Arc<RuleService>,
        alerts: AlertPublisher,
        signatures: Arc<dyn SignatureVerifier>,
        programs: Arc<dyn Programs>,
    ) -> Self {
        Self {
            store,
            rules,
            alerts,
            signatures,
            programs,
            unchecked: Cache::new(CHECKED_PROGRAMS_CACHE_CAP),
        }
    }

    /// Takes in that `check` was made of the program at `path`, which the application `app_id`
    /// ran at `seen_at`. A program that is to be blocked is blocked before the user is told.
    ///
    /// Waits until an alert it gives rise to is saved, so it is not to be called where traffic
    /// is processed.
    ///
    /// # Errors
    ///
    /// A store failure. The program is judged again the next time it is seen.
    pub fn observe(
        &self,
        app_id: i32,
        path: &str,
        check: &Verification,
        seen_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let accepted = self.store.accepted_signature(app_id)?;
        let baseline_revision = accepted.as_ref().map_or(0, |accepted| accepted.revision);
        let found = Conclusion::of(&check.finding);
        let certain = match judge(accepted.as_ref(), &check.finding) {
            Judgement::Nothing => return Ok(()),
            Judgement::Expected => {
                self.unchecked.invalidate(path);
                self.lift_if_vindicated(app_id, path, check)?;
                return self.store.recover_unchecked_program(app_id, path);
            }
            Judgement::Accept => {
                if let Some(found) = found {
                    self.store.accept_signature(
                        app_id,
                        baseline_revision,
                        &found.signature,
                        found.in_file(),
                        AcceptedBy::FirstSeen,
                        seen_at,
                    )?;
                }
                return Ok(());
            }
            Judgement::Unchecked if !self.stays_unchecked(path, seen_at) => return Ok(()),
            Judgement::Unchecked => false,
            Judgement::Changed { certain } => certain,
        };
        let change = NewSignerChange {
            app_id,
            app_path: path.to_owned(),
            baseline_revision,
            found: found.as_ref().map(|found| found.signature.clone()),
            sha256: check.sha256.clone(),
            certain,
            block_due: self.wants_block(path, certain)?,
            seen_at,
        };
        let recorded = self
            .store
            .record_signer_change(&change, |known| match &found {
                Some(found) => found.is_of(known, check),
                None => known.found.is_none(),
            })?;
        let Some(recorded) = recorded else {
            return Ok(());
        };
        let blocking = self.block_if_due(&recorded.change, check)?;
        if recorded.is_news || blocking == Blocking::Blocked {
            self.tell(&recorded.change, blocking)?;
        }
        Ok(())
    }

    /// Raises the alerts that an earlier run of the daemon did not get to save.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn tell_missed(&self) -> Result<(), StoreError> {
        self.store
            .list_unalerted_signer_changes()?
            .iter()
            .try_for_each(|change| self.tell(change, Blocking::Nothing))
    }

    /// Whether a program of `app_id` that `finding` is about counts as signed otherwise than
    /// expected, so that the user is told of it here.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn is_change(&self, app_id: i32, finding: &Finding) -> Result<bool, StoreError> {
        let accepted = self.store.accepted_signature(app_id)?;
        Ok(matches!(
            judge(accepted.as_ref(), finding),
            Judgement::Changed { .. }
        ))
    }

    /// Notes that the program at `path` could not be checked, and returns whether that has been
    /// so for a while. One failure may be due to an update that is under way.
    fn stays_unchecked(&self, path: &str, seen_at: OffsetDateTime) -> bool {
        let before = self.unchecked.get(path).unwrap_or(Unchecked {
            since: seen_at,
            checks: 0,
        });
        let now = Unchecked {
            checks: before.checks.saturating_add(1),
            ..before
        };
        self.unchecked.insert(path.to_owned(), now);
        now.checks >= UNCHECKED_PROGRAM_CHECKS && seen_at - now.since >= UNCHECKED_PROGRAM_PERIOD
    }

    /// Tells the user of `change` and what came of the block that was due for it, and notes that
    /// once the alert is saved.
    fn tell(&self, change: &SignerChange, blocking: Blocking) -> Result<(), StoreError> {
        let allows = self
            .rules
            .allows_for(&change.app_path, &finding_of(change))
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "could not read the allow rules of a changed program");
                ProgramAllows::default()
            });
        let blocks = self.rules.program_blocks().unwrap_or_else(|error| {
            tracing::warn!(%error, "could not read whether a changed program is blocked");
            HashMap::new()
        });
        let consequences = Consequences {
            allows,
            block: blocks.get(&change.id).copied(),
            spared: match blocking {
                Blocking::Spared(reason) => Some(reason),
                Blocking::Nothing | Blocking::Blocked => None,
            },
        };
        if self
            .alerts
            .publish_and_wait(alert::alert(change, consequences))
        {
            self.store.mark_signer_change_alerted(change.id)?;
        }
        Ok(())
    }
}

/// What was found about the program of `change`.
fn finding_of(change: &SignerChange) -> Finding {
    change.found.as_ref().map_or(
        Finding::Unknown(UnknownReason::CheckFailed),
        finding_on_record,
    )
}
