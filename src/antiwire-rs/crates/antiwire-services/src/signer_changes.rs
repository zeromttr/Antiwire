//! Programs that are not signed by whoever had signed their application.

mod alert;
mod judge;
mod review;
#[cfg(test)]
mod tests;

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
use judge::{Judgement, judge};

pub use review::{SignerChangeReview, SignerDecision, SignerDecisionError};

/// Remembers whose signature each application is expected to carry, and tells the user of a
/// program that carries another.
///
/// What is expected is what an application had when it was first seen, or what the user accepted
/// since. A program is never trusted for being seen twice.
pub struct SignerChangeService {
    store: Arc<Store>,
    rules: Arc<RuleService>,
    alerts: AlertPublisher,
    signatures: Arc<dyn SignatureVerifier>,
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
        Self::with_signatures(store, rules, alerts, signatures)
    }

    fn with_signatures(
        store: Arc<Store>,
        rules: Arc<RuleService>,
        alerts: AlertPublisher,
        signatures: Arc<dyn SignatureVerifier>,
    ) -> Self {
        Self {
            store,
            rules,
            alerts,
            signatures,
            unchecked: Cache::new(CHECKED_PROGRAMS_CACHE_CAP),
        }
    }

    /// Takes in that `check` was made of the program at `path`, which the application `app_id`
    /// ran at `seen_at`.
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
            block_due: false,
            seen_at,
        };
        let recorded = self
            .store
            .record_signer_change(&change, |known| match &found {
                Some(found) => found.is_of(known, check),
                None => known.found.is_none(),
            })?;
        match recorded {
            Some(recorded) if recorded.is_news => self.tell(&recorded.change),
            _ => Ok(()),
        }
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
            .try_for_each(|change| self.tell(change))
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

    /// Tells the user of `change`, and notes that once the alert is saved.
    fn tell(&self, change: &SignerChange) -> Result<(), StoreError> {
        let allows = self
            .rules
            .allows_for(&change.app_path, &finding_of(change))
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "could not read the allow rules of a changed program");
                ProgramAllows::default()
            });
        if self.alerts.publish_and_wait(alert::alert(change, allows)) {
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
