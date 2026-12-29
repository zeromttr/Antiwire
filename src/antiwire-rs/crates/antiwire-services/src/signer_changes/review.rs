//! What the user sees of a change, and what they decide.

use std::path::Path;

use antiwire_code_signing::{Finding, Verification};
use antiwire_store::{
    AcceptedBy, AcceptedSignature, SignatureStatus, SignerChange, SignerChangeState, StoreError,
};
use time::OffsetDateTime;

use super::judge::{Judgement, judge};
use super::{SignerChangeService, finding_of};
use crate::recorded_signature::{Conclusion, finding_on_record, signer_of};
use crate::rule_service::{ProgramAllows, RuleServiceError};

/// A change, with what it takes to decide on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerChangeReview {
    pub change: SignerChange,
    pub app_name: String,
    /// The name of the signer that was expected, when there was one.
    pub previous_signer: Option<String>,
    /// The name of the signer that was found, when there is one.
    pub found_signer: Option<String>,
    /// Since when the earlier signature was expected, and who said so. `None` once another is.
    pub previous_accepted: Option<(OffsetDateTime, AcceptedBy)>,
    /// How many allow rules are on this very path, and so in effect for the program.
    pub allows_here: usize,
    /// How many allow rules of the application were given to somebody else than the signer that
    /// was found.
    pub allows_of_others: usize,
}

/// What the user decided on a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerDecision {
    /// The signer that was found is the one to expect from now on.
    TrustSigner {
        /// The application's allow rules are theirs as well.
        give_allow_rules: bool,
    },
    /// No signer is to be expected any more.
    AcceptUnsigned,
    /// This program is known, and the earlier signature is still the one to expect.
    Acknowledge,
}

/// Why a decision on a change was not carried out.
#[derive(Debug, thiserror::Error)]
pub enum SignerDecisionError {
    #[error("this change was decided on or replaced by another in the meantime")]
    Stale,
    #[error("this decision does not fit what was found about the program")]
    DoesNotFit,
    /// Only a program that can be checked again can be trusted.
    #[error("the program is now {0}")]
    Replaced(Box<Finding>),
    #[error("the signer is trusted now, but was not given the allow rules: {0}")]
    AllowRules(RuleServiceError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl SignerChangeService {
    /// The changes nobody has decided on, and the latest of those that were, the latest first.
    ///
    /// # Errors
    ///
    /// A failure to read the changes or the rules.
    pub fn list(&self) -> Result<Vec<SignerChangeReview>, RuleServiceError> {
        let changes = self.store.list_signer_changes()?;
        let app_ids: Vec<i32> = changes.iter().map(|change| change.app_id).collect();
        let applications = self.store.find_applications_by_ids(&app_ids)?;
        changes
            .into_iter()
            .map(|change| {
                let app_name = applications
                    .iter()
                    .find(|app| app.id == change.app_id)
                    .map(|app| app.app_name.clone())
                    .unwrap_or_default();
                let accepted = self.store.accepted_signature(change.app_id)?;
                let allows = if change.state == SignerChangeState::Open {
                    self.rules
                        .allows_for(&change.app_path, &finding_of(&change))?
                } else {
                    ProgramAllows::default()
                };
                let name = |signature| signer_of(signature).map(|signer| signer.to_string());
                Ok(SignerChangeReview {
                    app_name,
                    previous_signer: change.previous.as_ref().and_then(name),
                    found_signer: change.found.as_ref().and_then(name),
                    previous_accepted: accepted
                        .filter(|accepted| accepted.revision == change.baseline_revision)
                        .map(|accepted| (accepted.accepted_at, accepted.accepted_by)),
                    allows_here: allows.here,
                    allows_of_others: allows.of_others,
                    change,
                })
            })
            .collect()
    }

    /// Carries out what the user decided on the change `id` as they saw it at `revision`.
    ///
    /// To trust a program is to check it again first, which reads all of it.
    ///
    /// # Errors
    ///
    /// See [`SignerDecisionError`]. Except for [`SignerDecisionError::AllowRules`] nothing was
    /// decided.
    pub fn decide(
        &self,
        id: i64,
        revision: i64,
        decision: SignerDecision,
    ) -> Result<(), SignerDecisionError> {
        let change = self
            .store
            .get_signer_change(id)?
            .filter(|change| change.revision == revision && change.state.stands())
            .ok_or(SignerDecisionError::Stale)?;
        let status = change.found.as_ref().map(|found| found.status);
        match (decision, status) {
            (SignerDecision::Acknowledge, _) => {
                if self.store.acknowledge_signer_change(id, revision)? {
                    Ok(())
                } else {
                    Err(SignerDecisionError::Stale)
                }
            }
            (SignerDecision::TrustSigner { give_allow_rules }, Some(SignatureStatus::Verified)) => {
                let check = self.accept(&change)?;
                if give_allow_rules {
                    self.rules
                        .give_allows_to_signer(&change.app_path, check)
                        .map_err(SignerDecisionError::AllowRules)?;
                }
                Ok(())
            }
            (
                SignerDecision::AcceptUnsigned,
                Some(SignatureStatus::Unsigned | SignatureStatus::AdHoc),
            ) => self.accept(&change).map(drop),
            (SignerDecision::TrustSigner { .. } | SignerDecision::AcceptUnsigned, _) => {
                Err(SignerDecisionError::DoesNotFit)
            }
        }
    }

    /// Has the signature found with `change` expected from now on, if the program still carries
    /// it. Returns the check that says so.
    fn accept(&self, change: &SignerChange) -> Result<Verification, SignerDecisionError> {
        let now = OffsetDateTime::now_utc();
        let check = self.signatures.verify(Path::new(&change.app_path));
        let found = Conclusion::of(&check.finding);
        let Some(found) = found.filter(|found| found.is_of(change, &check)) else {
            // The user is to decide on what is there now.
            self.observe(change.app_id, &change.app_path, &check, now)?;
            return Err(SignerDecisionError::Replaced(Box::new(check.finding)));
        };
        let accepted = AcceptedSignature {
            signature: found.signature.clone(),
            in_file: found.in_file(),
            accepted_by: AcceptedBy::User,
            accepted_at: now,
            revision: 0,
        };
        let is_settled = |other: &SignerChange| {
            other.found.as_ref().is_some_and(|other| {
                judge(Some(&accepted), &finding_on_record(other)) == Judgement::Expected
            })
        };
        if self.store.accept_signer_change(
            change.id,
            change.revision,
            accepted.in_file,
            now,
            is_settled,
        )? {
            Ok(check)
        } else {
            Err(SignerDecisionError::Stale)
        }
    }
}
