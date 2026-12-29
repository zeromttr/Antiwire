//! The steps a rule change is made of, and what is taken back when one fails.
//!
//! A change writes the row, then sets the rule in the firewall, then in the policy engine.
//! The firewall replaces a rule whole or keeps the one it had, and the engine cannot fail,
//! so at most the first of two steps ever has to be taken back.

use antiwire_policy::UserRule;
use antiwire_store::StoreError;

use super::error::{Result, RuleServiceError};
use super::service::ChangeGuard;

impl ChangeGuard<'_> {
    /// Puts `rule` in effect, in place of the rule with its id. On an error the rule from
    /// before stays in effect.
    pub(super) fn put_in_effect(&self, rule: impl Into<UserRule>) -> Result<()> {
        let rule = rule.into();
        if !rule.is_on_domain() {
            self.service.enforce.set_rule(rule.clone())?;
        }
        self.service.engine.write().upsert_rule(rule);
        Ok(())
    }

    /// Puts a rule whose row was just written in effect, or deletes the row again.
    pub(super) fn put_saved_in_effect(&self, rule: impl Into<UserRule>) -> Result<()> {
        let rule = rule.into();
        let id = rule.id();
        self.put_in_effect(rule).map_err(|error| {
            let undone = self
                .delete_row(id)
                .map_err(|failure| format!("rule {id} is still saved: {failure}"));
            self.failed(error, undone)
        })
    }

    /// Takes the rule with `id` out of effect and deletes its row. On an error it stays in
    /// effect.
    ///
    /// A row the engine does not hold, because it failed to load or the firewall is off,
    /// is only deleted.
    pub(super) fn remove(&self, id: i32) -> Result<()> {
        let service = self.service;
        let enforced = service.engine.read().rule(id);
        let enforced = enforced.filter(|rule| !rule.is_on_domain());
        if enforced.is_some() {
            service
                .enforce
                .clear_rule(id)
                .map_err(|error| self.failed(error.into(), Ok(())))?;
        }
        self.delete_row(id).map_err(|error| {
            let undone = enforced.map_or(Ok(()), |rule| service.enforce.set_rule(rule));
            let undone = undone.map_err(|failure| {
                format!("the firewall rule for rule {id} was not restored: {failure}")
            });
            self.failed(error.into(), undone)
        })?;
        service.engine.write().remove_rule(id);
        service.clear_pending(id);
        Ok(())
    }

    /// A row already gone counts as deleted.
    fn delete_row(&self, id: i32) -> std::result::Result<(), StoreError> {
        match self.service.store.delete_rule(id) {
            Err(StoreError::RuleNotFound(_)) => Ok(()),
            result => result,
        }
    }

    /// The error of a change that failed with `cause`, where `undone` says what could not
    /// be taken back. Reports a change that left saved and enforced rules in disagreement.
    pub(super) fn failed(
        &self,
        cause: RuleServiceError,
        undone: std::result::Result<(), String>,
    ) -> RuleServiceError {
        let error = match undone {
            Ok(()) => cause,
            Err(unrestored) => RuleServiceError::Inconsistent {
                cause: Box::new(cause),
                unrestored,
            },
        };
        if error.is_inconsistent() {
            self.service
                .report_rollback_failure(matches!(error, RuleServiceError::Inconsistent { .. }));
        }
        error
    }
}
