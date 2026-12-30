//! Moving an application's rules when its executable path changes.

use antiwire_code_signing::{Finding, UnknownReason, Verification};
use antiwire_policy::{TargetType, Verdict};
use antiwire_store::{FirewallRule, RuleSigner};

use super::classify::{normalize_target, rule_snapshot};
use super::error::{Result, RuleServiceError};
use super::service::{ChangeGuard, RuleService};
use super::signer::{HeldAllow, may_have_signer, reason_to_hold};

/// What [`RuleService::retarget_app_rules`] did with one application's rules.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RetargetOutcome {
    /// Rules now targeting the new executable.
    pub moved: usize,
    /// Why each allow rule that was left on its old path was, oldest rule first.
    pub held_allows: Vec<HeldAllow>,
    /// What was found about the new executable, when it was checked for the sake of an allow.
    pub found: Option<Finding>,
}

impl RuleService {
    /// Re-points saved application rules of one version family at the
    /// current executable path.
    ///
    /// Called when an application updates in place. Candidates are selected by
    /// normalized application-family identity rather than the immediately
    /// previous exact path, so a rule left on any earlier version (a skipped
    /// update, an offline update the migration merged, or a previously failed
    /// retarget) is caught as well. Rules keep their id, verdict, direction and
    /// signer; only the target moves.
    ///
    /// A path inside the same install root does not prove the new executable is
    /// the same application: those directories are often writable by the user
    /// running it. So an allow follows only when the new executable is signed by
    /// whoever had signed the one that very rule was given to. What the versions in
    /// between were signed with does not matter, nor whether their files still exist.
    /// Allow rules that stay behind are in the outcome, so the caller can tell the user.
    ///
    /// A block needs no such proof, because it can restrict the new executable but
    /// never grant it anything. It follows whenever the family's latest rule is a
    /// block or follows too. Under a latest rule that is held, it would block
    /// what the user last allowed.
    ///
    /// While the settings keep packet rules off (`DaemonSetting::uses_packet_rules`) no
    /// application rule is in the engine or the firewall, so only the saved rows move.
    /// They are installed at the new path when packet rules come back.
    ///
    /// Each rule moves as its own change. One that fails and is fully undone
    /// stays at its old path and is retried on the next version move. The
    /// engine is then rebuilt in saved order, so precedence stays identical
    /// to a restart.
    ///
    /// # Errors
    ///
    /// [`RuleServiceError::Invalid`] for a new path that does not normalize, a store
    /// failure reading the rules, or one
    /// [`RuleServiceError::Inconsistent`] per rule whose move could not be
    /// undone, combined in [`RuleServiceError::Several`] when there are more.
    pub fn retarget_app_rules(
        &self,
        previous_path: &str,
        new_path: &str,
    ) -> Result<RetargetOutcome> {
        let previous_path = previous_path.trim();
        let new_path = new_path.trim();
        if previous_path.is_empty()
            || new_path.is_empty()
            || antiwire_policy::same_app_path(previous_path, new_path)
        {
            return Ok(RetargetOutcome::default());
        }

        let family = antiwire_policy::app_rule_identity(new_path);
        if antiwire_policy::app_rule_identity(previous_path) != family {
            // Only a within-family move retargets; a different path is a new
            // application whose rules must not be touched.
            return Ok(RetargetOutcome::default());
        }

        // Checked in the spelling the rules will have, which is the file they will be on.
        let new_path = normalize_target(TargetType::App, new_path)?;
        // Reads the whole executable, so it is done before the gate is held, and only for the
        // sake of an allow. Shutdown does not cut it short, because an allow whose program was
        // not checked stays behind.
        let check = self
            .family_rules(&family)?
            .iter()
            .any(may_have_signer)
            .then(|| self.checks.check_to_the_end(&new_path));

        let guard = self.begin_change();
        let found = check.map(|check| self.still_valid(&new_path, check));
        let finding = found
            .clone()
            .unwrap_or(Finding::Unknown(UnknownReason::CheckFailed));
        let family_rules = self.family_rules(&family)?;
        let blocks_follow = family_rules.last().is_some_and(|latest| {
            !may_have_signer(latest) || reason_to_hold(latest, &finding).is_none()
        });

        let mut outcome = RetargetOutcome {
            found,
            ..RetargetOutcome::default()
        };
        let mut followers = Vec::new();
        for rule in family_rules {
            if antiwire_policy::same_app_path(&rule.target_value, &new_path) {
                continue;
            }
            match rule.action {
                Verdict::Block if !blocks_follow => continue,
                Verdict::Block => {}
                Verdict::Allow => {
                    if let Some(held) = reason_to_hold(&rule, &finding) {
                        outcome.held_allows.push(held);
                        continue;
                    }
                }
            }
            let moved = FirewallRule {
                target_value: new_path.clone(),
                ..rule.clone()
            };
            followers.push((rule, moved));
        }
        outcome.moved = self.change_app_rules(&guard, &followers)?;
        Ok(outcome)
    }

    /// Gives the allow rules of the application at `path` to the signer that `check` found
    /// there, where they are not theirs already, and moves them to `path`. Returns how many.
    ///
    /// # Errors
    ///
    /// [`RuleServiceError::Invalid`] when the program was replaced since `check`, or has no
    /// verified signer. Otherwise as [`Self::retarget_app_rules`].
    pub(crate) fn give_allows_to_signer(&self, path: &str, check: Verification) -> Result<usize> {
        let path = normalize_target(TargetType::App, path)?;
        let guard = self.begin_change();
        let finding = self.still_valid(&path, check);
        let Finding::Verified(signers) = &finding else {
            return Err(RuleServiceError::invalid(format!(
                "the program is {finding}"
            )));
        };
        let signer = RuleSigner::Known(signers.first().to_key());
        let changes: Vec<_> = self
            .family_rules(&antiwire_policy::app_rule_identity(&path))?
            .into_iter()
            .filter(|rule| may_have_signer(rule) && reason_to_hold(rule, &finding).is_some())
            .map(|rule| {
                let given = FirewallRule {
                    target_value: path.clone(),
                    signer: signer.clone(),
                    ..rule.clone()
                };
                (rule, given)
            })
            .collect();
        self.change_app_rules(&guard, &changes)
    }

    /// Changes each application rule from what it is to what it is to be, as one change per
    /// rule, and returns how many were. One that fails and is fully undone stays as it was.
    fn change_app_rules(
        &self,
        guard: &ChangeGuard<'_>,
        changes: &[(FirewallRule, FirewallRule)],
    ) -> Result<usize> {
        let in_effect = self.store.get_settings()?.uses_packet_rules();
        let mut done = 0;
        let mut failures = Vec::new();
        for (rule, now) in changes {
            match change_app_rule(guard, rule, now, in_effect) {
                Ok(()) => {
                    self.clear_pending(rule.id);
                    done += 1;
                }
                Err(error) if error.is_inconsistent() => failures.push(error),
                Err(error) => tracing::warn!(
                    rule_id = rule.id,
                    %error,
                    "could not move an application rule to its new path; it stays at the old one"
                ),
            }
        }

        // Moving changes targets but not creation order. Rebuilding from
        // saved order keeps precedence identical to a restart; the engine
        // otherwise promotes every moved rule to the end of its bucket, which
        // could flip a block over a newer allow.
        if done > 0
            && in_effect
            && let Err(error) = self.rebuild_engine_from_store()
        {
            failures.push(error);
        }

        match failures.len() {
            0 => Ok(done),
            1 => Err(failures.remove(0)),
            _ => Err(RuleServiceError::Several(failures)),
        }
    }

    /// The saved rules on any version of the application `family`. Saved order is precedence
    /// order, so the last one is what the family currently resolves to.
    pub(super) fn family_rules(&self, family: &str) -> Result<Vec<FirewallRule>> {
        let mut rules = self.store.list_application_rules()?;
        rules.retain(|rule| antiwire_policy::app_rule_identity(&rule.target_value) == family);
        Ok(rules)
    }
}

/// Changes the saved application rule `rule` to `now`, as one change: its row, and with
/// `in_effect` its place in the engine and the firewall.
fn change_app_rule(
    guard: &ChangeGuard<'_>,
    rule: &FirewallRule,
    now: &FirewallRule,
    in_effect: bool,
) -> Result<()> {
    let snapshot = rule_snapshot(now)?;
    let store = &guard.service.store;
    store.update_rule(now)?;
    if in_effect {
        guard.put_in_effect(snapshot).map_err(|error| {
            let undone = store
                .update_rule(rule)
                .map_err(|failure| format!("rule {} was not saved back: {failure}", rule.id));
            guard.failed(error, undone)
        })?;
    }
    Ok(())
}
