//! Rules on one application, address, or domain; listing; domain explanations.

use antiwire_policy::{DomainBlockSource, RuleTargetKind, TargetType, Verdict};
use antiwire_store::{FirewallRule, RuleSigner};
use time::OffsetDateTime;

use super::classify::{normalize_target, rule_snapshot};
use super::country::country_summaries;
use super::error::{Result, RuleServiceError};
use super::request::{NewRule, RuleListing, RuleSelector};
use super::service::RuleService;
use super::signer::may_have_signer;

/// Why the policy blocks a domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainBlock {
    /// What blocks it, when the engine records that.
    pub source: Option<DomainBlockSource>,
    /// Blocklists that list the domain, as the user sees them.
    pub blocklist_names: Vec<String>,
}

impl RuleService {
    /// Saves `rule` and puts it into effect. Returns the rule as saved, with
    /// its id and normalized target.
    ///
    /// An allow on an application is in effect before its program is read to record who
    /// signed it, which takes seconds for a large one.
    ///
    /// # Errors
    ///
    /// [`RuleServiceError::Invalid`](super::RuleServiceError::Invalid) for a
    /// target that does not normalize. Otherwise a store or firewall failure;
    /// the change is then undone.
    pub fn add_rule(&self, rule: &NewRule) -> Result<FirewallRule> {
        let mut stored = FirewallRule {
            id: 0,
            target_type: RuleTargetKind::from(rule.target_type),
            target_value: rule.target.clone(),
            action: rule.verdict,
            direction: rule.direction,
            created_at: OffsetDateTime::now_utc(),
            signer: RuleSigner::Unchecked,
        };
        let mut snapshot = rule_snapshot(&stored)?;
        stored.target_value.clone_from(&snapshot.target);

        let guard = self.begin_change();
        if rule.target_type != TargetType::Dns {
            self.require_packet_rules()?;
        }
        stored.id = self.store.insert_rule(&stored)?;
        snapshot.id = stored.id;
        guard.put_saved_in_effect(snapshot)?;
        drop(guard);
        if rule.target_type == TargetType::Dns {
            self.domain_rule_changed();
        }
        if may_have_signer(&stored) {
            match self.record_signer(&stored) {
                Ok(signer) => stored.signer = signer,
                Err(error) => tracing::warn!(
                    rule_id = stored.id,
                    %error,
                    "could not record who signed the program of an allow rule; it is tried again \
                     when the daemon next starts"
                ),
            }
        }
        Ok(stored)
    }

    /// Removes the rule `selector` names. Returns `false` when there is none.
    ///
    /// # Errors
    ///
    /// [`RuleServiceError::Invalid`](super::RuleServiceError::Invalid) for an
    /// id naming a country block or the block of a changed program, or a target
    /// that does not normalize.
    /// Otherwise a store or firewall failure; the change is then undone.
    pub fn remove_rule(&self, selector: &RuleSelector) -> Result<bool> {
        let guard = self.begin_change();
        let Some(stored) = self.find_rule(selector)? else {
            return Ok(false);
        };
        let other = match stored.target_type {
            RuleTargetKind::Country => Some("a country block"),
            RuleTargetKind::ProgramBlock => Some("the block of a program with another signer"),
            RuleTargetKind::Application | RuleTargetKind::Dns | RuleTargetKind::Ip => None,
        };
        if let Some(other) = other {
            return Err(RuleServiceError::invalid(format!(
                "rule {} is {other}",
                stored.id
            )));
        }
        guard.remove(stored.id)?;
        drop(guard);
        if stored.target_type == RuleTargetKind::Dns {
            self.domain_rule_changed();
        }
        Ok(true)
    }

    fn find_rule(&self, selector: &RuleSelector) -> Result<Option<FirewallRule>> {
        match selector {
            RuleSelector::Id(id) => self.rule_by_id(*id),
            RuleSelector::Target {
                target_type,
                target,
            } => {
                let kind = RuleTargetKind::from(*target_type);
                let target = normalize_target(*target_type, target)?;
                self.rule_by_target(kind, &target)
            }
        }
    }

    /// Every saved rule of the user's, read at one moment between changes.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn list(&self) -> Result<RuleListing> {
        let _gate = self.hold_gate();
        let (countries, rules) = self
            .store
            .list_rules()?
            .into_iter()
            .filter(|rule| rule.target_type != RuleTargetKind::ProgramBlock)
            .partition::<Vec<_>, _>(|rule| rule.target_type == RuleTargetKind::Country);
        Ok(RuleListing {
            enforcement_warning: self.health.lock().warning(),
            application_rules_supported: self.supports_application_rules()?,
            rules,
            countries: country_summaries(&self.store, &countries)?,
        })
    }

    /// Why the policy blocks `domain`, or `None` when it does not.
    #[must_use]
    pub fn explain_domain_block(&self, domain: &str) -> Option<DomainBlock> {
        let domain = domain.trim();
        if domain.is_empty() {
            return None;
        }
        let engine = self.engine.read();
        let decision = engine.evaluate_domain_with_source(domain)?;
        if decision.verdict != Verdict::Block {
            return None;
        }
        let source = decision.source;
        let matching_lists = if source == Some(DomainBlockSource::Blocklist) {
            engine.matching_blocklists(domain)
        } else {
            Vec::new()
        };
        Some(DomainBlock {
            source,
            blocklist_names: source
                .map(|source| source.reported_blocklist_names(matching_lists))
                .unwrap_or_default(),
        })
    }
}
