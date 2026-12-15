//! Immutable DNS evaluation snapshot published independently of the engine lock.

use std::sync::Arc;

use arc_swap::ArcSwap;

use crate::blocklist::BlocklistSnapshot;
use crate::normalize::with_normalized_domain;

use super::RuleEngine;
use super::boot_gate::BlocklistBootGateSnapshot;
use super::dns_index::{DnsRuleMap, decide_normalized_domain};
use super::domain::DomainDecision;

/// Published DNS policy: user domain rules, blocklist, and boot-gate together.
pub struct DnsPolicyView {
    dns_rules: DnsRuleMap,
    blocklist: Arc<BlocklistSnapshot>,
    boot_gate: Arc<BlocklistBootGateSnapshot>,
}

impl DnsPolicyView {
    fn from_engine(engine: &RuleEngine) -> Self {
        Self {
            dns_rules: Arc::clone(&engine.dns_rules.verdicts),
            blocklist: engine.blocklist.load_full(),
            boot_gate: engine.blocklist_boot_gate.snapshot(),
        }
    }

    #[must_use]
    pub fn evaluate_domain_with_source(&self, domain: &str) -> Option<DomainDecision> {
        with_normalized_domain(domain, |domain| {
            self.evaluate_normalized_domain_with_source(domain)
        })
    }

    #[must_use]
    pub fn evaluate_normalized_domain_with_source(&self, domain: &str) -> Option<DomainDecision> {
        decide_normalized_domain(
            &self.dns_rules,
            domain,
            |domain| self.boot_gate.blocks_normalized(domain),
            |domain| self.blocklist.lookup::<true>(domain),
        )
    }

    #[must_use]
    pub fn matching_normalized_blocklists(&self, domain: &str) -> Vec<String> {
        self.blocklist.matching::<true>(domain)
    }
}

/// Handle cloned into DNS adapters so evaluation does not take the engine lock.
///
/// Only the engine publishes, and only through `&mut self`, so publications are
/// already ordered by the engine's lock and each one simply replaces the last.
#[derive(Clone)]
pub struct DnsPolicyHandle {
    inner: Arc<ArcSwap<DnsPolicyView>>,
}

impl DnsPolicyHandle {
    pub(super) fn new() -> Self {
        let empty = DnsPolicyView {
            dns_rules: DnsRuleMap::default(),
            blocklist: Arc::new(BlocklistSnapshot::empty()),
            boot_gate: Arc::new(BlocklistBootGateSnapshot::open()),
        };
        Self {
            inner: Arc::new(ArcSwap::from_pointee(empty)),
        }
    }

    #[must_use]
    pub fn load(&self) -> arc_swap::Guard<Arc<DnsPolicyView>> {
        self.inner.load()
    }
}

impl RuleEngine {
    #[must_use]
    pub fn dns_policy_handle(&self) -> DnsPolicyHandle {
        self.dns_view.clone()
    }

    pub(super) fn republish_dns_view(&mut self) {
        let view = DnsPolicyView::from_engine(self);
        self.dns_view.inner.store(Arc::new(view));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RuleDirection, RuleSnapshot, TargetType, Verdict};

    #[test]
    fn snapshots_share_unchanged_rules_and_keep_old_verdicts() {
        let mut engine = RuleEngine::new();
        for id in 1..=256 {
            let _ = engine.upsert_rule(RuleSnapshot::new(
                id,
                TargetType::Dns,
                format!("{id}.test"),
                Verdict::Block,
                RuleDirection::Both,
            ));
        }
        let handle = engine.dns_policy_handle();
        let old = handle.load();
        assert!(Arc::ptr_eq(&old.dns_rules, &engine.dns_rules.verdicts));
        let unchanged = Arc::clone(old.dns_rules.get_key_value("2.test").unwrap().0);
        let replacement = RuleSnapshot::new(
            1,
            TargetType::Dns,
            "1.test",
            Verdict::Allow,
            RuleDirection::Both,
        );
        let _ = engine.upsert_rule(replacement.clone());
        let updated = handle.load();
        assert!(Arc::ptr_eq(
            &unchanged,
            updated.dns_rules.get_key_value("2.test").unwrap().0
        ));
        assert_eq!(
            old.evaluate_normalized_domain_with_source("1.test")
                .unwrap()
                .verdict,
            Verdict::Block
        );
        assert_eq!(
            updated
                .evaluate_normalized_domain_with_source("1.test")
                .unwrap()
                .verdict,
            Verdict::Allow
        );
        let _ = engine.remove_rule(&replacement);
        assert!(
            handle
                .load()
                .evaluate_normalized_domain_with_source("1.test")
                .is_none()
        );
        assert_eq!(
            updated
                .evaluate_normalized_domain_with_source("1.test")
                .unwrap()
                .verdict,
            Verdict::Allow
        );
    }

    #[test]
    fn view_and_engine_agree_on_fully_qualified_and_mixed_case_names() {
        let mut engine = RuleEngine::new();
        let _ = engine.upsert_rule(RuleSnapshot::new(
            1,
            TargetType::Dns,
            "example.com",
            Verdict::Block,
            RuleDirection::Both,
        ));
        let handle = engine.dns_policy_handle();
        let view = handle.load();
        for name in [
            "example.com",
            "example.com.",
            "Example.COM.",
            "www.example.com.",
        ] {
            assert_eq!(
                view.evaluate_domain_with_source(name),
                engine.evaluate_domain_with_source(name),
                "{name}"
            );
            assert_eq!(
                view.evaluate_domain_with_source(name).map(|d| d.verdict),
                Some(Verdict::Block),
                "{name}"
            );
        }
        assert_eq!(view.evaluate_domain_with_source("."), None);
    }
}
