use std::sync::Arc;

use ahash::AHashMap;
use smallvec::SmallVec;

use super::domain::{DomainBlockSource, DomainDecision};
use crate::rule::{RuleSnapshot, Verdict};

/// The rules for one suffix: on the name itself, and on the names below it.
#[derive(Clone, Copy)]
pub(super) struct DnsVerdicts {
    exact: Option<Verdict>,
    wildcard: Option<Verdict>,
}

/// User DNS rule verdicts by suffix. A publication shares the whole map. A
/// rule edit copies it, sharing its suffix strings with readers still using
/// the old snapshot; user rules are few, so the copy is small.
pub(super) type DnsRuleMap = Arc<AHashMap<Arc<str>, DnsVerdicts>>;

// Only the writer needs previous rules to restore the winner on removal.
#[derive(Default)]
pub(super) struct DnsIndex {
    stacks: AHashMap<String, SmallVec<[(i32, Verdict); 1]>>,
    pub(super) verdicts: DnsRuleMap,
}

impl DnsIndex {
    pub(super) fn upsert(&mut self, rule: &RuleSnapshot) {
        let target = rule.target.to_ascii_lowercase();
        // RuleEngine removes any previous target for this ID before inserting.
        self.stacks
            .entry(target.clone())
            .or_default()
            .push((rule.id, rule.verdict));
        self.update(&target, Some(rule.verdict));
    }

    pub(super) fn remove(&mut self, rule: &RuleSnapshot) {
        let target = rule.target.to_ascii_lowercase();
        let Some(stack) = self.stacks.get_mut(&target) else {
            return;
        };
        stack.retain(|(id, _)| *id != rule.id);
        let verdict = stack.last().map(|entry| entry.1);
        if verdict.is_none() {
            self.stacks.remove(&target);
        }
        self.update(&target, verdict);
    }

    fn update(&mut self, target: &str, verdict: Option<Verdict>) {
        let wildcard = target.strip_prefix("*.");
        let suffix = wildcard.unwrap_or(target);
        let table = Arc::make_mut(&mut self.verdicts);
        let mut entry = table.get(suffix).copied().unwrap_or(DnsVerdicts {
            exact: None,
            wildcard: None,
        });
        if wildcard.is_some() {
            entry.wildcard = verdict;
        } else {
            entry.exact = verdict;
        }
        if entry.exact.is_none() && entry.wildcard.is_none() {
            table.remove(suffix);
        } else if let Some(stored) = table.get_mut(suffix) {
            *stored = entry;
        } else {
            table.insert(Arc::from(suffix), entry);
        }
    }
}

/// Decision for an already-normalized `domain`, in precedence order: user DNS
/// rules, then the fail-closed boot gate, then the hosts blocklist.
///
/// The gate and blocklist are closures so a caller holding them behind an
/// `ArcSwap` only loads what the earlier steps did not already decide.
pub(super) fn decide_normalized_domain(
    rules: &DnsRuleMap,
    domain: &str,
    boot_gate_blocks: impl FnOnce(&str) -> bool,
    blocklist_blocks: impl FnOnce(&str) -> bool,
) -> Option<DomainDecision> {
    if domain.is_empty() {
        return None;
    }
    if let Some(verdict) = lookup_user_dns_rule(rules, domain) {
        return Some(DomainDecision {
            verdict,
            source: (verdict == Verdict::Block).then_some(DomainBlockSource::DnsRule),
        });
    }
    let source = if boot_gate_blocks(domain) {
        DomainBlockSource::BlocklistPending
    } else if blocklist_blocks(domain) {
        DomainBlockSource::Blocklist
    } else {
        return None;
    };
    Some(DomainDecision {
        verdict: Verdict::Block,
        source: Some(source),
    })
}

fn lookup_user_dns_rule(rules: &DnsRuleMap, mut domain: &str) -> Option<Verdict> {
    if rules.is_empty() {
        return None;
    }
    if let Some(verdict) = rules.get(domain).and_then(|entry| entry.exact) {
        return Some(verdict);
    }
    while let Some((_, suffix)) = domain.split_once('.') {
        if suffix.is_empty() {
            break;
        }
        // Children-only rules take precedence over bare rules at the same suffix.
        if let Some(entry) = rules.get(suffix) {
            return entry.wildcard.or(entry.exact);
        }
        domain = suffix;
    }
    None
}
