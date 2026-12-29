use crate::blocklist::PreparedBlocklist;
use crate::hash::reverse_hash_pair;
use crate::normalize::parse_ip_net;
use crate::rule::{CountrySnapshot, ProgramBlock, RuleSnapshot, TargetType, UserRule, Verdict};
use crate::rule_index::{
    IpRuleEntry, IpRules, remove_ip_entry, remove_keyed_rule, upsert_ip_entry, upsert_keyed_rule,
};

use super::RuleEngine;

impl RuleEngine {
    /// Adds a normalized rule, in place of any rule with its id.
    ///
    /// Adding a country again is idempotent.
    ///
    /// IP snapshots must have been constructed through [`crate::normalize_rule`].
    ///
    /// # Panics
    ///
    /// Panics when an IP snapshot bypasses validation and contains an invalid network.
    pub fn upsert_rule(&mut self, rule: impl Into<UserRule>) {
        let rule = rule.into();
        let changes_dns = self.forget_rule(rule.id()) || rule.is_on_domain();
        self.index_rule(rule);
        if changes_dns {
            self.republish_dns_view();
        }
    }

    /// Replaces every user rule and publishes one DNS view for the complete set.
    ///
    /// The previously published snapshot stays visible until this method
    /// finishes, so DNS readers never observe a cleared or prefix-built ruleset.
    pub fn replace_user_rules<T: Into<UserRule>>(&mut self, rules: impl IntoIterator<Item = T>) {
        self.clear_user_indexes();
        for rule in rules {
            let rule = rule.into();
            self.forget_rule(rule.id());
            self.index_rule(rule);
        }
        self.republish_dns_view();
    }

    /// Takes the rule with `id` out, if there is one.
    pub fn remove_rule(&mut self, id: i32) {
        if self.forget_rule(id) {
            self.republish_dns_view();
        }
    }

    fn index_rule(&mut self, rule: UserRule) {
        match rule {
            UserRule::Simple(rule) => self.index_simple_rule(rule),
            UserRule::Country(country) => self.index_country(country),
            UserRule::Program(block) => self.index_program_block(block),
        }
    }

    fn index_simple_rule(&mut self, rule: RuleSnapshot) {
        match rule.target_type {
            TargetType::App => {
                upsert_keyed_rule(
                    &mut self.app_rules,
                    reverse_hash_pair(&rule.target),
                    rule.id,
                );
                upsert_keyed_rule(
                    &mut self.app_rules_normalized,
                    crate::app_rule_identity(&rule.target),
                    rule.id,
                );
                self.app_block_rules += usize::from(rule.verdict == Verdict::Block);
            }
            TargetType::Dns => {
                self.dns_rules.upsert(&rule);
            }
            TargetType::Ip => {
                let network = parse_ip_net(&rule.target)
                    .expect("IP rule snapshots must contain normalized IP networks");
                upsert_ip_entry(
                    &mut self.ip_rules,
                    network,
                    IpRuleEntry {
                        id: rule.id,
                        verdict: rule.verdict,
                        direction: rule.direction,
                    },
                );
            }
        }
        self.rules_by_id.insert(rule.id, rule);
    }

    fn index_program_block(&mut self, block: ProgramBlock) {
        upsert_keyed_rule(
            &mut self.blocked_programs,
            reverse_hash_pair(&block.path),
            block.id,
        );
        self.program_blocks.insert(block.id, block);
    }

    fn index_country(&mut self, country: CountrySnapshot) {
        for network in country.networks.iter() {
            upsert_ip_entry(
                &mut self.country_ip_rules,
                *network,
                IpRuleEntry {
                    id: country.id,
                    verdict: country.verdict,
                    direction: country.direction,
                },
            );
        }
        self.country_rules.insert(country.id, country);
    }

    /// Takes the rule with `id` out of every index. Returns whether it was on a
    /// domain, which leaves the published DNS view out of date.
    fn forget_rule(&mut self, id: i32) -> bool {
        self.forget_country(id);
        self.forget_program_block(id);
        let Some(rule) = self.rules_by_id.remove(&id) else {
            return false;
        };
        self.remove_rule_from_index(&rule);
        rule.target_type == TargetType::Dns
    }

    fn remove_rule_from_index(&mut self, rule: &RuleSnapshot) {
        match rule.target_type {
            TargetType::App => {
                remove_keyed_rule(
                    &mut self.app_rules,
                    &reverse_hash_pair(&rule.target),
                    rule.id,
                );
                remove_keyed_rule(
                    &mut self.app_rules_normalized,
                    &crate::app_rule_identity(&rule.target),
                    rule.id,
                );
                self.app_block_rules -= usize::from(rule.verdict == Verdict::Block);
            }
            TargetType::Dns => {
                self.dns_rules.remove(rule);
            }
            TargetType::Ip => {
                if let Some(network) = parse_ip_net(&rule.target) {
                    remove_ip_entry(&mut self.ip_rules, &network, rule.id);
                }
            }
        }
    }

    /// Takes a country's networks out of the trie.
    ///
    /// Only entries this country still owns are removed: a user IP rule added
    /// later for the same network must survive the country going away.
    fn forget_country(&mut self, id: i32) {
        let Some(country) = self.country_rules.remove(&id) else {
            return;
        };
        if self.country_rules.is_empty() {
            self.country_ip_rules = IpRules::new();
            return;
        }
        for network in country.networks.iter() {
            remove_ip_entry(&mut self.country_ip_rules, network, id);
        }
    }

    fn forget_program_block(&mut self, id: i32) {
        if let Some(block) = self.program_blocks.remove(&id) {
            remove_keyed_rule(
                &mut self.blocked_programs,
                &reverse_hash_pair(&block.path),
                id,
            );
        }
    }

    pub fn publish_blocklist(&mut self, prepared: PreparedBlocklist) {
        self.blocklist.publish(prepared);
        self.republish_dns_view();
    }

    /// The rule with `id`, as the engine holds it.
    #[must_use]
    pub fn rule(&self, id: i32) -> Option<UserRule> {
        let simple = || self.rules_by_id.get(&id).cloned().map(UserRule::Simple);
        let country = || self.country_rules.get(&id).cloned().map(UserRule::Country);
        let program = || self.program_blocks.get(&id).cloned().map(UserRule::Program);
        simple().or_else(country).or_else(program)
    }

    /// Number of unique domains in the live blocklist snapshot.
    #[must_use]
    pub fn blocklist_domain_count(&self) -> usize {
        self.blocklist.len()
    }
}
