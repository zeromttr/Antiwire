//! Saved rule rows as policy snapshots.

use std::collections::{BTreeSet, HashMap};

use antiwire_policy::{
    CountrySnapshot, ProgramBlock, RuleDirection, RuleSnapshot, RuleTargetKind, TargetType,
    UserRule, Verdict, normalize_rule,
};
use antiwire_store::FirewallRule;

use super::country::{normalize_country_code, normalize_country_networks};
use super::error::{Result, RuleServiceError};

/// A simple rule's normalized snapshot.
///
/// # Errors
///
/// [`RuleServiceError::Invalid`] for a row of another kind, or a target that does
/// not normalize.
pub(super) fn rule_snapshot(rule: &FirewallRule) -> Result<RuleSnapshot> {
    let Some(target_type) = rule.target_type.target_type() else {
        return Err(RuleServiceError::invalid(format!(
            "rule {} is not on one application, address or domain",
            rule.id
        )));
    };
    normalize_rule(target_type, &rule.target_value, rule.action, rule.direction)
        .map(|snapshot| RuleSnapshot {
            id: rule.id,
            ..snapshot
        })
        .ok_or_else(|| invalid_target(target_type, &rule.target_value))
}

/// `target` normalized the way a saved rule of `target_type` holds it.
pub(super) fn normalize_target(target_type: TargetType, target: &str) -> Result<String> {
    normalize_rule(target_type, target, Verdict::Block, RuleDirection::Outbound)
        .map(|snapshot| snapshot.target)
        .ok_or_else(|| invalid_target(target_type, target))
}

fn invalid_target(target_type: TargetType, target: &str) -> RuleServiceError {
    RuleServiceError::invalid(format!("invalid {target_type} target: {target}"))
}

/// A country row's snapshot, from the networks saved with it.
fn country_snapshot(rule: &FirewallRule, networks: &[String]) -> Result<CountrySnapshot> {
    let code = normalize_country_code(&rule.target_value)?;
    let networks = normalize_country_networks(networks)?;
    Ok(CountrySnapshot::new(
        rule.id,
        code,
        networks,
        rule.action,
        rule.direction,
    ))
}

/// The block of a program row.
pub(super) fn program_block(rule: &FirewallRule) -> Result<ProgramBlock> {
    Ok(ProgramBlock {
        id: rule.id,
        path: normalize_target(TargetType::App, &rule.target_value)?,
    })
}

fn user_rule(rule: &FirewallRule, networks: &[String]) -> Result<UserRule> {
    match rule.target_type {
        RuleTargetKind::Country => country_snapshot(rule, networks).map(Into::into),
        RuleTargetKind::ProgramBlock => program_block(rule).map(Into::into),
        RuleTargetKind::Application | RuleTargetKind::Dns | RuleTargetKind::Ip => {
            rule_snapshot(rule).map(Into::into)
        }
    }
}

/// Saved rules as the engine and the firewall take them.
pub(super) struct SavedRules {
    pub(super) rules: Vec<UserRule>,
    /// Rows that will not parse, and so are not in effect.
    pub(super) unloadable: BTreeSet<i32>,
}

impl SavedRules {
    /// A row that will not parse is logged and left out rather than failing the
    /// whole set: one bad row would otherwise take every other rule down with it,
    /// and leave the user no way to delete it.
    pub(super) fn parse(rows: &[FirewallRule], networks: &HashMap<i32, Vec<String>>) -> Self {
        let mut saved = Self {
            rules: Vec::with_capacity(rows.len()),
            unloadable: BTreeSet::new(),
        };
        for row in rows {
            let networks = networks.get(&row.id).map_or(&[][..], Vec::as_slice);
            match user_rule(row, networks) {
                Ok(rule) => saved.rules.push(rule),
                Err(error) => {
                    tracing::warn!(
                        rule_id = row.id,
                        target_type = %row.target_type,
                        %error,
                        "skipping unloadable firewall rule"
                    );
                    saved.unloadable.insert(row.id);
                }
            }
        }
        saved
    }
}
