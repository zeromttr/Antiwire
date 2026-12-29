//! Startup: install the saved rules into the firewall and the policy engine.

use std::collections::BTreeSet;
use std::sync::Arc;

use antiwire_events::{Alert, AlertKind, Severity};
use antiwire_policy::UserRule;
use ipnet::IpNet;

use super::classify::SavedRules;
use super::error::{Result, RuleServiceError};
use super::service::RuleService;

const IPV4_WARNING: &str =
    "The active firewall can enforce country and DNS-over-HTTPS rules only for IPv4.";

#[derive(Default)]
pub(super) struct Health {
    pending: BTreeSet<i32>,
    issue: Option<String>,
    ipv4_only: bool,
    // Native checks cannot verify a failed database undo. Only a reload can.
    reload_required: bool,
    // The last check could not tell whether the firewall has the rules.
    unverified: bool,
}

impl Health {
    /// Whether the firewall has the rules the policy engine holds, as far as the last check
    /// could tell.
    pub(super) fn is_verified(&self) -> bool {
        !self.reload_required && !self.unverified
    }

    pub(super) fn warning(&self) -> String {
        self.issue
            .as_deref()
            .into_iter()
            .chain(self.ipv4_only.then_some(IPV4_WARNING))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Rejected rules logged one by one at startup; the rest are only counted.
const MAX_LOGGED_LOAD_FAILURES: usize = 20;

impl RuleService {
    /// Makes the saved rules, and the `DoH` block if the settings ask for it, the
    /// whole of what Antiwire enforces.
    ///
    /// Run once at startup: it clears every rule Antiwire manages, including
    /// rules a killed process left behind, then installs the saved ones. Nothing
    /// is filtered between the clear and the install, which is acceptable only
    /// because nothing was being filtered by this process before it.
    ///
    /// A rule the firewall rejects is logged and left out of the policy
    /// engine too, so the engine never answers as if it were enforced. It and a
    /// `DoH` block that failed are reported, and the periodic check tries them
    /// again.
    ///
    /// Run again when the settings switch packet rules on or off
    /// (`DaemonSetting::uses_packet_rules`). While they are off the firewall is
    /// stopped and only the rules on domains are in effect.
    ///
    /// # Errors
    ///
    /// A store failure reading the rules, or an enforcement failure starting
    /// the native firewall.
    pub fn install_saved_rules(&self) -> Result<()> {
        let _guard = self.begin_change();
        let saved = self.saved_rules()?;
        let settings = self.store.get_settings()?;

        if !settings.uses_packet_rules() {
            // Private Relay compatibility: the firewall stays off, and stopping it takes
            // out what it held. Only the rules the resolver answers from are in effect,
            // so those are all the engine is given, as for a rule the firewall rejects.
            if self.enforce.is_enforcing()? {
                self.enforce.stop()?;
            }
            self.engine
                .write()
                .replace_user_rules(saved.rules.into_iter().filter(UserRule::is_on_domain));
            *self.health.lock() = Health::default();
            return Ok(());
        }

        if self.enforce.is_enforcing()? {
            self.enforce.stop()?;
        }
        // So the backend knows whether its rules may end with this process; see
        // `FirewallFilter::start_with_persistence`.
        self.enforce
            .start_with_persistence(settings.persist_rules_offline)?;

        // The backend enumerates the host's rules when it opens and refuses
        // to re-add a key it can already see, so without this the first start
        // after an unclean exit fails on a duplicate and the orphans stay.
        let cleanup = self.enforce.remove_all_managed().err();
        let ipv6 = self.enforce.supports_ipv6()?;
        *self.health.lock() = Health {
            ipv4_only: !ipv6,
            ..Health::default()
        };
        if !ipv6 {
            self.notice(Severity::Warning, "IPv4-only firewall", IPV4_WARNING);
        }
        let rejected = self.enforce_saved(&saved, |_| true)?;
        self.publish_rules(saved.rules, &rejected, ipv6);
        self.health.lock().pending = rejected;
        let cleanup = cleanup.map(|e| format!("Previous firewall rules may remain: {e}"));
        let doh = self
            .set_doh_block(&settings)
            .as_ref()
            .err()
            .map(doh_problem);
        self.report_health(cleanup.into_iter().chain(doh));
        Ok(())
    }

    /// The rules as saved now.
    pub(super) fn saved_rules(&self) -> Result<SavedRules> {
        Ok(SavedRules::parse(
            &self.store.list_rules()?,
            &self.store.list_all_rule_cidrs()?,
        ))
    }

    /// Sets the rules `wanted` picks in the firewall. Returns every saved rule that is not
    /// in effect after it: those the firewall rejected and those that did not load.
    fn enforce_saved(
        &self,
        saved: &SavedRules,
        wanted: impl Fn(i32) -> bool,
    ) -> Result<BTreeSet<i32>> {
        let rules = saved
            .rules
            .iter()
            .filter(|rule| !rule.is_on_domain() && wanted(rule.id()))
            .cloned()
            .collect();
        let rejected = self.enforce.set_rules(rules)?;
        for rule in rejected.iter().take(MAX_LOGGED_LOAD_FAILURES) {
            tracing::error!(rule_id = rule.id, error = %rule.error, "saved firewall rule was not installed");
        }
        Ok(rejected
            .into_iter()
            .map(|rule| rule.id)
            .chain(saved.unloadable.iter().copied())
            .collect())
    }

    pub(super) fn effective_networks(&self, networks: Arc<[IpNet]>) -> Result<Arc<[IpNet]>> {
        if self.enforce.supports_ipv6()? {
            return Ok(networks);
        }
        let filtered = ipv4(&networks);
        if filtered.is_empty() {
            return Err(RuleServiceError::invalid(
                "The active firewall only supports IPv4 networks",
            ));
        }
        Ok(filtered)
    }

    fn publish_rules(&self, rules: Vec<UserRule>, rejected: &BTreeSet<i32>, ipv6: bool) {
        self.engine.write().replace_user_rules(
            rules
                .into_iter()
                .filter(|rule| !rejected.contains(&rule.id()))
                .map(|mut rule| {
                    if !ipv6 && let UserRule::Country(country) = &mut rule {
                        country.networks = ipv4(&country.networks);
                    }
                    rule
                }),
        );
    }

    // Called with the change gate held. A successfully retargeted rule is already
    // installed and must survive the subsequent rebuild in saved order.
    pub(super) fn clear_pending(&self, id: i32) {
        self.health.lock().pending.remove(&id);
    }

    /// Notes that the saved rule `id` is not in effect. The periodic check tries it again.
    pub(super) fn retry_later(&self, id: i32) {
        self.health.lock().pending.insert(id);
        self.report_health([]);
    }

    pub(super) fn rebuild_engine_from_store(&self) -> Result<()> {
        let saved = self.saved_rules()?;
        let pending = self.health.lock().pending.clone();
        self.publish_rules(saved.rules, &pending, self.enforce.supports_ipv6()?);
        Ok(())
    }

    fn notice(&self, severity: Severity, title: &str, message: &str) {
        self.alerts.publish(Alert::new(
            AlertKind::FirewallEnforcement,
            severity,
            title,
            message,
        ));
    }

    pub(super) fn report_rollback_failure(&self, reload_required: bool) {
        self.health.lock().reload_required |= reload_required;
        self.report_health(["A firewall change could not be fully undone.".to_owned()]);
    }

    fn report_health(&self, problems: impl IntoIterator<Item = String>) {
        let mut health = self.health.lock();
        let mut issues: Vec<_> = problems.into_iter().collect();
        if health.reload_required {
            issues.push(
                "Saved rules may differ from the firewall. Restart the daemon to reload them."
                    .into(),
            );
        }
        if !health.pending.is_empty() {
            let ids: Vec<_> = health
                .pending
                .iter()
                .take(MAX_LOGGED_LOAD_FAILURES)
                .collect();
            issues.push(format!(
                "Saved firewall rules not enforced: {} (IDs {ids:?}). Antiwire will retry.",
                health.pending.len()
            ));
        }
        let issue = (!issues.is_empty()).then(|| issues.join(" "));
        if health.issue == issue {
            return;
        }
        health.issue.clone_from(&issue);
        drop(health);
        if let Some(message) = issue {
            self.notice(Severity::High, "Firewall enforcement incomplete", &message);
        } else {
            self.notice(
                Severity::Info,
                "Firewall enforcement restored",
                "The managed firewall rules were verified.",
            );
        }
    }

    /// Checks the native namespace, and retries rejected rows from current storage and a
    /// `DoH` block that failed.
    pub(crate) fn check_enforcement(&self) {
        let _guard = self.begin_change();
        let rules = self.repair().err();
        self.health.lock().unverified = rules.is_some();
        let rules = rules.map(|e| format!("Could not verify firewall enforcement: {e}"));
        // After the repair, which counts and reports a block that was missing.
        let doh = self.restore_doh_block().as_ref().err().map(doh_problem);
        self.report_health(rules.into_iter().chain(doh));
    }

    fn repair(&self) -> Result<()> {
        if !self.enforce.is_enforcing()? {
            if self.store.get_settings()?.uses_packet_rules() {
                return Err(antiwire_enforce::EnforceError::NotStarted.into());
            }
            return Ok(());
        }
        let count = self.enforce.check_rules()?;
        if count > 0 {
            self.notice(
                Severity::Warning,
                "Firewall rules repaired",
                &format!("Restored {count} managed firewall rules after detecting changes."),
            );
        }
        let pending = self.health.lock().pending.clone();
        if pending.is_empty() {
            return Ok(());
        }
        let saved = self.saved_rules()?;
        let ipv6 = self.enforce.supports_ipv6()?;
        let rejected = self.enforce_saved(&saved, |id| pending.contains(&id))?;
        if rejected != pending {
            self.publish_rules(saved.rules, &rejected, ipv6);
            self.health.lock().pending = rejected;
        }
        Ok(())
    }
}

fn ipv4(networks: &[IpNet]) -> Arc<[IpNet]> {
    networks
        .iter()
        .copied()
        .filter(|net| net.addr().is_ipv4())
        .collect()
}

fn doh_problem(error: &RuleServiceError) -> String {
    format!("DNS-over-HTTPS enforcement failed: {error}")
}
