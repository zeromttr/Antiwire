use antiwire_policy::UserRule;

use crate::Result;

/// A block on outbound TCP and UDP to public `DoH` resolvers, for every process but the
/// daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohBlock {
    pub addresses: Vec<String>,
    pub port: u16,
}

/// Platform firewall surface consumed by the policy layer.
pub trait FirewallFilter: Send {
    /// Brings the native firewall backend online.
    fn start(&mut self) -> Result<()>;

    /// Brings the backend online for a daemon whose "persist rules offline"
    /// setting is `keep_rules_offline`.
    ///
    /// A backend that can tie its rules to this process, so that they go
    /// when it dies, does so only when the setting is off.
    ///
    /// Defaults to [`Self::start`] for backends with no such choice.
    fn start_with_persistence(&mut self, keep_rules_offline: bool) -> Result<()> {
        let _ = keep_rules_offline;
        self.start()
    }

    /// Removes managed rules and tears down the backend.
    fn stop(&mut self) -> Result<()>;

    /// Tears down the backend but leaves the rules meant to protect the host
    /// while the daemon is offline installed. Rules that only make sense
    /// while Antiwire's resolver runs are still removed.
    ///
    /// Cleanup errors must not cause subsequent shutdown or drop to remove
    /// the rules intended to persist.
    ///
    /// Defaults to [`Self::stop`] for backends that own no host state.
    fn stop_keeping_rules(&mut self) -> Result<()> {
        self.stop()
    }

    /// True when kernel rules are actually being applied.
    fn is_enforcing(&self) -> bool;

    /// Makes `rule` what the firewall enforces for its id, in place of whatever it
    /// enforced for that id before.
    ///
    /// On an error the rule from before is still enforced, unless
    /// [`EnforceError::is_inconsistent`](crate::EnforceError::is_inconsistent).
    fn set_rule(&mut self, rule: &UserRule) -> Result<()>;

    /// Stops enforcing the rule with `id`. Does nothing when there is none, or when the
    /// firewall is not started.
    ///
    /// Errors leave the rule enforced, as for [`Self::set_rule`].
    fn clear_rule(&mut self, id: i32) -> Result<()>;

    /// Makes `block` the `DoH` block, or takes it out.
    ///
    /// Setting the block that is already installed writes nothing.
    fn set_doh_block(&mut self, block: Option<&DohBlock>) -> Result<()>;

    /// Removes every rule in this manager's namespace, leaving the backend open.
    ///
    /// Unlike [`Self::stop`] this keeps enforcement running, so a caller can
    /// clear rules a previous process left installed and then apply the set it
    /// actually wants. Defaults to a no-op for backends that own no host state.
    fn remove_all_managed(&mut self) -> Result<()> {
        Ok(())
    }

    /// Reconcile the last committed set and count repaired native rules.
    fn check_rules(&mut self) -> Result<usize> {
        Ok(0)
    }

    fn supports_ipv6(&self) -> bool {
        true
    }

    /// Whether a rule on an application can be enforced on this host, as far as is known
    /// before the first start. Where it cannot, [`Self::set_rule`] refuses one.
    fn supports_application_rules(&self) -> bool {
        true
    }

    fn persistence_requires_restart(&self) -> bool {
        false
    }

    /// Drains managed rules that drifted out of recognition.
    ///
    /// Returns the native names of rules still carrying our ownership grouping
    /// whose marker no longer parses — normally because they were renamed or
    /// edited outside the app. Reported rather than treated as corruption, so
    /// the daemon can tell the user without losing enforcement.
    fn take_drift(&mut self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
}
