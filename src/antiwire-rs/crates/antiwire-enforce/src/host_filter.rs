//! Everything on this host that enforces rules, as one [`FirewallFilter`].

use std::path::Path;

use antiwire_policy::UserRule;

use crate::filter::{DohBlock, FirewallFilter};
use crate::firew::{self, FirewFilter};
use crate::packet_filter;
use crate::program_rules::{self, ProgramRule, ProgramRules};
use crate::{EnforceError, Result};

/// The firewall of a host, and beside it what blocks programs where the firewall cannot tell
/// them apart.
pub(crate) struct HostFilter<F> {
    firewall: F,
    /// The rules on programs. `None` where the firewall takes them like any other rule.
    programs: Option<ProgramRules>,
}

impl HostFilter<FirewFilter> {
    /// What enforces the rules that `prefix` names, for a daemon with the data directory
    /// `data_dir`.
    pub(crate) fn on_host(prefix: &str, data_dir: &Path) -> Self {
        let firewall = FirewFilter::new(prefix, packet_filter::on_host(data_dir));
        let programs = (!firewall.supports_application_rules()).then(|| ProgramRules::new(prefix));
        Self { firewall, programs }
    }
}

/// Clean up after a stopped daemon, whose rules `prefix` names and whose data directory is
/// `data_dir`. With `keep_offline` only what must not outlive its DNS resolver goes.
pub(crate) fn purge_rules(prefix: &str, data_dir: &Path, keep_offline: bool) -> Result<()> {
    let purged = firew::purge_rules(prefix, data_dir, keep_offline);
    if keep_offline {
        return purged;
    }
    purged.and(program_rules::clear_leftover(prefix))
}

impl<F: FirewallFilter> FirewallFilter for HostFilter<F> {
    fn start(&mut self) -> Result<()> {
        self.start_with_persistence(false)
    }

    fn start_with_persistence(&mut self, keep_rules_offline: bool) -> Result<()> {
        self.firewall.start_with_persistence(keep_rules_offline)?;
        if let Some(programs) = &mut self.programs {
            programs.start(keep_rules_offline);
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        let stopped = self.firewall.stop();
        match &mut self.programs {
            // A firewall that could not be stopped still has its rules, so these stay as well.
            Some(programs) if !self.firewall.is_enforcing() => stopped.and(programs.stop(false)),
            _ => stopped,
        }
    }

    fn stop_keeping_rules(&mut self) -> Result<()> {
        let stopped = self.firewall.stop_keeping_rules();
        match &mut self.programs {
            Some(programs) => stopped.and(programs.stop(true)),
            None => stopped,
        }
    }

    fn is_enforcing(&self) -> bool {
        self.firewall.is_enforcing()
    }

    fn set_rule(&mut self, rule: &UserRule) -> Result<()> {
        if let Some(programs) = &mut self.programs
            && let Some(program) = ProgramRule::of(rule)
        {
            if !self.firewall.is_enforcing() {
                return Err(EnforceError::NotStarted);
            }
            return programs.set(rule.id(), program);
        }
        self.firewall.set_rule(rule)
    }

    fn clear_rule(&mut self, id: i32) -> Result<()> {
        if let Some(programs) = &mut self.programs
            && programs.clear(id)?
        {
            return Ok(());
        }
        self.firewall.clear_rule(id)
    }

    fn set_doh_block(&mut self, block: Option<&DohBlock>) -> Result<()> {
        self.firewall.set_doh_block(block)
    }

    fn remove_all_managed(&mut self) -> Result<()> {
        let removed = self.firewall.remove_all_managed();
        match &mut self.programs {
            Some(programs) => removed.and(programs.clear_all()),
            None => removed,
        }
    }

    fn check_rules(&mut self) -> Result<usize> {
        let checked = self.firewall.check_rules();
        if let Some(programs) = &mut self.programs {
            programs.check()?;
        }
        checked
    }

    fn supports_ipv6(&self) -> bool {
        self.firewall.supports_ipv6()
    }

    fn supports_application_rules(&self) -> bool {
        self.programs.as_ref().map_or_else(
            || self.firewall.supports_application_rules(),
            ProgramRules::are_supported,
        )
    }

    fn persistence_requires_restart(&self) -> bool {
        self.firewall.persistence_requires_restart()
    }

    fn take_drift(&mut self) -> Result<Vec<String>> {
        self.firewall.take_drift()
    }
}

#[cfg(test)]
mod tests {
    use antiwire_policy::{ProgramBlock, RuleDirection};

    use super::*;
    use crate::program_rules::{Traffic, tests::Scripted};
    use crate::test_support::{FakeFirewall, blocked_app, blocked_ip};

    /// A started host whose firewall cannot tell programs apart.
    fn host(firewall: &FakeFirewall, programs: &Scripted) -> HostFilter<FakeFirewall> {
        let mut firewall = firewall.clone();
        firewall.start().expect("start");
        HostFilter {
            firewall,
            programs: Some(programs.rules()),
        }
    }

    fn enforced(firewall: &FakeFirewall) -> Vec<i32> {
        firewall.rules().iter().map(UserRule::id).collect()
    }

    #[test]
    fn a_rule_goes_to_what_enforces_it() {
        let (firewall, programs) = (FakeFirewall::default(), Scripted::default());
        let mut host = host(&firewall, &programs);
        let changed = ProgramBlock {
            id: 3,
            path: "/opt/changed".to_owned(),
        };
        let rules: [UserRule; 3] = [
            blocked_ip(1, "192.0.2.1").into(),
            blocked_app(2, "/opt/app").into(),
            changed.into(),
        ];
        for rule in &rules {
            host.set_rule(rule).expect("set");
        }
        assert_eq!(enforced(&firewall), [1]);
        assert_eq!(
            programs.blocked(),
            [
                (
                    "/opt/app".to_owned(),
                    Traffic::from(RuleDirection::Outbound)
                ),
                (
                    "/opt/changed".to_owned(),
                    Traffic::from(RuleDirection::Both)
                ),
            ]
        );

        for id in [1, 2] {
            host.clear_rule(id).expect("clear");
        }
        assert_eq!(enforced(&firewall), Vec::<i32>::new());
        assert_eq!(programs.blocked().len(), 1);

        host.set_rule(&rules[0]).expect("set");
        host.remove_all_managed().expect("remove all");
        assert_eq!(enforced(&firewall), Vec::<i32>::new());
        assert_eq!(programs.blocked().len(), 0);
    }

    #[test]
    fn a_firewall_that_tells_programs_apart_gets_every_rule() {
        let firewall = FakeFirewall::default();
        let mut host = HostFilter {
            firewall: firewall.clone(),
            programs: None,
        };
        host.start().expect("start");
        assert!(host.supports_application_rules());
        host.set_rule(&blocked_app(2, "/opt/app").into())
            .expect("set");
        assert_eq!(enforced(&firewall), [2]);
        host.clear_rule(2).expect("clear");
        assert_eq!(enforced(&firewall), Vec::<i32>::new());
    }

    #[test]
    fn programs_stay_blocked_for_as_long_as_the_firewall_has_its_rules() {
        let (firewall, programs) = (FakeFirewall::default(), Scripted::default());
        let mut host = host(&firewall, &programs);
        let rule = blocked_app(2, "/opt/app").into();
        host.set_rule(&rule).expect("set");

        firewall.fail(1, "stop");
        host.stop().expect_err("the firewall is still there");
        assert_eq!(programs.blocked().len(), 1);

        host.stop().expect("stop");
        assert!(!programs.left_installed());
        assert!(matches!(
            host.set_rule(&rule),
            Err(EnforceError::NotStarted)
        ));
    }

    #[test]
    fn what_blocks_programs_is_left_installed_with_the_rules_of_the_firewall() {
        let (firewall, programs) = (FakeFirewall::default(), Scripted::default());
        host(&firewall, &programs)
            .stop_keeping_rules()
            .expect("stop");
        assert_eq!(firewall.events().last().expect("an event"), "keep");
        assert!(programs.left_installed());
    }
}
