//! Firewalls for tests: a scriptable one for worker, service and runtime tests, and the
//! host's own for live tests.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use antiwire_policy::UserRule;
#[cfg(test)]
use antiwire_policy::{CountrySnapshot, RuleDirection, RuleSnapshot, TargetType, Verdict};

use crate::firew::{self, FirewFilter};
use crate::{DohBlock, EnforceError, EnforcementClient, FirewallFilter, Result, packet_filter};

/// A prefix that names the rules of one test. No other test has it, and no daemon: a daemon
/// removes every rule its prefix names when it stops, and so does a test.
pub(crate) fn rule_prefix() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!(
        "antiwire-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

/// This host's own firewall, with the rules of one test apart from those of an installed
/// daemon and of every other test.
pub struct HostFirewall {
    prefix: String,
}

impl HostFirewall {
    #[must_use]
    pub fn isolated() -> Self {
        Self {
            prefix: rule_prefix(),
        }
    }

    /// The client of a daemon with the data directory `data_dir`, not started yet. See
    /// [`EnforcementClient::try_new`].
    pub fn client(&self, data_dir: &Path) -> Result<EnforcementClient> {
        EnforcementClient::with_filter(FirewFilter::new(
            &self.prefix,
            packet_filter::on_host(data_dir),
        ))
    }

    /// Cleans up after a daemon that died. See [`crate::purge_ephemeral_rules`].
    pub fn purge_ephemeral_rules(&self, data_dir: &Path) -> Result<()> {
        firew::purge_rules(&self.prefix, data_dir, false)
    }
}

/// A firewall that holds its rules in memory. A test keeps a clone to see what is enforced
/// and to script failures.
#[derive(Clone, Default)]
pub struct FakeFirewall {
    state: Arc<Mutex<FirewallState>>,
}

/// What the firewall cannot do.
#[derive(Default)]
struct Lacks {
    ipv6: bool,
    application_rules: bool,
}

type Script = Box<dyn FnMut() -> Result<()> + Send>;

#[derive(Default)]
struct FirewallState {
    started: bool,
    on_start: Option<Script>,
    on_stop: Option<Script>,
    fail_cleanup: bool,
    lacks: Lacks,
    repairs: usize,
    rules: BTreeMap<i32, UserRule>,
    doh: Option<DohBlock>,
    /// Every call that changes something, in order, whether or not it succeeded.
    events: Vec<String>,
    failures: Vec<ScriptedFailure>,
    drift: Vec<String>,
}

struct ScriptedFailure {
    event: &'static str,
    remaining: usize,
}

impl FirewallState {
    /// Records `event` and fails it if a test asked for that.
    fn note(&mut self, event: String) -> Result<()> {
        let failure = self
            .failures
            .iter_mut()
            .find(|failure| failure.remaining > 0 && event.starts_with(failure.event));
        let failed = failure.map(|failure| failure.remaining -= 1).is_some();
        self.events.push(event);
        if failed {
            return Err(EnforceError::InvalidOp("scripted failure".to_owned()));
        }
        Ok(())
    }

    fn require_started(&self) -> Result<()> {
        if self.started {
            Ok(())
        } else {
            Err(EnforceError::NotStarted)
        }
    }

    /// Forgets every rule, as a stopped or cleared firewall does.
    fn remove_everything(&mut self) {
        self.rules.clear();
        self.doh = None;
    }
}

impl FakeFirewall {
    fn lock(&self) -> MutexGuard<'_, FirewallState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `start` whenever the firewall is started, which fails when it does.
    pub fn on_start(start: impl FnMut() -> Result<()> + Send + 'static) -> Self {
        let firewall = Self::default();
        firewall.lock().on_start = Some(Box::new(start));
        firewall
    }

    /// Runs `stop` whenever the firewall is stopped, which fails when it does.
    pub fn on_stop(stop: impl FnMut() -> Result<()> + Send + 'static) -> Self {
        let firewall = Self::default();
        firewall.lock().on_stop = Some(Box::new(stop));
        firewall
    }

    /// Runs a script without the lock, so a test can look at a firewall it holds up.
    fn run(&self, script: fn(&mut FirewallState) -> &mut Option<Script>) -> Result<()> {
        let Some(mut run) = script(&mut self.lock()).take() else {
            return Ok(());
        };
        let result = run();
        *script(&mut self.lock()) = Some(run);
        result
    }

    pub fn fail_cleanup(&self) {
        self.lock().fail_cleanup = true;
    }

    pub fn set_repairs(&self, count: usize) {
        self.lock().repairs = count;
    }

    pub fn set_ipv4_only(&self, enabled: bool) {
        self.lock().lacks.ipv6 = enabled;
    }

    /// Has it be one that cannot tell programs apart.
    pub fn take_application_rules_away(&self) {
        self.lock().lacks.application_rules = true;
    }

    /// Fails the next `count` calls whose [event](Self::events) starts with `event`.
    pub fn fail(&self, count: usize, event: &'static str) {
        self.lock().failures.push(ScriptedFailure {
            event,
            remaining: count,
        });
    }

    /// Reports `names` as rules changed outside Antiwire at the next drain.
    pub fn drift(&self, names: &[&str]) {
        self.lock()
            .drift
            .extend(names.iter().map(|name| (*name).to_owned()));
    }

    /// The rules it enforces now, by id.
    pub fn rules(&self) -> Vec<UserRule> {
        self.lock().rules.values().cloned().collect()
    }

    /// The `DoH` block it enforces now.
    pub fn doh_block(&self) -> Option<DohBlock> {
        self.lock().doh.clone()
    }

    /// What was asked of it: `start`, `start keeping rules`, `stop`, `keep`,
    /// `remove all`, `set rule 7`, `clear rule 7`, `set DoH block`, `clear DoH block`.
    pub fn events(&self) -> Vec<String> {
        self.lock().events.clone()
    }

    pub fn forget_events(&self) {
        self.lock().events.clear();
    }
}

impl FirewallFilter for FakeFirewall {
    fn start(&mut self) -> Result<()> {
        self.start_with_persistence(false)
    }

    fn start_with_persistence(&mut self, keep: bool) -> Result<()> {
        let event = if keep { "start keeping rules" } else { "start" };
        self.lock().note(event.to_owned())?;
        self.run(|state| &mut state.on_start)?;
        self.lock().started = true;
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        self.lock().note("stop".to_owned())?;
        self.run(|state| &mut state.on_stop)?;
        let mut state = self.lock();
        state.started = false;
        state.remove_everything();
        Ok(())
    }

    fn stop_keeping_rules(&mut self) -> Result<()> {
        let mut state = self.lock();
        state.note("keep".to_owned())?;
        state.started = false;
        Ok(())
    }

    fn is_enforcing(&self) -> bool {
        self.lock().started
    }

    fn set_rule(&mut self, rule: &UserRule) -> Result<()> {
        let mut state = self.lock();
        state.note(format!("set rule {}", rule.id()))?;
        state.require_started()?;
        state.rules.insert(rule.id(), rule.clone());
        Ok(())
    }

    fn clear_rule(&mut self, id: i32) -> Result<()> {
        let mut state = self.lock();
        state.note(format!("clear rule {id}"))?;
        state.rules.remove(&id);
        Ok(())
    }

    fn set_doh_block(&mut self, block: Option<&DohBlock>) -> Result<()> {
        let mut state = self.lock();
        let verb = if block.is_some() { "set" } else { "clear" };
        state.note(format!("{verb} DoH block"))?;
        if block.is_some() {
            state.require_started()?;
        }
        state.doh = block.cloned();
        Ok(())
    }

    fn remove_all_managed(&mut self) -> Result<()> {
        let mut state = self.lock();
        state.note("remove all".to_owned())?;
        if state.fail_cleanup {
            return Err(EnforceError::InvalidOp("cleanup failed".into()));
        }
        state.remove_everything();
        Ok(())
    }

    fn supports_ipv6(&self) -> bool {
        !self.lock().lacks.ipv6
    }

    fn supports_application_rules(&self) -> bool {
        !self.lock().lacks.application_rules
    }

    fn check_rules(&mut self) -> Result<usize> {
        Ok(std::mem::take(&mut self.lock().repairs))
    }

    fn take_drift(&mut self) -> Result<Vec<String>> {
        Ok(std::mem::take(&mut self.lock().drift))
    }
}

#[cfg(test)]
fn outbound_block(id: i32, target_type: TargetType, target: &str) -> RuleSnapshot {
    RuleSnapshot {
        id,
        target_type,
        target: target.to_owned(),
        verdict: Verdict::Block,
        direction: RuleDirection::Outbound,
    }
}

#[cfg(test)]
pub(crate) fn blocked_ip(id: i32, ip: &str) -> RuleSnapshot {
    outbound_block(id, TargetType::Ip, ip)
}

#[cfg(test)]
pub(crate) fn blocked_app(id: i32, path: &str) -> RuleSnapshot {
    outbound_block(id, TargetType::App, path)
}

/// A block in both directions, as the client asks for on a country.
#[cfg(test)]
pub(crate) fn blocked_country(id: i32, code: &str, networks: Vec<ipnet::IpNet>) -> CountrySnapshot {
    CountrySnapshot::new(
        id,
        code,
        networks.into(),
        Verdict::Block,
        RuleDirection::Both,
    )
}

#[cfg(test)]
pub(crate) fn nets(count: usize) -> Vec<ipnet::IpNet> {
    (0..count)
        .map(|index| {
            let octets = u32::try_from(index).expect("index").to_be_bytes();
            ipnet::IpNet::new(
                std::net::Ipv4Addr::new(10, octets[1], octets[2], octets[3]).into(),
                32,
            )
            .expect("net")
        })
        .collect()
}
