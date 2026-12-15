//! Scriptable firewall for worker and service tests.
use crate::{EnforceError, FirewallFilter};
use antiwire_policy::EnforcementOp;
use std::sync::{Arc, Mutex};
/// What a test sees of the native firewall, and how it scripts failures.
#[derive(Clone, Default)]
pub struct FakeFirewall {
    state: Arc<Mutex<FirewallState>>,
}

#[derive(Default)]
struct FirewallState {
    started: bool,
    start_required: Option<fn(&EnforcementOp) -> bool>,
    stop: Option<Box<dyn FnMut() -> crate::Result<()> + Send>>,
    fail_cleanup: bool,
    ipv4_only: bool,
    repairs: usize,
    /// Ops the firewall accepted, in order. A failed op is not here.
    applied: Vec<EnforcementOp>,
    /// Lifecycle calls and applies, in order.
    events: Vec<&'static str>,
    failures: Vec<ScriptedFailure>,
    drift: Vec<String>,
}

struct ScriptedFailure {
    matches: Box<dyn Fn(&EnforcementOp) -> bool + Send>,
    remaining: usize,
}

impl FakeFirewall {
    fn lock(&self) -> std::sync::MutexGuard<'_, FirewallState> {
        // The worker tests deliberately panic inside a scripted operation.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub fn requiring_start(required: fn(&EnforcementOp) -> bool) -> Self {
        let filter = Self::default();
        filter.lock().start_required = Some(required);
        filter
    }
    #[cfg(test)]
    pub(crate) fn on_stop(stop: impl FnMut() -> crate::Result<()> + Send + 'static) -> Self {
        let filter = Self::requiring_start(|_| true);
        filter.lock().stop = Some(Box::new(stop));
        filter
    }
    pub fn fail_cleanup(&self) {
        self.lock().fail_cleanup = true;
    }
    pub fn set_repairs(&self, count: usize) {
        self.lock().repairs = count;
    }
    pub fn set_ipv4_only(&self, enabled: bool) {
        self.lock().ipv4_only = enabled;
    }

    /// Fails the next `count` ops that `matches`.
    pub fn fail(&self, count: usize, matches: impl Fn(&EnforcementOp) -> bool + Send + 'static) {
        self.lock().failures.push(ScriptedFailure {
            matches: Box::new(matches),
            remaining: count,
        });
    }

    /// Reports `names` as rules changed outside Antiwire at the next drain.
    pub fn drift(&self, names: &[&str]) {
        self.lock()
            .drift
            .extend(names.iter().map(|name| (*name).to_owned()));
    }

    pub fn applied(&self) -> Vec<EnforcementOp> {
        self.lock().applied.clone()
    }

    pub fn events(&self) -> Vec<&'static str> {
        self.lock().events.clone()
    }

    pub fn clear(&self) {
        let mut state = self.lock();
        state.applied.clear();
        state.events.clear();
    }
}

impl FirewallFilter for FakeFirewall {
    fn start(&mut self) -> crate::Result<()> {
        self.start_with_persistence(false)
    }
    fn start_with_persistence(&mut self, keep: bool) -> crate::Result<()> {
        let mut state = self.lock();
        state.started = true;
        state
            .events
            .push(if keep { "start keeping rules" } else { "start" });
        Ok(())
    }

    fn stop(&mut self) -> crate::Result<()> {
        let mut state = self.lock();
        if let Some(stop) = &mut state.stop {
            stop()?;
        }
        state.started = false;
        state.events.push("stop");
        Ok(())
    }

    fn stop_keeping_rules(&mut self) -> crate::Result<()> {
        let mut state = self.lock();
        state.started = false;
        state.events.push("keep");
        Ok(())
    }

    fn is_enforcing(&self) -> bool {
        self.lock().started
    }

    fn apply(&mut self, op: &EnforcementOp) -> crate::Result<()> {
        let mut state = self.lock();
        if !state.started && state.start_required.is_some_and(|required| required(op)) {
            return Err(EnforceError::NotStarted);
        }
        state.events.push("apply");
        if let Some(failure) = state
            .failures
            .iter_mut()
            .find(|failure| failure.remaining > 0 && (failure.matches)(op))
        {
            failure.remaining -= 1;
            return Err(EnforceError::InvalidOp("scripted failure".to_owned()));
        }
        state.applied.push(op.clone());
        Ok(())
    }

    fn remove_all_managed(&mut self) -> crate::Result<()> {
        let mut state = self.lock();
        state.events.push("remove_all_managed");
        if state.fail_cleanup {
            return Err(EnforceError::InvalidOp("cleanup failed".into()));
        }
        Ok(())
    }

    fn supports_ipv6(&self) -> bool {
        !self.lock().ipv4_only
    }
    fn check_rules(&mut self) -> crate::Result<usize> {
        Ok(std::mem::take(&mut self.lock().repairs))
    }

    fn take_drift(&mut self) -> crate::Result<Vec<String>> {
        Ok(std::mem::take(&mut self.lock().drift))
    }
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
