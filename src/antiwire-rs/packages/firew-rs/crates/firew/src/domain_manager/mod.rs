//! Domain name resolution for ephemeral firewall rules.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use firew_core::{
    cartesian_exceeds_limits, AddressSetMode, Error, ErrorKind, Protocol, Rule, RuleKey,
};
use ipnet::IpNet;
use parking_lot::Mutex;

use crate::firewall::FirewallState;

mod resolver;
#[cfg(test)]
mod tests;

use resolver::{resolve_domains, resolve_with_custom, run_resolver};

pub(crate) type ResolvedNetworks = Arc<[IpNet]>;
pub(crate) type CustomDnsResolver = Arc<dyn Fn(&str) -> Result<Vec<IpNet>, Error> + Send + Sync>;
type RefreshErrors = Arc<Mutex<VecDeque<Error>>>;

/// A registration and its last installed resolution change together.
#[derive(Clone)]
pub(crate) struct Registration {
    rule: Rule,
    networks: ResolvedNetworks,
}

pub(crate) type DomainCheckpoint = HashMap<RuleKey, Registration>;
type SharedBookkeeping = Arc<Mutex<DomainCheckpoint>>;

const MAX_REFRESH_ERRORS: usize = 64;
const MAX_CONCURRENT_LOOKUPS: usize = 8;

/// Address-family filter for domain resolution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FamilySupport {
    pub(crate) allow_v4: bool,
    pub(crate) allow_v6: bool,
}

impl Default for FamilySupport {
    fn default() -> Self {
        Self {
            allow_v4: true,
            allow_v6: true,
        }
    }
}

impl FamilySupport {
    pub(crate) fn for_rule(rule: &Rule, backend_supports_ipv6: bool) -> Self {
        let mut allow_v4 = true;
        let mut allow_v6 = backend_supports_ipv6;
        match rule.protocol() {
            Protocol::IcmpV4 => allow_v6 = false,
            Protocol::IcmpV6 => allow_v4 = false,
            _ => {}
        }
        if !rule.local_addresses().is_empty() {
            let local_has_v4 = rule.local_addresses().iter().any(|n| n.addr().is_ipv4());
            let local_has_v6 = rule.local_addresses().iter().any(|n| n.addr().is_ipv6());
            allow_v4 &= local_has_v4;
            allow_v6 &= local_has_v6;
        }
        Self { allow_v4, allow_v6 }
    }

    pub(crate) fn filter(self, networks: &[IpNet]) -> Vec<IpNet> {
        networks
            .iter()
            .copied()
            .filter(|net| {
                (net.addr().is_ipv4() && self.allow_v4) || (net.addr().is_ipv6() && self.allow_v6)
            })
            .collect()
    }
}

struct DomainSetManagerInner {
    refresh_interval: Duration,
    state: Weak<Mutex<FirewallState>>,
    active_lookups: Arc<AtomicUsize>,
    bookkeeping: SharedBookkeeping,
    refresh_errors: RefreshErrors,
    stopped: Arc<AtomicBool>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

/// Background resolver maintaining domain-to-address mappings.
#[derive(Clone)]
pub struct DomainSetManager {
    inner: Arc<DomainSetManagerInner>,
}

impl DomainSetManager {
    pub(crate) fn new(refresh_interval: Duration, state: Weak<Mutex<FirewallState>>) -> Self {
        Self {
            inner: Arc::new(DomainSetManagerInner {
                refresh_interval,
                state,
                active_lookups: Arc::default(),
                bookkeeping: Arc::default(),
                refresh_errors: Arc::default(),
                stopped: Arc::default(),
                worker: Mutex::new(None),
            }),
        }
    }

    // Owners without domain rules need no DNS thread. Start it during
    // preparation so a spawn error is reported before native mutation.
    fn ensure_worker(&self, key: &RuleKey) -> Result<(), Error> {
        let mut worker = self.inner.worker.lock();
        if self.inner.stopped.load(Ordering::Acquire)
            || worker.as_ref().is_some_and(JoinHandle::is_finished)
        {
            return Err(Error::new(
                ErrorKind::DnsResolutionFailed,
                "domain refresh worker is unavailable",
            )
            .with_logical_key(key));
        }
        if worker.is_none() {
            let bookkeeping = self.inner.bookkeeping.clone();
            let errors = self.inner.refresh_errors.clone();
            let stopped = self.inner.stopped.clone();
            let state = self.inner.state.clone();
            let interval = self.inner.refresh_interval;
            *worker = Some(
                thread::Builder::new()
                    .name("firew-rs-domain-resolver".to_owned())
                    .spawn(move || run_resolver(&bookkeeping, &errors, &stopped, &state, interval))
                    .map_err(|source| {
                        Error::new(
                            ErrorKind::DnsResolutionFailed,
                            "failed to start domain refresh worker",
                        )
                        .with_logical_key(key)
                        .with_source(source)
                    })?,
            );
        }
        Ok(())
    }

    pub(crate) fn resolve_initial_for_family(
        &self,
        rule: &Rule,
        timeout: Duration,
        family: FamilySupport,
        override_resolver: Option<&CustomDnsResolver>,
    ) -> Result<ResolvedNetworks, Error> {
        if rule.remote_domains().is_empty() {
            return Ok(Arc::from([]));
        }
        self.ensure_worker(rule.logical_key())?;
        let networks = if let Some(resolver) = override_resolver {
            resolve_with_custom(rule.remote_domains(), family, resolver)
                .map_err(|e| e.with_logical_key(rule.logical_key()))?
        } else {
            self.resolve_on_worker(rule, timeout, family)?
        };
        if networks.is_empty() {
            return Err(Error::new(
                ErrorKind::DnsResolutionFailed,
                "DNS resolution returned no compatible addresses",
            )
            .with_logical_key(rule.logical_key()));
        }
        Ok(networks.into())
    }

    /// A timed-out lookup keeps its slot until the OS resolver actually returns.
    fn resolve_on_worker(
        &self,
        rule: &Rule,
        timeout: Duration,
        family: FamilySupport,
    ) -> Result<Vec<IpNet>, Error> {
        let active = &self.inner.active_lookups;
        let slot = LookupSlot(active.clone());
        if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_LOOKUPS {
            return Err(Error::new(
                ErrorKind::LimitExceeded,
                "too many concurrent DNS resolution requests",
            )
            .with_logical_key(rule.logical_key()));
        }
        let domains = rule.remote_domains().to_vec();
        let (tx, rx) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("firew-rs-dns-lookup".to_owned())
            .spawn(move || {
                let result = resolve_domains(&domains, family);
                drop(slot);
                let _ = tx.try_send(result);
            })
            .map_err(|source| {
                Error::new(ErrorKind::DnsResolutionFailed, "failed to start DNS lookup")
                    .with_logical_key(rule.logical_key())
                    .with_source(source)
            })?;

        rx.recv_timeout(timeout).map_err(|error| match error {
            mpsc::RecvTimeoutError::Timeout => Error::new(
                ErrorKind::DnsResolutionTimeout,
                "initial DNS resolution timed out",
            )
            .with_logical_key(rule.logical_key()),
            mpsc::RecvTimeoutError::Disconnected => Error::new(
                ErrorKind::DnsResolutionFailed,
                "initial DNS resolver stopped unexpectedly",
            )
            .with_logical_key(rule.logical_key()),
        })?
    }

    pub(crate) fn register_resolved(
        &self,
        rule: &Rule,
        networks: ResolvedNetworks,
    ) -> Result<(), Error> {
        self.ensure_worker(rule.logical_key())?;
        self.inner.bookkeeping.lock().insert(
            rule.logical_key().clone(),
            Registration {
                rule: rule.clone(),
                networks,
            },
        );
        Ok(())
    }

    pub fn unregister(&self, key: &RuleKey) {
        self.inner.bookkeeping.lock().remove(key);
    }

    pub(crate) fn retain_only(&self, keep: &std::collections::HashSet<RuleKey>) {
        self.inner
            .bookkeeping
            .lock()
            .retain(|key, _| keep.contains(key));
    }

    pub(crate) fn resolved_for(&self, key: &RuleKey) -> Option<ResolvedNetworks> {
        self.inner
            .bookkeeping
            .lock()
            .get(key)
            .map(|entry| entry.networks.clone())
    }

    pub(crate) fn registered_rule(&self, key: &RuleKey) -> Option<Rule> {
        self.inner
            .bookkeeping
            .lock()
            .get(key)
            .map(|entry| entry.rule.clone())
    }

    pub(crate) fn checkpoint(&self) -> DomainCheckpoint {
        self.inner.bookkeeping.lock().clone()
    }

    pub(crate) fn restore(&self, checkpoint: DomainCheckpoint) {
        *self.inner.bookkeeping.lock() = checkpoint;
    }

    pub(crate) fn shutdown(&self) {
        self.inner.shutdown();
    }

    #[cfg(test)]
    pub(crate) fn is_registered(&self, key: &RuleKey) -> bool {
        self.inner.bookkeeping.lock().contains_key(key)
    }

    pub(crate) fn expand_resolved(
        rule: &Rule,
        resolved: &[IpNet],
        max_set_entries: Option<usize>,
    ) -> Result<Rule, Error> {
        expand_with_networks(rule, resolved, max_set_entries)
    }

    /// The address rule installed natively for `rule`: the rule itself when it
    /// names no domains, otherwise its expansion with the current resolution.
    /// `None` when a domain rule has no usable resolution.
    pub(crate) fn expected_native(
        &self,
        rule: &Rule,
        max_set_entries: Option<usize>,
    ) -> Option<Rule> {
        if rule.remote_domains().is_empty() {
            return Some(rule.clone());
        }
        let resolved = self.resolved_for(rule.logical_key())?;
        expand_with_networks(rule, &resolved, max_set_entries).ok()
    }

    pub(crate) fn take_refresh_errors(&self) -> Vec<Error> {
        self.inner.refresh_errors.lock().drain(..).collect()
    }
}

pub(crate) fn expand_with_networks(
    rule: &Rule,
    resolved: &[IpNet],
    max_set_entries: Option<usize>,
) -> Result<Rule, Error> {
    let mut builder = rule
        .to_builder()
        .without_remote_addresses()
        .without_remote_domains();

    let mut combined: Vec<IpNet> = rule
        .remote_addresses()
        .iter()
        .chain(resolved.iter())
        .map(IpNet::trunc)
        .collect();
    combined.sort_unstable();
    combined.dedup();

    let cartesian_exceeds = cartesian_exceeds_limits(
        rule.direction(),
        combined.len(),
        rule.local_addresses().len(),
        rule.remote_ports().len(),
        rule.local_ports().len(),
    );

    let use_set = rule.address_set_mode() == AddressSetMode::Set
        || (cartesian_exceeds && max_set_entries.is_some());

    if use_set {
        builder = builder.remote_address_set(combined);
    } else {
        for address in combined {
            builder = builder.remote_address(address);
        }
    }
    builder.build()
}

/// Released on completion, panic, or failure to spawn the lookup.
struct LookupSlot(Arc<AtomicUsize>);

impl Drop for LookupSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl DomainSetManagerInner {
    fn shutdown(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(worker) = self.worker.lock().take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

impl Drop for DomainSetManagerInner {
    fn drop(&mut self) {
        self.shutdown();
    }
}
