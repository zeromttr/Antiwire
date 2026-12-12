//! The resolver worker: periodic refresh passes and bounded lookups.

use std::collections::BTreeSet;
use std::net::ToSocketAddrs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use firew_core::{Error, ErrorKind};
use ipnet::IpNet;
use parking_lot::Mutex;

use crate::firewall::FirewallState;

use super::{
    expand_with_networks, CustomDnsResolver, FamilySupport, RefreshErrors, Registration,
    SharedBookkeeping, MAX_REFRESH_ERRORS,
};

pub(super) fn run_resolver(
    bookkeeping: &SharedBookkeeping,
    refresh_errors: &RefreshErrors,
    stopped: &Arc<AtomicBool>,
    state: &Weak<Mutex<FirewallState>>,
    refresh_interval: Duration,
) {
    // Never join a blocked OS lookup during owner shutdown. At most one
    // refresh pass runs at a time, independently of initial lookups.
    let mut refresh_pass: Option<JoinHandle<()>> = None;
    loop {
        let start = Instant::now();
        while !stopped.load(Ordering::Acquire) && start.elapsed() < refresh_interval {
            thread::park_timeout(refresh_interval.saturating_sub(start.elapsed()));
        }
        if stopped.load(Ordering::Acquire) || state.strong_count() == 0 {
            return;
        }
        if refresh_pass
            .as_ref()
            .is_some_and(|pass| !pass.is_finished())
        {
            // The previous pass is still resolving; skip this tick.
            continue;
        }
        let snapshot: Vec<_> = bookkeeping.lock().values().cloned().collect();
        if snapshot.is_empty() {
            continue;
        }
        let pass_bookkeeping = bookkeeping.clone();
        let pass_errors = refresh_errors.clone();
        let pass_stopped = stopped.clone();
        let pass_state = state.clone();
        refresh_pass = match thread::Builder::new()
            .name("firew-rs-dns-refresh".to_owned())
            .spawn(move || {
                run_refresh_pass(
                    &snapshot,
                    &pass_bookkeeping,
                    &pass_errors,
                    &pass_stopped,
                    &pass_state,
                );
            }) {
            Ok(pass) => Some(pass),
            Err(source) => {
                record_refresh_error(
                    refresh_errors,
                    Error::new(ErrorKind::Internal, "failed to start DNS refresh pass")
                        .with_source(source),
                );
                None
            }
        };
    }
}

/// Re-resolves every registered domain rule once and installs changed results.
fn run_refresh_pass(
    snapshot: &[Registration],
    bookkeeping: &SharedBookkeeping,
    refresh_errors: &RefreshErrors,
    stopped: &AtomicBool,
    state: &Weak<Mutex<FirewallState>>,
) {
    let Some(upgraded_state) = state.upgrade() else {
        return;
    };
    let (backend_supports_ipv6, max_set_entries, override_resolver) = {
        let guard = upgraded_state.lock();
        if guard.closed {
            return;
        }
        (
            guard.backend.supports_ipv6(),
            guard.backend.max_address_set_entries(),
            guard.dns_resolver.clone(),
        )
    };
    drop(upgraded_state);

    for entry in snapshot {
        let rule = &entry.rule;
        if stopped.load(Ordering::Acquire) {
            return;
        }
        if !entry.is_current(bookkeeping) {
            continue;
        }
        let family = FamilySupport::for_rule(rule, backend_supports_ipv6);
        let resolution_result = if let Some(ref resolver) = override_resolver {
            resolve_with_custom(rule.remote_domains(), family, resolver)
        } else {
            resolve_domains(rule.remote_domains(), family)
        };
        match resolution_result {
            Ok(networks) if !networks.is_empty() => {
                if entry.networks.as_ref() == networks {
                    continue;
                }
                if let Err(error) = apply_refresh(
                    state,
                    bookkeeping,
                    stopped,
                    entry,
                    networks,
                    max_set_entries,
                ) {
                    record_refresh_error(refresh_errors, error);
                }
            }
            Ok(_) => record_refresh_error(
                refresh_errors,
                Error::new(
                    ErrorKind::DnsResolutionFailed,
                    "DNS refresh returned no compatible addresses",
                )
                .with_logical_key(rule.logical_key()),
            ),
            Err(error) => {
                record_refresh_error(refresh_errors, error.with_logical_key(rule.logical_key()));
            }
        }
    }
}

impl Registration {
    // A fresh registration can have identical addresses. Identity tells us
    // whether this is still the exact resolution our lookup would replace.
    fn is_current(&self, bookkeeping: &SharedBookkeeping) -> bool {
        bookkeeping
            .lock()
            .get(self.rule.logical_key())
            .is_some_and(|current| {
                Arc::ptr_eq(&self.networks, &current.networks) && current.rule == self.rule
            })
    }
}

pub(super) fn resolve_with_custom(
    domains: &[String],
    family: FamilySupport,
    resolver: &CustomDnsResolver,
) -> Result<Vec<IpNet>, Error> {
    let mut combined = BTreeSet::new();
    for domain in domains {
        for net in resolver(domain)? {
            combined.insert(net.trunc());
        }
    }
    let raw: Vec<IpNet> = combined.into_iter().collect();
    Ok(family.filter(&raw))
}

fn record_refresh_error(errors: &RefreshErrors, error: Error) {
    let mut errors = errors.lock();
    if errors.len() == MAX_REFRESH_ERRORS {
        errors.pop_front();
    }
    errors.push_back(error);
}

fn apply_refresh(
    state: &Weak<Mutex<FirewallState>>,
    bookkeeping: &SharedBookkeeping,
    stopped: &AtomicBool,
    entry: &Registration,
    networks: Vec<IpNet>,
    max_set_entries: Option<usize>,
) -> Result<(), Error> {
    let rule = &entry.rule;
    let state = state.upgrade().ok_or_else(|| {
        Error::new(
            ErrorKind::DnsResolutionFailed,
            "firewall owner ended during DNS refresh",
        )
        .with_logical_key(rule.logical_key())
    })?;
    let mut state = state.lock();
    // All desired-state writers hold the firewall lock. Check again after DNS.
    if state.closed || stopped.load(Ordering::Acquire) || !entry.is_current(bookkeeping) {
        return Ok(());
    }
    let native = state
        .native_rules
        .get(rule.logical_key())
        .cloned()
        .ok_or_else(|| {
            Error::new(
                ErrorKind::RuleNotFound,
                "domain-backed native rule is missing during refresh",
            )
            .with_logical_key(rule.logical_key())
        })?;
    let expanded = expand_with_networks(rule, &networks, max_set_entries)?;
    state.backend.validate_rule(&expanded)?;

    let new_native = if state.backend.supports_transactions() {
        state.backend.begin_transaction()?;
        match state
            .backend
            .update_rule(&native, &expanded)
            .and_then(|updated| state.backend.commit_transaction().map(|()| updated))
        {
            Ok(updated) => updated,
            Err(error) => {
                let error = firew_sys::rollback_error(
                    rule.logical_key(),
                    error,
                    [state.backend.abort_transaction()],
                );
                if matches!(
                    error.kind(),
                    ErrorKind::PartialMutation | ErrorKind::RollbackFailed
                ) {
                    let _ = crate::engine::Engine::list_native_rules(
                        &mut state,
                        &firew_sys::RuleFilter::new(),
                    );
                }
                return Err(error);
            }
        }
    } else {
        state.backend.update_rule(&native, &expanded)?
    };
    state
        .native_rules
        .insert(rule.logical_key().clone(), new_native);
    if let Some(current) = bookkeeping.lock().get_mut(rule.logical_key()) {
        current.networks = networks.into();
    }
    Ok(())
}

pub(super) fn resolve_domains(
    domains: &[String],
    family: FamilySupport,
) -> Result<Vec<IpNet>, Error> {
    let mut networks = BTreeSet::new();
    for domain in domains {
        let addresses = (domain.as_str(), 0).to_socket_addrs().map_err(|source| {
            Error::new(
                ErrorKind::DnsResolutionFailed,
                format!("failed to resolve domain {domain}"),
            )
            .with_source(source)
        })?;
        networks.extend(addresses.map(|address| IpNet::from(address.ip())));
    }
    let all: Vec<IpNet> = networks.into_iter().collect();
    Ok(family.filter(&all))
}
