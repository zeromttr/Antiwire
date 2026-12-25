//! Upstream resolver construction and the failover handle.
//!
//! Configured endpoints are grouped into transport tiers in their configured
//! order: a port-853 primary and the `DoH` fallback appended to it are two
//! tiers, while a plain `DoH` list is one. Each tier is a single Hickory
//! `NameServerPool`, which races its servers and orders them by observed
//! round-trip time. [`exchange`] tries the tiers in order, [`tier`] tracks
//! which of them are down, [`message`] builds the query they send,
//! [`endpoint`] parses the configuration, [`named`] finds a server configured by
//! hostname, and [`error_kind`] labels transport failures for logs.

mod connections;
mod endpoint;
mod error_kind;
mod exchange;
mod message;
mod named;
mod route;
mod runtime;
#[cfg(test)]
mod tests;
mod tier;
mod tls;

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use hickory_proto::op::DnsRequestOptions;
use hickory_resolver::PoolContext;
use hickory_resolver::config::ResolverOpts;
use tracing::{info, warn};

use antiwire_tuning::{DNS_TRANSPORT_RETRY_ATTEMPTS, DNS_TRANSPORT_TIMEOUT};

use crate::Result;
use crate::settings::DnsProtocol;

use self::connections::UpstreamConnections;
use self::endpoint::{UpstreamEndpoint, collect_upstream_endpoints, keep_one_family};
use self::named::NamedServers;
use self::tier::Tier;
use super::providers::resolve_upstream_urls;

pub(super) use self::error_kind::is_dns_level_error;
pub(crate) use self::exchange::UpstreamAnswer;
#[cfg(test)]
pub(super) use self::named::remember;
#[cfg(test)]
pub(crate) use self::tier::RecoveryHold;

/// Servers a tier's pool queries in parallel for each request; the first
/// answer wins. Two covers the paired endpoints every multi-endpoint provider
/// publishes, and replaces a delayed hedge with no delay at all.
const CONCURRENT_REQUESTS_PER_TIER: usize = 2;

/// Hickory 0.26's exchange request queue holds 32 messages. TCP/TLS also
/// limit active requests to 32; HTTP/2 uses its own stream limits. Bound work
/// before either queue can return `Busy`, which the pool can lose as
/// `NoConnections` (also used for genuine connection failures).
pub(crate) const MAX_IN_FLIGHT_PER_TIER: usize = 32;

/// Hickory transport options for the upstream pools.
#[must_use]
pub(crate) fn resolver_opts_from_tuning() -> ResolverOpts {
    let mut opts = ResolverOpts::default();
    // Hickory applies `timeout` to UDP receive, TCP/TLS connect, and every
    // request wait, including DoH, DoQ, and H3 since 0.26.2. TLS, HTTPS and
    // QUIC handshakes use Hickory's own five-second connect timeout, not this
    // value; `Tier::send` keeps that from holding up a tier's other queries.
    opts.timeout = DNS_TRANSPORT_TIMEOUT;
    // `RetryDnsHandle::new(handle, attempts)` stores `attempts` as remaining
    // retries after the initial send. `1` therefore permits two ordinary
    // sends. `Busy` does not decrement the counter. UDP may still retransmit
    // inside one attempt at Hickory's 333ms floor until `timeout` fires.
    opts.attempts = DNS_TRANSPORT_RETRY_ATTEMPTS;
    opts.num_concurrent_reqs = CONCURRENT_REQUESTS_PER_TIER;
    opts.max_active_requests = MAX_IN_FLIGHT_PER_TIER;
    opts
}

fn request_options_from_resolver_opts(opts: &ResolverOpts) -> DnsRequestOptions {
    let mut request_opts = DnsRequestOptions::default();
    request_opts.recursion_desired = opts.recursion_desired;
    request_opts.use_edns = opts.edns0;
    request_opts.case_randomization = opts.case_randomization;
    request_opts
}

/// Upstream exchange handle: the configured tiers, tried in order.
pub(crate) struct UpstreamDns {
    tiers: Vec<Arc<Tier>>,
    protocol: &'static str,
    next_exchange_id: AtomicU64,
    config_warnings: Vec<String>,
}

impl UpstreamDns {
    /// A tier for each of `groups`, all built from `context`, which holds no
    /// state that changes: opportunistic encryption stays disabled. Sharing it
    /// also shares one rustls `ClientConfig`, and with it one
    /// session-resumption cache.
    fn new(
        protocol: DnsProtocol,
        groups: &[&[UpstreamEndpoint]],
        context: &Arc<PoolContext>,
        connections: &UpstreamConnections,
        config_warnings: Vec<String>,
    ) -> Self {
        Self {
            tiers: groups
                .iter()
                .map(|endpoints| Arc::new(Tier::new(endpoints, context, connections)))
                .collect(),
            protocol: transport_tag(protocol),
            next_exchange_id: AtomicU64::new(1),
            config_warnings,
        }
    }

    /// True when every tier is down, so an exchange cannot be attempted and a
    /// stale answer should be served at once.
    #[must_use]
    pub(crate) fn endpoints_degraded(&self) -> bool {
        self.tiers.iter().all(|tier| tier.health.is_down())
    }

    /// True when an exchange started now would fail at once: every tier is
    /// down and none can start a recovery attempt. A snapshot; a recovery
    /// slot that frees a moment later goes to the next query.
    #[must_use]
    pub(crate) fn fails_fast(&self) -> bool {
        self.tiers.iter().all(|tier| tier.health.skips_now())
    }

    /// True when the tier an exchange started now would wait on first has
    /// failed since it last answered. When every tier is skipped an exchange
    /// waits on none of them, which is [`Self::fails_fast`] instead.
    #[must_use]
    pub(crate) fn failing(&self) -> bool {
        self.tiers
            .iter()
            .find(|tier| !tier.health.skips_now())
            .is_some_and(|tier| tier.health.has_failed())
    }

    /// Parse failures for configured upstreams that were skipped because at
    /// least one other endpoint remained dialable. Empty in the normal case.
    #[must_use]
    pub(crate) fn config_warnings(&self) -> &[String] {
        &self.config_warnings
    }

    /// Test hook: mark every tier down so degraded-mode paths can be exercised
    /// without real network failures. The next exchange may recover a tier.
    #[cfg(test)]
    pub(crate) fn mark_all_endpoints_failed(&self) {
        for tier in &self.tiers {
            tier.health.force_down();
        }
    }

    /// Test hook: claim every tier's recovery attempt, as a query recovering
    /// the upstreams would.
    #[cfg(test)]
    pub(crate) fn hold_recovery_for_test(&self) -> Option<RecoveryHold> {
        RecoveryHold::claim_all(&self.tiers)
    }

    #[cfg(test)]
    pub(crate) fn recovery_occupied_for_test(&self) -> bool {
        self.tiers.iter().all(|tier| tier.health.is_recovering())
    }

    /// Test hook: hold every connection-based tier's cold-start gate, as
    /// attempts whose handshakes never finish would.
    #[cfg(test)]
    pub(crate) fn hold_cold_start_for_test(&self) -> Vec<tokio::sync::OwnedSemaphorePermit> {
        self.tiers
            .iter()
            .filter_map(|tier| tier.hold_cold_start())
            .collect()
    }
}

/// Checks that `upstreams` give [`build_upstream_dns`] at least one endpoint it
/// can dial, without building anything.
pub(crate) fn check_upstream_endpoints(protocol: DnsProtocol, upstreams: &[String]) -> Result<()> {
    collect_upstream_endpoints(protocol, upstreams).map(|_| ())
}

/// The addresses [`build_upstream_dns`] may dial for `upstreams`: both
/// families of a built-in service, and those a custom hostname was last found
/// at, which are none before its first lookup.
pub(crate) fn dialled_addresses(protocol: DnsProtocol, upstreams: &[String]) -> Vec<IpAddr> {
    let Ok((endpoints, _)) = collect_upstream_endpoints(protocol, upstreams) else {
        return Vec::new();
    };
    endpoints
        .into_iter()
        .flat_map(|endpoint| match (endpoint.ip, endpoint.tls_dns_name) {
            (Some(ip), _) => vec![ip],
            (None, Some(host)) => named::known_addresses(&host),
            (None, None) => Vec::new(),
        })
        .collect()
}

/// Builds an upstream exchange handle with failover across configured endpoints.
pub(crate) fn build_upstream_dns(
    protocol: DnsProtocol,
    upstreams: &[String],
) -> Result<UpstreamDns> {
    let (mut configured, config_warnings) = collect_upstream_endpoints(protocol, upstreams)?;
    keep_one_family(&mut configured, route::has_route);
    let dns = build_from_tiers(protocol, &tier_groups(&configured), config_warnings)?;

    for warning in dns.config_warnings() {
        warn!(
            protocol = dns.protocol,
            detail = %warning,
            "configured dns upstream was skipped; the remaining endpoints will serve"
        );
    }
    info!(
        protocol = dns.protocol,
        tiers = ?dns.tiers.iter().map(|tier| tier.label.as_ref()).collect::<Vec<_>>(),
        "DNS upstream tiers configured"
    );
    Ok(dns)
}

fn tier_groups(endpoints: &[UpstreamEndpoint]) -> Vec<&[UpstreamEndpoint]> {
    endpoints
        .chunk_by(|left, right| left.protocol == right.protocol)
        .collect()
}

/// Builds the handle from endpoint groups that are already split into tiers.
fn build_from_tiers(
    protocol: DnsProtocol,
    groups: &[&[UpstreamEndpoint]],
    config_warnings: Vec<String>,
) -> Result<UpstreamDns> {
    let endpoints = || groups.iter().flat_map(|endpoints| endpoints.iter());
    let encrypted = endpoints().any(|endpoint| endpoint.protocol.is_encrypted());
    let context = Arc::new(PoolContext::new(
        resolver_opts_from_tuning(),
        tls::upstream_tls_config(encrypted)?,
    ));
    let named = if endpoints().any(|endpoint| endpoint.ip.is_none()) {
        let lookups = name_lookups(&context)?;
        Some(Arc::new(NamedServers::new(lookups, Arc::clone(&context))))
    } else {
        None
    };
    Ok(UpstreamDns::new(
        protocol,
        groups,
        &context,
        &UpstreamConnections::new(named),
        config_warnings,
    ))
}

/// Where the hostname of a custom upstream is looked up: the default built-in
/// provider over `DoT`, then its `DoH`. Port 853 comes first because the `DoH`
/// block covers that provider's port 443 while another one is in use.
fn name_lookups(context: &Arc<PoolContext>) -> Result<UpstreamDns> {
    let protocol = DnsProtocol::Tls;
    let (mut endpoints, _) =
        collect_upstream_endpoints(protocol, &resolve_upstream_urls(protocol, "", ""))?;
    keep_one_family(&mut endpoints, route::has_route);
    Ok(UpstreamDns::new(
        protocol,
        &tier_groups(&endpoints),
        context,
        &UpstreamConnections::new(None),
        Vec::new(),
    ))
}

/// Exact wire transport tag used in logs.
fn transport_tag(protocol: DnsProtocol) -> &'static str {
    match protocol {
        DnsProtocol::Https => "DoH",
        DnsProtocol::H3 => "H3",
        DnsProtocol::Quic => "DoQ",
        DnsProtocol::Tls => "DoT",
        DnsProtocol::Tcp => "TCP",
        DnsProtocol::Udp => "UDP",
    }
}
