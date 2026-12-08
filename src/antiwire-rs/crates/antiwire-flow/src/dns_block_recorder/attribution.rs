//! Which process a blocked query belongs to: the caller the DNS Client
//! recorded, else the socket owner, judged against when each started.

use netmetrics::Ownership;

use super::PendingBlock;
use crate::correlator::{DnsAttributionStatus, DnsCorrelationResult, DnsQueryCorrelator};
use crate::process_resolver::{is_synthetic_path, ResolvedIdentity};
use crate::system_services::{is_dns_resolver, ResolverHost};

pub(super) fn attributed_requesting_pid(correlation: DnsCorrelationResult) -> Option<u32> {
    if correlation.ambiguous {
        return None;
    }
    match correlation.status {
        DnsAttributionStatus::Correlated | DnsAttributionStatus::Inferred => {
            correlation.requesting_pid.filter(|pid| *pid > 0)
        }
        DnsAttributionStatus::Unattributed | DnsAttributionStatus::Ambiguous => None,
    }
}

/// Whether a blocked query from a socket `owner` held is taken as its own, so
/// it is written at once, rather than one a resolver sent for others, which
/// waits for the caller's evidence (#32). Only the resolvers
/// [`is_dns_resolver`] knows wait: a forwarder it does not know is taken as
/// the sender. An owner whose path names no executable tells nothing, so its
/// block waits.
pub(super) fn sent_its_own_query(host: ResolverHost, owner: &ResolvedIdentity) -> bool {
    !is_synthetic_path(&owner.path) && !is_dns_resolver(host, owner)
}

/// The process a block is recorded against.
///
/// Caller evidence wins; otherwise the resolved socket owner is the sender of
/// record — the requesting application for a direct query and the system
/// resolver for a mediated one. Zero means no owner could be established.
pub(super) fn attributed_owner_pid(correlation: DnsCorrelationResult, ownership: Ownership) -> u32 {
    attributed_requesting_pid(correlation)
        .or_else(|| ownership.resolved_pid().filter(|pid| *pid > 0))
        .unwrap_or(0)
}

/// Correlates `block` with the recorded queries. `direct` says its socket
/// owner is taken to have sent it for itself (see [`sent_its_own_query`]):
/// caller-only evidence, which names whoever else asked the same name, is then
/// not consulted. Evidence scoped to the owner still decides.
pub(super) fn correlate_block(
    correlator: &DnsQueryCorrelator,
    block: &PendingBlock,
    direct: bool,
) -> DnsCorrelationResult {
    match block.ownership {
        Ownership::NotFound => correlator.correlate(&block.domain, 0, Some(block.timestamp)),
        Ownership::Resolved(pid) => {
            let scoped = correlator.correlate(&block.domain, pid, Some(block.timestamp));
            if direct || attributed_requesting_pid(scoped).is_some() {
                scoped
            } else {
                // The resolved owner is frequently the system resolver, whose
                // identity need not appear in the recorded query. Fall back to
                // caller-only evidence instead of discarding an attributable
                // block; multiple callers stay ambiguous unless one request is
                // clearly nearest (see `resolve_caller_only`).
                let caller_only = correlator.correlate(&block.domain, 0, Some(block.timestamp));
                if attributed_requesting_pid(caller_only).is_some() || caller_only.ambiguous {
                    caller_only
                } else {
                    scoped
                }
            }
        }
        Ownership::Ambiguous => {
            let mut correlation = correlator.correlate(&block.domain, 0, Some(block.timestamp));
            if correlation.status == DnsAttributionStatus::Unattributed {
                correlation.status = DnsAttributionStatus::Ambiguous;
                correlation.ambiguous = true;
            }
            correlation
        }
    }
}
