//! Which process a blocked query belongs to: the caller the DNS Client
//! recorded, else the socket owner, judged against when each started.

use netmetrics::Ownership;
use time::OffsetDateTime;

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

/// Whether a blocked query from a socket `owner` held is its own, so it is
/// written at once, rather than one a resolver sent for others, which waits
/// for the caller's evidence (#32). An owner whose path names no executable
/// tells nothing, so its block waits.
pub(super) fn sent_its_own_query(host: ResolverHost, owner: &ResolvedIdentity) -> bool {
    !is_synthetic_path(&owner.path) && !is_dns_resolver(host, owner)
}

/// Whether a process created at `start_ts` (Unix milliseconds, zero when
/// unknown) started after `event`, allowing the one second of skew the
/// resolver's own creation-time checks allow.
pub(super) fn started_after(start_ts: u64, event: OffsetDateTime) -> bool {
    const SKEW_MS: i128 = 1_000;
    let event_ms = event.unix_timestamp_nanos() / 1_000_000;
    start_ts > 0 && i128::from(start_ts) > event_ms + SKEW_MS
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
/// owner sent it for itself (see [`sent_its_own_query`]): the owner is then
/// the caller, and another process that asked the same name never is.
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
