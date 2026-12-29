//! How flows and DNS questions were attributed since the process started.

use crate::{Owner, UnknownCause};
use std::sync::atomic::{AtomicU64, Ordering};

/// How flows and DNS questions were attributed since the process started, and what the
/// sources did along the way. Every count only grows; take two readings and subtract to
/// see an interval.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct AttributionStats {
    /// Flows that closed owned by a process named by the path of its program.
    pub flows_process: u64,
    /// Flows that closed owned by a process known only in part.
    pub flows_partial: u64,
    /// Flows that closed owned by the kernel (Windows only).
    pub flows_kernel: u64,
    /// Flows that closed with no owner, no source having named one.
    pub flows_unknown_no_source: u64,
    /// Flows that closed with no owner because sockets of several processes shared their
    /// local port (Windows only).
    pub flows_unknown_shared_port: u64,
    /// Flows that closed with no owner because a socket-table fallback reported them.
    pub flows_unknown_fallback_mode: u64,
    /// Flows that closed with no owner because their process was outside the collector's
    /// PID namespace (Linux only).
    pub flows_unknown_outside_namespace: u64,
    /// DNS answers to a question a system resolver sent for others (Linux only). Not flows: a
    /// resolver's own flows are its own.
    pub dns_via_system_resolver: u64,
    /// Times a flow owned by a process known only in part learned its program's path.
    pub partial_filled: u64,
    /// Times a flow named for one process with its PID was renamed for the process that
    /// had the PID when it opened.
    pub generation_corrected: u64,
    /// Kernel events whose own user PID differed from the user owner TCPIP recorded for
    /// their flow (Windows only). Of a busy flow's, one every few milliseconds is counted.
    pub user_pid_disagreements: u64,
    /// UDP datagrams no source named an owner for whose local port several sockets were
    /// bound to, so the socket table names no one of them (Windows only). Datagrams a
    /// multicast group delivers to every listener are of this kind.
    pub udp_unowned_shared_port: u64,
    /// UDP datagrams no source named an owner for whose local port the socket table listed
    /// no socket on when they were sent or received: the socket was closed before the
    /// table was read, or the system sends without one, as its DHCP client does (Windows
    /// only).
    pub udp_unowned_unlisted: u64,
    /// Owner records dropped because their time could not be placed on the lookup clock
    /// (Linux and macOS).
    pub clock_drops: u64,
    /// Scans of every process's open files for the owner of a DNS socket (Linux only).
    pub procfs_fd_scans: u64,
    /// Windows TCP owner-module polls attempted by the collector.
    pub tcp_owner_polls: u64,
    /// Windows UDP owner-module polls attempted by the collector.
    pub udp_owner_polls: u64,
    /// Windows socket lookups served from previously read native tables on a cache miss.
    pub owner_snapshot_reuses: u64,
    /// Flushes of the session attempted for its TCPIP events, including failures.
    pub tcpip_flushes: u64,
    /// Failed TCPIP flushes.
    pub tcpip_flush_failures: u64,
    /// TCPIP progress markers confirmed without session loss.
    pub tcpip_markers: u64,
    /// TCPIP batches without a usable delivery marker.
    pub tcpip_marker_failures: u64,
    /// Longest confirmed TCPIP marker round trip in microseconds.
    pub tcpip_marker_max_us: u64,
    /// Endpoint lookups whose requested delivery deadline expired.
    pub owner_timeouts: u64,
    /// Client lookups served by a confirmed TCP connection owner.
    pub tcp_owner_cache_hits: u64,
    /// Finished lookups of a request's sender (`ClientSocket`) that the record of native events
    /// named. With the next four they sum to the lookups that asked it.
    pub client_recorded: u64,
    /// Those for which the record's reader had caught up and had seen no such socket.
    pub client_not_found: u64,
    /// Those for which the record had an event whose owner could not be trusted.
    pub client_untrusted: u64,
    /// Those whose reader had not caught up with the request in time.
    pub client_behind: u64,
    /// Those made while no reader ran.
    pub client_unavailable: u64,
    /// Of the lookups the record did not name, those of a client on this host by its address.
    pub client_loopback_misses: u64,
    /// Of the lookups the record did not name, those the socket tables then named.
    pub client_table_resolved: u64,
    /// Of the lookups the record did not name, those the socket tables did not name either.
    pub client_table_unresolved: u64,
    /// Of the lookups the record did not name, those finished too late to read the tables for.
    pub client_table_skipped: u64,
    /// Of the lookups the record did not name, those whose address another socket was bound to
    /// since, by the record, so that the tables were not read.
    pub client_table_rebound: u64,
    /// Owners the record named before its reader had caught up, and again once it had.
    pub client_provisional_confirmed: u64,
    /// Owners the record named before its reader had caught up, but not once it had.
    pub client_provisional_overturned: u64,
    /// Reads of the socket tables made to answer lookups.
    pub socket_table_scans: u64,
    /// TCPIP's `UdpCloseEndpointUnBound` events (1398) that named no local address while
    /// TCPIP was read, each taken for the close of a socket that had no bind, which ends no
    /// owner (Windows only). Counted by event.
    pub udp_closes_unbound: u64,
    /// TCPIP's `UdpCloseEndpointBound` events (1397) that named no local address while
    /// TCPIP was read: the close of a bound socket, which ends no owner either, so the
    /// bind's owner stays until a newer bind on the address or 120 seconds without a lookup
    /// (Windows only). Counted by event.
    pub udp_bound_closes_unbound: u64,
    /// Lifecycle events a backend emitted that the collector's queue had no room for: a
    /// flow's opening or close, what names its owner, a process's start or stop, or a report.
    /// Byte counts are not among them; every event lost is in
    /// [`crate::DegradeReason::BufferOverflow`].
    pub lifecycle_events_lost: u64,
}

/// The counters behind [`AttributionStats`], which the collector and the backends add to.
#[doc(hidden)]
#[derive(Debug)]
pub struct AttributionCounters {
    flows_process: AtomicU64,
    flows_partial: AtomicU64,
    flows_kernel: AtomicU64,
    flows_unknown_no_source: AtomicU64,
    flows_unknown_shared_port: AtomicU64,
    flows_unknown_fallback_mode: AtomicU64,
    flows_unknown_outside_namespace: AtomicU64,
    /// See [`AttributionStats::dns_via_system_resolver`].
    pub dns_via_system_resolver: AtomicU64,
    pub(crate) partial_filled: AtomicU64,
    pub(crate) generation_corrected: AtomicU64,
    /// See [`AttributionStats::user_pid_disagreements`].
    pub user_pid_disagreements: AtomicU64,
    /// See [`AttributionStats::udp_unowned_shared_port`].
    pub udp_unowned_shared_port: AtomicU64,
    /// See [`AttributionStats::udp_unowned_unlisted`].
    pub udp_unowned_unlisted: AtomicU64,
    /// See [`AttributionStats::clock_drops`].
    pub clock_drops: AtomicU64,
    /// See [`AttributionStats::procfs_fd_scans`].
    pub procfs_fd_scans: AtomicU64,
    /// See [`AttributionStats::tcp_owner_polls`].
    pub tcp_owner_polls: AtomicU64,
    /// See [`AttributionStats::udp_owner_polls`].
    pub udp_owner_polls: AtomicU64,
    /// See [`AttributionStats::owner_snapshot_reuses`].
    pub owner_snapshot_reuses: AtomicU64,
    /// See [`AttributionStats::tcpip_flushes`].
    pub tcpip_flushes: AtomicU64,
    /// See [`AttributionStats::tcpip_flush_failures`].
    pub tcpip_flush_failures: AtomicU64,
    /// See [`AttributionStats::tcpip_markers`].
    pub tcpip_markers: AtomicU64,
    /// See [`AttributionStats::tcpip_marker_failures`].
    pub tcpip_marker_failures: AtomicU64,
    /// See [`AttributionStats::tcpip_marker_max_us`].
    pub tcpip_marker_max_us: AtomicU64,
    /// See [`AttributionStats::owner_timeouts`].
    pub owner_timeouts: AtomicU64,
    /// See [`AttributionStats::tcp_owner_cache_hits`].
    pub tcp_owner_cache_hits: AtomicU64,
    /// See [`AttributionStats::client_recorded`].
    pub client_recorded: AtomicU64,
    /// See [`AttributionStats::client_not_found`].
    pub client_not_found: AtomicU64,
    /// See [`AttributionStats::client_untrusted`].
    pub client_untrusted: AtomicU64,
    /// See [`AttributionStats::client_behind`].
    pub client_behind: AtomicU64,
    /// See [`AttributionStats::client_unavailable`].
    pub client_unavailable: AtomicU64,
    /// See [`AttributionStats::client_loopback_misses`].
    pub client_loopback_misses: AtomicU64,
    /// See [`AttributionStats::client_table_resolved`].
    pub client_table_resolved: AtomicU64,
    /// See [`AttributionStats::client_table_unresolved`].
    pub client_table_unresolved: AtomicU64,
    /// See [`AttributionStats::client_table_skipped`].
    pub client_table_skipped: AtomicU64,
    /// See [`AttributionStats::client_table_rebound`].
    pub client_table_rebound: AtomicU64,
    /// See [`AttributionStats::client_provisional_confirmed`].
    pub client_provisional_confirmed: AtomicU64,
    /// See [`AttributionStats::client_provisional_overturned`].
    pub client_provisional_overturned: AtomicU64,
    /// See [`AttributionStats::socket_table_scans`].
    pub socket_table_scans: AtomicU64,
    /// See [`AttributionStats::udp_closes_unbound`].
    pub udp_closes_unbound: AtomicU64,
    /// See [`AttributionStats::udp_bound_closes_unbound`].
    pub udp_bound_closes_unbound: AtomicU64,
    /// See [`AttributionStats::lifecycle_events_lost`].
    pub lifecycle_events_lost: AtomicU64,
}

/// The process's attribution counters.
#[doc(hidden)]
pub static ATTRIBUTION: AttributionCounters = AttributionCounters::new();

/// Counters at zero. The collector counts into [`ATTRIBUTION`]; a test counts into its own,
/// so that tests running beside it do not add to what it reads.
impl Default for AttributionCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl AttributionCounters {
    const fn new() -> Self {
        Self {
            flows_process: AtomicU64::new(0),
            flows_partial: AtomicU64::new(0),
            flows_kernel: AtomicU64::new(0),
            flows_unknown_no_source: AtomicU64::new(0),
            flows_unknown_shared_port: AtomicU64::new(0),
            flows_unknown_fallback_mode: AtomicU64::new(0),
            flows_unknown_outside_namespace: AtomicU64::new(0),
            dns_via_system_resolver: AtomicU64::new(0),
            partial_filled: AtomicU64::new(0),
            generation_corrected: AtomicU64::new(0),
            user_pid_disagreements: AtomicU64::new(0),
            udp_unowned_shared_port: AtomicU64::new(0),
            udp_unowned_unlisted: AtomicU64::new(0),
            clock_drops: AtomicU64::new(0),
            procfs_fd_scans: AtomicU64::new(0),
            tcp_owner_polls: AtomicU64::new(0),
            udp_owner_polls: AtomicU64::new(0),
            owner_snapshot_reuses: AtomicU64::new(0),
            tcpip_flushes: AtomicU64::new(0),
            tcpip_flush_failures: AtomicU64::new(0),
            tcpip_markers: AtomicU64::new(0),
            tcpip_marker_failures: AtomicU64::new(0),
            tcpip_marker_max_us: AtomicU64::new(0),
            owner_timeouts: AtomicU64::new(0),
            tcp_owner_cache_hits: AtomicU64::new(0),
            client_recorded: AtomicU64::new(0),
            client_not_found: AtomicU64::new(0),
            client_untrusted: AtomicU64::new(0),
            client_behind: AtomicU64::new(0),
            client_unavailable: AtomicU64::new(0),
            client_loopback_misses: AtomicU64::new(0),
            client_table_resolved: AtomicU64::new(0),
            client_table_unresolved: AtomicU64::new(0),
            client_table_skipped: AtomicU64::new(0),
            client_table_rebound: AtomicU64::new(0),
            client_provisional_confirmed: AtomicU64::new(0),
            client_provisional_overturned: AtomicU64::new(0),
            socket_table_scans: AtomicU64::new(0),
            udp_closes_unbound: AtomicU64::new(0),
            udp_bound_closes_unbound: AtomicU64::new(0),
            lifecycle_events_lost: AtomicU64::new(0),
        }
    }

    /// Adds one to `counter`.
    pub fn count(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a flow that closed owned by `owner`.
    pub fn flow_closed(&self, owner: &Owner) {
        Self::count(match owner {
            Owner::Process(_) => &self.flows_process,
            Owner::Partial { .. } => &self.flows_partial,
            Owner::Kernel => &self.flows_kernel,
            // The last two are said of DNS questions, never of a flow.
            Owner::Unknown(
                UnknownCause::NoSource
                | UnknownCause::ViaSystemResolver
                | UnknownCause::SeveralAsked,
            ) => &self.flows_unknown_no_source,
            Owner::Unknown(UnknownCause::SharedPort) => &self.flows_unknown_shared_port,
            Owner::Unknown(UnknownCause::FallbackMode) => &self.flows_unknown_fallback_mode,
            Owner::Unknown(UnknownCause::OutsideNamespace) => &self.flows_unknown_outside_namespace,
        });
    }

    /// What the counters hold now.
    #[must_use]
    pub fn snapshot(&self) -> AttributionStats {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        AttributionStats {
            flows_process: load(&self.flows_process),
            flows_partial: load(&self.flows_partial),
            flows_kernel: load(&self.flows_kernel),
            flows_unknown_no_source: load(&self.flows_unknown_no_source),
            flows_unknown_shared_port: load(&self.flows_unknown_shared_port),
            flows_unknown_fallback_mode: load(&self.flows_unknown_fallback_mode),
            flows_unknown_outside_namespace: load(&self.flows_unknown_outside_namespace),
            dns_via_system_resolver: load(&self.dns_via_system_resolver),
            partial_filled: load(&self.partial_filled),
            generation_corrected: load(&self.generation_corrected),
            user_pid_disagreements: load(&self.user_pid_disagreements),
            udp_unowned_shared_port: load(&self.udp_unowned_shared_port),
            udp_unowned_unlisted: load(&self.udp_unowned_unlisted),
            clock_drops: load(&self.clock_drops),
            procfs_fd_scans: load(&self.procfs_fd_scans),
            tcp_owner_polls: load(&self.tcp_owner_polls),
            udp_owner_polls: load(&self.udp_owner_polls),
            owner_snapshot_reuses: load(&self.owner_snapshot_reuses),
            tcpip_flushes: load(&self.tcpip_flushes),
            tcpip_flush_failures: load(&self.tcpip_flush_failures),
            tcpip_markers: load(&self.tcpip_markers),
            tcpip_marker_failures: load(&self.tcpip_marker_failures),
            tcpip_marker_max_us: load(&self.tcpip_marker_max_us),
            owner_timeouts: load(&self.owner_timeouts),
            tcp_owner_cache_hits: load(&self.tcp_owner_cache_hits),
            client_recorded: load(&self.client_recorded),
            client_not_found: load(&self.client_not_found),
            client_untrusted: load(&self.client_untrusted),
            client_behind: load(&self.client_behind),
            client_unavailable: load(&self.client_unavailable),
            client_loopback_misses: load(&self.client_loopback_misses),
            client_table_resolved: load(&self.client_table_resolved),
            client_table_unresolved: load(&self.client_table_unresolved),
            client_table_skipped: load(&self.client_table_skipped),
            client_table_rebound: load(&self.client_table_rebound),
            client_provisional_confirmed: load(&self.client_provisional_confirmed),
            client_provisional_overturned: load(&self.client_provisional_overturned),
            socket_table_scans: load(&self.socket_table_scans),
            udp_closes_unbound: load(&self.udp_closes_unbound),
            udp_bound_closes_unbound: load(&self.udp_bound_closes_unbound),
            lifecycle_events_lost: load(&self.lifecycle_events_lost),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AttributionCounters, AttributionStats};
    use crate::{Owner, ProcessIdentity, ProcessInfo, UnknownCause};

    /// Each flow is counted once, under its owner, and a system resolver's asker, which
    /// names no flow, counts as no source.
    #[test]
    fn a_closed_flow_is_counted_under_its_owner() {
        let counters = AttributionCounters::new();
        let process = Owner::Process(ProcessInfo {
            pid: 7,
            identity: ProcessIdentity {
                executable: "/bin/example".to_owned(),
                name: "example".to_owned(),
                start_ts: 5,
                replaced: false,
                start_key: 0,
            },
        });
        let partial = Owner::Partial {
            pid: 8,
            name: None,
            start_ts: 0,
        };
        for owner in [
            process.clone(),
            process,
            partial,
            Owner::Kernel,
            Owner::Unknown(UnknownCause::NoSource),
            Owner::Unknown(UnknownCause::ViaSystemResolver),
            Owner::Unknown(UnknownCause::SeveralAsked),
            Owner::Unknown(UnknownCause::SharedPort),
            Owner::Unknown(UnknownCause::FallbackMode),
            Owner::Unknown(UnknownCause::OutsideNamespace),
        ] {
            counters.flow_closed(&owner);
        }
        AttributionCounters::count(&counters.clock_drops);
        let expected = AttributionStats {
            flows_process: 2,
            flows_partial: 1,
            flows_kernel: 1,
            flows_unknown_no_source: 3,
            flows_unknown_shared_port: 1,
            flows_unknown_fallback_mode: 1,
            flows_unknown_outside_namespace: 1,
            clock_drops: 1,
            ..AttributionStats::default()
        };
        assert_eq!(counters.snapshot(), expected);
    }
}
