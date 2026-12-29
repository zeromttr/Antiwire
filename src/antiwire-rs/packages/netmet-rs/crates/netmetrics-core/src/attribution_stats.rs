//! How flows and DNS questions were attributed since the process started.

use crate::{Owner, UnknownCause};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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
    /// New flows and DNS answers held for their owner that were released once it settled
    /// (Windows only).
    pub holds_settled: u64,
    /// Held flows and DNS answers released when the hold's limit ran out (Windows only).
    pub holds_expired: u64,
    /// Held flows released early because the hold held as many flows as it can, and the
    /// DNS answers that may name them, released before them (Windows only).
    pub holds_flows_full: u64,
    /// Held DNS answers released early because the hold held as many as it can
    /// (Windows only).
    pub holds_dns_full: u64,
    /// Held flows released early because they ended another way: a new flow on their
    /// addresses, or the flow table dropping them (Windows only).
    pub holds_ended: u64,
    /// Held flows and DNS answers released because the backend stopped (Windows only).
    pub holds_stopped: u64,
    /// Flows released when the hold's limit ran out and renamed later, when their
    /// process's start arrived (Windows only).
    pub holds_corrected_late: u64,
    /// New flows without a start key held to wait for their key, rather than the process
    /// events' progress, since the source of keys gave them: TCP flows of a PID the table
    /// held processes of with keys, and flows whose events named no process (Windows only).
    pub holds_awaited_key: u64,
    /// Of those, the flows released once their key, or their process's start, settled them
    /// (Windows only).
    pub holds_awaited_key_settled: u64,
    /// Of those, the flows released when the hold's limit ran out: with no key, or with a key
    /// whose process's start had not come (Windows only).
    pub holds_awaited_key_expired: u64,
    /// Of those, the flows that stopped waiting otherwise: released when the hold was full,
    /// when the flow ended another way or the backend stopped, or left to the process events'
    /// progress when the source of keys stopped giving them, or when a UDP flow's own events
    /// named its process first. With the settled and the
    /// expired, they sum to `holds_awaited_key` once nothing is held (Windows only).
    pub holds_awaited_key_other: u64,
    /// Of those, the flows still waiting with no key halfway through the hold's limit, for
    /// which the source of keys was asked once more to deliver what it logged (Windows only).
    pub holds_awaited_key_asked_again: u64,
    /// UDP flows whose opening event carried their process's start key (Windows only).
    pub udp_opened_keyed: u64,
    /// UDP flows whose opening event carried no start key. Those of them never keyed are
    /// this less [`Self::udp_keyed_late`]. Counted on every platform: on Linux and macOS,
    /// where no event carries a key, it is every UDP flow.
    pub udp_opened_keyless: u64,
    /// UDP flows opened without a start key that were given one later, by their socket's
    /// bind or by later datagrams (Windows only).
    pub udp_keyed_late: u64,
    /// Windows TCP owner-module polls attempted by the collector.
    pub tcp_owner_polls: u64,
    /// Windows UDP owner-module polls attempted by the collector.
    pub udp_owner_polls: u64,
    /// Windows socket lookups served from previously read native tables on a cache miss.
    pub owner_snapshot_reuses: u64,
    /// TCPIP session flushes attempted, including failures.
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
    /// Flushes of the TCPIP session asked for because a UDP datagram's socket had no bind
    /// recorded, at most one for each port every few seconds (Windows only).
    pub udp_bind_flushes: u64,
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
    /// The longest a flow or DNS answer was held before its owner settled or the limit ran
    /// out, in milliseconds (Windows only). A maximum, not a count.
    pub max_hold_ms: u64,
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
    /// See [`AttributionStats::holds_settled`].
    pub holds_settled: AtomicU64,
    /// See [`AttributionStats::holds_expired`].
    pub holds_expired: AtomicU64,
    /// See [`AttributionStats::holds_flows_full`].
    pub holds_flows_full: AtomicU64,
    /// See [`AttributionStats::holds_dns_full`].
    pub holds_dns_full: AtomicU64,
    /// See [`AttributionStats::holds_ended`].
    pub holds_ended: AtomicU64,
    /// See [`AttributionStats::holds_stopped`].
    pub holds_stopped: AtomicU64,
    /// See [`AttributionStats::holds_corrected_late`].
    pub holds_corrected_late: AtomicU64,
    /// See [`AttributionStats::holds_awaited_key`].
    pub holds_awaited_key: AtomicU64,
    /// See [`AttributionStats::holds_awaited_key_settled`].
    pub holds_awaited_key_settled: AtomicU64,
    /// See [`AttributionStats::holds_awaited_key_expired`].
    pub holds_awaited_key_expired: AtomicU64,
    /// See [`AttributionStats::holds_awaited_key_other`].
    pub holds_awaited_key_other: AtomicU64,
    /// See [`AttributionStats::holds_awaited_key_asked_again`].
    pub holds_awaited_key_asked_again: AtomicU64,
    /// See [`AttributionStats::udp_opened_keyed`].
    pub udp_opened_keyed: AtomicU64,
    /// See [`AttributionStats::udp_opened_keyless`].
    pub udp_opened_keyless: AtomicU64,
    /// See [`AttributionStats::udp_keyed_late`].
    pub udp_keyed_late: AtomicU64,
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
    /// See [`AttributionStats::udp_bind_flushes`].
    pub udp_bind_flushes: AtomicU64,
    /// See [`AttributionStats::udp_closes_unbound`].
    pub udp_closes_unbound: AtomicU64,
    /// See [`AttributionStats::udp_bound_closes_unbound`].
    pub udp_bound_closes_unbound: AtomicU64,
    /// See [`AttributionStats::lifecycle_events_lost`].
    pub lifecycle_events_lost: AtomicU64,
    max_hold_ms: AtomicU64,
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
            holds_settled: AtomicU64::new(0),
            holds_expired: AtomicU64::new(0),
            holds_flows_full: AtomicU64::new(0),
            holds_dns_full: AtomicU64::new(0),
            holds_ended: AtomicU64::new(0),
            holds_stopped: AtomicU64::new(0),
            holds_corrected_late: AtomicU64::new(0),
            holds_awaited_key: AtomicU64::new(0),
            holds_awaited_key_settled: AtomicU64::new(0),
            holds_awaited_key_expired: AtomicU64::new(0),
            holds_awaited_key_other: AtomicU64::new(0),
            holds_awaited_key_asked_again: AtomicU64::new(0),
            udp_opened_keyed: AtomicU64::new(0),
            udp_opened_keyless: AtomicU64::new(0),
            udp_keyed_late: AtomicU64::new(0),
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
            udp_bind_flushes: AtomicU64::new(0),
            udp_closes_unbound: AtomicU64::new(0),
            udp_bound_closes_unbound: AtomicU64::new(0),
            lifecycle_events_lost: AtomicU64::new(0),
            max_hold_ms: AtomicU64::new(0),
        }
    }

    /// Adds one to `counter`.
    pub fn count(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Records that something was held `held` before its owner settled or the limit ran out.
    pub fn held_for(&self, held: Duration) {
        let ms = u64::try_from(held.as_millis()).unwrap_or(u64::MAX);
        self.max_hold_ms.fetch_max(ms, Ordering::Relaxed);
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
            holds_settled: load(&self.holds_settled),
            holds_expired: load(&self.holds_expired),
            holds_flows_full: load(&self.holds_flows_full),
            holds_dns_full: load(&self.holds_dns_full),
            holds_ended: load(&self.holds_ended),
            holds_stopped: load(&self.holds_stopped),
            holds_corrected_late: load(&self.holds_corrected_late),
            holds_awaited_key: load(&self.holds_awaited_key),
            holds_awaited_key_settled: load(&self.holds_awaited_key_settled),
            holds_awaited_key_expired: load(&self.holds_awaited_key_expired),
            holds_awaited_key_other: load(&self.holds_awaited_key_other),
            holds_awaited_key_asked_again: load(&self.holds_awaited_key_asked_again),
            udp_opened_keyed: load(&self.udp_opened_keyed),
            udp_opened_keyless: load(&self.udp_opened_keyless),
            udp_keyed_late: load(&self.udp_keyed_late),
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
            udp_bind_flushes: load(&self.udp_bind_flushes),
            udp_closes_unbound: load(&self.udp_closes_unbound),
            udp_bound_closes_unbound: load(&self.udp_bound_closes_unbound),
            lifecycle_events_lost: load(&self.lifecycle_events_lost),
            max_hold_ms: load(&self.max_hold_ms),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AttributionCounters, AttributionStats};
    use crate::{Owner, ProcessIdentity, ProcessInfo, UnknownCause};
    use std::time::Duration;

    /// Each flow is counted once, under its owner, and a system resolver's asker, which
    /// names no flow, counts as no source. The longest hold is kept, not summed.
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
        counters.held_for(Duration::from_millis(120));
        counters.held_for(Duration::from_millis(80));
        let expected = AttributionStats {
            flows_process: 2,
            flows_partial: 1,
            flows_kernel: 1,
            flows_unknown_no_source: 3,
            flows_unknown_shared_port: 1,
            flows_unknown_fallback_mode: 1,
            flows_unknown_outside_namespace: 1,
            clock_drops: 1,
            max_hold_ms: 120,
            ..AttributionStats::default()
        };
        assert_eq!(counters.snapshot(), expected);
    }
}
