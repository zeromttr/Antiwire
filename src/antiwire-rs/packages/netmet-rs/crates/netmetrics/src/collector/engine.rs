//! The collector's accounting, with no thread, clock or I/O of its own: what each native
//! event changes in the flow and process tables, and the events that publishes.

use super::hold::{HeldDns, HeldFlow, Hold, Release, SETTLE_AFTER_START};
use super::system_resolver;
use crate::config::CollectorConfig;
use netmetrics_core::{
    ATTRIBUTION, AttributionCounters, ByteDelta, ClosedUdpSocket, DegradeReason, DnsQueryEvent,
    DnsQueryObservation, FlowEvent, FlowKey, FlowMeta, FlowRecord, FlowTable, IngressCoalescer,
    Owner, PROCESS_CLOCK_SKEW, ProcessIdentity, ProcessInfo, ProcessTable, Protocol, SocketCookie,
    StopOutcome, Timestamp, UnknownCause, UpsertOutcome, start_keys_agree, time_between,
};
use netmetrics_sys::{BackendEvent, MAX_FLOWS};
use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Longest lifetime a published DNS answer is given.
const MAX_DNS_TTL_MS: u64 = 60 * 60 * 1_000;
/// Lifetime given to a DNS answer the backend reported without one.
const DEFAULT_DNS_TTL_MS: u64 = 60_000;
/// Pending bytes at which one flow is flushed before the coalescing interval ends.
const COALESCE_BYTE_THRESHOLD: u64 = 1024 * 1024;
/// How long after a held flow's time a process may have started, and
/// still settle the flow with its start. Windows' sessions and `CreateTime` disagree by a
/// few milliseconds, so the opener's own start can fall just after its first event; a
/// process started later than this is taken for the PID's next one (as the 299 ms of the
/// elevated A/B's H2 was), which may have been announced before the opener's start, and
/// the hold waits on. Naming still accepts [`PROCESS_CLOCK_SKEW`]. Also how long after a
/// UDP socket closed a flow's last datagram may be timed and still be that socket's.
const SETTLE_SKEW: Duration = Duration::from_millis(50);
/// How long the flows of a UDP socket that closed stay open ([`BackendEvent::UdpClosed`]):
/// the kernel session's timer delivers the socket's last datagrams up to a second after they
/// were logged, and the close may be delivered at once. Closed before those came, a flow
/// would be opened again by them, with nothing left to close it.
const UDP_CLOSE_WAIT: Duration = Duration::from_secs(2);
/// How long a flow may go without an event before it is asked whether it is still open. Its
/// close was lost, as when a queue was full, or its source gives none.
const IDLE_LIMIT: Duration = Duration::from_secs(30 * 60);
/// Most closed UDP sockets waiting. Beyond it, those that waited longest are closed early.
const MAX_CLOSED_UDP: usize = 4_096;

/// The flow and process tables, the bytes not yet published, and what has been reported.
///
/// Every method appends what it publishes to `out`, in order; the worker decides when the
/// consumer gets it.
pub(super) struct Engine {
    ignore_loopback: bool,
    dns_hints: bool,
    flows: FlowTable,
    processes: ProcessTable,
    coalescer: IngressCoalescer,
    /// Snapshot-only fallbacks published that no [`FlowEvent::Restored`] has ended yet, by
    /// source.
    ///
    /// A backend reports [`BackendEvent::Restored`] every time its native source starts,
    /// since a run the collector restarted cannot know what an earlier run reported. The
    /// engine outlives backend runs, so it decides: a `Restored` is published only when it
    /// ends a fallback consumers were told about. One entry per fallback source name, and
    /// backends fix those names in their code.
    open_fallbacks: HashSet<String>,
    /// Ingress drops last reported as [`DegradeReason::BufferOverflow`].
    reported_dropped: u64,
    /// Evictions last reported as [`DegradeReason::CapacityExceeded`].
    reported_evicted: u64,
    /// New flows and DNS events held until their owner settles, when the backend asks.
    hold: Option<Hold>,
    /// Open flows released when the hold ran out, until they close or are renamed.
    released_unsettled: HashSet<FlowKey>,
    /// The UDP sockets that closed, whose flows are still open, and when each was heard of,
    /// the earliest first.
    closed_udp: VecDeque<(Instant, ClosedUdpSocket)>,
}

impl Engine {
    pub(super) fn new(config: &CollectorConfig) -> Self {
        Self {
            ignore_loopback: config.ignore_loopback,
            dns_hints: config.dns_hints,
            flows: FlowTable::new(MAX_FLOWS),
            processes: ProcessTable::new(MAX_FLOWS),
            coalescer: IngressCoalescer::new(config.coalesce_interval_ms, COALESCE_BYTE_THRESHOLD),
            open_fallbacks: HashSet::new(),
            reported_dropped: 0,
            reported_evicted: 0,
            hold: None,
            released_unsettled: HashSet::new(),
            closed_udp: VecDeque::new(),
        }
    }

    /// Holds new flows, and DNS events whose sender cannot be named yet, for at most
    /// `limit` from now on, or holds nothing for `None`. Set before each backend run, when
    /// nothing is held.
    pub(super) fn set_hold(&mut self, limit: Option<Duration>) {
        self.hold = limit.map(|limit| Hold::new(limit, &ATTRIBUTION));
    }

    /// [`Self::set_hold`], counting releases, and how flows are named, into `counters`.
    /// Set before any flow.
    #[cfg(test)]
    pub(super) fn set_hold_counting_into(
        &mut self,
        limit: Duration,
        counters: &'static AttributionCounters,
    ) {
        self.hold = Some(Hold::new(limit, counters));
        self.flows = FlowTable::counting_into(MAX_FLOWS, counters);
    }

    /// Applies one native event. `drain_at` is when the drain that took it began: a flow's
    /// first pending bytes are timed from it.
    pub(super) fn apply(
        &mut self,
        event: BackendEvent,
        drain_at: Instant,
        out: &mut Vec<FlowEvent>,
    ) {
        if self.ignore_loopback && flow_key(&event).is_some_and(|key| key.stays_on_host()) {
            return;
        }
        match event {
            BackendEvent::Opened {
                key,
                pid,
                unknown,
                cookie,
                start_key,
                timestamp,
            } => {
                let seen = Sighting {
                    pid,
                    unknown,
                    cookie,
                    timestamp,
                };
                self.open(key, seen, start_key, drain_at, out);
            }
            BackendEvent::OwnerKeyed {
                key,
                pid,
                start_key,
                at,
            } => self.key_flow(key, pid, start_key, at, drain_at, out),
            bound @ BackendEvent::UdpBound { .. } => self.key_bound(&bound, drain_at, out),
            BackendEvent::StartKeys { since } => self.expect_start_keys(since, drain_at, out),
            BackendEvent::CookieResolved {
                key,
                pid,
                unknown,
                cookie,
                timestamp,
            } => {
                let seen = Sighting {
                    pid,
                    unknown,
                    cookie,
                    timestamp,
                };
                self.learn_cookie(key, seen, drain_at, out);
            }
            BackendEvent::Closed { key, at, pid } => self.close(key, pid, at, drain_at, out),
            BackendEvent::Finishing { key } => self.finish(key, out),
            BackendEvent::LocalEndpointClosed {
                protocol,
                local_addr,
                local_port,
                cookie,
            } => self.close_endpoint(protocol, (local_addr, local_port), cookie, out),
            BackendEvent::UdpClosed(socket) => self.closed_udp.push_back((drain_at, socket)),
            BackendEvent::Bytes {
                key,
                pid,
                unknown,
                delta,
                timestamp,
                cookie,
                start_key,
            } => {
                let seen = Sighting {
                    pid,
                    unknown,
                    cookie,
                    timestamp,
                };
                self.count_bytes(key, seen, delta, start_key, drain_at, out);
            }
            BackendEvent::ProcessStarted { process, seen } => {
                self.start_process(process, seen, drain_at, out);
            }
            BackendEvent::ProcessStopped {
                pid,
                stopped,
                identity,
            } => self.stop_process(pid, stopped, identity, out),
            BackendEvent::ProcessEventsReached { at, lost_since } => {
                self.reach_process_events(at, lost_since, drain_at, out);
            }
            BackendEvent::DnsResolved { .. } | BackendEvent::DnsQuery(_) => {
                self.hold_or_publish_dns(event, drain_at, out);
            }
            BackendEvent::Degraded(reason) => {
                if let DegradeReason::SnapshotOnly { source } = &reason {
                    self.open_fallbacks.insert(source.clone());
                }
                out.push(FlowEvent::Degraded { reason });
            }
            BackendEvent::Restored { source } => {
                if self.open_fallbacks.remove(&source) {
                    out.push(FlowEvent::Restored { source });
                }
            }
        }
    }

    /// Attributes the bytes `delta` the flow at `key` moved, `seen` as they were, and
    /// publishes them once their coalescing interval has passed.
    fn count_bytes(
        &mut self,
        key: FlowKey,
        seen: Sighting,
        delta: ByteDelta,
        start_key: u64,
        now: Instant,
        out: &mut Vec<FlowEvent>,
    ) {
        if delta.is_zero() {
            return;
        }
        let key = self.attribute_bytes(key, seen, start_key, now, out);
        if let Some((key, delta)) = self.coalescer.push(key, delta, now) {
            self.publish_bytes(key, delta, out);
        }
    }

    /// Publishes the pending bytes whose coalescing interval has passed by `now`, releases
    /// what has been held as long as the hold allows by `applied`, when the worker last had
    /// applied every native event queued by then, and closes the flows of the UDP sockets
    /// heard to have closed [`UDP_CLOSE_WAIT`] before `applied`.
    pub(super) fn on_timer(&mut self, now: Instant, applied: Instant, out: &mut Vec<FlowEvent>) {
        for (key, delta) in self.coalescer.drain_due(now) {
            self.publish_bytes(key, delta, out);
        }
        if let Some((dns, flows)) = self.hold.as_mut().map(|hold| hold.take_expired(applied)) {
            self.release(dns, flows, Release::Expired, Some(now), out);
        }
        if self
            .hold
            .as_mut()
            .is_some_and(|hold| hold.ask_again_for_keys(now))
        {
            request_tcpip_events();
        }
        self.close_udp_sockets(applied, out);
    }

    /// Closes the flows of the UDP sockets that waited long enough by `applied`, in one pass
    /// over the flow table however many there are.
    fn close_udp_sockets(&mut self, applied: Instant, out: &mut Vec<FlowEvent>) {
        let waited = self
            .closed_udp
            .partition_point(|(heard, _)| *heard + UDP_CLOSE_WAIT <= applied);
        let due = waited.max(self.closed_udp.len().saturating_sub(MAX_CLOSED_UDP));
        if due == 0 {
            return;
        }
        let sockets: Vec<_> = self
            .closed_udp
            .drain(..due)
            .map(|(_, socket)| socket)
            .collect();
        let closed = self.flows.close_udp_sockets(&sockets, SETTLE_SKEW);
        self.close_all(closed, out);
    }

    /// Sweeps the processes that stopped long before `now`, then reports the native events
    /// dropped and the flows evicted since the last report. `ingress_dropped`, the cumulative
    /// drop count, is read after the sweep, so a drop during the sweep is in this report.
    pub(super) fn on_maintenance(
        &mut self,
        now: Instant,
        ingress_dropped: impl FnOnce() -> u64,
        out: &mut Vec<FlowEvent>,
    ) {
        self.processes.sweep(now);
        if let Some(dropped) = growth(ingress_dropped(), &mut self.reported_dropped) {
            out.push(FlowEvent::Degraded {
                reason: DegradeReason::BufferOverflow { dropped },
            });
        }
        if let Some(evicted) = growth(self.flows.evicted(), &mut self.reported_evicted) {
            out.push(FlowEvent::Degraded {
                reason: DegradeReason::CapacityExceeded { evicted },
            });
        }
    }

    /// Closes the UDP flows no event came for in [`IDLE_LIMIT`] by `now`, and returns whether
    /// a TCP connection was quiet as long, which [`Self::close_idle_tcp`] is to settle.
    pub(super) fn close_idle_udp(&mut self, now: Instant, out: &mut Vec<FlowEvent>) -> bool {
        let Some(since) = now.checked_sub(IDLE_LIMIT) else {
            return false;
        };
        for key in self.flows.idle(Protocol::Udp, since) {
            let closed = self.flows.close(&key);
            self.close_displaced(closed, out);
        }
        !self.flows.idle(Protocol::Tcp, since).is_empty()
    }

    /// Closes the TCP flows no event came for in [`IDLE_LIMIT`] by `now`, but for those
    /// `established` finds in the socket table, read since they were that quiet. A connection
    /// may be quiet for hours, so it is asked for again once the limit has passed anew.
    pub(super) fn close_idle_tcp(
        &mut self,
        now: Instant,
        established: impl Fn(&FlowKey) -> bool,
        out: &mut Vec<FlowEvent>,
    ) {
        let Some(since) = now.checked_sub(IDLE_LIMIT) else {
            return;
        };
        for key in self.flows.idle(Protocol::Tcp, since) {
            if established(&key) {
                self.flows.still_open(&key, now);
            } else {
                let closed = self.flows.close(&key);
                self.close_displaced(closed, out);
            }
        }
    }

    /// Releases everything held, then publishes every pending byte count.
    pub(super) fn flush_pending(&mut self, out: &mut Vec<FlowEvent>) {
        if let Some((dns, flows)) = self.hold.as_mut().map(Hold::take_all) {
            self.release(dns, flows, Release::Stopped, None, out);
        }
        for (key, delta) in self.coalescer.drain_all() {
            out.push(FlowEvent::Bytes(key, delta));
        }
    }

    /// Ends a backend generation: publishes its pending bytes, closes every flow it opened,
    /// and forgets its processes. Fallbacks it reported stay open for the next generation.
    /// Returns the length of `out` after the bytes and before the closes.
    pub(super) fn end_generation(&mut self, out: &mut Vec<FlowEvent>) -> usize {
        self.flush_pending(out);
        let flushed = out.len();
        for record in self.flows.close_all() {
            publish_close(&record, out);
        }
        self.released_unsettled.clear();
        self.closed_udp.clear();
        self.processes = ProcessTable::new(MAX_FLOWS);
        flushed
    }

    /// Opens the flow at `key`, opened by the process with start key `start_key` (zero when
    /// unknown), and names it for that process.
    fn open(
        &mut self,
        key: FlowKey,
        seen: Sighting,
        start_key: u64,
        now: Instant,
        out: &mut Vec<FlowEvent>,
    ) {
        let Sighting {
            pid,
            unknown,
            cookie,
            timestamp,
        } = seen;
        let key = self.flows.key_for(key, pid, cookie);
        self.end_held_close(key, out);
        // A connection that is established on the addresses of a finishing flow is a new
        // one: the finishing flow's close was not seen.
        if self.flows.is_finishing(&key) {
            let finished = self.flows.close(&key);
            self.close_displaced(finished, out);
        }
        self.close_reused(key, start_key, out);
        let unknown = self.unknown_cause(unknown);
        let processes = &self.processes;
        let process_at = |opened| processes.at(pid, opened);
        let mut outcome = self
            .flows
            .open(key, pid, process_at, unknown, cookie, timestamp);
        self.count_udp_open(&outcome, start_key);
        // A flow its bytes opened and the hold keeps is keyed in the hold, where the key can
        // settle it, as its bytes would key it.
        let held = !outcome.inserted && self.is_held(key);
        if !held {
            self.name_by_start_key(&mut outcome, pid, start_key);
        }
        self.publish_upsert(outcome, start_key, now, out);
        if held {
            self.key_flow(key, pid, start_key, timestamp.at, now, out);
        }
    }

    /// Closes the flow at `key` when a process with another start key than the flow's acts
    /// on its addresses: that is a new socket on them.
    fn close_reused(&mut self, key: FlowKey, start_key: u64, out: &mut Vec<FlowEvent>) {
        if !start_keys_agree(self.flows.start_key(&key), start_key) {
            let reused = self.flows.close(&key);
            self.close_displaced(reused, out);
        }
    }

    /// Names the flow `outcome` upserted for the process of `pid` with start key `start_key`
    /// (zero when unknown), and notes when that renamed a flow tracked before.
    fn name_by_start_key(&mut self, outcome: &mut UpsertOutcome, pid: u32, start_key: u64) {
        let renamed = self
            .flows
            .name_by_start_key(outcome.key, pid, start_key, &self.processes);
        outcome.attribution_changed |= renamed && !outcome.inserted;
    }

    /// Closes the flow at `key`, and those of the other processes that shared its addresses:
    /// a source that closes a UDP flow by its addresses found no socket left on them.
    fn close(
        &mut self,
        key: FlowKey,
        pid: u32,
        at: Instant,
        now: Instant,
        out: &mut Vec<FlowEvent>,
    ) {
        let shared = self.flows.sharing(key);
        for key in std::iter::once(key).chain(shared) {
            self.close_flow(key, pid, at, now, out);
        }
    }

    fn close_flow(
        &mut self,
        key: FlowKey,
        pid: u32,
        at: Instant,
        now: Instant,
        out: &mut Vec<FlowEvent>,
    ) {
        // A close from before the flow opened is an earlier socket's on the same addresses,
        // delivered after a new socket took them. That socket's flow closed when the new one
        // replaced it, and the owner this close names is not the new flow's.
        // An untracked flow has nothing to close.
        let Some(opened) = self.flows.opened(&key).filter(|&opened| opened <= at) else {
            return;
        };
        let renamed = pid > 0
            && self
                .flows
                .adopt_pid_if_present(key, pid, self.processes.at(pid, opened));
        // A held flow closes once it is released, so a start that arrives in the meantime
        // still names it.
        if let Some(held) = self.hold.as_mut().and_then(|hold| hold.flow_mut(&key)) {
            held.closing = true;
            self.own_held(key, now, out);
            return;
        }
        if renamed {
            self.publish_owner(key, out);
        }
        let closed = self.flows.close(&key);
        self.close_displaced(closed, out);
    }

    /// Finds or opens the flow that bytes belong to, sent or received by the process with
    /// start key `start_key` (zero when unknown), names it for that process as an open does
    /// while it has no key, and returns its key. A flow with a key is named only by the
    /// table's events, by that key.
    fn attribute_bytes(
        &mut self,
        key: FlowKey,
        seen: Sighting,
        start_key: u64,
        now: Instant,
        out: &mut Vec<FlowEvent>,
    ) -> FlowKey {
        let Sighting {
            pid,
            unknown,
            cookie,
            timestamp,
        } = seen;
        let key = self.flows.key_for(key, pid, cookie);
        self.end_held_close(key, out);
        self.close_reused(key, start_key, out);
        let had = self.flows.start_key(&key);
        let unknown = self.unknown_cause(unknown);
        let process_at = |opened| self.processes.at(pid, opened);
        let mut outcome = self
            .flows
            .add_attributed_bytes_ref(key, pid, process_at, unknown, timestamp, cookie);
        self.count_udp_open(&outcome, start_key);
        // A held flow is keyed in the hold too, where the key can settle it.
        let held = had == 0 && !outcome.inserted && self.is_held(key);
        if had == 0 && !held {
            self.name_by_start_key(&mut outcome, pid, start_key);
        }
        let inserted = outcome.inserted;
        self.publish_upsert(outcome, start_key, now, out);
        if held {
            self.key_flow(key, pid, start_key, timestamp.at, now, out);
        }
        if !inserted {
            self.count_keyed_late(key, had);
        }
        key
    }

    /// Why a flow whose events name no PID has no owner: the reason the source `reported`,
    /// and otherwise, while a snapshot-only fallback reports flows, that it names none.
    fn unknown_cause(&self, reported: Option<UnknownCause>) -> UnknownCause {
        reported.unwrap_or(if self.open_fallbacks.is_empty() {
            UnknownCause::NoSource
        } else {
            UnknownCause::FallbackMode
        })
    }

    /// Who asked the DNS question `pid` sent at `at`: the process that had the PID
    /// then, or no one for PID 0 or a system resolver asking for others.
    fn dns_requester(&self, pid: u32, at: Instant) -> Owner {
        let asker = system_resolver::asker(self.processes.owner_at(pid, at));
        if asker == Owner::Unknown(UnknownCause::ViaSystemResolver) {
            AttributionCounters::count(&ATTRIBUTION.dns_via_system_resolver);
        }
        asker
    }

    /// The query `observed`, with who asked it. A query a system resolver sent for others
    /// names the resolver as such, not as the process that asked.
    fn dns_query(&self, observed: DnsQueryObservation) -> DnsQueryEvent {
        let DnsQueryObservation {
            name,
            mut caller,
            correlation,
            at,
        } = observed;
        let requester = self.dns_requester(caller.requesting_pid.unwrap_or(0), at);
        if requester == Owner::Unknown(UnknownCause::ViaSystemResolver) {
            let resolver = caller.requesting_pid.take();
            caller.resolver_pid = caller.resolver_pid.or(resolver);
        }
        DnsQueryEvent {
            name,
            caller,
            correlation,
            at,
            requester,
        }
    }

    /// Records the process a source reported at `seen`, a moment it ran at, and names and
    /// settles what it did.
    fn start_process(
        &mut self,
        process: ProcessInfo,
        seen: Timestamp,
        now: Instant,
        out: &mut Vec<FlowEvent>,
    ) {
        let (pid, start_ts) = (process.pid, process.identity.start_ts);
        // A start for an earlier, older or unverified generation is not published.
        let latest = self.processes.started(process, seen).cloned();
        if let Some(identity) = latest {
            out.push(FlowEvent::ProcessStarted {
                process: ProcessInfo { pid, identity },
                seen,
            });
        }
        self.rename_flows(pid, out);
        // What the PID did is settled when the table now holds the start of the process that
        // did it, by its start key, or, when the key cannot tell (`Hold::settled`), names this
        // start for that time as it names the flow (`ProcessTable::at_with_start_key`) and
        // the process started within `SETTLE_AFTER_START` before it or `SETTLE_SKEW`
        // after it. One named only because the clocks may disagree, started later, may be the
        // PID's next process while the start of the one that did it is still to come; one
        // started longer before may have given the PID up since. The hold waits on for the
        // start that did it, the progress or a key.
        let processes = &self.processes;
        let started = processes.start_of(pid, start_ts);
        if let Some(hold) = self.hold.as_mut() {
            let (dns, flows) = hold.take_started(pid, |at, start_key| {
                processes
                    .with_start_key(pid, start_key)
                    .settled()
                    .unwrap_or_else(|| {
                        processes
                            .at_with_start_key(pid, start_key, at)
                            .is_some_and(|identity| identity.start_ts == start_ts)
                            && started.is_some_and(|started| {
                                started <= at + SETTLE_SKEW && at <= started + SETTLE_AFTER_START
                            })
                    })
            });
            self.release(dns, flows, Release::Settled, Some(now), out);
        }
    }

    /// Notes the start key of the process that opened the flow at `key`, logged at `at`,
    /// and names the flow for it; a flow with no owner, or the kernel's, is given
    /// that process first. A held flow is released, with the DNS events its process sent
    /// before it, when the process table holds that start, or when the process is the kernel,
    /// which has none to wait for. Another's owner is published when it changes.
    ///
    /// A key logged before the flow opened, by more than the clocks can disagree, is an
    /// earlier socket's on the same addresses, and its process may be one the table no longer
    /// holds: it names nothing. A held flow whose own events named its process takes the key
    /// whatever the clocks say: it is matched by PID, and a new socket on its addresses while
    /// it is held ends it first. Either way, a key of a process the table shows stopped
    /// before the flow opened names no process (`ProcessTable::at_with_start_key`).
    fn key_flow(
        &mut self,
        key: FlowKey,
        pid: u32,
        start_key: u64,
        at: Instant,
        now: Instant,
        out: &mut Vec<FlowEvent>,
    ) {
        if self.is_held(key) {
            self.key_held(key, (pid, start_key), at, now, out);
            return;
        }
        let Some(opened) = self
            .flows
            .opened(&key)
            .filter(|&opened| opened <= at + PROCESS_CLOCK_SKEW)
        else {
            return;
        };
        // A flow whose own events named no process, which is therefore not held, takes the
        // one this names.
        let adopted = self
            .flows
            .adopt_pid_if_present(key, pid, self.processes.at(pid, opened));
        let renamed = self
            .flows
            .name_by_start_key(key, pid, start_key, &self.processes);
        if adopted || renamed {
            self.publish_owner(key, out);
        }
    }

    /// [`Self::key_flow`], for the flow held at `key`.
    fn key_held(
        &mut self,
        key: FlowKey,
        (pid, start_key): (u32, u64),
        at: Instant,
        now: Instant,
        out: &mut Vec<FlowEvent>,
    ) {
        let (Some(hold), Some(opened)) = (self.hold.as_mut(), self.flows.opened(&key)) else {
            return;
        };
        if start_key == 0 {
            return;
        }
        let mut kernels = false;
        if hold.is_unowned(&key) {
            // Only the addresses say that the key is this flow's.
            if opened > at + PROCESS_CLOCK_SKEW {
                return;
            }
            self.flows
                .adopt_pid_if_present(key, pid, self.processes.at(pid, opened));
            kernels = self
                .flows
                .get(&key)
                .is_some_and(|record| record.meta.owner == Owner::Kernel);
            hold.own_flow(key, pid, true);
        }
        if !hold.key_flow(&key, pid, start_key) {
            return;
        }
        self.flows
            .name_by_start_key(key, pid, start_key, &self.processes);
        if kernels || self.processes.with_start_key(pid, start_key).settled() == Some(true) {
            self.settle_held(key, now, out);
        }
    }

    /// Gives the flow held at `key`, whose events had named no process, to the one the flow
    /// table names for it since, without a start key, and releases it when nothing is left to
    /// wait for.
    fn own_held(&mut self, key: FlowKey, now: Instant, out: &mut Vec<FlowEvent>) {
        let Some(hold) = self.hold.as_mut().filter(|hold| hold.is_unowned(&key)) else {
            return;
        };
        let (Some(FlowRecord { meta, .. }), Some(opened)) =
            (self.flows.get(&key), self.flows.opened(&key))
        else {
            return;
        };
        let Some(pid) = meta.owner.pid() else {
            return;
        };
        let awaits_key =
            hold.keys_given(opened) && awaits_key(key.protocol, &meta.owner, &self.processes);
        hold.own_flow(key, pid, awaits_key);
        if !awaits_key && hold.settled(pid, opened, None) {
            self.settle_held(key, now, out);
        }
    }

    /// Releases the flow held at `key`, now that its owner settled, after the DNS events its
    /// process sent before it.
    fn settle_held(&mut self, key: FlowKey, now: Instant, out: &mut Vec<FlowEvent>) {
        if let Some(hold) = self.hold.as_mut()
            && let Some(held) = hold.take_flow(&key)
        {
            let dns = hold.take_dns_through(held.pid, held.opened);
            self.release(dns, vec![(key, held)], Release::Settled, Some(now), out);
        }
    }

    /// Tells the hold from when start keys are given, if they are
    /// ([`BackendEvent::StartKeys`]).
    ///
    /// When they stop, what waited for a key alone and the progress already vouches for is
    /// released.
    fn expect_start_keys(
        &mut self,
        since: Option<Instant>,
        now: Instant,
        out: &mut Vec<FlowEvent>,
    ) {
        if let Some(hold) = self.hold.as_mut() {
            hold.expect_keys(since);
            if since.is_none() {
                self.release_reached(now, out);
            }
        }
    }

    /// Gives the start key of the process that bound a UDP socket to the held UDP flows it
    /// opened on that endpoint since, which have none: their first datagrams were decoded
    /// before the bind was delivered. Gives the process itself to the flows on that endpoint
    /// that no process was named for, held or released so when the hold ran out, that opened
    /// within [`SETTLE_AFTER_START`] of the bind: a flow further from it may be another
    /// socket's.
    fn key_bound(&mut self, bound: &BackendEvent, now: Instant, out: &mut Vec<FlowEvent>) {
        let (
            &BackendEvent::UdpBound {
                local_addr,
                local_port,
                pid,
                start_key,
                at,
            },
            Some(hold),
        ) = (bound, self.hold.as_ref())
        else {
            return;
        };
        let mut flows = hold.bound_flows(local_addr, local_port, pid, at);
        let mut unowned: Vec<(Instant, FlowKey)> = hold
            .unowned_flows()
            .chain(&self.released_unsettled)
            .filter(|key| key.is_on(Protocol::Udp, local_addr, local_port))
            .filter_map(|key| Some((self.flows.opened(key)?, self.flows.get(key)?)))
            .filter(|(opened, FlowRecord { key, meta })| {
                awaits_key(key.protocol, &meta.owner, &self.processes)
                    && time_between(*opened, at) <= SETTLE_AFTER_START
            })
            .map(|(opened, record)| (opened, record.key))
            .collect();
        unowned.sort_unstable();
        flows.extend(unowned.into_iter().map(|(_, key)| key));
        for key in flows {
            let had = self.flows.start_key(&key);
            self.key_flow(key, pid, start_key, at, now, out);
            self.count_keyed_late(key, had);
        }
    }

    /// Where attribution counts go: the hold's counters, or the process-wide ones.
    fn counters(&self) -> &'static AttributionCounters {
        self.hold.as_ref().map_or(&ATTRIBUTION, Hold::counters)
    }

    /// Counts a UDP flow `outcome` inserted by whether its opening event carried a start key.
    fn count_udp_open(&self, outcome: &UpsertOutcome, start_key: u64) {
        if outcome.inserted && outcome.key.protocol == Protocol::Udp {
            let counters = self.counters();
            AttributionCounters::count(if start_key == 0 {
                &counters.udp_opened_keyless
            } else {
                &counters.udp_opened_keyed
            });
        }
    }

    /// Counts a UDP flow that `had` no start key and now has one.
    fn count_keyed_late(&self, key: FlowKey, had: u64) {
        if key.protocol == Protocol::Udp && had == 0 && self.flows.start_key(&key) != 0 {
            AttributionCounters::count(&self.counters().udp_keyed_late);
        }
    }

    /// Releases what the process session has now delivered the process events for.
    fn reach_process_events(
        &mut self,
        at: Instant,
        lost_since: Option<Instant>,
        now: Instant,
        out: &mut Vec<FlowEvent>,
    ) {
        if self
            .hold
            .as_mut()
            .is_some_and(|hold| hold.reached(at, lost_since))
        {
            self.release_reached(now, out);
        }
    }

    /// Releases what the process events delivered so far settle.
    fn release_reached(&mut self, now: Instant, out: &mut Vec<FlowEvent>) {
        if let Some(hold) = self.hold.as_mut() {
            let processes = &self.processes;
            let (dns, flows) = hold
                .take_reached(|pid, start_key| processes.with_start_key(pid, start_key).settled());
            self.release(dns, flows, Release::Settled, Some(now), out);
        }
    }

    /// Names `pid`'s flows again, each for the process the table now says opened it, by its
    /// start key or else the time, and publishes the owners of those it names better. A held
    /// flow is published under its new name when it is released.
    fn rename_flows(&mut self, pid: u32, out: &mut Vec<FlowEvent>) {
        for key in self.flows.update_process(pid, &self.processes) {
            self.publish_owner(key, out);
        }
    }

    /// Publishes the owner the flow at `key` was given in place of the one it had, unless it
    /// is held: a held flow is published under its name when it is released.
    fn publish_owner(&mut self, key: FlowKey, out: &mut Vec<FlowEvent>) {
        if self.is_held(key) {
            return;
        }
        if self.released_unsettled.remove(&key)
            && let Some(hold) = &self.hold
        {
            hold.count_corrected_late();
        }
        if let Some(FlowRecord { meta, .. }) = self.flows.get(&key) {
            out.push(FlowEvent::OwnerChanged(key, meta.owner));
        }
    }

    fn stop_process(
        &mut self,
        pid: u32,
        stopped: Timestamp,
        identity: Option<ProcessIdentity>,
        out: &mut Vec<FlowEvent>,
    ) {
        let outcome = self.processes.stopped_with_identity(pid, stopped, identity);
        // A stale stop belongs to an earlier process with this PID. The tracked one is still
        // running, so consumers must not hear of it. It can still show that a flow opened
        // after the earlier process stopped, and so is the tracked one's.
        let stale = outcome == StopOutcome::Stale;
        // A stop that names a process the table had not heard of is recorded as that process.
        // Consumers had not heard of it either, and a stop says only a PID and a time, so they
        // are told who started before they are told it stopped.
        if outcome == StopOutcome::Learned
            && let Some(identity) = self.processes.at(pid, stopped.at)
        {
            out.push(FlowEvent::ProcessStarted {
                process: ProcessInfo {
                    pid,
                    identity: identity.clone(),
                },
                seen: stopped,
            });
        }
        self.rename_flows(pid, out);
        if !stale {
            out.push(FlowEvent::ProcessStopped { pid, stopped });
        }
    }

    /// Gives a tracked flow the cookie a side channel learned, and its owner's process.
    /// Enrichment only: an untracked key is ignored rather than opened, so a source that
    /// enumerates every socket on the machine cannot invent flows the lifecycle source never
    /// reported.
    fn learn_cookie(
        &mut self,
        key: FlowKey,
        seen: Sighting,
        now: Instant,
        out: &mut Vec<FlowEvent>,
    ) {
        let Sighting {
            pid,
            unknown,
            cookie,
            timestamp,
        } = seen;
        let key = self.flows.key_for(key, pid, cookie);
        self.end_held_close(key, out);
        let unknown = self.unknown_cause(unknown);
        let process_at = |opened| self.processes.at(pid, opened);
        if let Some(outcome) = self
            .flows
            .learn_cookie(key, pid, process_at, unknown, cookie, timestamp)
        {
            self.publish_upsert(outcome, 0, now, out);
        }
    }

    /// Closes the rows an upsert displaced, then publishes a new flow, or the owner of one
    /// tracked before when that changed. A new flow whose owner has not settled is held
    /// instead, and a held flow is published as it is when it is released. `start_key` is the start key of the process
    /// that opened a new flow, or zero when unknown.
    fn publish_upsert(
        &mut self,
        outcome: UpsertOutcome,
        start_key: u64,
        now: Instant,
        out: &mut Vec<FlowEvent>,
    ) {
        self.close_displaced(outcome.evicted, out);
        // A superseded row must close before the replacement opens, so consumers see a clean
        // boundary between the two sockets rather than an overlap.
        self.close_displaced(outcome.superseded, out);
        if !outcome.inserted {
            if outcome.attribution_changed {
                if !self.is_held(outcome.key) {
                    self.publish_owner(outcome.key, out);
                } else if start_key == 0 {
                    // With a start key, the caller keys the held flow ([`Self::key_flow`]).
                    self.own_held(outcome.key, now, out);
                }
            }
            return;
        }
        let Some(record) = self.flows.get(&outcome.key) else {
            return;
        };
        if let Some(hold) = self.hold.as_mut()
            && let Some(opened) = self.flows.opened(&outcome.key)
        {
            let owner = &record.meta.owner;
            let pid = owner.pid();
            let awaits_key = hold.keys_given(opened)
                && start_key == 0
                && awaits_key(outcome.key.protocol, owner, &self.processes);
            let keyed = if awaits_key {
                Some(false)
            } else {
                pid.and_then(|pid| self.processes.with_start_key(pid, start_key).settled())
            };
            let pid = pid.unwrap_or(0);
            if !hold.settled(pid, opened, keyed) {
                let held = (pid, start_key, opened);
                let overflow = hold.hold_flow(outcome.key, held, awaits_key, now);
                request_process_events();
                // A UDP datagram that found no owner asked for its socket's bind itself.
                if awaits_key && outcome.key.protocol == Protocol::Tcp {
                    request_tcpip_events();
                }
                if let Some((key, held)) = overflow {
                    // The DNS answers that may name the flow go before it.
                    let dns = hold.take_dns_through(held.pid, held.opened);
                    self.release(dns, vec![(key, held)], Release::FlowsFull, None, out);
                }
                return;
            }
            if keyed == Some(true) {
                // Its key settled it while what its process asked before may still be held,
                // as it is when a held flow is keyed late.
                let dns = hold.take_dns_through(pid, opened);
                self.release(dns, Vec::new(), Release::Settled, Some(now), out);
            }
        }
        out.push(FlowEvent::Opened(outcome.key, record.meta));
    }

    fn is_held(&self, key: FlowKey) -> bool {
        self.hold.as_ref().is_some_and(|hold| hold.holds_flow(&key))
    }

    /// Publishes bytes whose interval ended, or keeps them with their flow while it is held.
    fn publish_bytes(&mut self, key: FlowKey, delta: ByteDelta, out: &mut Vec<FlowEvent>) {
        match self.hold.as_mut().and_then(|hold| hold.flow_mut(&key)) {
            Some(held) => held.bytes.saturating_add_assign(delta),
            None => out.push(FlowEvent::Bytes(key, delta)),
        }
    }

    /// Releases a held flow that closed on the addresses `key` names, before anything new
    /// happens on them.
    fn end_held_close(&mut self, key: FlowKey, out: &mut Vec<FlowEvent>) {
        let Some(hold) = self.hold.as_mut() else {
            return;
        };
        if hold.flow_mut(&key).is_some_and(|held| held.closing)
            && let Some(held) = hold.take_flow(&key)
        {
            self.release_flow(key, held, Release::Ended, None, out);
        }
    }

    /// Marks a flow as finishing, and reports it unless the flow is held.
    fn finish(&mut self, key: FlowKey, out: &mut Vec<FlowEvent>) {
        if self.flows.finish(&key) {
            match self.hold.as_mut().and_then(|hold| hold.flow_mut(&key)) {
                Some(held) => held.finishing = true,
                None => out.push(FlowEvent::Finishing(key)),
            }
        }
    }

    /// Publishes a DNS question or answer, or holds it while the process that sent it
    /// cannot be named. Answers are dropped when DNS hints are off.
    fn hold_or_publish_dns(&mut self, event: BackendEvent, now: Instant, out: &mut Vec<FlowEvent>) {
        let (pid, at) = match &event {
            BackendEvent::DnsResolved { .. } if !self.dns_hints => return,
            BackendEvent::DnsResolved { pid, at, .. } => (*pid, *at),
            BackendEvent::DnsQuery(query) => (query.caller.requesting_pid.unwrap_or(0), query.at),
            _ => return,
        };
        if let Some(hold) = self.hold.as_mut()
            && !hold.settled(pid, at, None)
            && self.processes.owner_at(pid, at) != Owner::Kernel
        {
            let overflow = hold.hold_dns(pid, at, now, event);
            request_process_events();
            if let Some(held) = overflow {
                self.release(vec![held], Vec::new(), Release::DnsFull, None, out);
            }
            return;
        }
        self.publish_dns(event, out);
    }

    /// Publishes a DNS question or answer, with who asked it.
    fn publish_dns(&self, event: BackendEvent, out: &mut Vec<FlowEvent>) {
        match event {
            BackendEvent::DnsResolved {
                pid,
                query,
                answers,
                ttl_ms,
                at,
            } => out.push(FlowEvent::DnsResolvedWithMetadata {
                attribution: self.dns_requester(pid, at),
                query: netmetrics_core::normalize_dns_name(&query),
                answers: answers.iter().map(ToString::to_string).collect(),
                ttl_ms: effective_dns_ttl(ttl_ms),
                observed_at: at,
            }),
            BackendEvent::DnsQuery(query) => out.push(FlowEvent::DnsQuery(self.dns_query(query))),
            _ => {}
        }
    }

    /// Publishes what was held, DNS events first, since their answers name flows. `now` is
    /// when the release happened, for one that ends a hold on time (settled or expired).
    fn release(
        &mut self,
        dns: Vec<HeldDns>,
        flows: Vec<(FlowKey, HeldFlow)>,
        why: Release,
        now: Option<Instant>,
        out: &mut Vec<FlowEvent>,
    ) {
        for held in dns {
            self.count_release(why, held.since, now);
            #[cfg(feature = "test-support")]
            super::journal::record_dns(why);
            self.publish_dns(held.event, out);
        }
        for (key, held) in flows {
            self.release_flow(key, held, why, now, out);
        }
    }

    /// Publishes a held flow as the flow table now names it, with what it did while held. A
    /// flow whose start key is known is named for that key: for no process when the table
    /// holds the PID's processes with other keys only, as when its own start was lost.
    fn release_flow(
        &mut self,
        key: FlowKey,
        held: HeldFlow,
        why: Release,
        now: Option<Instant>,
        out: &mut Vec<FlowEvent>,
    ) {
        self.flows
            .name_by_start_key(key, held.pid, held.start_key, &self.processes);
        let meta = self.flows.get(&key).map(|record| record.meta);
        self.publish_released(key, meta, held, why, now, out);
        if held.closing {
            let closed = self.flows.close(&key);
            self.close_displaced(closed, out);
        } else if why == Release::Expired {
            self.released_unsettled.insert(key);
        }
    }

    /// Publishes a released flow under `meta`, the name the flow table gives it now, with
    /// what it did while held, and counts the release.
    fn publish_released(
        &self,
        key: FlowKey,
        meta: Option<FlowMeta>,
        held: HeldFlow,
        why: Release,
        now: Option<Instant>,
        out: &mut Vec<FlowEvent>,
    ) {
        self.count_release(why, held.since, now);
        if let Some(hold) = &self.hold {
            hold.count_awaited(&held, why);
        }
        #[cfg(feature = "test-support")]
        {
            let key_settled = self
                .processes
                .with_start_key(held.pid, held.start_key)
                .settled();
            let open_ts = meta.as_ref().map_or(0, |meta| meta.opened.unix_ms);
            super::journal::record_flow(key, &held, open_ts, why, key_settled, now);
        }
        if let Some(meta) = meta {
            out.push(FlowEvent::Opened(key, meta));
        }
        if !held.bytes.is_zero() {
            out.push(FlowEvent::Bytes(key, held.bytes));
        }
        if held.finishing {
            out.push(FlowEvent::Finishing(key));
        }
    }

    fn count_release(&self, why: Release, since: Instant, now: Option<Instant>) {
        if let Some(hold) = &self.hold {
            hold.count_release(why, since, now);
        }
    }

    /// Closes the flows on the local endpoint `local` (address and port) that vanished, all
    /// those a wildcard address covers, but none whose cookie is not `cookie`'s.
    fn close_endpoint(
        &mut self,
        protocol: Protocol,
        (address, port): (IpAddr, u16),
        cookie: Option<SocketCookie>,
        out: &mut Vec<FlowEvent>,
    ) {
        let closed = self
            .flows
            .close_local_endpoint(protocol, address, port, cookie);
        self.close_all(closed, out);
    }

    /// Closes the rows the flow table dropped, as [`Self::close_displaced`] does each.
    fn close_all(&mut self, closed: Vec<FlowRecord>, out: &mut Vec<FlowEvent>) {
        for record in closed {
            self.close_displaced(Some(record), out);
        }
    }

    /// Closes a row the flow table dropped, publishing its pending bytes first.
    ///
    /// Used for every close, a capacity eviction and a cookie supersession included; in each
    /// case the row's final bytes are lost unless they go first.
    fn close_displaced(&mut self, displaced: Option<FlowRecord>, out: &mut Vec<FlowEvent>) {
        if let Some(record) = displaced {
            // A held flow that ends another way is published before its close.
            if let Some(held) = self
                .hold
                .as_mut()
                .and_then(|hold| hold.take_flow(&record.key))
            {
                let meta = Some(record.meta.clone());
                self.publish_released(record.key, meta, held, Release::Ended, None, out);
            }
            self.released_unsettled.remove(&record.key);
            if let Some(delta) = self.coalescer.take(&record.key) {
                out.push(FlowEvent::Bytes(record.key, delta));
            }
            publish_close(&record, out);
        }
    }
}

/// Whether a new flow without a start key, which `owner` owns, waits for its key rather than
/// the process events' progress, when it opened while keys are given.
///
/// A TCP flow of a PID the table knows processes of by key does: TCPIP names its process
/// about a second after the kernel names the flow, and the time may name the PID's next
/// process. So does a flow whose events named no process, or the kernel, which sends for
/// others: nothing but the source of keys may name one that has no later events. One whose
/// port processes share has no one owner to be named for.
fn awaits_key(protocol: Protocol, owner: &Owner, processes: &ProcessTable) -> bool {
    match owner {
        Owner::Kernel => true,
        Owner::Unknown(cause) => *cause != UnknownCause::SharedPort,
        named => {
            protocol == Protocol::Tcp
                && named
                    .pid()
                    .is_some_and(|pid| processes.holds_start_keys(pid))
        }
    }
}

/// What a flow event says about its socket: the PID it names, or why it names none, the
/// socket's cookie, and when it happened.
#[derive(Clone, Copy, Debug)]
struct Sighting {
    pid: u32,
    unknown: Option<UnknownCause>,
    cookie: Option<SocketCookie>,
    timestamp: Timestamp,
}

/// Asks for the process events logged so far to be delivered now, so what is held settles
/// sooner.
fn request_process_events() {
    #[cfg(windows)]
    crate::platform::request_process_event_flush();
}

/// Asks for the socket owners TCPIP logged so far to be delivered now, so a held flow that
/// waits for its start key gets it sooner.
fn request_tcpip_events() {
    #[cfg(windows)]
    crate::platform::request_tcpip_event_flush();
}

/// Publishes the close of the flow `record`, counting the owner it closed with.
fn publish_close(record: &FlowRecord, out: &mut Vec<FlowEvent>) {
    ATTRIBUTION.flow_closed(&record.meta.owner);
    out.push(FlowEvent::Closed(record.key));
}

/// The flow an event is about, for the five events keyed by one.
fn flow_key(event: &BackendEvent) -> Option<&FlowKey> {
    match event {
        BackendEvent::Opened { key, .. }
        | BackendEvent::OwnerKeyed { key, .. }
        | BackendEvent::CookieResolved { key, .. }
        | BackendEvent::Closed { key, .. }
        | BackendEvent::Finishing { key }
        | BackendEvent::Bytes { key, .. } => Some(key),
        BackendEvent::LocalEndpointClosed { .. }
        | BackendEvent::UdpClosed(_)
        | BackendEvent::UdpBound { .. }
        | BackendEvent::StartKeys { .. }
        | BackendEvent::ProcessStarted { .. }
        | BackendEvent::ProcessStopped { .. }
        | BackendEvent::ProcessEventsReached { .. }
        | BackendEvent::DnsQuery(_)
        | BackendEvent::DnsResolved { .. }
        | BackendEvent::Degraded(_)
        | BackendEvent::Restored { .. } => None,
    }
}

/// How far a cumulative counter grew past what was last reported, recording `total` as
/// reported when it did.
fn growth(total: u64, reported: &mut u64) -> Option<u64> {
    let delta = total.checked_sub(*reported).filter(|delta| *delta > 0)?;
    *reported = total;
    Some(delta)
}

fn effective_dns_ttl(observed: u64) -> u64 {
    if observed == 0 {
        DEFAULT_DNS_TTL_MS
    } else {
        observed.min(MAX_DNS_TTL_MS)
    }
}
