//! The collector's accounting, with no thread, clock or I/O of its own: what each native
//! event changes in the flow and process tables, and the events that publishes.

use super::system_resolver;
use crate::config::CollectorConfig;
use crate::owners::Owners;
use netmetrics_core::{
    ATTRIBUTION, AttributionCounters, ByteDelta, ClosedUdpSocket, DegradeReason, DnsAnswer,
    FlowEvent, FlowKey, FlowRecord, FlowTable, IngressCoalescer, Launch, Owner, PROCESS_CLOCK_SKEW,
    ProcessIdentity, ProcessInfo, Protocol, SocketCookie, Timestamp, UnknownCause, UpsertOutcome,
    start_keys_agree,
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
/// How long the flows of a UDP socket that closed stay open ([`BackendEvent::UdpClosed`]).
/// Windows can log a datagram the socket was being given just after the close, and the flush
/// timer can deliver the two a second apart. Closed before it came, the flow would be opened
/// again by it, with nothing left to close it.
const UDP_CLOSE_WAIT: Duration = Duration::from_secs(2);
/// Most closed UDP sockets waiting. Beyond it, those that waited longest are closed early.
const MAX_CLOSED_UDP: usize = 4_096;
/// How long a flow may go without an event before it is asked whether it is still open. Its
/// close was lost, as when a queue was full, or its source gives none.
const IDLE_LIMIT: Duration = Duration::from_secs(30 * 60);

/// The flow table, the processes that own its flows, the bytes not yet published, and what has been reported.
///
/// Every method appends what it publishes to `out`, in order; the worker decides when the
/// consumer gets it.
pub(super) struct Engine {
    ignore_loopback: bool,
    dns_hints: bool,
    flows: FlowTable,
    owners: Owners,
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
    /// The UDP sockets that closed, whose flows are still open, and when each was heard of,
    /// the earliest first.
    closed_udp: VecDeque<(Instant, ClosedUdpSocket)>,
}

impl Engine {
    pub(super) fn new(config: &CollectorConfig, owners: Owners) -> Self {
        Self {
            ignore_loopback: config.ignore_loopback,
            dns_hints: config.dns_hints,
            flows: FlowTable::new(MAX_FLOWS),
            owners,
            coalescer: IngressCoalescer::new(config.coalesce_interval_ms, COALESCE_BYTE_THRESHOLD),
            open_fallbacks: HashSet::new(),
            reported_dropped: 0,
            reported_evicted: 0,
            closed_udp: VecDeque::new(),
        }
    }

    /// Begins a backend generation: forgets the processes of the one before, which stayed
    /// known to the consumer until now, since what happened to them meanwhile went unseen.
    pub(super) fn begin_generation(&mut self) {
        self.owners.clear();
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
                self.open(key, seen, start_key, out);
            }
            BackendEvent::OwnerKeyed {
                key,
                pid,
                start_key,
                at,
            } => self.key_flow(key, pid, start_key, at, out),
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
                self.learn_cookie(key, seen, out);
            }
            BackendEvent::Closed { key, at, pid } => self.close(key, pid, at, out),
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
            BackendEvent::ProcessStarted {
                process,
                seen,
                launch,
            } => {
                self.start_process(process, launch.map(|launch| *launch), seen, out);
            }
            BackendEvent::ProcessLaunched { pid, launch, at } => {
                self.owners.launched(pid, launch, at);
            }
            BackendEvent::ProcessStopped {
                pid,
                stopped,
                identity,
            } => self.stop_process(pid, stopped, identity, out),
            BackendEvent::DnsQuery(query) => self.owners.queried(query),
            BackendEvent::DnsResolved(answer) => self.publish_dns(&answer, out),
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
        let key = self.attribute_bytes(key, seen, start_key, out);
        if let Some((key, delta)) = self.coalescer.push(key, delta, now) {
            out.push(FlowEvent::Bytes(key, delta));
        }
    }

    /// Publishes the pending bytes whose coalescing interval has passed by `now`.
    pub(super) fn on_timer(&mut self, now: Instant, out: &mut Vec<FlowEvent>) {
        for (key, delta) in self.coalescer.drain_due(now) {
            out.push(FlowEvent::Bytes(key, delta));
        }
    }

    /// Closes the flows of the UDP sockets heard to have closed [`UDP_CLOSE_WAIT`] before
    /// `applied`, in one pass over the flow table however many there are. `applied` is a time
    /// by which every event queued has been applied, or `None` while the collector is behind.
    pub(super) fn close_udp_sockets(&mut self, applied: Option<Instant>, out: &mut Vec<FlowEvent>) {
        let waited = applied.map_or(0, |applied| {
            self.closed_udp
                .partition_point(|(heard, _)| *heard + UDP_CLOSE_WAIT <= applied)
        });
        let due = waited.max(self.closed_udp.len().saturating_sub(MAX_CLOSED_UDP));
        if due == 0 {
            return;
        }
        let sockets: Vec<_> = self
            .closed_udp
            .drain(..due)
            .map(|(_, socket)| socket)
            .collect();
        let closed = self.flows.close_udp_sockets(&sockets);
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
        self.owners.sweep(now);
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

    /// Publishes every pending byte count.
    pub(super) fn flush_pending(&mut self, out: &mut Vec<FlowEvent>) {
        for (key, delta) in self.coalescer.drain_all() {
            out.push(FlowEvent::Bytes(key, delta));
        }
    }

    /// Ends a backend generation: publishes its pending bytes and closes every flow it
    /// opened. Fallbacks it reported stay open for the next generation.
    /// Returns the length of `out` after the bytes and before the closes.
    pub(super) fn end_generation(&mut self, out: &mut Vec<FlowEvent>) -> usize {
        self.flush_pending(out);
        let flushed = out.len();
        self.closed_udp.clear();
        for record in self.flows.close_all() {
            publish_close(&record, out);
        }
        flushed
    }

    /// Opens the flow at `key`, opened by the process with start key `start_key` (zero when
    /// unknown), and names it for that process.
    fn open(&mut self, key: FlowKey, seen: Sighting, start_key: u64, out: &mut Vec<FlowEvent>) {
        let Sighting {
            pid,
            unknown,
            cookie,
            timestamp,
        } = seen;
        let key = self.flows.key_for(key, pid, cookie);
        // A connection that is established on the addresses of a finishing flow is a new
        // one: the finishing flow's close was not seen.
        if self.flows.is_finishing(&key) {
            let finished = self.flows.close(&key);
            self.close_displaced(finished, out);
        }
        self.close_reused(key, start_key, out);
        let unknown = self.unknown_cause(unknown);
        let processes = self.owners.processes();
        let process_at = |opened| processes.at(pid, opened);
        let mut outcome = self
            .flows
            .open(key, pid, process_at, unknown, cookie, timestamp);
        drop(processes);
        self.name_by_start_key(&mut outcome, pid, start_key);
        self.publish_upsert(outcome, out);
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
        let renamed =
            self.flows
                .name_by_start_key(outcome.key, pid, start_key, &self.owners.processes());
        outcome.attribution_changed |= renamed && !outcome.inserted;
    }

    /// Closes the flow at `key`, and those of the other processes that shared its addresses:
    /// a source that closes a UDP flow by its addresses found no socket left on them.
    fn close(&mut self, key: FlowKey, pid: u32, at: Instant, out: &mut Vec<FlowEvent>) {
        let shared = self.flows.sharing(key);
        for key in std::iter::once(key).chain(shared) {
            self.close_flow(key, pid, at, out);
        }
    }

    fn close_flow(&mut self, key: FlowKey, pid: u32, at: Instant, out: &mut Vec<FlowEvent>) {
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
                .adopt_pid_if_present(key, pid, self.owners.processes().at(pid, opened));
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
        out: &mut Vec<FlowEvent>,
    ) -> FlowKey {
        let Sighting {
            pid,
            unknown,
            cookie,
            timestamp,
        } = seen;
        let key = self.flows.key_for(key, pid, cookie);
        self.close_reused(key, start_key, out);
        let had = self.flows.start_key(&key);
        let unknown = self.unknown_cause(unknown);
        let processes = self.owners.processes();
        let process_at = |opened| processes.at(pid, opened);
        let mut outcome = self
            .flows
            .add_attributed_bytes_ref(key, pid, process_at, unknown, timestamp, cookie);
        drop(processes);
        if had == 0 {
            self.name_by_start_key(&mut outcome, pid, start_key);
        }
        self.publish_upsert(outcome, out);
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

    /// Records the process a source reported at `seen`, a moment it ran at, with how it was
    /// started when the source knows, and names what it did.
    fn start_process(
        &mut self,
        process: ProcessInfo,
        launch: Option<Launch>,
        seen: Timestamp,
        out: &mut Vec<FlowEvent>,
    ) {
        let pid = process.pid;
        self.owners.started(process, launch, seen);
        self.rename_flows(pid, out);
    }

    /// Notes the start key of the process that opened the flow at `key`, logged at `at`,
    /// and names the flow for it; a flow with no owner, or the kernel's, is given
    /// that process first. Its owner is published when it changes.
    ///
    /// A key logged before the flow opened, by more than the clocks can disagree, is an
    /// earlier socket's on the same addresses, and its process may be one the table no longer
    /// holds: it names nothing. A key of a process the table shows stopped before the flow
    /// opened names no process either.
    fn key_flow(
        &mut self,
        key: FlowKey,
        pid: u32,
        start_key: u64,
        at: Instant,
        out: &mut Vec<FlowEvent>,
    ) {
        let Some(opened) = self
            .flows
            .opened(&key)
            .filter(|&opened| opened <= at + PROCESS_CLOCK_SKEW)
        else {
            return;
        };
        // A flow whose own events named no process takes the one this names.
        let processes = self.owners.processes();
        let adopted = self
            .flows
            .adopt_pid_if_present(key, pid, processes.at(pid, opened));
        let renamed = self
            .flows
            .name_by_start_key(key, pid, start_key, &processes);
        drop(processes);
        if adopted || renamed {
            self.publish_owner(key, out);
        }
    }

    /// Names `pid`'s flows again, each for the process the table now says opened it, by its
    /// start key or else the time, and publishes the owners of those it names better.
    fn rename_flows(&mut self, pid: u32, out: &mut Vec<FlowEvent>) {
        let renamed = self.flows.update_process(pid, &self.owners.processes());
        for key in renamed {
            self.publish_owner(key, out);
        }
    }

    /// Publishes the owner the flow at `key` was given in place of the one it had.
    fn publish_owner(&self, key: FlowKey, out: &mut Vec<FlowEvent>) {
        if let Some(FlowRecord { meta, .. }) = self.flows.get(&key) {
            out.push(FlowEvent::OwnerChanged(key, meta.owner));
        }
    }

    /// Records that a process stopped, and names again what that shows another one did: a
    /// flow opened after a process stopped is a later process's, and a stop may be the first
    /// to name the process it is of.
    fn stop_process(
        &mut self,
        pid: u32,
        stopped: Timestamp,
        identity: Option<ProcessIdentity>,
        out: &mut Vec<FlowEvent>,
    ) {
        self.owners.stopped(pid, stopped, identity);
        self.rename_flows(pid, out);
    }

    /// Gives a tracked flow the cookie a side channel learned, and its owner's process.
    /// Enrichment only: an untracked key is ignored rather than opened, so a source that
    /// enumerates every socket on the machine cannot invent flows the lifecycle source never
    /// reported.
    fn learn_cookie(&mut self, key: FlowKey, seen: Sighting, out: &mut Vec<FlowEvent>) {
        let Sighting {
            pid,
            unknown,
            cookie,
            timestamp,
        } = seen;
        let key = self.flows.key_for(key, pid, cookie);
        let unknown = self.unknown_cause(unknown);
        let processes = self.owners.processes();
        let process_at = |opened| processes.at(pid, opened);
        let learnt = self
            .flows
            .learn_cookie(key, pid, process_at, unknown, cookie, timestamp);
        drop(processes);
        if let Some(outcome) = learnt {
            self.publish_upsert(outcome, out);
        }
    }

    /// Closes the rows an upsert displaced, then publishes a new flow, or the owner of one
    /// tracked before when that changed.
    fn publish_upsert(&mut self, outcome: UpsertOutcome, out: &mut Vec<FlowEvent>) {
        self.close_displaced(outcome.evicted, out);
        // A superseded row must close before the replacement opens, so consumers see a clean
        // boundary between the two sockets rather than an overlap.
        self.close_displaced(outcome.superseded, out);
        if outcome.inserted {
            if let Some(record) = self.flows.get(&outcome.key) {
                out.push(FlowEvent::Opened(outcome.key, record.meta));
            }
        } else if outcome.attribution_changed {
            self.publish_owner(outcome.key, out);
        }
    }

    /// Marks a flow as finishing, and reports it.
    fn finish(&mut self, key: FlowKey, out: &mut Vec<FlowEvent>) {
        if self.flows.finish(&key) {
            out.push(FlowEvent::Finishing(key));
        }
    }

    /// Publishes a DNS answer, with who asked for it. Drops it when DNS hints are off.
    fn publish_dns(&self, answer: &DnsAnswer, out: &mut Vec<FlowEvent>) {
        if !self.dns_hints {
            return;
        }
        let sender = self.owners.processes().owner_at(answer.pid, answer.at);
        let attribution = system_resolver::asker(sender);
        if attribution == Owner::Unknown(UnknownCause::ViaSystemResolver) {
            AttributionCounters::count(&ATTRIBUTION.dns_via_system_resolver);
        }
        out.push(FlowEvent::DnsResolvedWithMetadata {
            attribution,
            query: netmetrics_core::normalize_dns_name(&answer.query),
            answers: answer.answers.iter().map(ToString::to_string).collect(),
            ttl_ms: effective_dns_ttl(answer.ttl_ms),
            observed_at: answer.at,
        });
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
            if let Some(delta) = self.coalescer.take(&record.key) {
                out.push(FlowEvent::Bytes(record.key, delta));
            }
            publish_close(&record, out);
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
        | BackendEvent::ProcessStarted { .. }
        | BackendEvent::ProcessLaunched { .. }
        | BackendEvent::ProcessStopped { .. }
        | BackendEvent::DnsQuery(_)
        | BackendEvent::DnsResolved(_)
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
