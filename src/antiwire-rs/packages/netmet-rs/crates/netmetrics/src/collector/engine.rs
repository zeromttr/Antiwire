//! The collector's accounting, with no thread, clock or I/O of its own: what each native
//! event changes in the flow and process tables, and the events that publishes.

use super::hold::{HeldDns, HeldFlow, Hold, Release};
use super::system_resolver;
use crate::config::CollectorConfig;
use netmetrics_core::{
    ATTRIBUTION, AttributionCounters, ByteDelta, DegradeReason, DnsQueryEvent, DnsQueryObservation,
    FlowEvent, FlowKey, FlowMeta, FlowRecord, FlowTable, IngressCoalescer, Owner, ProcessIdentity,
    ProcessInfo, ProcessTable, SocketCookie, StopOutcome, UnknownCause, UpsertOutcome,
};
use netmetrics_sys::{BackendEvent, MAX_FLOWS};
use std::collections::HashSet;
use std::time::{Duration, Instant};

/// Longest lifetime a published DNS answer is given.
const MAX_DNS_TTL_MS: u64 = 60 * 60 * 1_000;
/// Lifetime given to a DNS answer the backend reported without one.
const DEFAULT_DNS_TTL_MS: u64 = 60_000;
/// Pending bytes at which one flow is flushed before the coalescing interval ends.
const COALESCE_BYTE_THRESHOLD: u64 = 1024 * 1024;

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
        }
    }

    /// Holds new flows, and DNS events whose sender cannot be named yet, for at most
    /// `limit` from now on, or holds nothing for `None`. Set before each backend run, when
    /// nothing is held.
    pub(super) fn set_hold(&mut self, limit: Option<Duration>) {
        self.hold = limit.map(|limit| Hold::new(limit, &ATTRIBUTION));
    }

    /// [`Self::set_hold`], counting releases into `counters`.
    #[cfg(test)]
    pub(super) fn set_hold_counting_into(
        &mut self,
        limit: Duration,
        counters: &'static AttributionCounters,
    ) {
        self.hold = Some(Hold::new(limit, counters));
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
                timestamp,
            } => {
                let seen = Sighting {
                    pid,
                    unknown,
                    cookie,
                    timestamp,
                };
                self.open(key, seen, drain_at, out);
            }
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
            BackendEvent::Closed {
                key,
                timestamp,
                pid,
            } => self.close(key, pid, timestamp, out),
            BackendEvent::Finishing { key } => self.finish(key, out),
            BackendEvent::LocalEndpointClosed {
                protocol,
                local_addr,
                local_port,
                cookie,
            } => {
                for record in self
                    .flows
                    .close_local_endpoint(protocol, local_addr, local_port, cookie)
                {
                    self.close_displaced(Some(record), out);
                }
            }
            BackendEvent::Bytes {
                key,
                pid,
                unknown,
                delta,
                timestamp,
                cookie,
            } => {
                if !delta.is_zero() {
                    let seen = Sighting {
                        pid,
                        unknown,
                        cookie,
                        timestamp,
                    };
                    let key = self.attribute_bytes(key, seen, drain_at, out);
                    if let Some((key, delta)) = self.coalescer.push(key, delta, drain_at) {
                        self.publish_bytes(key, delta, out);
                    }
                }
            }
            BackendEvent::ProcessStarted(process) => self.start_process(process, drain_at, out),
            BackendEvent::ProcessStopped {
                pid,
                timestamp,
                identity,
            } => self.stop_process(pid, timestamp, identity, out),
            BackendEvent::ProcessEventsReached {
                timestamp,
                lost_since,
            } => self.reach_process_events(timestamp, lost_since, drain_at, out),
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

    /// Publishes the pending bytes whose coalescing interval has passed by `now`, and
    /// releases what has been held as long as the hold allows.
    pub(super) fn on_timer(&mut self, now: Instant, out: &mut Vec<FlowEvent>) {
        for (key, delta) in self.coalescer.drain_due(now) {
            self.publish_bytes(key, delta, out);
        }
        if let Some((dns, flows)) = self.hold.as_mut().map(|hold| hold.take_expired(now)) {
            self.release(dns, flows, Release::Expired, Some(now), out);
        }
    }

    /// Sweeps stopped processes, then reports the native events dropped and the flows
    /// evicted since the last report. `ingress_dropped`, the cumulative drop count, is read
    /// after the sweep, so a drop during the sweep is in this report.
    pub(super) fn on_maintenance(
        &mut self,
        wall_ms: u64,
        ingress_dropped: impl FnOnce() -> u64,
        out: &mut Vec<FlowEvent>,
    ) {
        self.processes.sweep(wall_ms);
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

    /// Releases everything held, then publishes every pending byte count.
    pub(super) fn flush_pending(&mut self, out: &mut Vec<FlowEvent>) {
        if let Some((dns, flows)) = self.hold.as_mut().map(Hold::take_all) {
            self.release(dns, flows, Release::Forced, None, out);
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
            publish_close(record, out);
        }
        self.released_unsettled.clear();
        self.processes = ProcessTable::new(MAX_FLOWS);
        flushed
    }

    fn open(&mut self, key: FlowKey, seen: Sighting, now: Instant, out: &mut Vec<FlowEvent>) {
        let Sighting {
            pid,
            unknown,
            cookie,
            timestamp,
        } = seen;
        self.end_held_close(key, out);
        // A connection that is established on the addresses of a finishing flow is a new
        // one: the finishing flow's close was not seen.
        if self.flows.is_finishing(&key) {
            let finished = self.flows.close(&key);
            self.close_displaced(finished, out);
        }
        let unknown = self.unknown_cause(unknown);
        let process_at = |open_ts| self.processes.at(pid, open_ts);
        let outcome = self
            .flows
            .open(key, pid, process_at, unknown, cookie, timestamp);
        self.publish_upsert(outcome, now, out);
    }

    fn close(&mut self, key: FlowKey, pid: u32, timestamp: u64, out: &mut Vec<FlowEvent>) {
        // A close from before the flow opened is an earlier socket's on the same addresses,
        // delivered after a new socket took them. That socket's flow closed when the new one
        // replaced it, and the owner this close names is not the new flow's.
        // An untracked flow has nothing to close.
        let Some(opened) = self.flows.open_ts(&key).filter(|&open| open <= timestamp) else {
            return;
        };
        if pid > 0 {
            let process = self.processes.at(pid, opened);
            self.flows.adopt_pid_if_present(key, pid, process);
        }
        // A held flow closes once it is released, so a start that arrives in the meantime
        // still names it.
        if let Some(held) = self
            .hold
            .as_mut()
            .and_then(|hold| hold.flow_key(key).and_then(|key| hold.flow_mut(&key)))
        {
            held.closing = true;
            return;
        }
        let closed = self.flows.close(&key);
        self.close_displaced(closed, out);
    }

    /// Finds or opens the flow that bytes belong to, and returns its key.
    fn attribute_bytes(
        &mut self,
        key: FlowKey,
        seen: Sighting,
        now: Instant,
        out: &mut Vec<FlowEvent>,
    ) -> FlowKey {
        let Sighting {
            pid,
            unknown,
            cookie,
            timestamp,
        } = seen;
        self.end_held_close(key, out);
        let unknown = self.unknown_cause(unknown);
        let process_at = |open_ts| self.processes.at(pid, open_ts);
        let outcome = self
            .flows
            .add_attributed_bytes_ref(key, pid, process_at, unknown, timestamp, cookie);
        let resolved = outcome.key;
        self.publish_upsert(outcome, now, out);
        resolved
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

    /// Who asked the DNS question `pid` sent at `timestamp`: the process that had the PID
    /// then, or no one for PID 0 or a system resolver asking for others.
    fn dns_requester(&self, pid: u32, timestamp: u64) -> Owner {
        let asker = system_resolver::asker(self.processes.owner_at(pid, timestamp));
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
            timestamp,
        } = observed;
        let requester = self.dns_requester(caller.requesting_pid.unwrap_or(0), timestamp);
        if requester == Owner::Unknown(UnknownCause::ViaSystemResolver) {
            let resolver = caller.requesting_pid.take();
            caller.resolver_pid = caller.resolver_pid.or(resolver);
        }
        DnsQueryEvent {
            name,
            caller,
            correlation,
            timestamp,
            requester,
        }
    }

    fn start_process(&mut self, process: ProcessInfo, now: Instant, out: &mut Vec<FlowEvent>) {
        let (pid, start_ts) = (process.pid, process.identity.start_ts);
        // A start for an earlier, older or unverified generation is not republished.
        let latest = self.processes.started(process).cloned();
        if let Some(identity) = latest {
            out.push(FlowEvent::ProcessStarted(ProcessInfo { pid, identity }));
        }
        self.rename_flows(pid, out);
        // What the PID did is settled when the table now names this start for that time.
        let processes = &self.processes;
        if let Some(hold) = self.hold.as_mut() {
            let (dns, flows) = hold.take_started(pid, |at| {
                processes
                    .at(pid, at)
                    .is_some_and(|identity| identity.start_ts == start_ts)
            });
            self.release(dns, flows, Release::Settled, Some(now), out);
        }
    }

    /// Releases what the process session has now delivered the process events for.
    fn reach_process_events(
        &mut self,
        timestamp: u64,
        lost_since: Option<u64>,
        now: Instant,
        out: &mut Vec<FlowEvent>,
    ) {
        if let Some(hold) = self.hold.as_mut()
            && hold.reached(timestamp, lost_since)
        {
            let (dns, flows) = hold.take_reached();
            self.release(dns, flows, Release::Settled, Some(now), out);
        }
    }

    /// Names `pid`'s flows again, each for the process the table now says had the PID when
    /// it opened, and republishes those it names better. A held flow is published under its
    /// new name when it is released.
    fn rename_flows(&mut self, pid: u32, out: &mut Vec<FlowEvent>) {
        let renamed = self
            .flows
            .update_process(pid, |open_ts| self.processes.at(pid, open_ts));
        for record in renamed {
            if self.is_held(record.key) {
                continue;
            }
            if self.released_unsettled.remove(&record.key)
                && let Some(hold) = &self.hold
            {
                hold.count_corrected_late();
            }
            out.push(FlowEvent::Opened(record.key, record.meta));
        }
    }

    fn stop_process(
        &mut self,
        pid: u32,
        timestamp: u64,
        identity: Option<ProcessIdentity>,
        out: &mut Vec<FlowEvent>,
    ) {
        let first_heard = !self.processes.contains(pid);
        // A stale stop belongs to an earlier process with this PID. The tracked one is still
        // running, so consumers must not hear of it. It can still show that a flow opened
        // after the earlier process stopped, and so is the tracked one's.
        let stale = self
            .processes
            .stopped_with_identity(pid, timestamp, identity)
            == StopOutcome::Stale;
        // A stop that names a process the table had not heard of is recorded as that process.
        // Consumers had not heard of it either, and a stop says only a PID and a time, so they
        // are told who started before they are told it stopped.
        if !stale
            && first_heard
            && let Some(identity) = self.processes.at(pid, timestamp)
        {
            out.push(FlowEvent::ProcessStarted(ProcessInfo {
                pid,
                identity: identity.clone(),
            }));
        }
        self.rename_flows(pid, out);
        if !stale {
            out.push(FlowEvent::ProcessStopped {
                pid,
                stop_ts: timestamp,
            });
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
        self.end_held_close(key, out);
        let unknown = self.unknown_cause(unknown);
        let process_at = |open_ts| self.processes.at(pid, open_ts);
        if let Some(outcome) = self
            .flows
            .learn_cookie(key, pid, process_at, unknown, cookie, timestamp)
        {
            self.publish_upsert(outcome, now, out);
        }
    }

    /// Closes the rows an upsert displaced, then republishes the flow when its identity
    /// changed. A new flow whose owner has not settled is held instead, and a held flow is
    /// published as it is when it is released.
    fn publish_upsert(&mut self, outcome: UpsertOutcome, now: Instant, out: &mut Vec<FlowEvent>) {
        self.close_displaced(outcome.evicted, out);
        // A superseded row must close before the replacement opens, so consumers see a clean
        // boundary between the two sockets rather than an overlap.
        self.close_displaced(outcome.superseded, out);
        if !(outcome.inserted || outcome.attribution_changed || outcome.cookie_learned)
            || self.is_held(outcome.key)
        {
            return;
        }
        let Some(record) = self.flows.get(&outcome.key) else {
            return;
        };
        if outcome.inserted
            && let Some(hold) = self.hold.as_mut()
            && let Some(pid) = record.meta.owner.pid()
            && !hold.settled(pid, record.meta.open_ts)
        {
            let overflow = hold.hold_flow(outcome.key, pid, record.meta.open_ts, now);
            request_process_events();
            if let Some((key, held)) = overflow {
                // The DNS answers that may name the flow go before it.
                let dns = hold.take_dns_through(held.pid, held.open_ts);
                self.release(dns, vec![(key, held)], Release::Forced, None, out);
            }
            return;
        }
        out.push(FlowEvent::Opened(outcome.key, record.meta));
    }

    fn is_held(&self, key: FlowKey) -> bool {
        self.hold
            .as_ref()
            .is_some_and(|hold| hold.flow_key(key).is_some())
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
        let Some(key) = hold.flow_key(key) else {
            return;
        };
        if hold.flow_mut(&key).is_some_and(|held| held.closing)
            && let Some(held) = hold.take_flow(&key)
        {
            self.release_flow(key, held, Release::Forced, None, out);
        }
    }

    /// Marks a flow as finishing, and reports it unless the flow is held.
    fn finish(&mut self, key: FlowKey, out: &mut Vec<FlowEvent>) {
        if let Some(key) = self.flows.finish(&key) {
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
            BackendEvent::DnsResolved { pid, timestamp, .. } => (*pid, *timestamp),
            BackendEvent::DnsQuery(query) => {
                (query.caller.requesting_pid.unwrap_or(0), query.timestamp)
            }
            _ => return,
        };
        if let Some(hold) = self.hold.as_mut()
            && !hold.settled(pid, at)
            && self.processes.owner_at(pid, at) != Owner::Kernel
        {
            let overflow = hold.hold_dns(pid, at, now, event);
            request_process_events();
            if let Some(held) = overflow {
                self.release(vec![held], Vec::new(), Release::Forced, None, out);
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
                timestamp,
            } => out.push(FlowEvent::DnsResolvedWithMetadata {
                attribution: self.dns_requester(pid, timestamp),
                query: netmetrics_core::normalize_dns_name(&query),
                answers: answers.iter().map(ToString::to_string).collect(),
                ttl_ms: effective_dns_ttl(ttl_ms),
                observed_at: timestamp,
            }),
            BackendEvent::DnsQuery(query) => out.push(FlowEvent::DnsQuery(self.dns_query(query))),
            _ => {}
        }
    }

    /// Publishes what was held, DNS events first, since their answers name flows. `now` is
    /// when a release that is not forced happened.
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
            self.publish_dns(held.event, out);
        }
        for (key, held) in flows {
            self.release_flow(key, held, why, now, out);
        }
    }

    /// Publishes a held flow as the flow table now names it, with what it did while held.
    fn release_flow(
        &mut self,
        key: FlowKey,
        held: HeldFlow,
        why: Release,
        now: Option<Instant>,
        out: &mut Vec<FlowEvent>,
    ) {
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
                self.publish_released(record.key, meta, held, Release::Forced, None, out);
            }
            self.released_unsettled.remove(&record.key);
            if let Some(delta) = self.coalescer.take(&record.key) {
                out.push(FlowEvent::Bytes(record.key, delta));
            }
            publish_close(record, out);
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
    timestamp: u64,
}

/// Asks for the process events logged so far to be delivered now, so what is held settles
/// sooner.
fn request_process_events() {
    #[cfg(windows)]
    crate::platform::request_process_event_flush();
}

/// Publishes the close of the flow `record`, counting the owner it closed with.
fn publish_close(record: FlowRecord, out: &mut Vec<FlowEvent>) {
    ATTRIBUTION.flow_closed(&record.meta.owner);
    out.push(FlowEvent::Closed(record.key, record.meta));
}

/// The flow an event is about, for the five events keyed by one.
fn flow_key(event: &BackendEvent) -> Option<&FlowKey> {
    match event {
        BackendEvent::Opened { key, .. }
        | BackendEvent::CookieResolved { key, .. }
        | BackendEvent::Closed { key, .. }
        | BackendEvent::Finishing { key }
        | BackendEvent::Bytes { key, .. } => Some(key),
        BackendEvent::LocalEndpointClosed { .. }
        | BackendEvent::ProcessStarted(_)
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
