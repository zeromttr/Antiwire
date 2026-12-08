//! New flows, and the DNS events of their processes, held until their owner settles.
//!
//! On Windows a flow's events and its process's start come from different ETW sessions,
//! each delivered on its own timer. A flow that opens just after its process started can
//! reach the collector before that start, while the process table still holds the
//! process that had the PID before. The flow would be published under that process, and
//! a flow that closes at once would stay so. The collector therefore holds a new flow's
//! events, and the DNS events of a process it cannot yet name, until the process events
//! have caught up with the flow, or for at most the backend's hold.
//!
//! On a quiet host no process event comes after most flows, so most holds run their full
//! limit and end `Expired`.

use netmetrics_core::expiring_map::ExpiringMap;
use netmetrics_core::{AttributionCounters, ByteDelta, FlowKey};
use netmetrics_sys::BackendEvent;
use std::collections::VecDeque;
use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

/// Most flows held at once. When it is full the flow held longest is released.
const MAX_HELD_FLOWS: usize = 4_096;
/// Most DNS events held at once. When it is full the one held longest is released.
const MAX_HELD_DNS: usize = 1_024;

/// A flow whose events are held, and what it did while held.
#[derive(Clone, Copy, Debug)]
pub(super) struct HeldFlow {
    /// The PID its events named.
    pub(super) pid: u32,
    /// When it opened, in Unix epoch milliseconds.
    pub(super) open_ts: u64,
    /// When the hold began.
    pub(super) since: Instant,
    /// Bytes whose coalescing interval ended while it was held.
    pub(super) bytes: ByteDelta,
    /// Whether its connection stopped being established while it was held.
    pub(super) finishing: bool,
    /// Whether it closed while held. The close waits in the flow table, so a start that
    /// arrives in the meantime still renames it.
    pub(super) closing: bool,
}

/// A DNS event held until the process that sent it can be named.
#[derive(Debug)]
pub(super) struct HeldDns {
    /// The PID that sent it.
    pub(super) pid: u32,
    /// When it was sent, in Unix epoch milliseconds.
    pub(super) at: u64,
    /// When the hold began.
    pub(super) since: Instant,
    pub(super) event: BackendEvent,
}

/// Why something held was released.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Release {
    /// Its owner settled.
    Settled,
    /// The hold's limit ran out.
    Expired,
    /// The hold was full, the flow ended another way, or the backend stopped.
    Forced,
}

/// What is held, and how far the process events have come.
#[derive(Debug)]
pub(super) struct Hold {
    limit: Duration,
    flows: ExpiringMap<FlowKey, HeldFlow>,
    dns: VecDeque<HeldDns>,
    /// How far the source of process events has delivered, in Unix epoch milliseconds,
    /// as its own [`BackendEvent::ProcessEventsReached`] says.
    process_events_reach: u64,
    /// The times the process session lost an event in, from the lost event's time to the
    /// later of the progress that said so and the hold's limit after the loss. Progress
    /// does not settle anything in them.
    lost: Option<RangeInclusive<u64>>,
    /// Where releases are counted.
    counters: &'static AttributionCounters,
}

impl Hold {
    /// Holds for at most `limit`, counting releases into `counters`.
    pub(super) fn new(limit: Duration, counters: &'static AttributionCounters) -> Self {
        Self {
            limit,
            flows: ExpiringMap::new(MAX_HELD_FLOWS),
            dns: VecDeque::new(),
            process_events_reach: 0,
            lost: None,
            counters,
        }
    }

    /// Counts a release, and how long the hold lasted when it was not forced.
    pub(super) fn count_release(&self, why: Release, since: Instant, now: Option<Instant>) {
        AttributionCounters::count(match why {
            Release::Settled => &self.counters.holds_settled,
            Release::Expired => &self.counters.holds_expired,
            Release::Forced => &self.counters.holds_forced,
        });
        if let Some(now) = now {
            self.counters.held_for(now.saturating_duration_since(since));
        }
    }

    /// Counts a flow released when the limit ran out that was renamed later.
    pub(super) fn count_corrected_late(&self) {
        AttributionCounters::count(&self.counters.holds_corrected_late);
    }

    /// Whether something `pid` did at `at` can be named now.
    ///
    /// A PID in the process table is not enough: the table may still hold the process that
    /// had the PID before, while the start of the one that has it now waits in the process
    /// session. So something is settled only once that session says it has delivered what
    /// it logged up to then ([`Self::reached`]). The session writes the events of every CPU
    /// to one buffer, so it delivers them in the order their space in it was taken (see
    /// `etw_trace_properties`). Process events that come with the flows, from the kernel
    /// session, say nothing about how far the process session has come, and move nothing.
    /// Nor does a stop: its time is the process's exit time, on another clock than the
    /// flows', and the session's own progress after the stop covers it. A start for the PID
    /// itself, from any source, settles it too when the table then names that start for the
    /// time ([`Self::take_started`]). The session may lose an event: its queue has no room
    /// for it, it does not decode, or it is a start that names no image. A start among
    /// those would leave the flows of its process named for the process before, so the
    /// progress does not settle what happened from the lost event's time to the hold's
    /// limit after it, or to the progress that reported the loss if that is later: it waits
    /// out the hold and ends `Expired`. Something later is settled by the progress like
    /// anything else, and so may still be named for the process before, as it is after a
    /// start ETW itself lost (`EventsLost`), which the session does not see at all. Commit
    /// 11's TCPIP source carries each flow's process start key, which turns this into an
    /// exact check: the flow is settled once the start with its key is in the table.
    pub(super) fn settled(&self, pid: u32, at: u64) -> bool {
        pid == 0 || vouched(self.process_events_reach, self.lost.as_ref(), at)
    }

    /// Notes that the process session delivered what it logged up to `at`, having lost an
    /// event at `lost_since` and none earlier since it last said, if it lost any. Returns
    /// whether that is further than it had come.
    pub(super) fn reached(&mut self, at: u64, lost_since: Option<u64>) -> bool {
        if let Some(since) = lost_since {
            let limit_ms = u64::try_from(self.limit.as_millis()).unwrap_or(u64::MAX);
            let mut lost = since..=at.max(since.saturating_add(limit_ms));
            // A loss within the one before extends it. One after it replaces it: only the
            // latest is kept.
            if let Some(before) = self.lost.as_ref().filter(|before| *before.end() >= since) {
                lost = since.min(*before.start())..=(*lost.end()).max(*before.end());
            }
            self.lost = Some(lost);
        }
        let advanced = at > self.process_events_reach;
        self.process_events_reach = self.process_events_reach.max(at);
        advanced
    }

    /// Holds the flow at `key`, which `pid` opened at `open_ts`, from `now`. Returns the
    /// flow released to make room.
    pub(super) fn hold_flow(
        &mut self,
        key: FlowKey,
        pid: u32,
        open_ts: u64,
        now: Instant,
    ) -> Option<(FlowKey, HeldFlow)> {
        let held = HeldFlow {
            pid,
            open_ts,
            since: now,
            bytes: ByteDelta::default(),
            finishing: false,
            closing: false,
        };
        self.flows.insert(key, held, now + self.limit)
    }

    /// Holds `event`, which `pid` sent at `at`, from `now`. Returns the event released to
    /// make room.
    pub(super) fn hold_dns(
        &mut self,
        pid: u32,
        at: u64,
        now: Instant,
        event: BackendEvent,
    ) -> Option<HeldDns> {
        let released = (self.dns.len() >= MAX_HELD_DNS)
            .then(|| self.dns.pop_front())
            .flatten();
        self.dns.push_back(HeldDns {
            pid,
            at,
            since: now,
            event,
        });
        released
    }

    /// The held flow tracked for `key`: under `key` or, between two hosts, its reverse,
    /// as the flow table finds it.
    pub(super) fn flow_key(&self, key: FlowKey) -> Option<FlowKey> {
        if self.flows.contains_key(&key) {
            Some(key)
        } else if !key.stays_on_host() && self.flows.contains_key(&key.reverse()) {
            Some(key.reverse())
        } else {
            None
        }
    }

    pub(super) fn flow_mut(&mut self, key: &FlowKey) -> Option<&mut HeldFlow> {
        self.flows.get_mut(key)
    }

    pub(super) fn take_flow(&mut self, key: &FlowKey) -> Option<HeldFlow> {
        self.flows.remove(key)
    }

    /// Takes the DNS events `pid` sent up to `at`.
    pub(super) fn take_dns_through(&mut self, pid: u32, at: u64) -> Vec<HeldDns> {
        self.take_dns(|held| held.pid == pid && held.at <= at)
    }

    /// Takes the flows and DNS events whose limit ran out by `now`.
    pub(super) fn take_expired(
        &mut self,
        now: Instant,
    ) -> (Vec<HeldDns>, Vec<(FlowKey, HeldFlow)>) {
        let limit = self.limit;
        let dns = self.take_dns(|held| held.since + limit <= now);
        (dns, self.flows.pop_expired(now).collect())
    }

    /// Takes the flows and DNS events the process session has now delivered the process
    /// events for ([`Self::settled`]).
    pub(super) fn take_reached(&mut self) -> (Vec<HeldDns>, Vec<(FlowKey, HeldFlow)>) {
        let reach = self.process_events_reach;
        let lost = self.lost.clone();
        self.take_where(|_, at| vouched(reach, lost.as_ref(), at))
    }

    /// Takes the flows and DNS events of `pid` that `settles` says its start settled, given
    /// when they happened.
    pub(super) fn take_started(
        &mut self,
        pid: u32,
        settles: impl Fn(u64) -> bool,
    ) -> (Vec<HeldDns>, Vec<(FlowKey, HeldFlow)>) {
        self.take_where(|held_pid, at| held_pid == pid && settles(at))
    }

    /// Takes the flows and DNS events `ready` picks, given the PID and the time of each.
    fn take_where(
        &mut self,
        ready: impl Fn(u32, u64) -> bool,
    ) -> (Vec<HeldDns>, Vec<(FlowKey, HeldFlow)>) {
        let dns = self.take_dns(|held| ready(held.pid, held.at));
        let mut flows = Vec::new();
        self.flows.retain(|key, held, _| {
            let release = ready(held.pid, held.open_ts);
            if release {
                flows.push((*key, *held));
            }
            !release
        });
        flows.sort_unstable_by_key(|(_, held)| held.since);
        (dns, flows)
    }

    /// Takes everything held.
    pub(super) fn take_all(&mut self) -> (Vec<HeldDns>, Vec<(FlowKey, HeldFlow)>) {
        let dns = self.dns.drain(..).collect();
        let mut flows: Vec<_> = self.flows.drain().collect();
        flows.sort_unstable_by_key(|(_, held)| held.since);
        (dns, flows)
    }

    fn take_dns(&mut self, release: impl Fn(&HeldDns) -> bool) -> Vec<HeldDns> {
        let mut taken = Vec::new();
        for held in std::mem::take(&mut self.dns) {
            if release(&held) {
                taken.push(held);
            } else {
                self.dns.push_back(held);
            }
        }
        taken
    }
}

/// Whether the process session's progress, `reach`, settles what happened at `at`, given
/// the times it `lost` an event in ([`Hold::settled`]).
fn vouched(reach: u64, lost: Option<&RangeInclusive<u64>>, at: u64) -> bool {
    at <= reach && !lost.is_some_and(|lost| lost.contains(&at))
}
