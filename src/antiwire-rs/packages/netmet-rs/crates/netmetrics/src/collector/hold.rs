//! New flows, and the DNS events of their processes, held until their owner settles.
//!
//! On Windows a flow's events and its process's start come from different ETW sessions,
//! each delivered on its own timer. A flow that opens just after its process started can
//! reach the collector before that start, while the process table still holds the
//! process that had the PID before. The flow would be published under that process, and
//! a flow that closes at once would stay so. The collector therefore holds a new flow's
//! events, and the DNS events of a process it cannot yet name, until the process events
//! have caught up with the flow, or for at most the backend's hold. The hold's limit runs
//! only as far as the collector has applied the native events queued by then: behind a
//! backlog, the events that settle what it holds may still be queued.
//!
//! A flow whose source names the start key of the process that opened it (Windows TCPIP)
//! is settled by that key instead, once the process table holds the start with it, and is
//! named for that start whatever the time says. While the table knows no key of the
//! flow's PID (a process that started before the collector, when the rundown that names
//! those was refused or lost), the key matches against nothing and the flow waits for the
//! progress like one without a key. Those flows, on a quiet host where no process event
//! comes after most of them, run their hold's full limit and end `Expired`.
//!
//! A flow whose events named no process, or the kernel, which sends for others, is held for
//! its key too, under PID 0, while keys are given: only the source of keys may still say
//! whose it is, and a flow that closed under no one would stay so.
//!
//! What is held is looked up by PID and released in the order it was held, so the work an
//! event costs follows what its own process holds, not everything held. That matters most
//! when the hold is full, which is when the collector is behind. Two things still pass over
//! all of it: the process session's progress ([`Hold::take_reached`]), which may settle
//! anything, and a change in whether start keys are given ([`Hold::expect_keys`]).

use netmetrics_core::expiring_map::ExpiringMap;
use netmetrics_core::{
    AttributionCounters, ByteDelta, FlowKey, PROCESS_CLOCK_SKEW_MS, Protocol, start_keys_agree,
};
use netmetrics_sys::BackendEvent;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

/// How long before a held flow's time a process may have started, by its creation time, and
/// still settle the flow with its start, and how long before it a UDP socket may have been
/// bound and still give the flow its process's key ([`Hold::bound_flows`]). Also how long
/// before or after a flow whose events named no process its UDP socket may have been bound,
/// and still give it the process. None of them says anything of what the PID, or the port,
/// did later: the process may have stopped and another taken the PID before the flow, with
/// its start still to come. In the elevated runs a PID went through three processes 125 ms
/// apart, and the first one's start was given the flows of the third. That is the fastest
/// turnover of a PID those runs showed, not a bound Windows gives; this allows less than
/// half of it. A flow further from the start or the bind waits for the progress, its key, or
/// the limit.
pub(super) const SETTLE_AFTER_START_MS: u64 = 50;

/// Most flows held at once. When it is full the flow held longest is released.
const MAX_HELD_FLOWS: usize = 4_096;
/// Most DNS events held at once. When it is full the one held longest is released. Each
/// name asked gives about 15 events (Windows DNS-Client), and eight processes asking at once
/// held more than 1,024 within the hold's 300 ms.
const MAX_HELD_DNS: usize = 8_192;

/// Whether a held flow waits for its start key rather than the process events' progress
/// ([`Hold::take_reached`]), while it has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum KeyWait {
    /// It does not: the progress settles it.
    No,
    /// It does.
    Waits,
    /// It does, and the source of keys was asked again to deliver what it logged
    /// ([`Hold::ask_again_for_keys`]).
    AskedAgain,
}

/// A flow whose events are held, and what it did while held.
#[derive(Clone, Copy, Debug)]
pub(super) struct HeldFlow {
    /// The PID its events named, or zero when they named none or the kernel.
    pub(super) pid: u32,
    /// The start key of the process that opened it, or zero when unknown.
    pub(super) start_key: u64,
    /// When it opened, in Unix epoch milliseconds.
    pub(super) open_ts: u64,
    /// When the hold began.
    pub(super) since: Instant,
    /// Bytes whose coalescing interval ended while it was held.
    pub(super) bytes: ByteDelta,
    /// Whether its connection stopped being established while it was held.
    pub(super) finishing: bool,
    /// Whether it waits for its start key.
    pub(super) key_wait: KeyWait,
    /// Whether it closed while held. The close waits in the flow table, so a start that
    /// arrives in the meantime still renames it.
    pub(super) closing: bool,
}

impl HeldFlow {
    /// Whether it still waits for its start key: it was held to wait for one, and has none.
    fn waits_for_key(&self) -> bool {
        self.key_wait != KeyWait::No && self.start_key == 0
    }

    /// Ends its wait for its key when it still waits, counted into `counters` as one that
    /// ended otherwise.
    fn stop_waiting(&mut self, counters: &AttributionCounters) {
        if self.waits_for_key() {
            self.key_wait = KeyWait::No;
            AttributionCounters::count(&counters.holds_awaited_key_other);
        }
    }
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

/// The DNS events held, in the order they were held, and which of them each PID sent.
#[derive(Debug, Default)]
struct DnsQueue {
    /// The number the next event held takes, one more than the event before it took.
    next: u64,
    events: BTreeMap<u64, HeldDns>,
    /// The numbers of the events each PID sent, ascending.
    of_pid: HashMap<u32, VecDeque<u64>>,
}

impl DnsQueue {
    fn len(&self) -> usize {
        self.events.len()
    }

    fn push(&mut self, held: HeldDns) {
        self.of_pid
            .entry(held.pid)
            .or_default()
            .push_back(self.next);
        self.events.insert(self.next, held);
        self.next += 1;
    }

    /// Takes the event held longest, if `due` says so.
    fn pop_first_if(&mut self, due: impl Fn(&HeldDns) -> bool) -> Option<HeldDns> {
        let (number, held) = self
            .events
            .first_entry()
            .filter(|first| due(first.get()))?
            .remove_entry();
        self.forget(held.pid, number);
        Some(held)
    }

    /// Takes the events of `pid` that `release` picks, the one held longest first.
    fn take_of(&mut self, pid: u32, release: impl Fn(&HeldDns) -> bool) -> Vec<HeldDns> {
        let Entry::Occupied(mut numbers) = self.of_pid.entry(pid) else {
            return Vec::new();
        };
        let mut taken = Vec::new();
        numbers.get_mut().retain(|number| {
            let picked = self.events.get(number).is_some_and(&release);
            if picked {
                taken.extend(self.events.remove(number));
            }
            !picked
        });
        if numbers.get().is_empty() {
            numbers.remove();
        }
        taken
    }

    /// Takes the events `release` picks, of any PID, the one held longest first.
    fn take_where(&mut self, release: impl Fn(&HeldDns) -> bool) -> Vec<HeldDns> {
        let picked: Vec<u64> = self
            .events
            .iter()
            .filter(|(_, held)| release(held))
            .map(|(number, _)| *number)
            .collect();
        let mut taken = Vec::with_capacity(picked.len());
        for number in picked {
            if let Some(held) = self.events.remove(&number) {
                self.forget(held.pid, number);
                taken.push(held);
            }
        }
        taken
    }

    /// Takes every event, the one held longest first.
    fn drain(&mut self) -> Vec<HeldDns> {
        self.of_pid.clear();
        std::mem::take(&mut self.events).into_values().collect()
    }

    /// Drops the event numbered `number` from those `pid` sent.
    fn forget(&mut self, pid: u32, number: u64) {
        let Entry::Occupied(mut numbers) = self.of_pid.entry(pid) else {
            return;
        };
        if let Ok(at) = numbers.get().binary_search(&number) {
            numbers.get_mut().remove(at);
        }
        if numbers.get().is_empty() {
            numbers.remove();
        }
    }
}

/// Drops `key` from the held flows `pid` opened.
fn forget_flow(of_pid: &mut HashMap<u32, Vec<FlowKey>>, pid: u32, key: &FlowKey) {
    let Entry::Occupied(mut keys) = of_pid.entry(pid) else {
        return;
    };
    if let Some(at) = keys.get().iter().position(|held| held == key) {
        keys.get_mut().swap_remove(at);
    }
    if keys.get().is_empty() {
        keys.remove();
    }
}

/// Why something held was released. Public for the hold journal, which re-exports it under
/// `test-support`; in this private module it is reachable through that re-export alone, and
/// Rust cannot make an item public only when a feature is on without declaring it twice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Release {
    /// Its owner settled.
    Settled,
    /// The hold's limit ran out.
    Expired,
    /// The hold held as many flows as it can.
    FlowsFull,
    /// The hold held as many DNS events as it can.
    DnsFull,
    /// The flow ended another way.
    Ended,
    /// The backend stopped.
    Stopped,
}

#[cfg(feature = "test-support")]
impl Release {
    /// Every reason, in the order `as usize` numbers them.
    pub const ALL: [Self; 6] = [
        Self::Settled,
        Self::Expired,
        Self::FlowsFull,
        Self::DnsFull,
        Self::Ended,
        Self::Stopped,
    ];
}

/// What is held, and how far the process events have come.
#[derive(Debug)]
pub(super) struct Hold {
    limit: Duration,
    flows: ExpiringMap<FlowKey, HeldFlow>,
    /// The keys of the held flows each PID opened, in no order.
    flows_of_pid: HashMap<u32, Vec<FlowKey>>,
    /// The flows held to wait for their key, and when each hold began, the earliest first:
    /// those still to be asked for again ([`Self::ask_again_for_keys`]). A flow released
    /// since stays here until its turn comes.
    to_ask_again: VecDeque<(Instant, FlowKey)>,
    dns: DnsQueue,
    /// How far the source of process events has delivered, in Unix epoch milliseconds,
    /// as its own [`BackendEvent::ProcessEventsReached`] says.
    process_events_reach: u64,
    /// The times the process session lost an event in, from the lost event's time to the
    /// later of the progress that said so and the hold's limit after the loss. Progress
    /// does not settle anything in them.
    lost: Option<RangeInclusive<u64>>,
    /// Whether the source of start keys gives them now ([`BackendEvent::StartKeys`]).
    keys_expected: bool,
    /// Where releases are counted.
    counters: &'static AttributionCounters,
}

impl Hold {
    /// Holds for at most `limit`, counting releases into `counters`.
    pub(super) fn new(limit: Duration, counters: &'static AttributionCounters) -> Self {
        Self {
            limit,
            flows: ExpiringMap::new(MAX_HELD_FLOWS),
            flows_of_pid: HashMap::new(),
            to_ask_again: VecDeque::new(),
            dns: DnsQueue::default(),
            process_events_reach: 0,
            lost: None,
            keys_expected: false,
            counters,
        }
    }

    /// Notes whether the source of start keys gives them from now on.
    ///
    /// When they stop being given, a flow that waits for its key with none stops waiting,
    /// counted apart, and the process events' progress settles it as any other.
    pub(super) fn expect_keys(&mut self, expected: bool) {
        self.keys_expected = expected;
        if expected {
            return;
        }
        self.flows.retain(|_, held, _| {
            held.stop_waiting(self.counters);
            true
        });
    }

    /// Whether the source of start keys gives them now.
    pub(super) fn keys_expected(&self) -> bool {
        self.keys_expected
    }

    /// Counts a release, and how long the hold lasted when the release has a time.
    pub(super) fn count_release(&self, why: Release, since: Instant, now: Option<Instant>) {
        AttributionCounters::count(match why {
            Release::Settled => &self.counters.holds_settled,
            Release::Expired => &self.counters.holds_expired,
            Release::FlowsFull => &self.counters.holds_flows_full,
            Release::DnsFull => &self.counters.holds_dns_full,
            Release::Ended => &self.counters.holds_ended,
            Release::Stopped => &self.counters.holds_stopped,
        });
        if let Some(now) = now {
            self.counters.held_for(now.saturating_duration_since(since));
        }
    }

    /// Counts how `held`, released for `why`, ended its wait for its key, if it waited.
    pub(super) fn count_awaited(&self, held: &HeldFlow, why: Release) {
        if held.key_wait == KeyWait::No {
            return;
        }
        AttributionCounters::count(match why {
            Release::Settled => &self.counters.holds_awaited_key_settled,
            Release::Expired => &self.counters.holds_awaited_key_expired,
            Release::FlowsFull | Release::DnsFull | Release::Ended | Release::Stopped => {
                &self.counters.holds_awaited_key_other
            }
        });
    }

    /// Counts a flow released when the limit ran out that was renamed later.
    pub(super) fn count_corrected_late(&self) {
        AttributionCounters::count(&self.counters.holds_corrected_late);
    }

    /// Whether something `pid` did at `at` can be named now. `keyed` is what the process
    /// table says of the start key of the process that did it
    /// (`StartKeyMatch::settled`), or `Some(false)` for one that waits for its key: when it
    /// holds that start, it is settled; when it holds starts of `pid` with other keys only, it is not, and waits for its own start.
    /// When the key is unknown, or no start of `pid` in the table has one (a process
    /// started before the collector, until a rundown gives running processes their keys),
    /// it is settled as follows.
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
    /// time and the process was created near it ([`Self::take_started`]), unless the flow
    /// waits for its key. The session may lose an event: its queue has no room
    /// for it, it does not decode, or it is a start that names no image. A start among
    /// those would leave the flows of its process named for the process before, so the
    /// progress does not settle what happened from the lost event's time to the hold's
    /// limit after it, or to the progress that reported the loss if that is later: it waits
    /// out the hold and ends `Expired`. Something later is settled by the progress like
    /// anything else, and so may still be named for the process before, as it is after a
    /// start ETW itself lost (`EventsLost`), which the session does not see at all.
    pub(super) fn settled(&self, pid: u32, at: u64, keyed: Option<bool>) -> bool {
        keyed.unwrap_or_else(|| vouched(pid, self.process_events_reach, self.lost.as_ref(), at))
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

    /// Holds the flow at `key`, which `pid` (zero when its events named no process, or the
    /// kernel), by the process with start key `start_key` (zero when unknown), opened at
    /// `open_ts`, from `now`, waiting for its key rather than the progress when `awaits_key`.
    /// Returns the flow released to make room.
    pub(super) fn hold_flow(
        &mut self,
        key: FlowKey,
        (pid, start_key, open_ts): (u32, u64, u64),
        awaits_key: bool,
        now: Instant,
    ) -> Option<(FlowKey, HeldFlow)> {
        if awaits_key {
            AttributionCounters::count(&self.counters.holds_awaited_key);
            // A UDP socket is bound before its first datagram, so what was asked for when
            // that came includes its bind.
            if key.protocol == Protocol::Tcp {
                self.to_ask_again.push_back((now, key));
            }
        }
        if let Some(before) = self.flows.remove(&key) {
            forget_flow(&mut self.flows_of_pid, before.pid, &key);
        }
        self.flows_of_pid.entry(pid).or_default().push(key);
        let held = HeldFlow {
            pid,
            start_key,
            open_ts,
            since: now,
            bytes: ByteDelta::default(),
            finishing: false,
            closing: false,
            key_wait: if awaits_key {
                KeyWait::Waits
            } else {
                KeyWait::No
            },
        };
        let released = self.flows.insert(key, held, now + self.limit);
        if let Some((key, held)) = &released {
            forget_flow(&mut self.flows_of_pid, held.pid, key);
        }
        released
    }

    /// Whether a flow that waits for its key, still without one, has waited half the limit
    /// by `now` and was not asked for again yet: each is asked for once more, so a key the
    /// source logged after the flush its hold asked for still comes in time. Marks them.
    pub(super) fn ask_again_for_keys(&mut self, now: Instant) -> bool {
        let half = self.limit / 2;
        let mut ask = false;
        while let Some((since, key)) = self
            .to_ask_again
            .front()
            .copied()
            .filter(|(since, _)| *since + half <= now)
        {
            self.to_ask_again.pop_front();
            // The flow may have been released since, and another held under its key. One
            // held while keys were given, that then stopped being given, waits no more.
            if let Some(held) = self.flows.get_mut(&key).filter(|held| {
                held.since == since && held.waits_for_key() && held.key_wait == KeyWait::Waits
            }) {
                held.key_wait = KeyWait::AskedAgain;
                AttributionCounters::count(&self.counters.holds_awaited_key_asked_again);
                ask = true;
            }
        }
        ask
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
            .then(|| self.dns.pop_first_if(|_| true))
            .flatten();
        self.dns.push(HeldDns {
            pid,
            at,
            since: now,
            event,
        });
        released
    }

    /// The held flow tracked for `key`: under `key` or, where that may match
    /// ([`FlowKey::may_match_reversed`]), its reverse, as the flow table finds it.
    pub(super) fn flow_key(&self, key: FlowKey) -> Option<FlowKey> {
        if self.flows.contains_key(&key) {
            Some(key)
        } else if key.may_match_reversed() && self.flows.contains_key(&key.reverse()) {
            Some(key.reverse())
        } else {
            None
        }
    }

    /// Where releases are counted.
    pub(super) fn counters(&self) -> &'static AttributionCounters {
        self.counters
    }

    /// The held UDP flows `pid` opened without a start key on `local_addr:local_port`, or on
    /// an address that wildcard covers, no earlier than `bound_at` (Unix ms) by more than the
    /// clocks can disagree and no later than [`SETTLE_AFTER_START_MS`] after it: those a
    /// socket bound there then may have opened, the earliest opened first. A flow opened
    /// longer after the bind may be a later process's, with the PID and the port of the one
    /// that bound, and is left to the progress and the time.
    pub(super) fn bound_flows(
        &self,
        local_addr: IpAddr,
        local_port: u16,
        pid: u32,
        bound_at: u64,
    ) -> Vec<FlowKey> {
        let mut bound: Vec<_> = self
            .flows_of_pid
            .get(&pid)
            .into_iter()
            .flatten()
            .filter_map(|key| Some((key, self.flows.get(key)?)))
            .filter(|(key, held)| {
                key.is_on(Protocol::Udp, local_addr, local_port)
                    && held.start_key == 0
                    && held.open_ts.saturating_add(PROCESS_CLOCK_SKEW_MS) >= bound_at
                    && held.open_ts <= bound_at.saturating_add(SETTLE_AFTER_START_MS)
            })
            .map(|(key, held)| (*key, held))
            .collect();
        bound.sort_unstable_by_key(|(_, held)| (held.open_ts, held.since));
        bound.into_iter().map(|(key, _)| key).collect()
    }

    /// The held flows whose events named no process, or the kernel, in no order.
    pub(super) fn unowned_flows(&self) -> impl Iterator<Item = &FlowKey> {
        self.flows_of_pid.get(&0).into_iter().flatten()
    }

    /// Whether the held flow at `key` is one whose events named no process, or the kernel.
    pub(super) fn is_unowned(&self, key: &FlowKey) -> bool {
        self.flows.get(key).is_some_and(|held| held.pid == 0)
    }

    /// Gives the held flow at `key`, whose events had named no process, to `pid`: it waits on
    /// for its key when `awaits_key`, and otherwise for the progress, as `pid`'s flows do.
    pub(super) fn own_flow(&mut self, key: FlowKey, pid: u32, awaits_key: bool) {
        let Some(held) = self.flows.get_mut(&key).filter(|held| held.pid == 0) else {
            return;
        };
        held.pid = pid;
        if !awaits_key {
            held.stop_waiting(self.counters);
        }
        forget_flow(&mut self.flows_of_pid, 0, &key);
        self.flows_of_pid.entry(pid).or_default().push(key);
    }

    pub(super) fn flow_mut(&mut self, key: &FlowKey) -> Option<&mut HeldFlow> {
        self.flows.get_mut(key)
    }

    pub(super) fn take_flow(&mut self, key: &FlowKey) -> Option<HeldFlow> {
        let held = self.flows.remove(key)?;
        forget_flow(&mut self.flows_of_pid, held.pid, key);
        Some(held)
    }

    /// Takes the DNS events `pid` sent up to `at`.
    pub(super) fn take_dns_through(&mut self, pid: u32, at: u64) -> Vec<HeldDns> {
        self.dns.take_of(pid, |held| held.at <= at)
    }

    /// Takes the flows and DNS events whose limit ran out by `applied`, when the collector
    /// last had applied every native event queued by then: the events that would settle
    /// them may be queued until then. The DNS events are held in the order of their holds'
    /// beginnings, so those due are the ones held longest.
    pub(super) fn take_expired(
        &mut self,
        applied: Instant,
    ) -> (Vec<HeldDns>, Vec<(FlowKey, HeldFlow)>) {
        let limit = self.limit;
        let dns =
            std::iter::from_fn(|| self.dns.pop_first_if(|held| held.since + limit <= applied))
                .collect();
        let flows: Vec<_> = self.flows.pop_expired(applied).collect();
        for (key, held) in &flows {
            forget_flow(&mut self.flows_of_pid, held.pid, key);
        }
        (dns, flows)
    }

    /// Takes the flows and DNS events the process session has now delivered the process
    /// events for ([`Self::settled`]), given what `keyed` says of each one's PID and start
    /// key. A flow that waits for its key, and has none, is not taken: the progress does not
    /// show its process's start key is in the table, and the start of the PID's next process
    /// may name it by time. Such a flow waits only while keys are given
    /// ([`Self::expect_keys`]).
    pub(super) fn take_reached(
        &mut self,
        keyed: impl Fn(u32, u64) -> Option<bool>,
    ) -> (Vec<HeldDns>, Vec<(FlowKey, HeldFlow)>) {
        let reach = self.process_events_reach;
        let lost = self.lost.clone();
        let ready = |pid, at, start_key| {
            keyed(pid, start_key).unwrap_or_else(|| vouched(pid, reach, lost.as_ref(), at))
        };
        let dns = self.dns.take_where(|held| ready(held.pid, held.at, 0));
        let mut flows = Vec::new();
        self.flows.retain(|key, held, _| {
            let release = !held.waits_for_key() && ready(held.pid, held.open_ts, held.start_key);
            if release {
                forget_flow(&mut self.flows_of_pid, held.pid, key);
                flows.push((*key, *held));
            }
            !release
        });
        flows.sort_unstable_by_key(|(_, held)| held.since);
        (dns, flows)
    }

    /// Takes the flows and DNS events of `pid` that `settles` says its start settled, given
    /// when they happened and the start key of their process (zero when unknown). A flow
    /// that waits for its key is not taken: the start may be an earlier process's of the PID,
    /// and its key says which.
    pub(super) fn take_started(
        &mut self,
        pid: u32,
        settles: impl Fn(u64, u64) -> bool,
    ) -> (Vec<HeldDns>, Vec<(FlowKey, HeldFlow)>) {
        let dns = self.dns.take_of(pid, |held| settles(held.at, 0));
        let settled: Vec<FlowKey> = self
            .flows_of_pid
            .get(&pid)
            .into_iter()
            .flatten()
            .filter(|key| {
                self.flows.get(key).is_some_and(|held| {
                    !held.waits_for_key() && settles(held.open_ts, held.start_key)
                })
            })
            .copied()
            .collect();
        let mut flows: Vec<_> = settled
            .into_iter()
            .filter_map(|key| Some((key, self.take_flow(&key)?)))
            .collect();
        flows.sort_unstable_by_key(|(_, held)| held.since);
        (dns, flows)
    }

    /// Notes that the held flow at `key`, if `pid` opened it, was opened by the process with
    /// start key `start_key`. Returns the key it is held under when it is. A flow keeps the
    /// first key it is given: another is another process's, on the same addresses.
    pub(super) fn key_flow(&mut self, key: FlowKey, pid: u32, start_key: u64) -> Option<FlowKey> {
        let key = self.flow_key(key)?;
        let held = self.flows.get_mut(&key).filter(|held| {
            held.pid == pid && start_key != 0 && start_keys_agree(held.start_key, start_key)
        })?;
        held.start_key = start_key;
        Some(key)
    }

    /// Takes everything held.
    pub(super) fn take_all(&mut self) -> (Vec<HeldDns>, Vec<(FlowKey, HeldFlow)>) {
        let dns = self.dns.drain();
        self.flows_of_pid.clear();
        self.to_ask_again.clear();
        let mut flows: Vec<_> = self.flows.drain().collect();
        flows.sort_unstable_by_key(|(_, held)| held.since);
        (dns, flows)
    }
}

/// Whether the process session's progress, `reach`, settles what `pid` did at `at`, given
/// the times it `lost` an event in ([`Hold::settled`]). PID 0 is no process's, and has no
/// start to wait for.
fn vouched(pid: u32, reach: u64, lost: Option<&RangeInclusive<u64>>, at: u64) -> bool {
    pid == 0 || (at <= reach && !lost.is_some_and(|lost| lost.contains(&at)))
}
