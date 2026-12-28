//! Reusable owner-table polling buffers, snapshot publication, and lifecycle events.

use super::tables::{ingest_tcp, ingest_tcp_listeners, ingest_udp, with_tcp_rows, with_udp_rows};
use super::{
    Reading, TcpOwnerSnapshot, TcpSeen, UdpBind, UdpOwnerSnapshot, store_tcp_socket_count,
};
use crate::filetime::steady_filetime;
use arc_swap::ArcSwap;
use netmetrics_core::{
    ATTRIBUTION, AttributionCounters, FlowKey, Protocol, SocketCookie, Timestamp,
};
use netmetrics_sys::{BackendEvent, EventSink};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long past the poll interval a table answers for, so that events timed while the next
/// poll reads and publishes its own still have one: a poll that starts late counts too.
const PUBLISH_MARGIN: Duration = Duration::from_millis(250);

/// First poll opens the row. Later polls only attach a cookie to a flow ETW already tracks.
pub(crate) fn tcp_table_event(
    seed: bool,
    key: FlowKey,
    pid: u32,
    cookie: SocketCookie,
    timestamp: Timestamp,
) -> BackendEvent {
    if seed {
        BackendEvent::Opened {
            key,
            pid,
            unknown: None,
            cookie: Some(cookie),
            timestamp,
            start_key: 0,
        }
    } else {
        BackendEvent::CookieResolved {
            key,
            pid,
            unknown: None,
            cookie: Some(cookie),
            timestamp,
        }
    }
}

pub(super) fn emit_tcp_table_row(
    sink: &EventSink,
    pending_seed: &mut HashSet<FlowKey>,
    seed: bool,
    key: FlowKey,
    row: TcpSeen,
    timestamp: Timestamp,
) {
    if sink.emit(tcp_table_event(seed, key, row.pid, row.cookie(), timestamp)) {
        pending_seed.remove(&key);
    } else if seed {
        pending_seed.insert(key);
    }
}

/// Supplies socket identity alongside the callback-driven ETW stream.
///
/// ETW owns flow lifecycle; this only reports identity. Steady state is silent, because an
/// unchanged connection re-reports the same timestamp, so the cost is one extra `Opened`
/// per TCP socket over its lifetime.
#[derive(Debug)]
pub(crate) struct CookiePoller {
    /// How long a table answers for after it was observed, or found still current.
    validity: Duration,
    seen_tcp: HashMap<FlowKey, TcpSeen>,
    pub(super) working_tcp: HashMap<FlowKey, TcpSeen>,
    working_listeners: HashMap<(IpAddr, u16), Option<TcpSeen>>,
    seen_udp: HashMap<(IpAddr, u16), UdpBind>,
    pub(super) working_udp: HashMap<(IpAddr, u16), UdpBind>,
    tcp_owners: Arc<ArcSwap<TcpOwnerSnapshot>>,
    udp_owners: Arc<ArcSwap<UdpOwnerSnapshot>>,
    /// The snapshots published before the current ones, which no reader held any more:
    /// the next poll fills them again instead of allocating.
    spare_tcp: Option<TcpOwnerSnapshot>,
    spare_udp: Option<UdpOwnerSnapshot>,
    /// False until the first successful TCP poll has seeded existing connections.
    tcp_seeded: bool,
    /// First-poll opens rejected by the bounded control channel are retried.
    pending_tcp_seed: HashSet<FlowKey>,
    /// The connections the IP Helper fallback announced before ETW started, until the
    /// first successful poll has closed the ones that ended in between.
    pub(super) fallback_tcp: HashSet<FlowKey>,
    /// UDP closes the channel rejected, oldest first, retried on later polls.
    /// A lost one may leave its flows open until the idle timeout: only TCPIP
    /// tells of a UDP close too, on the builds it is read on, and only of a socket
    /// it saw bound.
    pub(super) pending_udp_closes: Vec<PendingUdpClose>,
}

/// Bound on [`CookiePoller::pending_udp_closes`]; the oldest are dropped first.
const PENDING_UDP_CLOSE_CAPACITY: usize = 4_096;

#[derive(Clone, Copy, Debug)]
pub(super) struct PendingUdpClose {
    pub(super) key: (IpAddr, u16),
    pub(super) cookie: Option<SocketCookie>,
}

impl PendingUdpClose {
    fn event(self) -> BackendEvent {
        BackendEvent::LocalEndpointClosed {
            protocol: Protocol::Udp,
            local_addr: self.key.0,
            local_port: self.key.1,
            cookie: self.cookie,
        }
    }
}

impl CookiePoller {
    /// `fallback_tcp` is what the IP Helper fallback announced while ETW was down
    /// ([`Self::close_ended_fallback_flows`]), and empty when ETW started at once.
    pub(crate) fn new(
        tcp_owners: Arc<ArcSwap<TcpOwnerSnapshot>>,
        udp_owners: Arc<ArcSwap<UdpOwnerSnapshot>>,
        poll_interval: Duration,
        fallback_tcp: HashSet<FlowKey>,
    ) -> Self {
        Self {
            validity: poll_interval.saturating_add(PUBLISH_MARGIN),
            seen_tcp: HashMap::new(),
            working_tcp: HashMap::new(),
            working_listeners: HashMap::new(),
            seen_udp: HashMap::new(),
            working_udp: HashMap::new(),
            tcp_owners,
            udp_owners,
            spare_tcp: None,
            spare_udp: None,
            tcp_seeded: false,
            pending_tcp_seed: HashSet::new(),
            fallback_tcp,
            pending_udp_closes: Vec::new(),
        }
    }

    /// Closes the connections the IP Helper fallback announced that the table read into
    /// `working_tcp` no longer lists as established.
    ///
    /// The fallback closes a connection when a poll stops listing it, and ETW when its
    /// disconnect event arrives. A connection that ended after the fallback's last poll
    /// and before the ETW session started is seen by neither, and this poller otherwise
    /// only ever opens TCP flows, so its flow would stay open. One that is still
    /// established is ETW's to close from here on, and is forgotten. A close the channel
    /// rejects is kept for the next poll.
    pub(super) fn close_ended_fallback_flows(&mut self, sink: &EventSink, at: Instant) {
        let working = &self.working_tcp;
        self.fallback_tcp.retain(|key| {
            let established = working.get(key).is_some_and(|seen| seen.established);
            !established
                && !sink.emit(BackendEvent::Closed {
                    pid: 0,
                    key: *key,
                    at,
                })
        });
    }

    /// Reports identity for every socket whose timestamp differs from the last reported.
    ///
    /// A tuple that disappears is forgotten, so its reappearance is reported again.
    /// The first successful poll emits `Opened` for established and close-wait rows
    /// so a connection the process still holds is tracked before its next byte.
    /// Other states stay in the owner map and emit `CookieResolved`, which never
    /// creates a flow. Later polls only attach a cookie.
    ///
    /// TCP and UDP tables are polled independently: a UDP failure does not imply every bind
    /// disappeared, and does not roll back a successful TCP poll.
    ///
    /// `tcp` and `udp` say whether to read each table. One that need not be read, because no
    /// event of its protocol came since the last call, is still current: the snapshot
    /// published of it answers for as long after now as a new one would, so that the first
    /// event after a quiet spell finds its socket's owner. A failed read extends nothing.
    pub(crate) fn poll(
        &mut self,
        sink: &EventSink,
        timestamp: Timestamp,
        tcp: bool,
        udp: bool,
    ) -> Result<(), String> {
        let tcp = if tcp {
            AttributionCounters::count(&ATTRIBUTION.tcp_owner_polls);
            self.poll_tcp(sink, timestamp)
        } else {
            let current = self.tcp_owners.load();
            current
                .owners
                .extend(steady_filetime(Instant::now()), self.validity);
            Ok(())
        };
        let udp = if udp {
            AttributionCounters::count(&ATTRIBUTION.udp_owner_polls);
            self.poll_udp(sink)
        } else {
            let current = self.udp_owners.load();
            current
                .binds
                .extend(steady_filetime(Instant::now()), self.validity);
            Ok(())
        };
        match (tcp, udp) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Err(tcp_error), Err(udp_error)) => Err(format!("tcp: {tcp_error}; udp: {udp_error}")),
        }
    }

    pub(crate) fn pending_tcp(&self) -> bool {
        !self.pending_tcp_seed.is_empty() || !self.fallback_tcp.is_empty()
    }

    pub(crate) fn pending_udp(&self) -> bool {
        !self.pending_udp_closes.is_empty()
    }

    fn poll_tcp(&mut self, sink: &EventSink, timestamp: Timestamp) -> Result<(), String> {
        // Every row returned below was observed no earlier than this point. An event at or
        // before this boundary therefore occurred while a returned socket was still alive.
        let valid_through = Instant::now();
        with_tcp_rows(|rows4, rows6| {
            self.working_tcp.clear();
            self.working_listeners.clear();
            ingest_tcp(rows4, &mut self.working_tcp);
            ingest_tcp(rows6, &mut self.working_tcp);
            ingest_tcp_listeners(rows4, &mut self.working_listeners);
            ingest_tcp_listeners(rows6, &mut self.working_listeners);
        })?;
        let read = Instant::now();
        let reading = Reading::over(valid_through, read);
        // Before the rows are announced: a tuple the fallback listed that now belongs to
        // another connection is then opened under its new cookie, not closed.
        self.close_ended_fallback_flows(sink, timestamp.at);
        let seed = !self.tcp_seeded;
        for (key, seen) in &self.working_tcp {
            let needs_seed = seen.established && (seed || self.pending_tcp_seed.contains(key));
            if !needs_seed
                && self
                    .seen_tcp
                    .get(key)
                    .is_some_and(|previous| previous.created == seen.created)
            {
                continue;
            }
            emit_tcp_table_row(
                sink,
                &mut self.pending_tcp_seed,
                needs_seed,
                *key,
                *seen,
                timestamp,
            );
        }
        self.tcp_seeded = true;
        self.pending_tcp_seed
            .retain(|key| self.working_tcp.contains_key(key));
        let established = self
            .working_tcp
            .values()
            .filter(|seen| seen.established)
            .count();
        let count = u32::try_from(established).unwrap_or(u32::MAX);
        store_tcp_socket_count(count);
        publish(&self.tcp_owners, &mut self.spare_tcp, |next, previous| {
            next.refresh(
                previous,
                &self.working_tcp,
                &self.working_listeners,
                reading,
                read,
                self.validity,
            );
        });
        std::mem::swap(&mut self.seen_tcp, &mut self.working_tcp);
        self.working_tcp.clear();
        Ok(())
    }

    fn poll_udp(&mut self, sink: &EventSink) -> Result<(), String> {
        let valid_through = Instant::now();
        with_udp_rows(|rows4, rows6| {
            self.working_udp.clear();
            ingest_udp(rows4, &mut self.working_udp);
            ingest_udp(rows6, &mut self.working_udp);
        })?;
        let read = Instant::now();
        let reading = Reading::over(valid_through, read);
        for (key, previous) in &self.seen_udp {
            if self.working_udp.contains_key(key) {
                continue;
            }
            let cookie = match previous {
                UdpBind::Unique(endpoint) => Some(endpoint.cookie()),
                UdpBind::OneProcess(_) | UdpBind::Ambiguous => None,
            };
            self.pending_udp_closes
                .push(PendingUdpClose { key: *key, cookie });
        }
        self.emit_udp_closes(sink);
        publish(&self.udp_owners, &mut self.spare_udp, |next, previous| {
            next.binds.refresh(
                &previous.binds,
                &self.working_udp,
                reading,
                read,
                self.validity,
            );
        });
        std::mem::swap(&mut self.seen_udp, &mut self.working_udp);
        self.working_udp.clear();
        Ok(())
    }

    /// Emits pending UDP closes in order, keeping those the channel rejects.
    pub(super) fn emit_udp_closes(&mut self, sink: &EventSink) {
        let working = &self.working_udp;
        // Once a new socket binds the endpoint, a late close would also end
        // its flows that carry no cookie yet.
        self.pending_udp_closes
            .retain(|close| !working.contains_key(&close.key));
        let mut accepting = true;
        self.pending_udp_closes.retain(|close| {
            accepting = accepting && sink.emit(close.event());
            !accepting
        });
        let excess = self
            .pending_udp_closes
            .len()
            .saturating_sub(PENDING_UDP_CLOSE_CAPACITY);
        self.pending_udp_closes.drain(..excess);
    }
}

/// Publishes the snapshot `fill` writes over `spare` from the one `slot` holds, and keeps
/// the one it replaces as the next spare when no reader holds it any more. `fill` must
/// overwrite everything a spare holds.
pub(super) fn publish<S: Default>(
    slot: &ArcSwap<S>,
    spare: &mut Option<S>,
    fill: impl FnOnce(&mut S, &S),
) {
    let mut next = spare.take().unwrap_or_default();
    // The guard is dropped before the swap: one still held would keep the replaced
    // snapshot shared, and it could never be reused.
    fill(&mut next, &slot.load());
    let replaced = slot.swap(Arc::new(next));
    *spare = Arc::try_unwrap(replaced).ok();
}
