//! Kernel network event decoding, owner attribution, and diagnostic counters.

use super::tcpip_trace::TcpipOwners;
use crate::filetime::{event_unix_ms, on_system_clock};
use crate::owner_module::{TcpOwnerSnapshot, UdpOwnerSnapshot};
use arc_swap::ArcSwap;
use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::schema_locator::SchemaLocator;
use netmetrics_core::{
    ATTRIBUTION, AttributionCounters, ByteDelta, ClockLag, ClockLagGauge, FlowKey, LocalEndpoint,
    PROCESS_CLOCK_SKEW_MS, Protocol, UnknownCause, WINDOWS_SYSTEM_PID as SYSTEM_PID,
    expiring_map::ExpiringMap,
};
use netmetrics_sys::BackendEvent;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NetworkClass {
    Open {
        protocol: Protocol,
        ipv6: bool,
    },
    Close {
        protocol: Protocol,
        ipv6: bool,
    },
    Bytes {
        protocol: Protocol,
        ipv6: bool,
        received: bool,
    },
}

pub(super) fn classify_network_opcode(protocol: Protocol, opcode: u8) -> Option<NetworkClass> {
    // Each IPv6 opcode is its IPv4 counterpart plus 16.
    let ipv6 = opcode >= 26;
    match (protocol, if ipv6 { opcode - 16 } else { opcode }) {
        (Protocol::Tcp, 10 | 14) | (Protocol::Udp, 10) => Some(NetworkClass::Bytes {
            protocol,
            ipv6,
            received: false,
        }),
        (Protocol::Tcp | Protocol::Udp, 11) => Some(NetworkClass::Bytes {
            protocol,
            ipv6,
            received: true,
        }),
        // Accept (15) and Copy (18) report saddr as the local endpoint. Copy is
        // receive-side attribution, not additional wire bytes, so it opens rather
        // than adding a delta.
        (Protocol::Tcp, 12 | 15 | 16 | 18) => Some(NetworkClass::Open { protocol, ipv6 }),
        (Protocol::Tcp, 13) => Some(NetworkClass::Close { protocol, ipv6 }),
        _ => None,
    }
}

/// How long a connection-id mapping stays usable after its last observation.
///
/// Every event of a connection refreshes its mapping, so the window only has to
/// bridge the gaps between an event that carried a PID and the next one that
/// did not. When it lapses, the owner-module snapshot is the remaining fallback.
pub(super) const CONNID_RETENTION: Duration = Duration::from_secs(30);

/// Bound on retained connection-id mappings per transport.
pub(super) const CONNID_CACHE_CAPACITY: usize = 8_192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ConnIdEntry {
    pid: u32,
    key: FlowKey,
    cookie: Option<netmetrics_core::SocketCookie>,
}

/// Bounded `connid -> owner` memory for one transport.
///
/// Kernel network events carry a connection identifier that is stable across
/// every event of a connection, independent of address orientation and of the
/// owner-module poll window. A PID (and cookie) learned from any event of the
/// connection is applied to later events that miss their payload PID, so a
/// delayed or reordered byte event does not fall back to an unknown owner.
#[derive(Debug)]
pub(super) struct ConnIdCache {
    pub(super) entries: ExpiringMap<u64, ConnIdEntry>,
}

impl Default for ConnIdCache {
    fn default() -> Self {
        Self {
            entries: ExpiringMap::new(CONNID_CACHE_CAPACITY),
        }
    }
}

/// Owner evidence resolved for one network event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct NetworkAttribution {
    pub(super) pid: u32,
    pub(super) cookie: Option<netmetrics_core::SocketCookie>,
}

impl ConnIdCache {
    /// Resolves one event's owner and refreshes the connection's mapping.
    ///
    /// Payload identity stays authoritative; a per-event owner lookup is next,
    /// and the connection's remembered owner is the last resort. A cookie is
    /// attached even when the PID came from the payload, so a missed owner
    /// lookup cannot drop the socket identity of a known connection, but only
    /// from evidence about the selected owner: a cookie names one process's
    /// socket, and pairing it with another PID would read as a replaced socket.
    pub(super) fn observe(
        &mut self,
        connid: Option<u64>,
        key: &FlowKey,
        payload_pid: u32,
        owner: Option<(u32, Option<netmetrics_core::SocketCookie>)>,
        now: Instant,
    ) -> NetworkAttribution {
        self.entries.expire(now);
        let cached = connid.and_then(|connid| self.entries.get(&connid).copied());
        // A connid can be reused by a new socket after close. TCP must be the
        // same 5-tuple. One UDP socket keeps its connid across remotes, so the
        // local endpoint is enough.
        let same_flow = cached.is_some_and(|ConnIdEntry { key: stored, .. }| {
            if stored.protocol != key.protocol {
                false
            } else if stored.protocol == Protocol::Udp {
                let stored_local = (stored.local_addr, stored.local_port);
                stored_local == (key.local_addr, key.local_port)
                    || stored_local == (key.remote_addr, key.remote_port)
            } else {
                stored == *key || stored == key.reverse()
            }
        });
        // The System process sends for others, so a user owner, from the event's owner or
        // else the connection's, wins over it by any path; System is the owner only when
        // nothing names a user (#27).
        let mut pid = payload_pid;
        if pid == 0 || pid == SYSTEM_PID {
            let candidates = [
                owner.map_or(0, |(owner_pid, _)| owner_pid),
                cached.filter(|_| same_flow).map_or(0, |entry| entry.pid),
            ];
            let user = candidates
                .into_iter()
                .find(|&candidate| candidate != 0 && candidate != SYSTEM_PID);
            let any = candidates.into_iter().find(|&candidate| candidate != 0);
            pid = user.or(any.filter(|_| pid == 0)).unwrap_or(pid);
        }
        let mut cookie = owner
            .filter(|&(owner_pid, _)| owner_pid == pid)
            .and_then(|(_, cookie)| cookie);
        if cookie.is_none() {
            cookie = cached
                .filter(|entry| same_flow && entry.pid == pid)
                .and_then(|entry| entry.cookie);
        }
        if let Some(connid) = connid
            && pid > 0
        {
            let expires_at = now.checked_add(CONNID_RETENTION).unwrap_or(now);
            let entry = ConnIdEntry {
                pid,
                key: *key,
                cookie,
            };
            self.entries.insert(connid, entry, expires_at);
        }
        NetworkAttribution { pid, cookie }
    }
}

/// How far apart two byte events of one flow can be, by their own times in milliseconds, for
/// the later to take the owner looked up for the earlier. A busy flow logs an event for each
/// of thousands of datagrams a millisecond, and a lookup takes several times as long as
/// reading the event.
pub(super) const OWNER_REUSE_MS: u64 = 10;

/// Bound on the flows whose owner is kept that way, per transport. One more forgets them all.
pub(super) const RECENT_OWNERS: usize = 1_024;

/// What a flow event is attributed to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct EventOwner {
    pub(super) attribution: NetworkAttribution,
    /// The start key of the owner's process that the event carries on, or zero.
    pub(super) start_key: u64,
    /// Why the owner's PID is zero, when more is known than that.
    pub(super) unknown: Option<UnknownCause>,
}

/// The owners last looked up for the byte events of one transport's flows, each with the
/// time of its event (Unix epoch milliseconds), by flow and the PID the events carry.
#[derive(Debug, Default)]
pub(super) struct RecentOwners {
    owners: HashMap<(FlowKey, u32), (EventOwner, u64)>,
}

impl RecentOwners {
    /// The owner kept for an event at `timestamp` of the flow `key` that carries
    /// `payload_pid`, unless it was looked up for one more than [`OWNER_REUSE_MS`] away.
    pub(super) fn find(
        &self,
        key: &FlowKey,
        payload_pid: u32,
        timestamp: u64,
    ) -> Option<EventOwner> {
        self.owners
            .get(&(*key, payload_pid))
            .filter(|(_, looked_up)| timestamp.abs_diff(*looked_up) <= OWNER_REUSE_MS)
            .map(|(owner, _)| *owner)
    }

    /// Keeps `owner`, looked up for an event at `timestamp`, when it is a user process: any
    /// other gives way to a user process as soon as a source names one (#27).
    pub(super) fn keep(
        &mut self,
        key: FlowKey,
        payload_pid: u32,
        owner: EventOwner,
        timestamp: u64,
    ) {
        if owner.attribution.pid == 0 || owner.attribution.pid == SYSTEM_PID {
            return;
        }
        if self.owners.len() >= RECENT_OWNERS && !self.owners.contains_key(&(key, payload_pid)) {
            self.forget();
        }
        self.owners.insert((key, payload_pid), (owner, timestamp));
    }

    /// Forgets every owner, as a TCP connection's open or close may change its flow's.
    pub(super) fn forget(&mut self) {
        self.owners.clear();
    }
}

/// Connection identifier carried by kernel TCP/IP and UDP/IP events.
///
/// Classic MOF and manifest events both expose `connid` as a per-connection
/// value; zero is treated as absent so an unmapped event cannot collide with a
/// real connection.
fn parse_connid(parser: &Parser<'_, '_>) -> Option<u64> {
    parser
        .try_parse::<u64>("connid")
        .or_else(|_| parser.try_parse::<u32>("connid").map(u64::from))
        .ok()
        .filter(|connid| *connid != 0)
}

/// The owner [`prefer_flow_owner`] gives a flow.
#[derive(Debug)]
pub(super) struct PreferredOwner {
    /// The owner's PID, and its socket's cookie when that is known.
    pub(super) owner: Option<(u32, Option<netmetrics_core::SocketCookie>)>,
    /// The PID, start key (TCPIP's, or zero) and log time (Unix epoch milliseconds, or zero)
    /// of the record found for the flow, if any.
    pub(super) recorded: Option<(u32, u64, u64)>,
}

/// The owner of the flow `key` for an event that carried `payload_pid`, given `snapshot`,
/// the socket table's owner, and what TCPIP recorded in `flow_owners`.
pub(super) fn prefer_flow_owner(
    payload_pid: u32,
    key: &FlowKey,
    snapshot: Option<(u32, Option<netmetrics_core::SocketCookie>)>,
    flow_owners: &Mutex<crate::flow_owner::FlowOwnerCache>,
    now: Instant,
) -> PreferredOwner {
    let found = flow_owners
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .find(key, now)
        // Between two endpoints on this host (the same address at each end, or two
        // loopback addresses), a record under the addresses swapped is the process at the
        // other end. It is no evidence of who owns this end, and no rival to the event's
        // own PID.
        .filter(|found| !(found.reversed && key.stays_on_host()));
    if found
        .as_ref()
        .is_some_and(|found| users_disagree(payload_pid, found.owner.pid))
    {
        AttributionCounters::count(&ATTRIBUTION.user_pid_disagreements);
    }
    let flow = found.map(|found| found.owner);
    let recorded = flow
        .as_ref()
        .map(|owner| (owner.pid, owner.start_key, owner.logged_at));
    // The System process sends for others, so a user owner TCPIP recorded wins over it (#27).
    let system_for_user = payload_pid == SYSTEM_PID
        && flow
            .as_ref()
            .is_some_and(|owner| owner.pid > 0 && owner.pid != SYSTEM_PID);
    if payload_pid != 0 && !system_for_user {
        // The payload remains the owner.
        return PreferredOwner {
            owner: snapshot,
            recorded,
        };
    }
    let snapshot_user = snapshot.is_some_and(|(pid, _)| pid != 0 && pid != SYSTEM_PID);
    let owner = match flow {
        // A System owner TCPIP recorded never displaces a user owner in the snapshot (#27).
        Some(owner) if owner.pid == SYSTEM_PID && snapshot_user => snapshot,
        // The snapshot's cookie belongs to the snapshot's owner; keep it only
        // when that is the owner TCPIP recorded.
        Some(owner) if owner.pid > 0 => Some((
            owner.pid,
            snapshot
                .filter(|&(pid, _)| pid == owner.pid)
                .and_then(|(_, cookie)| cookie),
        )),
        _ => snapshot,
    };
    PreferredOwner { owner, recorded }
}

/// Why a flow whose events name no process has no owner, when more is known than that:
/// processes `shared` its local port, or the TCPIP source is not `tcpip_verified`, without
/// which the backend names owners only from the event payload and the socket tables, a
/// fallback.
pub(super) fn unknown_cause(shared: bool, tcpip_verified: bool) -> Option<UnknownCause> {
    if shared {
        Some(UnknownCause::SharedPort)
    } else {
        (!tcpip_verified).then_some(UnknownCause::FallbackMode)
    }
}

impl PreferredOwner {
    /// The start key recorded for `pid`'s process, for a flow event at `timestamp` (Unix
    /// epoch milliseconds), or zero when the record found is another PID's, has none, or
    /// was logged before the event by more than the clocks can disagree: then it is an
    /// earlier socket's on the same addresses, perhaps of the PID's previous process.
    pub(super) fn start_key_of(&self, pid: u32, timestamp: u64) -> u64 {
        self.recorded
            .filter(|&(owner, _, logged_at)| {
                owner == pid && logged_at.saturating_add(PROCESS_CLOCK_SKEW_MS) >= timestamp
            })
            .map_or(0, |(_, key, _)| key)
    }
}

/// Whether an event's own PID and the owner TCPIP recorded for its flow are two
/// different user processes. The System process sends for others, so it differing is no
/// disagreement (#27).
pub(super) fn users_disagree(event_pid: u32, recorded_pid: u32) -> bool {
    let user = |pid| pid != 0 && pid != SYSTEM_PID;
    user(event_pid) && user(recorded_pid) && event_pid != recorded_pid
}

/// Where a kernel network event's owner is looked up: the socket table of its protocol, the
/// flow owners TCPIP recorded, and what else TCPIP tells, while it is read.
pub(super) struct OwnerSources {
    pub(super) tcp: Option<Arc<ArcSwap<TcpOwnerSnapshot>>>,
    pub(super) udp: Option<Arc<ArcSwap<UdpOwnerSnapshot>>>,
    pub(super) flows: Arc<Mutex<crate::flow_owner::FlowOwnerCache>>,
    pub(super) tcpip: Arc<TcpipOwners>,
}

impl OwnerSources {
    /// The process (its PID and start key) TCPIP saw bind the UDP socket of `key`'s flow, as
    /// of an event at `timestamp` (its `FILETIME`), with a PID of zero when sockets of
    /// several processes shared its local port; none for TCP.
    fn bound(&self, key: &FlowKey, timestamp: i64) -> Option<(u32, u64)> {
        let local = LocalEndpoint {
            address: key.local_addr,
            port: key.local_port,
        };
        (key.protocol == Protocol::Udp)
            .then(|| self.tcpip.udp_owner_at(local, timestamp))
            .flatten()
    }

    /// Why no source named an owner for `key`'s flow in an event at `timestamp` (its
    /// `FILETIME`), as [`unknown_cause`] gives it: several processes' sockets shared a UDP
    /// flow's local port when the socket table or `bound` ([`Self::bound`]) says so. Counts
    /// UDP datagrams by whether that is why, or the socket table listed no socket on the
    /// port.
    fn why_unowned(
        &self,
        key: &FlowKey,
        timestamp: i64,
        bound: Option<(u32, u64)>,
    ) -> Option<UnknownCause> {
        let mut shared = bound.is_some();
        if key.protocol == Protocol::Udp
            && let Some(owners) = self.udp.as_deref()
        {
            shared |= owners
                .load()
                .is_shared(key.local_addr, key.local_port, timestamp);
            AttributionCounters::count(if shared {
                &ATTRIBUTION.udp_unowned_shared_port
            } else {
                &ATTRIBUTION.udp_unowned_unlisted
            });
        }
        unknown_cause(shared, self.tcpip.verified())
    }

    /// The owner of the socket of `key`'s flow for an event at `timestamp` (its `FILETIME`)
    /// that names `payload_pid` (zero for none), with the socket's cookie: the socket
    /// table's for TCP; for UDP as [`udp_owner`] decides, from `bound`, the process TCPIP saw
    /// bind it ([`Self::bound`]), and the socket table's, which is the owner when the table
    /// was read.
    fn socket_owner(
        &self,
        key: &FlowKey,
        timestamp: i64,
        payload_pid: u32,
        bound: Option<(u32, u64)>,
    ) -> Option<(u32, Option<netmetrics_core::SocketCookie>)> {
        match key.protocol {
            Protocol::Tcp => tcp_snapshot_owner(self.tcp.as_deref(), key, timestamp),
            Protocol::Udp => {
                let table = self
                    .udp
                    .as_deref()
                    .and_then(|owners| udp_table_owner(&owners.load(), key, timestamp));
                udp_owner(payload_pid, bound, table)
            }
        }
    }
}

/// Decodes a kernel network event, or gives none for one this backend does not read. When
/// `ignore_loopback`, an event of a flow that stays on this host gives none either, once
/// its addresses and time are read: the kernel logs every send and receive, the collector
/// would drop the event after it had crossed the queue
/// ([`netmetrics_sys::BackendConfig::ignore_loopback`]), and a host's own traffic can be most
/// of what the session carries.
///
/// The owner of a byte event is that of the flow's last one in `recent`, or else looked up.
pub(super) fn decode_network_event(
    record: &EventRecord,
    locator: &SchemaLocator,
    protocol: Protocol,
    owners: &OwnerSources,
    connids: &mut ConnIdCache,
    recent: &mut RecentOwners,
    ignore_loopback: bool,
) -> Result<Option<BackendEvent>, ()> {
    let Some(class) = classify_network_opcode(protocol, record.opcode()) else {
        return Ok(None);
    };
    let schema = locator.event_schema(record).map_err(|_| ())?;
    let parser = Parser::create(record, &schema);
    let payload_pid = network_payload_pid(&parser);
    let key = parse_flow_key(&parser, class)?;
    let timestamp = event_unix_ms(record);
    let looked_up_at = on_system_clock(record.raw_timestamp(), &ETW_CLOCK_LAG);
    if ignore_loopback && key.canonical().stays_on_host() {
        return Ok(None);
    }
    owners.tcpip.mark_active(protocol);
    let kept = if matches!(class, NetworkClass::Bytes { .. }) {
        recent.find(&key, payload_pid, timestamp)
    } else {
        recent.forget();
        None
    };
    // When network payload PID parsing fails, do NOT fall back to record.process_id() (the ETW
    // event header PID). Microsoft explicitly warns that network events may be logged by other
    // threads (e.g. DPC/interrupt or worker threads). Resolve the owner from the event's
    // connection instead: the per-event socket table, then the connection id learned from an
    // earlier event of the same connection.
    let owner = kept.unwrap_or_else(|| {
        let bound = owners.bound(&key, looked_up_at);
        let snapshot = owners.socket_owner(&key, looked_up_at, payload_pid, bound);
        let now = Instant::now();
        let preferred = prefer_flow_owner(payload_pid, &key, snapshot, &owners.flows, now);
        let connid = parse_connid(&parser);
        let attribution = connids.observe(connid, &key, payload_pid, preferred.owner, now);
        let pid = attribution.pid;
        EventOwner {
            attribution,
            start_key: match class {
                NetworkClass::Open { .. } => preferred.start_key_of(pid, timestamp),
                NetworkClass::Close { .. } => 0,
                NetworkClass::Bytes { .. } => bound_start_key(bound, pid),
            },
            unknown: (pid == 0)
                .then(|| owners.why_unowned(&key, looked_up_at, bound))
                .flatten(),
        }
    });
    let EventOwner {
        attribution: NetworkAttribution { pid, cookie },
        start_key,
        unknown,
    } = owner;

    let event = match class {
        NetworkClass::Open { .. } => BackendEvent::Opened {
            key,
            pid,
            unknown,
            cookie,
            timestamp,
            start_key,
        },
        NetworkClass::Close { .. } => BackendEvent::Closed {
            key,
            pid,
            timestamp,
        },
        NetworkClass::Bytes { received, .. } => {
            let size = parser
                .try_parse::<u32>("size")
                .or_else(|_| parser.try_parse::<u32>("Size"))
                .map(u64::from)
                .map_err(|_| ())?;
            let delta = if received {
                ByteDelta {
                    sent: 0,
                    received: size,
                }
            } else {
                ByteDelta {
                    sent: size,
                    received: 0,
                }
            };
            if kept.is_none() {
                recent.keep(key, payload_pid, owner, timestamp);
            }
            BackendEvent::Bytes {
                key,
                pid,
                unknown,
                delta,
                timestamp,
                cookie,
                start_key,
            }
        }
    };
    Ok(Some(event))
}

/// Whether `saddr`/`sport` are the packet source rather than the local endpoint.
///
/// Kernel TCP events report `saddr` as local. UDP Recv reports the packet
/// source, so only that path flips the tuple.
pub(super) const fn tuple_is_reversed(class: NetworkClass) -> bool {
    matches!(
        class,
        NetworkClass::Bytes {
            protocol: Protocol::Udp,
            received: true,
            ..
        }
    )
}

/// How far kernel ETW event times run behind the system clock (see
/// [`netmetrics_core::ClockLagGauge`]).
pub(super) static ETW_CLOCK_LAG: ClockLagGauge = ClockLagGauge::new(60_000);

/// How far kernel ETW network event times run behind the system clock, measured
/// over one-minute windows since the kernel session started.
#[must_use]
pub fn etw_clock_lag() -> ClockLag {
    ETW_CLOCK_LAG.snapshot()
}

/// The flow a network event of `class` names, seen from this host.
fn parse_flow_key(parser: &Parser<'_, '_>, class: NetworkClass) -> Result<FlowKey, ()> {
    let (protocol, ipv6) = match class {
        NetworkClass::Open { protocol, ipv6 }
        | NetworkClass::Close { protocol, ipv6 }
        | NetworkClass::Bytes { protocol, ipv6, .. } => (protocol, ipv6),
    };
    let key = FlowKey {
        protocol,
        local_addr: parse_address(parser, "saddr", ipv6)?,
        local_port: parse_port(parser, "sport")?,
        remote_addr: parse_address(parser, "daddr", ipv6)?,
        remote_port: parse_port(parser, "dport")?,
        sharer: 0,
    };
    Ok(if tuple_is_reversed(class) {
        key.reverse()
    } else {
        key
    })
}

fn network_payload_pid(parser: &Parser<'_, '_>) -> u32 {
    parser
        .try_parse::<u32>("PID")
        .or_else(|_| parser.try_parse::<u32>("ProcessId"))
        .unwrap_or(0)
}

/// The start key UDP bytes of `pid` carry: that of the process TCPIP saw bind their socket,
/// `bound`, when it is `pid`'s, which names a UDP flow its bytes open; zero otherwise, and
/// for TCP, whose flows are named by their opens.
pub(super) fn bound_start_key(bound: Option<(u32, u64)>, pid: u32) -> u64 {
    bound
        .filter(|&(owner, _)| owner == pid)
        .map_or(0, |(_, start_key)| start_key)
}

/// The owner of a UDP flow for an event that names `payload_pid` (zero for none): the
/// socket table's, `table`, with its cookie, when it names the event's process; otherwise
/// the process TCPIP saw bind the socket, `bound` (its PID and start key), or else `table`.
/// The table's cookie is kept whenever the table names the owner. Either names PID zero for
/// a port that sockets of several processes share (`SO_REUSEADDR`). Any of them may then
/// have moved the datagram, so only the event's own PID can tell whose it is, and there is
/// no owner here.
pub(super) fn udp_owner(
    payload_pid: u32,
    bound: Option<(u32, u64)>,
    table: Option<(u32, Option<netmetrics_core::SocketCookie>)>,
) -> Option<(u32, Option<netmetrics_core::SocketCookie>)> {
    if payload_pid != 0 && table.is_some_and(|(pid, _)| pid == payload_pid) {
        return table;
    }
    if bound.is_some_and(|(pid, _)| pid == 0) || table.is_some_and(|(pid, _)| pid == 0) {
        return None;
    }
    let Some((pid, _)) = bound else {
        return table;
    };
    let cookie = table
        .filter(|&(owner, _)| owner == pid)
        .and_then(|(_, cookie)| cookie);
    Some((pid, cookie))
}

/// The owner `binds` lists for the UDP flow `key` in an event at `event_time`, with its
/// socket's cookie when it has one socket there; a PID of zero when several processes share
/// the port.
pub(super) fn udp_table_owner(
    binds: &UdpOwnerSnapshot,
    key: &FlowKey,
    event_time: i64,
) -> Option<(u32, Option<netmetrics_core::SocketCookie>)> {
    let (addr, port) = (key.local_addr, key.local_port);
    match binds.lookup(addr, port, event_time) {
        Some(owner) => Some((owner.pid, (owner.created > 0).then(|| owner.cookie()))),
        None => binds.is_shared(addr, port, event_time).then_some((0, None)),
    }
}

/// The socket table's owner of the TCP flow `key`, with its cookie.
fn tcp_snapshot_owner(
    owners: Option<&ArcSwap<TcpOwnerSnapshot>>,
    key: &FlowKey,
    event_time: i64,
) -> Option<(u32, Option<netmetrics_core::SocketCookie>)> {
    owners?.load().lookup(key, event_time).map(|owner| {
        // A listener-derived owner has no per-connection creation timestamp,
        // so it must not contribute a cookie that could split a flow.
        let cookie = (owner.created > 0).then(|| owner.cookie());
        (owner.pid, cookie)
    })
}

fn parse_address(parser: &Parser<'_, '_>, name: &str, ipv6: bool) -> Result<IpAddr, ()> {
    match parser.try_parse::<IpAddr>(name) {
        Ok(address) if address.is_ipv6() == ipv6 => return Ok(address),
        _ => {}
    }
    if ipv6 {
        return parser
            .try_parse::<String>(name)
            .ok()
            .and_then(|value| value.trim_matches(['[', ']']).parse::<Ipv6Addr>().ok())
            .map(IpAddr::V6)
            .ok_or(());
    }
    if let Ok(raw) = parser.try_parse::<u32>(name) {
        return Ok(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())));
    }
    parser
        .try_parse::<String>(name)
        .ok()
        .and_then(|value| value.parse::<Ipv4Addr>().ok())
        .map(IpAddr::V4)
        .ok_or(())
}

fn parse_port(parser: &Parser<'_, '_>, name: &str) -> Result<u16, ()> {
    if let Ok(port) = parser.try_parse::<u16>(name) {
        return Ok(u16::from_be(port));
    }
    let port = parser.try_parse::<u32>(name).map_err(|_| ())?;
    u16::try_from(port).map_err(|_| ())
}
