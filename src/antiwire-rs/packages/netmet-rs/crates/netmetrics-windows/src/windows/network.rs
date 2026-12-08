//! Kernel network event decoding, owner attribution, and diagnostic counters.

use super::tcpip_trace::TcpipOwners;
use crate::filetime::filetime_to_unix_ms;
use crate::owner_module::{TcpOwnerSnapshot, UdpOwnerSnapshot};
use arc_swap::ArcSwap;
use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::schema_locator::SchemaLocator;
use netmetrics_core::{
    ATTRIBUTION, AttributionCounters, ByteDelta, ClockLag, ClockLagGauge, FlowKey, LocalEndpoint,
    PROCESS_CLOCK_SKEW_MS, ProcessIdentity, ProcessInfo, Protocol, UnknownCause,
    WINDOWS_SYSTEM_PID as SYSTEM_PID, expiring_map::ExpiringMap, unix_now_ms,
};
use netmetrics_sys::{BackendEvent, EventSink};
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

pub(super) struct DecodedNetwork {
    pub(super) event: BackendEvent,
    pub(super) process: Option<ProcessInfo>,
}

/// The owner [`prefer_flow_owner`] gives a flow.
#[derive(Debug)]
pub(super) struct PreferredOwner {
    /// The owner's PID, and its socket's cookie when that is known.
    pub(super) owner: Option<(u32, Option<netmetrics_core::SocketCookie>)>,
    /// The process, when the flow listener captured its image.
    pub(super) process: Option<ProcessInfo>,
    /// The PID, start key (TCPIP's, or zero) and log time (Unix epoch milliseconds, or zero)
    /// of the record found for the flow, if any.
    pub(super) recorded: Option<(u32, u64, u64)>,
}

/// The owner of the flow `key` for an event that carried `payload_pid`, given `snapshot`,
/// the socket table's owner, and what the flow listener and TCPIP recorded in
/// `flow_owners`.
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
    // The System process sends for others, so a user owner FLOW recorded wins over it (#27).
    let system_for_user = payload_pid == SYSTEM_PID
        && flow
            .as_ref()
            .is_some_and(|owner| owner.pid > 0 && owner.pid != SYSTEM_PID);
    if payload_pid != 0 && !system_for_user {
        // The payload remains the owner. Retain a connect-time image only
        // when both sources agree; its creation time follows it through the
        // collector's generation checks instead of being queried after exit.
        let process = flow
            .filter(|owner| {
                owner.pid == payload_pid
                    && owner.start_ts > 0
                    && snapshot.is_none_or(|(pid, _)| pid == payload_pid)
            })
            .and_then(|owner| owner.process_info());
        return PreferredOwner {
            owner: snapshot,
            process,
            recorded,
        };
    }
    let snapshot_user = snapshot.is_some_and(|(pid, _)| pid != 0 && pid != SYSTEM_PID);
    let (owner, process) = match flow {
        // A System owner FLOW recorded never displaces a user owner in the snapshot (#27).
        Some(owner) if owner.pid == SYSTEM_PID && snapshot_user => (snapshot, None),
        // The snapshot's cookie belongs to the snapshot's owner; keep it only
        // when that is the owner FLOW recorded.
        Some(owner) if owner.pid > 0 => (
            Some((
                owner.pid,
                snapshot
                    .filter(|&(pid, _)| pid == owner.pid)
                    .and_then(|(_, cookie)| cookie),
            )),
            owner.process_info(),
        ),
        _ => (snapshot, None),
    };
    PreferredOwner {
        owner,
        process,
        recorded,
    }
}

/// Why a flow whose events name `pid` has no owner, when that is PID 0, while the TCPIP
/// source is `tcpip_verified` or not: without it, the backend names owners only from the
/// event payload, the socket tables and the flow listener, a fallback.
pub(super) fn fallback_cause(pid: u32, tcpip_verified: bool) -> Option<UnknownCause> {
    (pid == 0 && !tcpip_verified).then_some(UnknownCause::FallbackMode)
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

/// Whether an event's own PID and the owner the flow listener recorded for its flow are two
/// different user processes. The System process sends for others, so it differing is no
/// disagreement (#27).
pub(super) fn users_disagree(event_pid: u32, recorded_pid: u32) -> bool {
    let user = |pid| pid != 0 && pid != SYSTEM_PID;
    user(event_pid) && user(recorded_pid) && event_pid != recorded_pid
}

/// Where a kernel network event's owner is looked up: the socket table of its protocol, the
/// flow owners the flow listener and TCPIP recorded, and what else TCPIP tells, while it is
/// read.
pub(super) struct OwnerSources {
    pub(super) tcp: Option<Arc<ArcSwap<TcpOwnerSnapshot>>>,
    pub(super) udp: Option<Arc<ArcSwap<UdpOwnerSnapshot>>>,
    pub(super) flows: Arc<Mutex<crate::flow_owner::FlowOwnerCache>>,
    pub(super) tcpip: Arc<TcpipOwners>,
}

impl OwnerSources {
    /// The process (its PID and start key) TCPIP saw bind the UDP socket of `key`'s flow, as
    /// of an event at `timestamp` (its `FILETIME`); none for TCP.
    fn bound(&self, key: &FlowKey, timestamp: i64) -> Option<(u32, u64)> {
        let local = LocalEndpoint {
            address: key.local_addr,
            port: key.local_port,
        };
        (key.protocol == Protocol::Udp)
            .then(|| self.tcpip.udp_owner_at(local, timestamp))
            .flatten()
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
                    .and_then(|owners| {
                        owners
                            .load()
                            .lookup(key.local_addr, key.local_port, timestamp)
                    })
                    .map(|owner| (owner.pid, Some(owner.cookie())));
                udp_owner(payload_pid, bound, table)
            }
        }
    }
}

pub(super) fn decode_network_event(
    record: &EventRecord,
    locator: &SchemaLocator,
    protocol: Protocol,
    owners: &OwnerSources,
    connids: &mut ConnIdCache,
) -> Result<Option<DecodedNetwork>, ()> {
    let flow_owners = &*owners.flows;
    let Some(class) = classify_network_opcode(protocol, record.opcode()) else {
        return Ok(None);
    };
    let schema = locator.event_schema(record).map_err(|_| ())?;
    let parser = Parser::create(record, &schema);
    let payload_pid = network_payload_pid(&parser);
    let reverse = tuple_is_reversed(class);
    let (protocol, ipv6) = match class {
        NetworkClass::Open { protocol, ipv6 }
        | NetworkClass::Close { protocol, ipv6 }
        | NetworkClass::Bytes { protocol, ipv6, .. } => (protocol, ipv6),
    };
    let source_addr = parse_address(&parser, "saddr", ipv6)?;
    let destination_addr = parse_address(&parser, "daddr", ipv6)?;
    let source_port = parse_port(&parser, "sport")?;
    let destination_port = parse_port(&parser, "dport")?;
    let key = FlowKey {
        protocol,
        local_addr: source_addr,
        local_port: source_port,
        remote_addr: destination_addr,
        remote_port: destination_port,
    };
    let key = if reverse { key.reverse() } else { key };
    let (raw_timestamp, timestamp) = network_event_time(record);
    // When network payload PID parsing fails, do NOT fall back to record.process_id() (the ETW
    // event header PID). Microsoft explicitly warns that network events may be logged by other
    // threads (e.g. DPC/interrupt or worker threads). Resolve the owner from the event's
    // connection instead: the per-event socket table, then the connection id learned from an
    // earlier event of the same connection.
    let bound = owners.bound(&key, raw_timestamp);
    let snapshot = owners.socket_owner(&key, raw_timestamp, payload_pid, bound);
    let now = Instant::now();
    let preferred = prefer_flow_owner(payload_pid, &key, snapshot, flow_owners, now);
    let owner = preferred.owner;
    let attribution = connids.observe(parse_connid(&parser), &key, payload_pid, owner, now);
    let pid = attribution.pid;
    let unknown = fallback_cause(pid, owners.tcpip.verified());

    let event = match class {
        NetworkClass::Open { .. } => BackendEvent::Opened {
            key,
            pid,
            unknown,
            cookie: attribution.cookie,
            timestamp,
            start_key: preferred.start_key_of(pid, timestamp),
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
            BackendEvent::Bytes {
                key,
                pid,
                unknown,
                delta,
                timestamp,
                cookie: attribution.cookie,
                start_key: bound_start_key(bound, pid),
            }
        }
    };
    Ok(Some(DecodedNetwork {
        event,
        process: preferred.process,
    }))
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

fn network_event_time(record: &EventRecord) -> (i64, u64) {
    let raw = record.raw_timestamp();
    let now = unix_now_ms();
    let Some(unix_ms) = u64::try_from(raw).ok().and_then(filetime_to_unix_ms) else {
        return (raw, now);
    };
    ETW_CLOCK_LAG.observe(unix_ms, now);
    (raw, unix_ms)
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
/// The table's cookie is kept whenever the table names the owner. A bound process never
/// overrides the event's own PID: a port shared by several sockets (`SO_REUSEADDR`) has
/// one newest bind, but each event's PID is its own socket's.
pub(super) fn udp_owner(
    payload_pid: u32,
    bound: Option<(u32, u64)>,
    table: Option<(u32, Option<netmetrics_core::SocketCookie>)>,
) -> Option<(u32, Option<netmetrics_core::SocketCookie>)> {
    if payload_pid != 0 && table.is_some_and(|(pid, _)| pid == payload_pid) {
        return table;
    }
    let Some((pid, _)) = bound else {
        return table;
    };
    let cookie = table
        .filter(|&(owner, _)| owner == pid)
        .and_then(|(_, cookie)| cookie);
    Some((pid, cookie))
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

pub(super) fn emit_decoded(
    sink: &EventSink,
    decoded: DecodedNetwork,
    announced: &mut ProcessAnnouncements,
) {
    if let Some(process) = decoded.process
        && announced.is_due(&process, Instant::now())
        && sink.emit(BackendEvent::ProcessStarted(process.clone()))
    {
        announced.record(process, Instant::now());
    }
    sink.emit(decoded.event);
}

/// How long a network callback waits before repeating an announced identity.
/// The repeat lets the collector relearn one it has evicted.
pub(super) const PROCESS_REANNOUNCE: Duration = Duration::from_secs(30);
/// Bound on identities a network callback remembers announcing.
const PROCESS_ANNOUNCEMENT_CAPACITY: usize = 4_096;

/// Identities a network callback has announced from the FLOW owner cache.
///
/// Without this every packet of an attributed flow repeats `ProcessStarted`.
/// Each repeat makes the collector scan every active flow, and repeats take
/// the queue capacity reserved for opens and closes.
#[derive(Debug, Default)]
pub(super) struct ProcessAnnouncements {
    entries: HashMap<u32, (ProcessIdentity, Instant)>,
}

impl ProcessAnnouncements {
    pub(super) fn is_due(&self, process: &ProcessInfo, now: Instant) -> bool {
        self.entries.get(&process.pid).is_none_or(|(identity, at)| {
            *identity != process.identity
                || now.saturating_duration_since(*at) >= PROCESS_REANNOUNCE
        })
    }

    pub(super) fn record(&mut self, process: ProcessInfo, now: Instant) {
        if self.entries.len() >= PROCESS_ANNOUNCEMENT_CAPACITY
            && !self.entries.contains_key(&process.pid)
        {
            // Forgetting only costs a repeated announcement.
            self.entries.clear();
        }
        self.entries.insert(process.pid, (process.identity, now));
    }
}
