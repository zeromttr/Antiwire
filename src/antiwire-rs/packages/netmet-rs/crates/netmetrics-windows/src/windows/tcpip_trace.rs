//! Microsoft-Windows-TCPIP in a session of its own: the process behind each socket (D1).
//!
//! The provider's events carry the PID and the process start key of the process that
//! connected, accepted or bound a socket. They are undocumented, so the source reads only
//! the events and versions AT0 verified on build 26300, reads every field by name, and
//! starts only from build 26100 (D27). Its session decodes from the moment it starts; a
//! self-test then checks that it names this process's own loopback sockets. When the
//! self-test fails, the session is stopped and the source is reported unavailable. A
//! session that fails, fails to start or ends is started again later, and every start is
//! tested again.
//!
//! The session is apart from the process session, so a TCPIP provider that cannot be
//! enabled (Windows allows eight sessions per provider) or that logs a great deal costs
//! the process session nothing. It shares a buffer across CPUs so a progress
//! marker follows the events already logged. Keep claims in event-time order.

mod marker;

use super::flush::{FlushedTrace, TCPIP_EVENTS};
use super::orphan_sweep::start_sweeping_orphans;
use super::process_trace::start_key;
use super::session::{SIDE_TRACE_BUFFER_MB, report_decode_error_once, start_trace};
use super::{SideSession, SideTrace, SideTraceKind};
use crate::filetime::{filetime_instant, on_system_clock, timestamp_unix_ms};
use crate::flow_owner::{FlowOwner, FlowOwnerCache};
use crate::retry::RetrySchedule;
use arc_swap::ArcSwap;
use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::UserTrace;
use netmetrics_core::endpoint_owner::{EndpointOwnerFeed, SocketClaim, publish, withdraw};
use netmetrics_core::expiring_map::ExpiringMap;
use netmetrics_core::{
    ATTRIBUTION, AttributionCounters, ClockLagGauge, ClosedUdpSocket, DegradeReason, FlowKey,
    LocalEndpoint, Protocol, unix_now_ms,
};
use netmetrics_sys::{BackendError, BackendEvent, EventSink};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::Wdk::System::SystemServices::RtlGetVersion;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::SystemInformation::OSVERSIONINFOW;

const TCPIP_GUID: &str = "2f07e2ee-15db-40f1-90ef-9d7ba282188a";
/// `ut:Endpoint`, the keyword that enables the events below.
const ENDPOINT_KEYWORD: u64 = 0x400;
/// `TcpAcceptListenerComplete`.
const TCP_ACCEPT: u16 = 1017;
/// `TcpConnectTcbComplete`. `TcpConnectTcbProceeding` (1031) names PID 0 in every case
/// AT0 saw, so it is not read.
const TCP_CONNECT: u16 = 1033;
/// `UdpBindEndpointComplete`.
const UDP_BIND: u16 = 1396;
/// `UdpCloseEndpointBound`: a bound UDP socket closed.
const UDP_CLOSE_BOUND: u16 = 1397;
/// `UdpCloseEndpointUnBound`: a UDP socket closed, taken for one that was never bound.
const UDP_CLOSE_UNBOUND: u16 = 1398;
/// The UDP closes, each naming its socket by its local address and its endpoint, not its
/// process.
const UDP_CLOSES: [u16; 2] = [UDP_CLOSE_BOUND, UDP_CLOSE_UNBOUND];
/// The events the source reads, and the only ones its session asks for.
const READ_EVENTS: [u16; 5] = [
    TCP_ACCEPT,
    TCP_CONNECT,
    UDP_BIND,
    UDP_CLOSE_BOUND,
    UDP_CLOSE_UNBOUND,
];
/// The oldest Windows build the source starts on: Windows 11 24H2 and Windows Server 2025
/// (D27). AT0 verified the events on 26300; on older builds from 26100 the self-test checks
/// them.
const OLDEST_BUILD: u32 = 26_100;
/// The source the TCPIP session is reported under.
const SOURCE: &str = "windows-tcpip";
/// How long each of the self-test's socket calls may take.
const PROBE_SOCKET_WAIT: Duration = Duration::from_millis(500);
/// How long the self-test waits for TCPIP to name its sockets. Long enough for a session
/// that lags while the system starts many processes, as at boot.
const SELF_TEST_WAIT: Duration = Duration::from_secs(5);
/// How often the self-test flushes the session and looks for its sockets meanwhile.
const SELF_TEST_STEP: Duration = Duration::from_millis(25);
/// When to start the session and run the self-test again after the self-test failed, or the
/// session failed to start or ended: a minute after, then twice as long after each further
/// failure, up to an hour. A self-test that passes starts the schedule over.
fn self_test_retry() -> RetrySchedule {
    RetrySchedule::new(Duration::from_secs(60), Duration::from_secs(60 * 60))
}

const TCPIP: SideTraceKind = SideTraceKind {
    label: "TCPIP ETW",
    source: SOURCE,
    backend: SOURCE,
    report_failed_restarts: false,
};

/// What a process did to a socket, as a TCPIP event names it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SocketAction {
    /// Connected from `local` to `remote`.
    Connected {
        local: SocketAddr,
        remote: SocketAddr,
    },
    /// Accepted on the listener at `local` a connection from `remote`.
    Accepted {
        local: SocketAddr,
        remote: SocketAddr,
    },
    /// Bound a UDP socket to `local`.
    UdpBound { local: SocketAddr },
}

/// A socket action and the process that took it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SocketOwner {
    action: SocketAction,
    pid: u32,
    /// Kernel-Process's `ProcessSequenceNumber` of the process: the event's
    /// `ProcessStartKey` with its per-boot bits masked off.
    start_key: u64,
    /// The address of the kernel's UDP endpoint object, which names the socket in its
    /// close; zero for TCP.
    endpoint: u64,
}

/// What a TCPIP event this source reads says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SocketEvent {
    /// A process took a socket action.
    Owned(SocketOwner),
    /// The UDP socket bound to `local` whose kernel endpoint object is at `endpoint` closed.
    UdpClosed { local: SocketAddr, endpoint: u64 },
    /// A UDP socket closed, its event naming no local address. `bound` when the event was
    /// `UdpCloseEndpointBound`'s, the close of a bound socket.
    UdpClosedUnbound { bound: bool },
}

/// The fields of an event, by name, as TDH reads them.
trait Fields {
    fn u32(&self, name: &str) -> Option<u32>;
    fn u64(&self, name: &str) -> Option<u64>;
    fn bytes(&self, name: &str) -> Option<Vec<u8>>;
}

impl Fields for Parser<'_, '_> {
    fn u32(&self, name: &str) -> Option<u32> {
        self.try_parse(name).ok()
    }

    fn u64(&self, name: &str) -> Option<u64> {
        self.try_parse(name).ok()
    }

    fn bytes(&self, name: &str) -> Option<Vec<u8>> {
        self.try_parse(name).ok()
    }
}

/// Why an event of a version this source was not verified on does not decode.
const UNVERIFIED: &str = "a version not verified";

/// What event `event_id`, of version `version`, says. `Ok(None)` for an event that says
/// nothing this source uses: one it does not read, a failed action, or PID 0. `Err`, saying
/// what did not read, for a version this source was not verified on, or fields that do not
/// read as it expects.
fn decode(event_id: u16, version: u8, fields: &impl Fields) -> Result<Option<SocketEvent>, String> {
    let verified = match event_id {
        TCP_CONNECT | TCP_ACCEPT | UDP_BIND => version == 1,
        id if UDP_CLOSES.contains(&id) => version == 0,
        _ => return Ok(None),
    };
    if !verified {
        return Err(UNVERIFIED.to_owned());
    }
    if read(fields.u32("Status"), "Status")? != 0 {
        return Ok(None);
    }
    if UDP_CLOSES.contains(&event_id) {
        let endpoint = read(fields.u64("Endpoint"), "Endpoint")?;
        let bytes = read(fields.bytes("LocalAddress"), "LocalAddress")?;
        if !names_an_address(&bytes) {
            // Taken for a socket closed before it was bound, which no bind named, and
            // counted by event, since `UdpCloseEndpointBound`'s would leave its claim open.
            return Ok(Some(SocketEvent::UdpClosedUnbound {
                bound: event_id == UDP_CLOSE_BOUND,
            }));
        }
        let local = socket_address(&bytes).ok_or_else(|| bad_address("LocalAddress", &bytes))?;
        return Ok(Some(SocketEvent::UdpClosed { local, endpoint }));
    }
    let (pid_field, action) = match event_id {
        TCP_CONNECT => {
            let (local, remote) = tcp_endpoints(fields)?;
            ("ProcessId", SocketAction::Connected { local, remote })
        }
        TCP_ACCEPT => {
            let (local, remote) = tcp_endpoints(fields)?;
            ("ProcessId", SocketAction::Accepted { local, remote })
        }
        _ => (
            "Pid",
            SocketAction::UdpBound {
                local: address(fields, "LocalAddress")?,
            },
        ),
    };
    let pid = read(fields.u32(pid_field), pid_field)?;
    let start_key = start_key(read(fields.u64("ProcessStartKey"), "ProcessStartKey")?);
    let endpoint = match action {
        SocketAction::UdpBound { .. } => read(fields.u64("Endpoint"), "Endpoint")?,
        SocketAction::Connected { .. } | SocketAction::Accepted { .. } => 0,
    };
    Ok((pid != 0).then_some(SocketEvent::Owned(SocketOwner {
        action,
        pid,
        start_key,
        endpoint,
    })))
}

/// `value`, the field `name` as read, or why it is missing.
fn read<T>(value: Option<T>, name: &str) -> Result<T, String> {
    value.ok_or_else(|| format!("no field {name} of the expected type"))
}

/// Why the bytes of the address field `name` are not an address: their length, and the
/// family their first two bytes give, never the address, which a log keeps.
fn bad_address(name: &str, bytes: &[u8]) -> String {
    let family = bytes.first_chunk().map_or_else(
        || "none".to_owned(),
        |family| u16::from_le_bytes(*family).to_string(),
    );
    format!(
        "field {name} is not a socket address ({} bytes, family {family})",
        bytes.len()
    )
}

/// Whether `bytes`, a `SOCKADDR` field, holds an address at all: a socket with none (never
/// bound) has an empty field or one whose family is `AF_UNSPEC`.
fn names_an_address(bytes: &[u8]) -> bool {
    bytes
        .get(0..2)
        .is_some_and(|family| u16::from_le_bytes([family[0], family[1]]) != 0)
}

fn tcp_endpoints(fields: &impl Fields) -> Result<(SocketAddr, SocketAddr), String> {
    Ok((
        address(fields, "LocalAddress")?,
        address(fields, "RemoteAddress")?,
    ))
}

/// The `SOCKADDR_IN` or `SOCKADDR_IN6` in field `name`.
fn address(fields: &impl Fields, name: &str) -> Result<SocketAddr, String> {
    let bytes = read(fields.bytes(name), name)?;
    socket_address(&bytes).ok_or_else(|| bad_address(name, &bytes))
}

/// Reads a `SOCKADDR_IN` or `SOCKADDR_IN6`
/// (<https://learn.microsoft.com/windows/win32/api/ws2ipdef/ns-ws2ipdef-sockaddr_in6_lh>):
/// the family in host order, then the port in network order, then the address. An IPv6
/// address comes after the flow information and before the scope ID, in host order. The
/// flow information is kept as its bytes read, as `std` keeps `sin6_flowinfo`.
fn socket_address(bytes: &[u8]) -> Option<SocketAddr> {
    let family = u16::from_le_bytes(bytes.get(0..2)?.try_into().ok()?);
    let port = u16::from_be_bytes(bytes.get(2..4)?.try_into().ok()?);
    if family == AF_INET.0 {
        let octets: [u8; 4] = bytes.get(4..8)?.try_into().ok()?;
        return Some(SocketAddr::new(Ipv4Addr::from(octets).into(), port));
    }
    if family != AF_INET6.0 {
        return None;
    }
    let flow_info = u32::from_ne_bytes(bytes.get(4..8)?.try_into().ok()?);
    let octets: [u8; 16] = bytes.get(8..24)?.try_into().ok()?;
    let scope_id = u32::from_le_bytes(bytes.get(24..28)?.try_into().ok()?);
    Some(SocketAddrV6::new(Ipv6Addr::from(octets), port, flow_info, scope_id).into())
}

/// This system's build number. `RtlGetVersion`, because `GetVersionExW` reports 6.2.9200
/// to a program without a compatibility manifest
/// (<https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlgetversion>).
#[expect(unsafe_code, reason = "calls RtlGetVersion")]
fn windows_build() -> Option<u32> {
    let mut info = OSVERSIONINFOW {
        dwOSVersionInfoSize: u32::try_from(size_of::<OSVERSIONINFOW>()).ok()?,
        ..OSVERSIONINFOW::default()
    };
    // SAFETY: `info` is an initialized `OSVERSIONINFOW` whose `dwOSVersionInfoSize`
    // matches the layout `RtlGetVersion` fills in, and it outlives the call.
    let status = unsafe { RtlGetVersion(&raw mut info) };
    status.is_ok().then_some(info.dwBuildNumber)
}

/// Whether the source starts on this system: its build is [`OLDEST_BUILD`] or later.
pub(super) fn runs_on_this_system() -> bool {
    supported(windows_build())
}

/// Whether a system of build `build`, if it could be read, starts the source.
fn supported(build: Option<u32>) -> bool {
    build.is_some_and(|build| build >= OLDEST_BUILD)
}

fn unavailable(detail: String) -> BackendEvent {
    BackendEvent::Degraded(DegradeReason::SourceUnavailable {
        source: SOURCE.to_owned(),
        detail,
    })
}

/// What the TCPIP callback shows the owners it reads to: the self-test's watch, and the
/// feed of owners to the collector.
#[derive(Clone, Debug)]
pub(super) struct Readers {
    watch: Arc<SelfTestWatch>,
    feed: Arc<OwnerFeed>,
}

/// How long a port whose datagrams' socket had no recorded bind asks for no other flush:
/// one flush delivers a bind TCPIP has logged, and a socket bound before TCPIP was read
/// gets none.
const MISSED_BIND: Duration = Duration::from_secs(5);
/// Bound on the ports remembered that way.
const MISSED_BIND_PORTS: usize = 1_024;

/// What TCPIP's events tell the kernel session, while the self-test of the session's
/// latest start has passed.
#[derive(Debug)]
pub(super) struct TcpipOwners {
    /// Set while the self-test of the session's latest start has passed: until then, a
    /// flow no source names is in fallback mode.
    verified: AtomicBool,
    /// The collector consumes these at its normal tick. Callbacks only
    /// mark activity, never wait for a table or initiate a scan.
    tcp_active: AtomicBool,
    udp_active: AtomicBool,
    /// Shared client history since the last verified start or loss. UDP bind
    /// cookies pair with closes. Each outgoing TCP connect starts a distinct
    /// claim, superseded by the next connect on that endpoint. Only markers
    /// advance the reader past a batch of queries.
    endpoints: ArcSwap<EndpointOwnerFeed>,
    /// The ports whose datagrams' socket had no recorded bind, each until [`MISSED_BIND`]
    /// after the flush that asked for it, or a bind on it. By port alone, since a bind on a
    /// wildcard address answers for every address.
    missed_binds: Mutex<ExpiringMap<u16, (), Instant>>,
    /// How far the session's event times run ahead of the system clock, since the start
    /// being read.
    clock: ClockLagGauge,
    /// Where the flushes asked for are counted: [`ATTRIBUTION`], or a test's own.
    counters: &'static AttributionCounters,
}

impl Default for TcpipOwners {
    fn default() -> Self {
        Self {
            verified: AtomicBool::default(),
            tcp_active: AtomicBool::default(),
            udp_active: AtomicBool::default(),
            endpoints: ArcSwap::default(),
            missed_binds: Mutex::new(ExpiringMap::new(MISSED_BIND_PORTS)),
            clock: ClockLagGauge::new(60_000),
            counters: &ATTRIBUTION,
        }
    }
}

impl TcpipOwners {
    fn activity(&self, protocol: Protocol) -> &AtomicBool {
        match protocol {
            Protocol::Tcp => &self.tcp_active,
            Protocol::Udp => &self.udp_active,
        }
    }

    pub(super) fn mark_active(&self, protocol: Protocol) {
        let active = self.activity(protocol);
        if !active.load(Ordering::Relaxed) {
            active.store(true, Ordering::Relaxed);
        }
    }

    pub(super) fn take_activity(&self, protocol: Protocol) -> bool {
        self.activity(protocol).swap(false, Ordering::Relaxed)
    }

    /// Whether TCPIP's owners are read.
    pub(super) fn verified(&self) -> bool {
        self.verified.load(Ordering::Acquire)
    }

    /// Publish a fresh history only once the session has passed its self-test. Its clock is
    /// measured afresh too: a new session converts its timestamps from a new reference.
    fn start_reading(&self) {
        self.clock.reset(unix_now_ms());
        self.verified.store(true, Ordering::Release);
        self.reset_endpoints();
    }

    /// A lost event may have replaced an owner. Invalidate both protocols,
    /// including the history held by lookups still waiting for delivery.
    fn reset_endpoints(&self) {
        let feed = Arc::new(EndpointOwnerFeed::default().with_hurry(|| TCPIP_EVENTS.request()));
        let replaced = self.endpoints.swap(Arc::clone(&feed));
        if self.verified() {
            publish(&feed);
        }
        replaced.forget();
        withdraw(&replaced);
    }

    /// The missed binds, whatever a panic holding them left.
    fn missed_binds(&self) -> MutexGuard<'_, ExpiringMap<u16, (), Instant>> {
        self.missed_binds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks for TCPIP's events to be delivered now, when a datagram on `port` found no
    /// recorded bind, unless the port asked within [`MISSED_BIND`] and has had no bind
    /// since: a bind still in TCPIP's buffers is then delivered while the flows its socket
    /// opened are held. Requests a flush delay apart share one flush.
    fn bind_missed(&self, port: u16) {
        let now = Instant::now();
        let mut missed = self.missed_binds();
        missed.expire(now);
        if missed.contains_key(&port) {
            return;
        }
        missed.insert(port, (), now.checked_add(MISSED_BIND).unwrap_or(now));
        drop(missed);
        AttributionCounters::count(&self.counters.udp_bind_flushes);
        TCPIP_EVENTS.request();
    }

    /// Stops reading TCPIP's owners, and withdraws its endpoint owners from lookups.
    fn stop_reading(&self) {
        self.verified.store(false, Ordering::Release);
        self.reset_endpoints();
    }

    /// The process (its PID and start key) whose UDP socket was bound to `local` at
    /// `timestamp`, a `FILETIME` on the system clock, as far as TCPIP's events have told it, while
    /// they are read. The PID is zero when sockets of several processes were.
    pub(super) fn udp_owner_at(&self, local: LocalEndpoint, timestamp: i64) -> Option<(u32, u64)> {
        if !self.verified() {
            return None;
        }
        let at = filetime_instant(timestamp)?;
        let owner = self
            .endpoints
            .load()
            .recorded_owner_at(Protocol::Udp, local, at);
        if owner.is_none() {
            self.bind_missed(local.port);
        }
        owner
    }

    // An ownership change without a usable time could supersede any
    // previous claim. A subsequent marker must never confirm that claim.
    // `timestamp` is the event's own, on the session's clock.
    fn update_endpoints(&self, timestamp: i64, apply: impl FnOnce(&EndpointOwnerFeed, Instant)) {
        let feed = self.endpoints.load();
        if let Some(at) = filetime_instant(on_system_clock(timestamp, &self.clock)) {
            apply(&feed, at);
        } else {
            feed.forget();
        }
    }

    /// Records that `owner` bound the UDP socket at `local`, at `timestamp`, and tells the
    /// collector, which keys the held flows the socket's first datagrams opened before the
    /// bind was delivered.
    fn udp_bound(&self, owner: &SocketOwner, local: SocketAddr, timestamp: i64, sink: &EventSink) {
        self.missed_binds().remove(&local.port());
        self.update_endpoints(timestamp, |feed, at| {
            let claim = endpoint_claim(
                Protocol::Udp,
                local,
                owner.pid,
                Some(owner.endpoint),
                owner.start_key,
            );
            feed.bound(at, claim, Instant::now());
        });
        sink.emit(BackendEvent::UdpBound {
            local_addr: local.ip(),
            local_port: local.port(),
            pid: owner.pid,
            start_key: owner.start_key,
            timestamp: timestamp_unix_ms(timestamp),
        });
    }

    /// Counts, while TCPIP is read, a UDP close that named no local address: apart when it
    /// was the close of a `bound` socket.
    fn udp_closed_unbound(&self, bound: bool) {
        if self.verified() {
            AttributionCounters::count(if bound {
                &self.counters.udp_bound_closes_unbound
            } else {
                &self.counters.udp_closes_unbound
            });
        }
    }

    /// Records, while TCPIP is read, that the UDP socket bound to `local` whose endpoint
    /// object is at `endpoint` closed at `timestamp`, and tells the collector when that was
    /// the last socket its process had there, which ends the socket's flows. The socket
    /// table is read too seldom to list one that is bound and closed between two reads.
    fn udp_closed(&self, local: SocketAddr, endpoint: u64, timestamp: i64, sink: &EventSink) {
        if !self.verified() {
            return;
        }
        let mut last_of = None;
        self.update_endpoints(timestamp, |feed, at| {
            last_of = feed.unbound(
                at,
                endpoint_claim(Protocol::Udp, local, 0, Some(endpoint), 0),
                Instant::now(),
            );
        });
        if let Some((pid, start_key)) = last_of {
            sink.emit(BackendEvent::UdpClosed(ClosedUdpSocket {
                local_addr: local.ip(),
                local_port: local.port(),
                pid,
                start_key,
                closed_at: timestamp_unix_ms(timestamp),
            }));
        }
    }
}

/// TCPIP gives UDP binds and closes an endpoint cookie, TCP connects none.
fn endpoint_claim(
    protocol: Protocol,
    local: SocketAddr,
    pid: u32,
    cookie: Option<u64>,
    start_key: u64,
) -> SocketClaim {
    SocketClaim {
        protocol,
        endpoint: LocalEndpoint {
            address: local.ip(),
            port: local.port(),
        },
        pid,
        cookie,
        start_key,
    }
}

/// Where the TCPIP callback puts the owners it reads, while the self-test of the session's
/// latest start has passed: the client endpoints in [`TcpipOwners`], and the owners of TCP
/// connections in the flow owner cache the kernel session reads and, as each flow's start
/// key, in the collector.
#[derive(Debug)]
pub(super) struct OwnerFeed {
    owners: Arc<TcpipOwners>,
    flow_owners: Arc<Mutex<FlowOwnerCache>>,
}

impl OwnerFeed {
    pub(super) fn new(owners: Arc<TcpipOwners>, flow_owners: Arc<Mutex<FlowOwnerCache>>) -> Self {
        Self {
            owners,
            flow_owners,
        }
    }

    /// Records, while verified, the owner `owner` names, which TCPIP logged at `timestamp`
    /// (the event's `FILETIME`): of a UDP bind, or of a TCP connection, whose start key it
    /// tells the collector.
    fn feed(&self, owner: &SocketOwner, timestamp: i64, sink: &EventSink) {
        if !self.owners.verified() {
            return;
        }
        let (local, remote) = match owner.action {
            SocketAction::Connected { local, remote } => {
                // Record the caller, never the listener on the other end of a
                // loopback connection. Keep even a late connect that the flow
                // cache below will discard: it can answer an earlier query.
                self.owners.update_endpoints(timestamp, |feed, at| {
                    let claim =
                        endpoint_claim(Protocol::Tcp, local, owner.pid, None, owner.start_key);
                    feed.connected(at, claim, remote, Instant::now());
                });
                (local, remote)
            }
            SocketAction::Accepted { local, remote } => (local, remote),
            SocketAction::UdpBound { local } => {
                self.owners.udp_bound(owner, local, timestamp, sink);
                return;
            }
        };
        let logged_at = timestamp_unix_ms(timestamp);
        // On IP and port only: kernel ETW's tuples carry no scope ID or flow information.
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: local.ip(),
            local_port: local.port(),
            remote_addr: remote.ip(),
            remote_port: remote.port(),
            sharer: 0,
        }
        .canonical();
        let recorded = FlowOwner {
            pid: owner.pid,
            start_key: owner.start_key,
            logged_at,
        };
        let kept = self
            .flow_owners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, recorded, Instant::now());
        // A record logged before another process's for the same addresses names a socket
        // that is gone, and keys no flow.
        if !kept {
            return;
        }
        sink.emit(BackendEvent::OwnerKeyed {
            key,
            pid: owner.pid,
            start_key: owner.start_key,
            timestamp: logged_at,
        });
    }
}

/// Starts the TCPIP session named `name`, flushed on request, its events shown to
/// `readers`. When no more sessions can enable the provider, it stops the sessions dead
/// collectors left behind and tries once more.
fn start(name: &str, sink: &EventSink, readers: &Readers) -> Result<FlushedTrace, BackendError> {
    let (progress, markers) = marker::channel();
    let trace = start_sweeping_orphans("TCPIP ETW", || {
        start_trace(
            UserTrace::new()
                .enable(provider(sink, readers))
                .enable(progress.provider()),
            name,
            SIDE_TRACE_BUFFER_MB,
            "netmetrics-etw-tcpip",
        )
    })?;
    Ok(FlushedTrace::with_flusher(
        trace,
        markers.start(name, Arc::clone(&readers.feed.owners)),
    ))
}

/// The TCPIP provider, with a callback that decodes its events and shows them to
/// `readers`. A decode error is reported once per session start, as the other sessions
/// report theirs.
fn provider(sink: &EventSink, readers: &Readers) -> Provider {
    let sink = sink.clone();
    let Readers { watch, feed } = readers.clone();
    let mut reported = false;
    Provider::by_guid(TCPIP_GUID)
        .any(ENDPOINT_KEYWORD)
        .level(4)
        .add_filter(EventFilter::ByEventIds(READ_EVENTS.to_vec()))
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            // Should Windows not apply the filter, other events cost no schema lookup.
            if !READ_EVENTS.contains(&record.event_id()) {
                return;
            }
            feed.owners.mark_active(match record.event_id() {
                TCP_CONNECT | TCP_ACCEPT => Protocol::Tcp,
                _ => Protocol::Udp,
            });
            let decoded = locator
                .event_schema(record)
                .map_err(|error| format!("no schema: {error:?}"))
                .and_then(|schema| {
                    decode(
                        record.event_id(),
                        record.version(),
                        &Parser::create(record, &schema),
                    )
                });
            match decoded {
                Ok(Some(SocketEvent::Owned(owner))) => {
                    watch.observe(&owner);
                    feed.feed(&owner, record.raw_timestamp(), &sink);
                }
                Ok(Some(SocketEvent::UdpClosed { local, endpoint })) => {
                    feed.owners
                        .udp_closed(local, endpoint, record.raw_timestamp(), &sink);
                }
                Ok(Some(SocketEvent::UdpClosedUnbound { bound })) => {
                    feed.owners.udp_closed_unbound(bound);
                }
                Ok(None) => {}
                Err(what) => {
                    // A marker cannot make an undecodable ownership change safe.
                    if record.event_id() != TCP_ACCEPT {
                        feed.owners.endpoints.load().forget();
                    }
                    report_decode_error_once(&sink, &mut reported, SOURCE, || {
                        format!(
                            "event {} version {}: {what}",
                            record.event_id(),
                            record.version()
                        )
                    });
                }
            }
        })
        .build()
}

/// The TCPIP source of one backend run: its session, its self-test, and when to try both
/// again after either failed.
pub(super) struct TcpipSource<T = FlushedTrace> {
    readers: Readers,
    /// How long each self-test waits for TCPIP to name its sockets.
    self_test_wait: Duration,
    /// The session, from its start while it runs; `None` from a failed start, a failed
    /// self-test or the session's end until the retry.
    trace: Option<SideTrace<T>>,
    /// The self-test of the session's last start, cancelled when the session stops.
    self_test: SelfTest,
    retry: RetrySchedule,
    /// Whether the collector was last told, by a word it received, that start keys are
    /// given ([`BackendEvent::StartKeys`]).
    keys_told: bool,
}

impl TcpipSource {
    /// Starts the session named `name` at `now`, its owners put in `feed`, on a build from
    /// [`OLDEST_BUILD`]. `None` on an older build or one that cannot be read, where the
    /// source never starts.
    pub(super) fn for_this_system(
        name: &str,
        sink: &EventSink,
        now: Instant,
        feed: OwnerFeed,
    ) -> Option<Self> {
        if !runs_on_this_system() {
            return None;
        }
        let readers = Readers {
            watch: Arc::new(SelfTestWatch::new(std::process::id())),
            feed: Arc::new(feed),
        };
        let shown = readers.clone();
        Some(Self::start(readers, SELF_TEST_WAIT, sink, now, || {
            start(name, sink, &shown)
        }))
    }

    /// Starts the session named `name` again when a retry is due at `now`, and moves the
    /// self-test on.
    pub(super) fn poll(&mut self, name: &str, sink: &EventSink, now: Instant) {
        let readers = self.readers.clone();
        self.poll_with(sink, now, || start(name, sink, &readers));
    }
}

impl<T: SideSession> TcpipSource<T> {
    /// Starts the session with `start` at `now`, and the self-test once it runs.
    fn start(
        readers: Readers,
        self_test_wait: Duration,
        sink: &EventSink,
        now: Instant,
        start: impl FnOnce() -> Result<T, BackendError>,
    ) -> Self {
        Self {
            trace: Some(SideTrace::start(&TCPIP, sink, now, start)),
            self_test: SelfTest::new(Arc::clone(&readers.watch), self_test_wait),
            readers,
            self_test_wait,
            retry: self_test_retry(),
            keys_told: false,
        }
    }

    /// [`Self::poll`], starting the session with `start`. A session that failed to start
    /// or ended (each reported by [`SideTrace`]) waits for the retry, and so does one whose
    /// self-test failed, which is stopped and reported unavailable. The collector is told
    /// whenever TCPIP's owners start or stop being read, which is when it is given start
    /// keys ([`BackendEvent::StartKeys`]).
    fn poll_with(
        &mut self,
        sink: &EventSink,
        now: Instant,
        start: impl FnOnce() -> Result<T, BackendError>,
    ) {
        self.poll_session(sink, now, start);
        // Told only once the collector has it: a word the full queue dropped is sent again
        // at the next poll.
        let reading = self.readers.feed.owners.verified();
        if reading != self.keys_told && sink.emit(BackendEvent::StartKeys { expected: reading }) {
            self.keys_told = reading;
        }
    }

    /// Polls the session and its self-test, and starts or stops reading TCPIP's owners as
    /// the self-test or the session says.
    fn poll_session(
        &mut self,
        sink: &EventSink,
        now: Instant,
        start: impl FnOnce() -> Result<T, BackendError>,
    ) {
        let Some(trace) = self.trace.as_mut() else {
            if self.retry.due(now) {
                self.trace = Some(SideTrace::start(&TCPIP, sink, now, start));
                self.self_test =
                    SelfTest::new(Arc::clone(&self.readers.watch), self.self_test_wait);
            }
            return;
        };
        if !trace.is_running() {
            self.stop_until_retry(now);
            return;
        }
        trace.poll(sink, now, start);
        match self.self_test.poll(trace.is_running()) {
            Some(Ok(())) => {
                self.retry = self_test_retry();
                self.readers.feed.owners.start_reading();
            }
            Some(Err(detail)) => {
                self.stop_until_retry(now);
                sink.emit(unavailable(format!(
                    "{detail}; the TCPIP session is stopped, and started and tested again later"
                )));
            }
            None => {}
        }
    }

    /// Stops the session and its self-test at `now` until the retry.
    fn stop_until_retry(&mut self, now: Instant) {
        self.readers.feed.owners.stop_reading();
        self.trace = None;
        self.self_test.cancel();
        self.retry.failed(now);
    }

    /// A lost UDP close or TCP connect could leave an obsolete owner.
    pub(super) fn report_losses(&mut self, sink: &EventSink) -> bool {
        if let Some(trace) = self.trace.as_mut()
            && trace.report_losses(sink)
        {
            self.readers.feed.owners.reset_endpoints();
            return true;
        }
        false
    }
}

impl<T> Drop for TcpipSource<T> {
    /// Withdraw both protocols when the session stops.
    fn drop(&mut self) {
        self.readers.feed.owners.stop_reading();
    }
}

/// The most actions on the probe's addresses the watch keeps: the probe takes three.
const WATCHED_ACTIONS: usize = 8;
/// How many loopback UDP ports the probe tries ([`probe_udp`]).
const PROBE_UDP_TRIES: usize = 8;

/// The probe's addresses: its TCP listener's, and its UDP socket's.
#[derive(Clone, Copy, Debug)]
struct ProbeAddresses {
    tcp: SocketAddr,
    udp: SocketAddr,
}

/// Where the TCPIP callback shows the self-test what this process did to the probe's
/// address, while the self-test runs.
#[derive(Debug)]
struct SelfTestWatch {
    /// This process.
    pid: u32,
    /// Set while the self-test runs.
    armed: AtomicBool,
    /// The probe's addresses while the self-test runs, and the actions on them TCPIP named
    /// for this process, with a start key.
    probe: Mutex<(Option<ProbeAddresses>, Vec<SocketAction>)>,
}

impl SelfTestWatch {
    fn new(pid: u32) -> Self {
        Self {
            pid,
            armed: AtomicBool::new(false),
            probe: Mutex::new((None, Vec::new())),
        }
    }

    fn probe(&self) -> MutexGuard<'_, (Option<ProbeAddresses>, Vec<SocketAction>)> {
        self.probe.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps `owner`'s action while armed, if this process took it on the probe's addresses
    /// and it has a start key.
    fn observe(&self, owner: &SocketOwner) {
        if !self.armed.load(Ordering::Acquire) || owner.pid != self.pid || owner.start_key == 0 {
            return;
        }
        let mut probe = self.probe();
        let (Some(addresses), seen) = &mut *probe else {
            return;
        };
        let on_probe = match owner.action {
            SocketAction::Connected { remote, .. } => remote == addresses.tcp,
            SocketAction::Accepted { local, .. } => local == addresses.tcp,
            SocketAction::UdpBound { local } => local == addresses.udp,
        };
        if on_probe && seen.len() < WATCHED_ACTIONS {
            seen.push(owner.action);
        }
    }

    /// Starts keeping this process's actions on `addresses`, from none.
    fn arm(&self, addresses: ProbeAddresses) {
        *self.probe() = (Some(addresses), Vec::new());
        self.armed.store(true, Ordering::Release);
    }

    /// Stops keeping actions, and forgets them.
    fn disarm(&self) {
        self.armed.store(false, Ordering::Release);
        *self.probe() = (None, Vec::new());
    }

    /// Those of `actions` it has not seen.
    fn missing(&self, actions: &[SocketAction]) -> Vec<SocketAction> {
        let probe = self.probe();
        actions
            .iter()
            .filter(|action| !probe.1.contains(action))
            .copied()
            .collect()
    }
}

/// Accepts a connection on `listener`, which does not block, by `deadline`.
fn accept_by(listener: &TcpListener, deadline: Instant) -> io::Result<(TcpStream, SocketAddr)> {
    loop {
        match listener.accept() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            accepted => return accepted,
        }
    }
}

/// Opens the probe's sockets on loopback, a TCP listener and a UDP socket, each on a port
/// of its own, arms `watch` with their addresses before any action on them TCPIP names is
/// taken but the listener's bind, then binds the UDP socket, connects to the listener and
/// accepts. Each socket call gives up after [`PROBE_SOCKET_WAIT`]. Returns the actions
/// TCPIP should name. TCPIP logs each action as it completes, so the sockets are closed at
/// once. The watch must know the UDP address before the bind it watches ([`probe_udp`]).
fn open_probe(watch: &SelfTestWatch) -> io::Result<[SocketAction; 3]> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let listening = listener.local_addr()?;
    let udp = probe_udp(watch, listening)?;
    listener.set_nonblocking(true)?;
    let client = TcpStream::connect_timeout(&listening, PROBE_SOCKET_WAIT)?;
    let (_accepted, peer) = accept_by(&listener, Instant::now() + PROBE_SOCKET_WAIT)?;
    Ok([
        SocketAction::Connected {
            local: client.local_addr()?,
            remote: listening,
        },
        SocketAction::Accepted {
            local: listening,
            remote: peer,
        },
        SocketAction::UdpBound {
            local: udp.local_addr()?,
        },
    ])
}

/// The probe's UDP socket, bound to a loopback port found free by binding and closing a
/// socket, once the watch is armed for it and the TCP listener at `tcp`; another process
/// can take the port in between, and another is tried then, up to [`PROBE_UDP_TRIES`].
/// The error is the first bind's, which no race explains, or the last try's.
fn probe_udp(watch: &SelfTestWatch, tcp: SocketAddr) -> io::Result<UdpSocket> {
    let mut tries = 1;
    loop {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
        watch.arm(ProbeAddresses { tcp, udp });
        match UdpSocket::bind(udp) {
            Ok(socket) => return Ok(socket),
            Err(error) if tries >= PROBE_UDP_TRIES => return Err(error),
            Err(_) => tries += 1,
        }
    }
}

/// Waits up to `wait` for TCPIP to name each of `actions` with this process's PID and a
/// start key, flushing the session every [`SELF_TEST_STEP`], unless `cancelled` is set
/// first. Returns why it failed, if it did.
fn await_actions(
    watch: &SelfTestWatch,
    actions: &[SocketAction],
    wait: Duration,
    cancelled: &AtomicBool,
) -> Result<(), String> {
    let deadline = Instant::now() + wait;
    loop {
        let missing = watch.missing(actions);
        if missing.is_empty() {
            return Ok(());
        }
        if cancelled.load(Ordering::Acquire) {
            return Err("the self-test was cancelled".to_owned());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "TCPIP events did not name all of the self-test's loopback sockets within \
                 {wait:?}: {missing:?} were missing"
            ));
        }
        TCPIP_EVENTS.request();
        std::thread::sleep(SELF_TEST_STEP);
    }
}

/// Runs the self-test: opens the probe, then waits up to `wait` for TCPIP to name it, unless
/// `cancelled` is set first. Returns why it failed, if it did.
fn run_self_test(
    watch: &SelfTestWatch,
    wait: Duration,
    cancelled: &AtomicBool,
) -> Result<(), String> {
    let result = open_probe(watch)
        .map_err(|error| format!("the self-test could not open its loopback sockets: {error}"))
        .and_then(|actions| await_actions(watch, &actions, wait, cancelled));
    watch.disarm();
    result
}

/// Where a self-test is.
enum SelfTestRun {
    /// Waiting for the session to run.
    Waiting,
    /// On its thread, its verdict to come.
    Running(Receiver<Result<(), String>>),
    /// Its verdict given.
    Done,
}

/// The self-test of one session start, run on a thread of its own so the backend's loop
/// never waits on its sockets. Dropping it cancels the thread and waits for it, at most a
/// socket call and a step.
struct SelfTest {
    watch: Arc<SelfTestWatch>,
    wait: Duration,
    run: SelfTestRun,
    cancelled: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl SelfTest {
    fn new(watch: Arc<SelfTestWatch>, wait: Duration) -> Self {
        Self {
            watch,
            wait,
            run: SelfTestRun::Waiting,
            cancelled: Arc::default(),
            thread: None,
        }
    }

    /// Tells its thread to stop waiting, and never starts one.
    fn cancel(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.run = SelfTestRun::Done;
    }

    /// Starts the self-test once the session is `running`, and returns at once. Returns its
    /// verdict once, when it has one; `None` meanwhile and after.
    fn poll(&mut self, running: bool) -> Option<Result<(), String>> {
        match &self.run {
            SelfTestRun::Waiting if running => {
                let (sender, receiver) = mpsc::channel();
                let watch = Arc::clone(&self.watch);
                let wait = self.wait;
                let cancelled = Arc::clone(&self.cancelled);
                let spawned = std::thread::Builder::new()
                    .name("netmetrics-tcpip-self-test".to_owned())
                    .spawn(move || {
                        // The receiver is gone only when the self-test was cancelled.
                        let _ = sender.send(run_self_test(&watch, wait, &cancelled));
                    });
                match spawned {
                    Ok(thread) => {
                        self.thread = Some(thread);
                        self.run = SelfTestRun::Running(receiver);
                        None
                    }
                    Err(error) => {
                        self.run = SelfTestRun::Done;
                        Some(Err(format!("the self-test could not start: {error}")))
                    }
                }
            }
            SelfTestRun::Running(verdict) => {
                let verdict = match verdict.try_recv() {
                    Ok(verdict) => verdict,
                    Err(TryRecvError::Empty) => return None,
                    Err(TryRecvError::Disconnected) => {
                        Err("the self-test ended without a verdict".to_owned())
                    }
                };
                self.run = SelfTestRun::Done;
                Some(verdict)
            }
            SelfTestRun::Waiting | SelfTestRun::Done => None,
        }
    }
}

impl Drop for SelfTest {
    fn drop(&mut self) {
        self.cancel();
        if let Some(thread) = self.thread.take() {
            // A thread that panicked has nothing left to stop.
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests;
