//! Microsoft-Windows-TCPIP: the process behind each socket (D1).
//!
//! The provider's events carry the PID and the process start key of the process that
//! connected, accepted or bound a socket. They are undocumented, so the source reads only
//! the events and versions AT0 verified on build 26300, reads every field by name, and
//! starts only from build 26100 (D27). Once the provider is enabled in the collector's
//! session, a self-test checks that it names this process's own loopback sockets. When the
//! provider cannot be enabled (Windows allows eight sessions per provider) or the self-test
//! fails, it is disabled and the source is reported unavailable, and both are tried again
//! later.

pub(super) mod progress;

use super::Providers;
use super::flush::request_owner_flush;
use super::marker::MARKERS;
use super::process_trace::start_key;
use super::session::{ManifestProvider, report_decode_error_once};
use super::session_clock::{EventTime, SessionClock};
use crate::flow_owner::{FlowOwner, FlowOwnerCache};
use crate::retry::RetrySchedule;
use arc_swap::ArcSwap;
use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use netmetrics_core::endpoint_owner::{EndpointOwnerFeed, SocketClaim, publish, withdraw};
use netmetrics_core::{
    ATTRIBUTION, AttributionCounters, ClosedUdpSocket, DegradeReason, FlowKey, LocalEndpoint,
    Protocol,
};
use netmetrics_sys::{BackendEvent, EventSink};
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
use windows::core::GUID;

/// Microsoft-Windows-TCPIP: [`READ_EVENTS`], informational and with the keyword `ut:Endpoint`.
pub(super) const TCPIP: ManifestProvider = ManifestProvider::new(
    GUID::from_u128(0x2f07_e2ee_15db_40f1_90ef_9d7b_a282_188a),
    4,
    0x400,
    &READ_EVENTS,
);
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
/// The events the source reads, and the only ones the session asks for.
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
/// The source TCPIP is reported under.
const SOURCE: &str = "windows-tcpip";
/// How long each of the self-test's socket calls may take.
const PROBE_SOCKET_WAIT: Duration = Duration::from_millis(500);
/// How long the self-test waits for TCPIP to name its sockets. Long enough for a session
/// that lags while the system is busy, as at boot.
const SELF_TEST_WAIT: Duration = Duration::from_secs(5);
/// How often the self-test flushes the session and looks for its sockets meanwhile.
const SELF_TEST_STEP: Duration = Duration::from_millis(25);
/// When to enable the provider and run the self-test again after either failed: a minute after,
/// then twice as long after each further failure, up to an hour.
fn self_test_retry() -> RetrySchedule {
    RetrySchedule::new(Duration::from_secs(60), Duration::from_secs(60 * 60))
}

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
    pub(super) feed: Arc<OwnerFeed>,
}

impl Readers {
    /// Readers of a self-test run by the process `pid`.
    pub(super) fn new(pid: u32) -> Self {
        Self {
            watch: Arc::new(SelfTestWatch::new(pid)),
            feed: Arc::default(),
        }
    }
}

/// What TCPIP's events tell the kernel's network events, while the latest self-test has passed.
#[derive(Debug)]
pub(super) struct TcpipOwners {
    /// Set while the latest self-test has passed: until then, a flow no source names is in
    /// fallback mode.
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
    /// Where the closes that name no address are counted: [`ATTRIBUTION`], or a test's own.
    counters: &'static AttributionCounters,
}

impl Default for TcpipOwners {
    fn default() -> Self {
        Self {
            verified: AtomicBool::default(),
            tcp_active: AtomicBool::default(),
            udp_active: AtomicBool::default(),
            endpoints: ArcSwap::default(),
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

    /// Publish a fresh history only once a self-test has passed: what TCPIP logs from then on
    /// is read, and what it delivered before is not.
    fn start_reading(&self) {
        self.verified.store(true, Ordering::Release);
        self.reset_endpoints();
    }

    /// A lost event may have replaced an owner: a UDP close or a TCP connect. Invalidate both
    /// protocols, including the history held by lookups still waiting for delivery.
    pub(super) fn reset_endpoints(&self) {
        let feed = Arc::new(EndpointOwnerFeed::default().with_hurry(request_owner_flush));
        let replaced = self.endpoints.swap(Arc::clone(&feed));
        if self.verified() {
            publish(&feed);
        }
        replaced.forget();
        withdraw(&replaced);
    }

    /// Stops reading TCPIP's owners, and withdraws its endpoint owners from lookups.
    fn stop_reading(&self) {
        self.verified.store(false, Ordering::Release);
        self.reset_endpoints();
    }

    /// The process (its PID and start key) whose UDP socket was bound to `local` at `at`, as
    /// far as TCPIP's events have told it, while they are read. The PID is zero when sockets
    /// of several processes were.
    pub(super) fn udp_owner_at(&self, local: LocalEndpoint, at: Instant) -> Option<(u32, u64)> {
        if !self.verified() {
            return None;
        }
        self.endpoints
            .load()
            .recorded_owner_at(Protocol::Udp, local, at)
    }

    /// Records that `owner` bound the UDP socket at `local`, at `time`.
    fn udp_bound(&self, owner: &SocketOwner, local: SocketAddr, time: EventTime) {
        let claim = endpoint_claim(
            Protocol::Udp,
            local,
            owner.pid,
            Some(owner.endpoint),
            owner.start_key,
        );
        self.endpoints.load().bound(time.at, claim, Instant::now());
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
    /// object is at `endpoint` closed at `time`, and tells the collector when that was
    /// the last socket its process had there, which ends the socket's flows. The socket
    /// table is read too seldom to list one that is bound and closed between two reads.
    fn udp_closed(&self, local: SocketAddr, endpoint: u64, time: EventTime, sink: &EventSink) {
        if !self.verified() {
            return;
        }
        let last_of = self.endpoints.load().unbound(
            time.at,
            endpoint_claim(Protocol::Udp, local, 0, Some(endpoint), 0),
            Instant::now(),
        );
        if let Some((pid, start_key)) = last_of {
            sink.emit(BackendEvent::UdpClosed(ClosedUdpSocket {
                local_addr: local.ip(),
                local_port: local.port(),
                pid,
                start_key,
                closed_at: time.at,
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

/// Where the TCPIP callback puts the owners it reads, while the latest self-test has passed: the
/// client endpoints in [`TcpipOwners`], and the owners of TCP connections in the flow owner
/// cache, both read by the kernel's network events.
#[derive(Debug, Default)]
pub(super) struct OwnerFeed {
    pub(super) owners: Arc<TcpipOwners>,
    pub(super) flow_owners: Arc<Mutex<FlowOwnerCache>>,
}

impl OwnerFeed {
    /// Records, while verified, the owner `owner` names, which TCPIP logged at `time`: of a
    /// UDP bind, or of a TCP connection. TCPIP logs a connect before the kernel logs the
    /// connection, whose event then carries the process's start key. It logs an accept just
    /// after, so that key is told to the collector for the flow already opened.
    fn feed(&self, owner: &SocketOwner, time: EventTime, sink: &EventSink) {
        if !self.owners.verified() {
            return;
        }
        let (local, remote) = match owner.action {
            SocketAction::Connected { local, remote } => {
                // Record the caller, never the listener on the other end of a
                // loopback connection.
                let claim = endpoint_claim(Protocol::Tcp, local, owner.pid, None, owner.start_key);
                self.owners
                    .endpoints
                    .load()
                    .connected(time.at, claim, remote, Instant::now());
                (local, remote)
            }
            SocketAction::Accepted { local, remote } => (local, remote),
            SocketAction::UdpBound { local } => {
                self.owners.udp_bound(owner, local, time);
                return;
            }
        };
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
            logged_at: time.at,
        };
        self.flow_owners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, recorded, Instant::now());
        if matches!(owner.action, SocketAction::Accepted { .. }) {
            sink.emit(BackendEvent::OwnerKeyed {
                key,
                pid: owner.pid,
                start_key: owner.start_key,
                at: time.at,
            });
        }
    }
}

/// The callback of [`TCPIP`], which decodes its events, timed by `clock`, and shows them to
/// `readers`. A decode error is reported once per session, as the other providers' are.
pub(super) fn provider(sink: &EventSink, clock: &Arc<SessionClock>, readers: &Readers) -> Provider {
    let sink = sink.clone();
    let clock = Arc::clone(clock);
    let Readers { watch, feed } = readers.clone();
    let mut reported = false;
    Provider::by_guid(TCPIP.guid())
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            // Should Windows not apply the filter, other events cost no schema lookup.
            if !TCPIP.reads(record.event_id()) {
                return;
            }
            feed.owners.mark_active(match record.event_id() {
                TCP_CONNECT | TCP_ACCEPT => Protocol::Tcp,
                _ => Protocol::Udp,
            });
            let time = clock.event_time(record.raw_timestamp());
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
                    feed.feed(&owner, time, &sink);
                }
                Ok(Some(SocketEvent::UdpClosed { local, endpoint })) => {
                    feed.owners.udp_closed(local, endpoint, time, &sink);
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

/// The TCPIP source of one backend run: its provider, its self-test, and when to try both
/// again after either failed.
pub(super) struct TcpipSource {
    readers: Readers,
    /// How long each self-test waits for TCPIP to name its sockets.
    self_test_wait: Duration,
    /// The self-test of the provider, from when it was enabled; `None` while it is not, from a
    /// failure of either until the retry.
    self_test: Option<SelfTest>,
    retry: RetrySchedule,
}

impl TcpipSource {
    /// Enables the provider with `providers` at `now`, its owners shown to `readers`, on a build
    /// from [`OLDEST_BUILD`]. `None` on an older build or one that cannot be read, where the
    /// source never starts.
    pub(super) fn for_this_system(
        readers: Readers,
        providers: &impl Providers,
        sink: &EventSink,
        now: Instant,
    ) -> Option<Self> {
        supported(windows_build())
            .then(|| Self::start(readers, SELF_TEST_WAIT, providers, sink, now))
    }

    fn start(
        readers: Readers,
        self_test_wait: Duration,
        providers: &impl Providers,
        sink: &EventSink,
        now: Instant,
    ) -> Self {
        let mut source = Self {
            readers,
            self_test_wait,
            self_test: None,
            retry: self_test_retry(),
        };
        source.enable(providers, sink, now);
        source
    }

    /// Moves the self-test on, and enables the provider again when a retry is due at `now`. A
    /// provider whose self-test failed is disabled until then, and reported unavailable.
    pub(super) fn poll(&mut self, providers: &impl Providers, sink: &EventSink, now: Instant) {
        let Some(self_test) = self.self_test.as_mut() else {
            if self.retry.due(now) {
                self.enable(providers, sink, now);
            }
            return;
        };
        match self_test.poll() {
            Some(Ok(())) => self.readers.feed.owners.start_reading(),
            Some(Err(detail)) => {
                self.disable(providers, now);
                sink.emit(unavailable(format!(
                    "{detail}; the provider is disabled, and enabled and tested again later"
                )));
            }
            None => {}
        }
    }

    /// Enables the provider and that of the markers that say how far its events have come, and
    /// starts the self-test. A failure is reported, and retried later.
    fn enable(&mut self, providers: &impl Providers, sink: &EventSink, now: Instant) {
        let enabled = [&TCPIP, &MARKERS]
            .into_iter()
            .try_for_each(|provider| providers.enable("TCPIP ETW", provider));
        match enabled {
            Ok(()) => {
                self.self_test = Some(SelfTest::start(
                    Arc::clone(&self.readers.watch),
                    self.self_test_wait,
                ));
            }
            Err(error) => {
                sink.emit(BackendEvent::Degraded(error.degrade_reason(SOURCE)));
                self.disable(providers, now);
            }
        }
    }

    /// Disables both providers at `now` until the retry, and stops the self-test.
    fn disable(&mut self, providers: &impl Providers, now: Instant) {
        self.self_test = None;
        providers.disable(&TCPIP);
        providers.disable(&MARKERS);
        self.retry.failed(now);
    }
}

impl Drop for TcpipSource {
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
///
/// The UDP socket sends itself a datagram before the connection. Windows takes about a tenth
/// of a second to look up the layout of the kernel's UDP events, and as long for its TCP
/// events, when the first of each is decoded, and all the session logged after that one waits.
/// The accept is named after both, so no lookup that relies on the session waits for them.
fn open_probe(watch: &SelfTestWatch) -> io::Result<[SocketAction; 3]> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let listening = listener.local_addr()?;
    let udp = probe_udp(watch, listening)?;
    // Nothing the test checks: without it a later datagram is the first.
    let _ = udp.send_to(&[0], udp.local_addr()?);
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
        request_owner_flush();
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

/// A self-test, run on a thread of its own so the backend's loop never waits on its sockets.
/// Dropping it cancels the thread and waits for it, at most a socket call and a step.
struct SelfTest {
    /// Where its verdict comes, until it is given.
    verdict: Option<Receiver<Result<(), String>>>,
    cancelled: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl SelfTest {
    /// Starts the self-test, which waits up to `wait` for TCPIP to name its sockets to `watch`,
    /// and returns at once.
    fn start(watch: Arc<SelfTestWatch>, wait: Duration) -> Self {
        let (sender, receiver) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&cancelled);
        // A thread that does not start drops the sender, and gives no verdict.
        let thread = std::thread::Builder::new()
            .name("netmetrics-tcpip-self-test".to_owned())
            .spawn(move || {
                // The receiver is gone only when the self-test was cancelled.
                let _ = sender.send(run_self_test(&watch, wait, &stop));
            })
            .ok();
        Self {
            verdict: Some(receiver),
            cancelled,
            thread,
        }
    }

    /// Its verdict once, when it has one; `None` meanwhile and after.
    fn poll(&mut self) -> Option<Result<(), String>> {
        let verdict = match self.verdict.as_ref()?.try_recv() {
            Ok(verdict) => verdict,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => {
                Err("the self-test ended without a verdict".to_owned())
            }
        };
        self.verdict = None;
        Some(verdict)
    }
}

impl Drop for SelfTest {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            // A thread that panicked has nothing left to stop.
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests;
