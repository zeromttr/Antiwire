use crate::{EventSink, StopFlag};
use netmetrics_core::{
    ByteDelta, ClosedUdpSocket, DegradeReason, DnsAnswer, DnsQueryObservation, FlowKey, Launch,
    ProcessIdentity, ProcessInfo, Protocol, SocketCookie, Timestamp, UnknownCause,
};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::net::IpAddr;
use std::time::Instant;

/// Most flows the collector keeps at once. A backend sizes its own per-flow state to it.
pub const MAX_FLOWS: usize = 65_536;

/// Platform-neutral subset of collector configuration consumed by backends.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackendConfig {
    /// Fallback polling interval.
    pub poll_interval_ms: u64,
    /// Whether the backend should start its DNS side channel.
    pub dns_hints: bool,
    /// Whether the collector ignores flows that stay on this host
    /// ([`FlowKey::stays_on_host`]). It drops their events itself; a backend that sees
    /// every packet may drop them sooner, before it decodes and queues them.
    pub ignore_loopback: bool,
}

/// Internal, minimally processed event produced by a native backend.
///
/// [`EventSink::emit`] puts its flow addresses in canonical form
/// ([`FlowKey::canonical`]), so the collector sees one form whichever backend reports it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BackendEvent {
    /// Flow lifecycle start.
    Opened {
        /// Flow key.
        key: FlowKey,
        /// Owning PID, or zero when unknown.
        pid: u32,
        /// Why `pid` is zero, when the source tells; the collector decides otherwise.
        unknown: Option<UnknownCause>,
        /// Per-socket identity, or `None` when this backend cannot resolve one.
        cookie: Option<SocketCookie>,
        /// The start key ([`ProcessIdentity::start_key`]) of the process `pid` names, or
        /// zero when the source does not give one.
        start_key: u64,
        /// When it opened.
        timestamp: Timestamp,
    },
    /// The start key ([`ProcessIdentity::start_key`]) of the process that opened a flow,
    /// learned apart from the flow's own events and after them (Windows TCPIP, of an
    /// accepted connection). Enrichment only: it never creates a flow.
    OwnerKeyed {
        /// Flow key.
        key: FlowKey,
        /// The PID of the process that opened it.
        pid: u32,
        /// That process's start key.
        start_key: u64,
        /// When the source logged the flow's open.
        at: Instant,
    },
    /// Owner, and socket identity when it is known, learned for a flow that some other
    /// source reports the lifecycle of.
    ///
    /// Enrichment only: it never creates a flow. Backends where identity arrives from a
    /// side channel (the Windows owner-module poller) use this so that polling the whole
    /// system socket table does not start tracking flows the lifecycle source never saw.
    /// Linux sends it when a process connects, accepts or sends, without a cookie where
    /// the kernel assigns none (before 5.12).
    CookieResolved {
        /// Flow key.
        key: FlowKey,
        /// Owning PID reported alongside the identity, or zero when unknown.
        pid: u32,
        /// Why `pid` is zero, when the source tells; the collector decides otherwise.
        unknown: Option<UnknownCause>,
        /// Resolved per-socket identity, or `None` when the source has none.
        cookie: Option<SocketCookie>,
        /// When the source saw the owner.
        timestamp: Timestamp,
    },
    /// Flow lifecycle end.
    Closed {
        /// Flow key.
        key: FlowKey,
        /// Owning PID observed on this close, or zero when unknown.
        ///
        /// Applied only when this flow is already tracked. A close must not
        /// create a row for a connection the collector never saw.
        pid: u32,
        /// When it closed.
        at: Instant,
    },
    /// A flow's TCP connection is no longer established, and its socket is still open:
    /// this end has sent its FIN. The flow keeps taking bytes until its `Closed`.
    ///
    /// Applied only to a flow already tracked, and published once for it. An `Opened` for
    /// the same key afterwards is a new connection on those addresses.
    Finishing {
        /// Flow key.
        key: FlowKey,
    },
    /// Every flow sharing this local bind ended because the socket itself disappeared.
    LocalEndpointClosed {
        /// Transport protocol.
        protocol: Protocol,
        /// Local address from the platform table; unspecified matches every address that
        /// wildcard receives for (see `FlowTable::close_local_endpoint`).
        local_addr: IpAddr,
        /// Local port.
        local_port: u16,
        /// Cookie of the vanished bind, when known.
        ///
        /// A delayed close must not drain a newer bind generation: the collector skips
        /// flows whose cookie contradicts this value.
        cookie: Option<SocketCookie>,
    },
    /// A UDP socket closed, the last its process had bound to that endpoint, as the source
    /// that names the sockets' processes says (Windows TCPIP). A datagram the
    /// socket was being given can still follow, so the collector closes the flows it had a
    /// little later
    /// ([`FlowTable::close_udp_sockets`](netmetrics_core::FlowTable::close_udp_sockets)).
    UdpClosed(ClosedUdpSocket),
    /// Incremental byte delta.
    Bytes {
        /// Flow key.
        key: FlowKey,
        /// Owning PID observed with this byte event, or zero when unavailable.
        pid: u32,
        /// Why `pid` is zero, when the source tells; the collector decides otherwise.
        unknown: Option<UnknownCause>,
        /// Incremental accounting.
        delta: ByteDelta,
        /// When they were sent or received.
        timestamp: Timestamp,
        /// Per-socket identity observed with this byte event, when available.
        ///
        /// The collector reconciles this cookie before applying the delta so a bind
        /// recycle splits the previous identity instead of charging the new bytes to it.
        cookie: Option<SocketCookie>,
        /// The start key ([`ProcessIdentity::start_key`]) of the process `pid` names, as of
        /// this event, or zero when the source does not give one (Windows TCPIP's UDP binds
        /// do). A flow these bytes open is named for it, as by [`Self::Opened`]'s.
        start_key: u64,
    },
    /// Process lifecycle start, or a process found running.
    ProcessStarted {
        /// The process.
        process: ProcessInfo,
        /// A moment it ran at: when it started, or when it was found running. The process
        /// table orders the processes of a PID by it, and places the process's creation time
        /// by its clock ([`ProcessTable::started`](netmetrics_core::ProcessTable::started)).
        seen: Timestamp,
        /// How it was started, when this source knows.
        launch: Option<Box<Launch>>,
    },
    /// How a process was started, from a source apart from the one that names it, so before or
    /// after its [`Self::ProcessStarted`]. Enrichment only: it names no process by itself.
    ProcessLaunched {
        /// Process identifier.
        pid: u32,
        /// How it was started.
        launch: Launch,
        /// When that was logged, a moment the process ran at.
        at: Instant,
    },
    /// Process lifecycle end.
    ProcessStopped {
        /// Process identifier.
        pid: u32,
        /// When it ended.
        stopped: Timestamp,
        /// Identity from the stop event when start/rundown was missed.
        identity: Option<ProcessIdentity>,
    },
    /// Process-level DNS query attempt (from ETW or platform probe).
    DnsQuery(DnsQueryObservation),
    /// Best-effort DNS result.
    DnsResolved(DnsAnswer),
    /// Backend-specific degradation that does not stop the stream.
    Degraded(DegradeReason),
    /// The native source started, ending any [`DegradeReason::SnapshotOnly`] fallback reported
    /// for `source`.
    ///
    /// Sent every time the native source starts, including the first: a backend the collector
    /// restarted cannot know whether its previous run left a fallback unended. The collector
    /// outlives its backend runs, so it publishes this only when it ends a fallback it
    /// published.
    Restored {
        /// The fallback this ends, as its `SnapshotOnly` named it.
        source: String,
    },
}

impl BackendEvent {
    /// Puts every flow key and local endpoint in canonical form.
    ///
    /// DNS answers are canonical already: their producers deduplicate on that form.
    pub(crate) fn canonicalize(&mut self) {
        match self {
            Self::Opened { key, .. }
            | Self::OwnerKeyed { key, .. }
            | Self::CookieResolved { key, .. }
            | Self::Closed { key, .. }
            | Self::Finishing { key }
            | Self::Bytes { key, .. } => *key = key.canonical(),
            Self::LocalEndpointClosed { local_addr, .. } => {
                *local_addr = local_addr.to_canonical();
            }
            Self::UdpClosed(socket) => socket.local_addr = socket.local_addr.to_canonical(),
            Self::ProcessStarted { .. }
            | Self::ProcessLaunched { .. }
            | Self::ProcessStopped { .. }
            | Self::DnsQuery(_)
            | Self::DnsResolved(_)
            | Self::Degraded(_)
            | Self::Restored { .. } => {}
        }
    }
}

/// Broad category of backend failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendErrorKind {
    /// Insufficient native privileges.
    PermissionDenied,
    /// Preferred source is not present.
    Unavailable,
    /// An established session was lost.
    SessionLost,
    /// Other I/O error.
    Io,
}

/// Failure returned by a backend run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackendError {
    /// Error category.
    pub kind: BackendErrorKind,
    /// Native source name.
    pub source: String,
    /// Human-readable diagnostic.
    pub detail: String,
}

impl BackendError {
    /// Creates a new backend error.
    pub fn new(
        kind: BackendErrorKind,
        source: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            source: source.into(),
            detail: detail.into(),
        }
    }

    /// Converts the terminal error into the normalized event contract.
    pub fn degrade_reason(&self, backend: &str) -> DegradeReason {
        match self.kind {
            BackendErrorKind::PermissionDenied => DegradeReason::PermissionDenied {
                source: self.source.clone(),
            },
            BackendErrorKind::Unavailable => DegradeReason::SourceUnavailable {
                source: self.source.clone(),
                detail: self.detail.clone(),
            },
            BackendErrorKind::SessionLost | BackendErrorKind::Io => DegradeReason::SessionLost {
                backend: backend.to_owned(),
                detail: self.detail.clone(),
            },
        }
    }
}

impl Display for BackendError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.source, self.detail)
    }
}

impl Error for BackendError {}

/// Blocking native collector run. Implementations return when stopped or failed.
pub trait Backend: Send + 'static {
    /// Stable backend name used in diagnostics.
    fn name(&self) -> &'static str;

    /// Runs the backend until `stop` is requested or a terminal native error occurs.
    ///
    /// # Errors
    ///
    /// Returns a categorized error when the native source cannot start, loses
    /// its session, or produces an unrecoverable record.
    fn run(
        &mut self,
        config: &BackendConfig,
        sink: EventSink,
        stop: StopFlag,
    ) -> Result<(), BackendError>;
}
