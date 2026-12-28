use crate::{EventSink, StopFlag};
use netmetrics_core::{
    ByteDelta, ClosedUdpSocket, DegradeReason, DnsQueryObservation, FlowKey, ProcessIdentity,
    ProcessInfo, Protocol, SocketCookie, Timestamp, UnknownCause, canonicalize_ip,
};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::net::IpAddr;
use std::time::{Duration, Instant};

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
    /// learned apart from the flow's own events (Windows TCPIP), which may come first.
    /// Enrichment only: it never creates a flow.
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
    /// The process that bound a UDP socket to a local endpoint, with its start key, learned
    /// apart from the socket's own events (Windows TCPIP), which usually come first. A
    /// flow's first datagrams then carry no key: this gives it to the held UDP flows that
    /// process opened on the endpoint since the bind, as [`Self::OwnerKeyed`] does for one
    /// flow, and gives the process too to the flows opened there about when it was bound that
    /// no event named one for. Enrichment only: it never creates a flow.
    UdpBound {
        /// Local address; unspecified covers every address that wildcard receives for.
        local_addr: IpAddr,
        /// Local port.
        local_port: u16,
        /// The PID of the process that bound it.
        pid: u32,
        /// That process's start key.
        start_key: u64,
        /// When the source logged the bind.
        at: Instant,
    },
    /// From when the source that gives flows their start keys ([`Self::OwnerKeyed`], and the
    /// keys on [`Self::Opened`] and [`Self::Bytes`]) gives them: Windows TCPIP, while its
    /// self-test has passed. While it does, a TCP flow without a key that opened since then,
    /// of a PID the process table holds processes with keys of, waits for its key, or for the
    /// hold's limit, rather than for the process events' progress; so does such a flow whose
    /// events named no process. None is expected until one says so.
    StartKeys {
        /// From when each socket opened is given its key, or `None` while none is. What the
        /// source named before then was not kept, so an earlier flow has none to wait for,
        /// though it may reach the collector after this.
        since: Option<Instant>,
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
    /// that names the sockets' processes says (Windows TCPIP). It is delivered apart from the
    /// socket's datagrams, some of which may come after it, so the collector closes the
    /// flows it had ([`FlowTable::close_udp_sockets`](netmetrics_core::FlowTable::close_udp_sockets))
    /// a while later.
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
    /// The source of a backend's process events has delivered what it logged up to
    /// `at`, as far as it can tell: it sends this after each of its own events, and, when it
    /// is asked to flush, after a marker of its own, so that it answers though no process
    /// started or stopped.
    /// Only a backend whose process events come apart from its flows sends it (the Windows
    /// process-image session), and only that source: a process event that comes with the
    /// flows says nothing about how far the other source has come.
    ProcessEventsReached {
        /// When the latest event or marker it delivered was logged.
        at: Instant,
        /// The time of the earliest event the source lost since it last sent this that
        /// may have been a process start, because the queue had no room for it, it could
        /// not be decoded, or it named no image. The collector never sees that start, so
        /// this does not vouch for that time.
        lost_since: Option<Instant>,
    },
    /// Process-level DNS query attempt (from ETW or platform probe).
    DnsQuery(DnsQueryObservation),
    /// Best-effort DNS result.
    DnsResolved {
        /// Querying process.
        pid: u32,
        /// Domain query.
        query: String,
        /// Canonical IP answers.
        answers: Vec<IpAddr>,
        /// Cache lifetime. Zero asks the collector to apply its configured default.
        ttl_ms: u64,
        /// When the answer was observed.
        timestamp: Timestamp,
    },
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
            Self::LocalEndpointClosed { local_addr, .. } | Self::UdpBound { local_addr, .. } => {
                *local_addr = canonicalize_ip(*local_addr);
            }
            Self::UdpClosed(socket) => socket.local_addr = canonicalize_ip(socket.local_addr),
            Self::ProcessStarted { .. }
            | Self::StartKeys { .. }
            | Self::ProcessStopped { .. }
            | Self::ProcessEventsReached { .. }
            | Self::DnsQuery(_)
            | Self::DnsResolved { .. }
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

    /// How long the collector holds a new flow, and a DNS event whose sender it cannot
    /// name yet, for the backend's process events to catch up: for a backend whose process
    /// events can arrive after the flows they own. `None`, the default, publishes at once.
    fn owner_hold(&self) -> Option<Duration> {
        None
    }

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
