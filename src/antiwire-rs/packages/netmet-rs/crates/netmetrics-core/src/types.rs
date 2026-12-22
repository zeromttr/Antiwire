use crate::{canonicalize_ip, unspecified_address, wildcards_covering};
use std::net::{IpAddr, Ipv4Addr};

/// Transport protocol represented by a flow.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Protocol {
    /// Transmission Control Protocol.
    Tcp,
    /// User Datagram Protocol.
    Udp,
}

impl Protocol {
    /// The protocol's number in an IP header.
    #[doc(hidden)]
    #[must_use]
    pub const fn ip_number(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
        }
    }

    /// The protocol an IP header's protocol number names, when it is one of these.
    #[doc(hidden)]
    #[must_use]
    pub const fn from_ip_number(number: u8) -> Option<Self> {
        match number {
            6 => Some(Self::Tcp),
            17 => Some(Self::Udp),
            _ => None,
        }
    }
}

/// Direction-independent identity of a network flow from the local host's view.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FlowKey {
    /// TCP or UDP.
    pub protocol: Protocol,
    /// Address on the monitored host.
    pub local_addr: IpAddr,
    /// Port on the monitored host.
    pub local_port: u16,
    /// Peer address.
    pub remote_addr: IpAddr,
    /// Peer port.
    pub remote_port: u16,
    /// The PID of the process the flow is of, when another process's flow had these
    /// addresses first, and otherwise zero. Several processes can bind one UDP port
    /// (`SO_REUSEADDR`) and exchange datagrams with the same peer, or each be given a copy of
    /// what is sent to a group: each has a flow of its own. A source of events leaves it
    /// zero, and the collector tells the flows apart ([`crate::FlowTable::key_for`]).
    pub sharer: u32,
}

impl FlowKey {
    /// Returns true when either endpoint is an IP loopback address.
    pub fn is_loopback(self) -> bool {
        self.local_addr.is_loopback() || self.remote_addr.is_loopback()
    }

    /// Returns true when the flow never leaves this host: either endpoint is an IP loopback
    /// address, or both endpoints are the same address.
    ///
    /// A host delivers what it sends to one of its own addresses to itself, whichever
    /// address that is. Both sockets of such a connection are on this host, and with one
    /// address between them they have the same key, so a collector that kept the flow saw
    /// it change owner with each event, from the client's process to the server's and back.
    /// Two unspecified addresses are a socket with no peer yet, not a flow to itself.
    #[doc(hidden)]
    pub fn stays_on_host(self) -> bool {
        self.is_loopback()
            || (self.local_addr == self.remote_addr && !self.local_addr.is_unspecified())
    }

    /// Whether an event on this key that no flow is tracked under may belong to a flow
    /// tracked under [`Self::reverse`], which a source that gives a datagram's addresses
    /// from its sender's side reports.
    ///
    /// Not when the flow stays on this host: both ends are here, and the reverse is the
    /// other one. Nor when either end is a multicast group or the IPv4 broadcast address.
    /// A host delivers what it sends to a group to its own listeners too, so the reverse
    /// of such a delivery is the sender's flow, and the bytes are the listener's. Whoever
    /// answers a group answers from an address of its own, which is another flow.
    #[doc(hidden)]
    #[must_use]
    pub fn may_match_reversed(self) -> bool {
        !self.stays_on_host() && !is_group(self.local_addr) && !is_group(self.remote_addr)
    }

    /// Whether the flow is one of a `protocol` socket bound to `local_addr:local_port`. An
    /// unspecified address is that of every address it receives for: `0.0.0.0` every IPv4
    /// address, and `::` every address, since a dual-stack socket bound to it carries IPv4
    /// as well.
    #[doc(hidden)]
    #[must_use]
    pub fn is_on(self, protocol: Protocol, local_addr: IpAddr, local_port: u16) -> bool {
        self.protocol == protocol
            && self.local_port == local_port
            && (self.local_addr == local_addr
                || wildcards_covering(self.local_addr).contains(&local_addr))
    }

    /// The same flow in canonical form, the one form every backend reports.
    ///
    /// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) becomes the IPv4 address it maps.
    /// Linux keeps the addresses of an `AF_INET6` socket that carries IPv4 in that form
    /// (`ipv6(7)`: "When you get an IPv4 connection or packet to an IPv6 socket, its source
    /// address will be mapped to v6"), while the packets themselves, and the Windows and
    /// macOS sources, carry plain IPv4. An unspecified address then takes the
    /// family of the other endpoint: a socket bound to `::` that exchanges IPv4 datagrams
    /// is bound to the IPv4 wildcard for that flow. Any other IPv6 address, `::1` and
    /// `::a.b.c.d` included, is left alone.
    #[doc(hidden)]
    #[must_use]
    pub fn canonical(self) -> Self {
        let local_addr = canonicalize_ip(self.local_addr);
        let remote_addr = canonicalize_ip(self.remote_addr);
        Self {
            local_addr: in_family_of(local_addr, remote_addr),
            remote_addr: in_family_of(remote_addr, local_addr),
            ..self
        }
    }

    /// Swaps local and remote endpoints (packet vs connection orientation).
    #[must_use]
    pub fn reverse(self) -> Self {
        Self {
            protocol: self.protocol,
            local_addr: self.remote_addr,
            local_port: self.remote_port,
            remote_addr: self.local_addr,
            remote_port: self.local_port,
            sharer: self.sharer,
        }
    }
}

/// Whether what is sent to `address` goes to every listener of a group: a multicast
/// address, or the IPv4 limited broadcast address. A subnet's own broadcast address is not
/// told apart, since that takes the prefix length of the interface.
fn is_group(address: IpAddr) -> bool {
    address.is_multicast() || address == IpAddr::V4(Ipv4Addr::BROADCAST)
}

/// `address`, or the unspecified address of `peer`'s family when `address` is unspecified
/// and `peer` is not.
fn in_family_of(address: IpAddr, peer: IpAddr) -> IpAddr {
    if address.is_unspecified() && !peer.is_unspecified() {
        unspecified_address(peer)
    } else {
        address
    }
}

/// Origin of a [`SocketCookie`], recorded so consumers know how far to trust it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum CookieSource {
    /// The kernel's socket cookie (`sk_cookie`, what `bpf_get_socket_cookie` returns). Unique
    /// for the boot lifetime and never reused. The kernel assigns it only when asked. The
    /// backend asks when a TCP socket first changes state and at a UDP socket's first
    /// send, where the kernel lets a tracing program; elsewhere a socket can carry none at
    /// first and this one later.
    LinuxSockCookie,
    /// `/proc/net/*` socket inode. Unique among open sockets; recycled after close.
    LinuxInode,
    /// `MIB_TCPROW_OWNER_MODULE.liCreateTimestamp` folded with the flow tuple.
    WindowsCreateTimestamp,
    /// The flow ID macOS reports with a socket's packets (`pth_flowid` in a PKTAP header):
    /// a random number the kernel gives each socket, unique among open sockets and
    /// released when the socket closes. Packets the host receives through the kernel's
    /// own network stack do not carry it, so a flow can have none at first.
    MacosFlowId,
    /// Derived from tuple, PID and first observation. Unique, but not OS-backed.
    Synthetic,
}

/// Per-socket identity used to tell a recycled tuple from a continuing socket.
///
/// A [`FlowKey`] alone cannot distinguish a long-lived connection from a new socket that
/// reused the same ephemeral port after `TIME_WAIT`. Comparing cookies makes that boundary
/// observable wherever the platform exposes a socket token.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SocketCookie {
    /// Opaque identifier. Only meaningful when compared against the same [`CookieSource`].
    pub value: u64,
    /// How the value was obtained.
    pub source: CookieSource,
}

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv1a(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn fold_addr(hash: u64, addr: IpAddr) -> u64 {
    match addr {
        IpAddr::V4(address) => fnv1a(hash, &address.octets()),
        IpAddr::V6(address) => fnv1a(hash, &address.octets()),
    }
}

impl SocketCookie {
    /// Derives a cookie from observation context when the platform exposes no socket token.
    ///
    /// The value is a deterministic digest of the flow tuple, owning PID and first-observation
    /// timestamp, so two sockets that reuse one tuple at different times receive different
    /// cookies. It cannot detect a close and reopen that the collector never observed.
    #[doc(hidden)]
    #[must_use]
    pub fn synthetic(key: FlowKey, pid: u32, first_seen_ts: u64) -> Self {
        let mut hash = fnv1a(FNV_OFFSET_BASIS, &[key.protocol.ip_number()]);
        hash = fold_addr(hash, key.local_addr);
        hash = fnv1a(hash, &key.local_port.to_be_bytes());
        hash = fold_addr(hash, key.remote_addr);
        hash = fnv1a(hash, &key.remote_port.to_be_bytes());
        hash = fnv1a(hash, &pid.to_le_bytes());
        hash = fnv1a(hash, &first_seen_ts.to_le_bytes());
        Self {
            value: hash,
            source: CookieSource::Synthetic,
        }
    }

    /// Returns true when both cookies came from the same source and disagree.
    ///
    /// Cookies from differing sources carry no comparable information, so they never report
    /// a mismatch. This is the single predicate that decides whether a tuple has been
    /// recycled onto a new socket.
    #[must_use]
    pub fn contradicts(self, other: Self) -> bool {
        self.source == other.source && self.value != other.value
    }
}

/// Stable process identity across PID reuse.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessIdentity {
    /// Best available executable path.
    pub executable: String,
    /// Short display name.
    pub name: String,
    /// Process creation timestamp, in Unix epoch milliseconds.
    pub start_ts: u64,
    /// The program's file was unlinked while the process ran it: `executable` is the path
    /// it ran from, which may since name another file or none. Only Linux tells.
    pub replaced: bool,
    /// What the operating system numbers the process by, unique since boot: on Windows its
    /// `ProcessSequenceNumber`, which TCPIP's events give for each socket's process. Zero
    /// when unknown, and on every other platform. On a flow's owner it is the key the
    /// collector knew for the process when it named the flow, not learnt later.
    pub start_key: u64,
}

impl ProcessIdentity {
    /// Whether the identity names the process by path or name, not just its start time.
    #[must_use]
    pub fn is_usable(&self) -> bool {
        !self.executable.is_empty() || !self.name.is_empty()
    }

    /// Whether `executable` is a path, not a bare file name: Windows' rundown and process
    /// stops give only the name of the image.
    #[must_use]
    pub fn has_path(&self) -> bool {
        self.executable.contains(['\\', '/'])
    }

    /// The process's short name, or else the bare name its executable gives, when either
    /// is known.
    #[must_use]
    pub fn short_name(&self) -> Option<&str> {
        Some(self.name.as_str())
            .filter(|name| !name.is_empty())
            .or_else(|| self.executable.rsplit(['\\', '/']).next())
            .filter(|name| !name.is_empty())
    }
}

/// Process identity together with its current PID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessInfo {
    /// Operating-system process identifier.
    pub pid: u32,
    /// Stable identity fields.
    pub identity: ProcessIdentity,
}

/// Who owns a flow, as far as the sources tell.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Owner {
    /// A process, named by the path of its program.
    Process(ProcessInfo),
    /// A process known by its PID, and by a bare name or its start time when those are
    /// known, but not by a path: its start was not heard of yet, or named no path.
    Partial {
        /// Operating-system process identifier.
        pid: u32,
        /// The process's short name, when one is known.
        name: Option<String>,
        /// Process creation timestamp, in Unix epoch milliseconds, or zero when unknown.
        start_ts: u64,
    },
    /// The operating system's kernel, which on Windows sends and receives for other
    /// processes as the System process.
    Kernel,
    /// No owner is known.
    Unknown(UnknownCause),
}

impl Owner {
    /// The owning process's PID, when a process owns the flow.
    #[must_use]
    pub fn pid(&self) -> Option<u32> {
        match self {
            Self::Process(process) => Some(process.pid),
            Self::Partial { pid, .. } => Some(*pid),
            Self::Kernel | Self::Unknown(_) => None,
        }
    }
}

/// Why a flow's owner is not known.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum UnknownCause {
    /// No source named the flow's owner.
    NoSource,
    /// Sockets of several processes were bound to the flow's local port, and nothing said
    /// which of them the flow is of. Only Windows tells, and only of UDP.
    SharedPort,
    /// The native source is unavailable, and the socket-table fallback that reported the
    /// flow ([`DegradeReason::SnapshotOnly`]) did not name its owner. On Windows also: the
    /// flow's events named no owner while the backend did not read Microsoft-Windows-TCPIP
    /// (before build 26100, while its self-test has not passed, or after it failed).
    FallbackMode,
    /// A DNS query a system resolver (`systemd-resolved`, `dnsmasq`, `unbound`, `named`,
    /// `nscd`) sent for whichever process asked it. Only Linux tells, and only of DNS
    /// events: a flow of the resolver's own stays the resolver's.
    ViaSystemResolver,
    /// The process that used the socket is outside the collector's PID namespace, which
    /// cannot name it: a process on the host or in another container, seen by a collector
    /// in a container. Only Linux tells.
    OutsideNamespace,
}

/// Attribution attached to flow lifecycle events.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FlowMeta {
    /// The flow's owner, which a later event may name better: a flow keeps the first
    /// process it is given, and is renamed only for that process's path or for the
    /// process that had its PID when it opened.
    pub owner: Owner,
    /// Flow-open timestamp, in Unix epoch milliseconds.
    pub open_ts: u64,
    /// Per-socket identity, when the platform exposed one for this observation.
    ///
    /// Absent is common and never means "different socket": UDP on Windows, inferred opens,
    /// and any flow seen before its backend could resolve a token all report `None`.
    pub cookie: Option<SocketCookie>,
}

/// Incremental byte counts. Values are never absolute counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ByteDelta {
    /// Bytes sent by the local host.
    pub sent: u64,
    /// Bytes received by the local host.
    pub received: u64,
}

impl ByteDelta {
    /// Returns the sum of both directions, saturating on overflow.
    pub(crate) fn total(self) -> u64 {
        self.sent.saturating_add(self.received)
    }

    /// Returns true when neither direction contains bytes.
    pub fn is_zero(self) -> bool {
        self.sent == 0 && self.received == 0
    }

    /// Adds another delta without wrapping counters.
    pub fn saturating_add_assign(&mut self, other: Self) {
        self.sent = self.sent.saturating_add(other.sent);
        self.received = self.received.saturating_add(other.received);
    }
}

/// A flow the table holds or has just dropped: its identity and attribution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FlowRecord {
    /// Flow identity.
    pub key: FlowKey,
    /// Process and open-time attribution.
    pub meta: FlowMeta,
}

/// A normalized reason why collection is incomplete.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DegradeReason {
    /// Native telemetry could not be opened with current privileges.
    PermissionDenied {
        /// Native source that rejected access.
        source: String,
    },
    /// A running native session exited and will be restarted.
    SessionLost {
        /// Backend name.
        backend: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// A bounded buffer between the native source and the collector discarded what it
    /// could not hold: events in the collector's ingress queue, records in the eBPF ring on
    /// Linux, events in an ETW session's buffers on Windows, or packets in the kernel's
    /// capture buffer on macOS. Byte totals fall short by what was discarded, and a flow
    /// whose close was discarded stays open. On Linux it also counts DNS packets the
    /// capture read and had no room to queue, which leave no DNS hints.
    BufferOverflow {
        /// Events or packets discarded since the preceding report. On Windows this is the
        /// least that was lost: a buffer of events ETW could not deliver counts as one.
        dropped: u64,
    },
    /// Flow capacity was exceeded and least-recently-used rows were evicted.
    CapacityExceeded {
        /// Rows evicted since the preceding report.
        evicted: u64,
    },
    /// A preferred native source is unavailable.
    SourceUnavailable {
        /// Source name.
        source: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// Only periodic snapshots are available; short-lived flows may be missed.
    SnapshotOnly {
        /// Fallback source name.
        source: String,
    },
    /// A native record did not match its documented schema. Reported once per source run,
    /// for the first such record.
    DecodeError {
        /// Decoder or provider name.
        source: String,
        /// What the first record that did not match was, and what of it did not.
        detail: String,
    },
}

/// Process identities observed around a DNS operation, with roles kept explicit.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct DnsCallerIdentity {
    /// Process that generated/logged the ETW event. Its DNS role is event-schema dependent.
    pub logging_pid: Option<u32>,
    /// Original requesting application PID (from `ClientPID` payload or in-process caller).
    pub requesting_pid: Option<u32>,
    /// Resolver process PID, only when the event schema establishes that role.
    pub resolver_pid: Option<u32>,
}

/// Correlation identifiers for tracing a DNS query across ETW events.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct DnsCorrelationId {
    /// Activity GUID from the event header (16 bytes).
    pub activity_id: Option<[u8; 16]>,
    /// Query pointer or identifier from payload (e.g. `QueryBlob`).
    pub query_blob: Option<u64>,
}

/// A DNS query as a backend observed it, before the collector names who asked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsQueryObservation {
    /// Query name.
    pub name: String,
    /// Requesting and resolver caller identity.
    pub caller: DnsCallerIdentity,
    /// Correlation identifiers (`ActivityId`, `QueryBlob`).
    pub correlation: DnsCorrelationId,
    /// Original event timestamp (Unix epoch milliseconds).
    pub timestamp: u64,
}

/// DNS query event carrying the query name and caller attribution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsQueryEvent {
    /// Query name.
    pub name: String,
    /// Requesting and resolver caller identity.
    pub caller: DnsCallerIdentity,
    /// Correlation identifiers (`ActivityId`, `QueryBlob`).
    pub correlation: DnsCorrelationId,
    /// Original event timestamp (Unix epoch milliseconds).
    pub timestamp: u64,
    /// Who asked: the process `caller.requesting_pid` names, as the collector knows it, or
    /// why no process is named. A query a system resolver sent for others is
    /// `Unknown(ViaSystemResolver)`, and its PID is then `caller.resolver_pid`.
    pub requester: Owner,
}

/// Requests to deliver DNS events ahead of the event source's own timer, and
/// how the flushes went.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DnsFlushStats {
    /// Requests a running DNS event source accepted.
    pub requests: u64,
    /// Flushes that succeeded. Requests close together share one.
    pub flushes: u64,
    /// Flushes the event source refused.
    pub failures: u64,
}

/// Unified event stream emitted on every supported operating system.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FlowEvent {
    /// A flow became visible to the native source.
    Opened(FlowKey, FlowMeta),
    /// A flow's TCP connection is no longer established, and its socket is still open.
    ///
    /// This end has sent its FIN: the application shut down its sending side and may still
    /// be receiving, or it closed the socket and the system is finishing the connection.
    /// From here on the connection is not an active one
    /// ([`TcpState::is_established`](crate::TcpState::is_established)), so it is no longer
    /// counted as one. The flow stays open for the bytes that still follow, and
    /// [`FlowEvent::Closed`] ends it. Sent at most once for a flow, and only by a source
    /// that sees a connection change state: Linux eBPF and macOS packet capture. Windows
    /// and the socket-table fallbacks report only `Closed`.
    Finishing(FlowKey),
    /// A flow terminated or aged out.
    Closed(FlowKey, FlowMeta),
    /// Incremental byte accounting for a flow.
    Bytes(FlowKey, ByteDelta),
    /// A process began.
    ProcessStarted(ProcessInfo),
    /// A process ended.
    ProcessStopped {
        /// Process identifier.
        pid: u32,
        /// Stop timestamp, in Unix epoch milliseconds.
        stop_ts: u64,
    },
    /// DNS side-channel information with native TTL and attribution provenance.
    DnsResolvedWithMetadata {
        /// Who asked, as for [`DnsQueryEvent::requester`]. An answer no process is named
        /// for is only safe as a system-wide hint.
        attribution: Owner,
        /// Normalized queried domain.
        query: String,
        /// Textual IP answers.
        answers: Vec<String>,
        /// Cache lifetime supplied by the native source or collector fallback.
        ttl_ms: u64,
        /// Observation timestamp in Unix epoch milliseconds.
        observed_at: u64,
    },
    /// Process-level DNS query attempt.
    DnsQuery(DnsQueryEvent),
    /// Collection continues with reduced fidelity.
    Degraded {
        /// Normalized degradation reason.
        reason: DegradeReason,
    },
    /// The native source is back, and collection is at full fidelity again.
    ///
    /// Ends the [`DegradeReason::SnapshotOnly`] fallback reported with the same `source`.
    /// It follows that report, at most once for each time it was made.
    Restored {
        /// The fallback that ended, as its `SnapshotOnly` named it.
        source: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn byte_delta_saturates() {
        let mut delta = ByteDelta {
            sent: u64::MAX,
            received: 4,
        };
        delta.saturating_add_assign(ByteDelta {
            sent: 1,
            received: u64::MAX,
        });
        assert_eq!(delta.sent, u64::MAX);
        assert_eq!(delta.received, u64::MAX);
        assert_eq!(delta.total(), u64::MAX);
    }

    #[test]
    fn loopback_checks_both_endpoints() {
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 1,
            remote_addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            remote_port: 2,
            sharer: 0,
        };
        assert!(key.is_loopback());
    }

    #[test]
    fn a_flow_from_an_address_to_itself_stays_on_the_host() {
        let own = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let to_itself = FlowKey {
            local_addr: own,
            remote_addr: own,
            ..sample_key()
        };
        assert!(!to_itself.is_loopback());
        assert!(to_itself.stays_on_host());
        assert!(
            FlowKey {
                local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                ..sample_key()
            }
            .stays_on_host()
        );

        assert!(!sample_key().stays_on_host());
        let unconnected = FlowKey {
            local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            remote_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            ..sample_key()
        };
        assert!(!unconnected.stays_on_host());
    }

    /// A datagram to a group is delivered to other sockets than its sender's, so the reverse
    /// of the sender's key is theirs.
    #[test]
    fn only_an_event_between_two_hosts_may_match_reversed() {
        let to = |remote_addr| FlowKey {
            protocol: Protocol::Udp,
            remote_addr,
            ..sample_key()
        };
        for peer in [
            sample_key().remote_addr,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        ] {
            assert!(to(peer).may_match_reversed(), "{peer}");
            assert!(to(peer).reverse().may_match_reversed(), "{peer}");
        }
        for not_a_peer in [
            IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)),
            IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb)),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            sample_key().local_addr,
        ] {
            assert!(!to(not_a_peer).may_match_reversed(), "{not_a_peer}");
            assert!(
                !to(not_a_peer).reverse().may_match_reversed(),
                "{not_a_peer}"
            );
        }
    }

    fn mapped(address: Ipv4Addr) -> IpAddr {
        IpAddr::V6(address.to_ipv6_mapped())
    }

    /// Linux reports a dual-stack socket's IPv4 connection with IPv4-mapped addresses.
    #[test]
    fn a_mapped_key_becomes_its_ipv4_key() {
        let plain = sample_key();
        let reported = FlowKey {
            local_addr: mapped(Ipv4Addr::new(192, 0, 2, 10)),
            remote_addr: mapped(Ipv4Addr::new(198, 51, 100, 20)),
            ..plain
        };
        assert_eq!(reported.canonical(), plain);
        assert_eq!(plain.canonical(), plain);
    }

    #[test]
    fn a_mapped_loopback_flow_is_loopback_once_canonical() {
        let reported = FlowKey {
            local_addr: mapped(Ipv4Addr::LOCALHOST),
            remote_addr: mapped(Ipv4Addr::LOCALHOST),
            ..sample_key()
        };
        assert!(!reported.is_loopback(), "the mapped form is not loopback");
        assert!(reported.canonical().is_loopback());
    }

    #[test]
    fn real_ipv6_addresses_are_left_alone() {
        for (local, remote) in [
            ("2001:db8::1", "2606:4700:4700::1111"),
            ("::1", "::1"),
            // IPv4-compatible (`::a.b.c.d`) is a real, if deprecated, IPv6 address.
            ("::c000:20a", "::c633:6414"),
        ] {
            let key = FlowKey {
                local_addr: local.parse().expect("local address"),
                remote_addr: remote.parse().expect("remote address"),
                ..sample_key()
            };
            assert_eq!(key.canonical(), key, "{local} -> {remote}");
        }
    }

    /// A UDP socket bound to `::` that talks IPv4 reports its local address as `::` on the
    /// receive path and as `0.0.0.0` on the send path; both are one flow.
    #[test]
    fn an_unspecified_address_takes_the_family_of_its_peer() {
        let plain = FlowKey {
            protocol: Protocol::Udp,
            local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_port: 50_000,
            remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            remote_port: 53,
            sharer: 0,
        };
        let received = FlowKey {
            local_addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            remote_addr: mapped(Ipv4Addr::new(198, 51, 100, 20)),
            ..plain
        };
        assert_eq!(received.canonical(), plain);
        let ipv6 = FlowKey {
            local_addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            remote_addr: "2001:db8::53".parse().expect("remote address"),
            ..plain
        };
        assert_eq!(ipv6.canonical(), ipv6, "an IPv6 flow keeps `::`");
        let unbound = FlowKey {
            remote_addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            remote_port: 0,
            ..received
        };
        assert_eq!(unbound.canonical(), unbound, "two unspecified ends stay");
    }

    /// A flow is on its own local address, and on the wildcards that receive for it: an IPv4
    /// one on both, an IPv6 one on its own only.
    #[test]
    fn a_flow_is_on_the_endpoints_its_socket_may_be_bound_to() {
        let ipv4 = sample_key();
        let ipv6 = FlowKey {
            local_addr: "2001:db8::1".parse().expect("local address"),
            ..sample_key()
        };
        let any_ipv4 = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let any = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        for (key, address, on) in [
            (ipv4, ipv4.local_addr, true),
            (ipv4, any_ipv4, true),
            (ipv4, any, true),
            (ipv4, ipv4.remote_addr, false),
            (ipv6, ipv6.local_addr, true),
            (ipv6, any, true),
            (ipv6, any_ipv4, false),
        ] {
            assert_eq!(key.is_on(Protocol::Tcp, address, 50_000), on, "{address}");
            assert!(!key.is_on(Protocol::Udp, address, 50_000), "{address}");
            assert!(!key.is_on(Protocol::Tcp, address, 443), "{address}");
        }
    }

    fn sample_key() -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            local_port: 50_000,
            remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            remote_port: 443,
            sharer: 0,
        }
    }

    #[test]
    fn synthetic_cookies_separate_sockets_that_reuse_a_tuple() {
        let key = sample_key();
        let first = SocketCookie::synthetic(key, 42, 1_000);
        let repeat = SocketCookie::synthetic(key, 42, 1_000);
        let reopened = SocketCookie::synthetic(key, 42, 2_000);
        let other_owner = SocketCookie::synthetic(key, 43, 1_000);

        assert_eq!(first, repeat, "derivation must be deterministic");
        assert!(!first.contradicts(repeat));
        assert!(first.contradicts(reopened));
        assert!(first.contradicts(other_owner));
    }

    #[test]
    fn synthetic_cookies_separate_distinct_tuples() {
        let mut other = sample_key();
        other.remote_port = 8443;
        assert!(
            SocketCookie::synthetic(sample_key(), 42, 1_000)
                .contradicts(SocketCookie::synthetic(other, 42, 1_000))
        );
    }

    #[test]
    fn cookies_from_differing_sources_never_contradict() {
        let bpf = SocketCookie {
            value: 1,
            source: CookieSource::LinuxSockCookie,
        };
        let inode = SocketCookie {
            value: 2,
            source: CookieSource::LinuxInode,
        };
        assert!(!bpf.contradicts(inode));
        assert!(!inode.contradicts(bpf));
    }
}
