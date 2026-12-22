use netmetrics_core::endpoint_owner::endpoint_owner_at;
use netmetrics_core::unix_now_ms;
use netmetrics_core::unspecified_address;
use netmetrics_core::{
    ATTRIBUTION, AttributionCounters, DegradeReason, DnsCallerIdentity, DnsPacket, EndpointOwner,
    FlowKey, LocalEndpoint, Protocol, SocketOwnerSnapshot,
};
use netmetrics_sys::endpoint_owner::ClockSample;
use netmetrics_sys::{BackendEvent, DnsCapture, EventSink};
use socket2::{Domain, Socket, Type};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const REFRESH: Duration = Duration::from_millis(250);
/// How long the reader waits for a packet, and the worker for a queued one, before it looks
/// at its stop flag again.
const STOP_CHECK: Duration = Duration::from_millis(250);
const MISS_REFRESH: Duration = Duration::from_millis(10);
/// How long a query waits for the endpoint-owner history to catch up with it. The eBPF
/// reader is normally a few milliseconds behind at most.
const OWNER_WAIT: Duration = Duration::from_millis(100);
/// Packets read and not yet looked at. A burst beyond this is counted and dropped rather
/// than left in the socket, where the kernel would drop it unseen.
const QUEUE_LEN: usize = 4_096;
/// How often the reader reports packets a full queue had no room for, at most.
const DROP_REPORT: Duration = Duration::from_secs(1);
/// Room for the control message that carries a packet's timestamp, in words, so the
/// buffer is aligned as `cmsghdr` needs. A test checks that `CMSG_SPACE` of a timespec
/// fits.
const CONTROL_WORDS: usize = 8;
/// Room for the largest packet an interface hands over: the MTU of loopback is 65,536. A
/// packet cut short by a smaller buffer is not parsed at all.
const PACKET_BUFFER_LEN: usize = 65_536;

/// The running capture: a reader that only reads and queues packets, and a worker that
/// makes events of them and names their senders, which can wait on the owner history.
/// Dropping it, on return or while unwinding, sets its stop flag and waits for both
/// threads, so the capture never outlives the backend run that started it. Each thread
/// stops at the flag, and when the other has ended. Packets still queued then are
/// dropped: by then the flow sources have stopped, and with no owner history a lookup
/// would walk `/proc` for each of them.
pub(super) struct DnsSniffer {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Drop for DnsSniffer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// Captures port 53, over UDP and TCP and in both directions, on a packet socket and
/// emits what [`DnsCapture`] makes of it. The socket filter drops everything else in the
/// kernel.
pub(super) fn spawn(
    sink: EventSink,
    max_flows: usize,
    filter_object: Option<&Path>,
) -> io::Result<DnsSniffer> {
    let filter_object = filter_object.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "dns_filter.bpf.o is neither beside the accounting object nor installed",
        )
    })?;
    // A nonblocking packet socket for every protocol, in both directions. `SOCK_DGRAM` hands
    // over each packet from its network header, whichever way it travels.
    //
    // packet(7): a socket opened for `ETH_P_ALL` receives every protocol, and it is the only
    // kind handed the packets this host sends: the kernel offers those only to the taps
    // registered for all protocols (`dev_queue_xmit_nit` in `net/core/dev.c`). A socket for
    // one protocol sees a query arrive but never leave. The protocol is in network byte
    // order.
    let all_protocols = u16::try_from(libc::ETH_P_ALL)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ETH_P_ALL is not 16 bits"))?;
    let socket = Socket::new(
        Domain::PACKET,
        Type::DGRAM.nonblocking(),
        Some(i32::from(all_protocols.to_be()).into()),
    )
    .map(OwnedFd::from)?;
    let mut filter = aya::Ebpf::load_file(filter_object).map_err(io::Error::other)?;
    let program: &mut aya::programs::SocketFilter = filter
        .program_mut("dns_packet_filter")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing dns_packet_filter"))?
        .try_into()
        .map_err(io::Error::other)?;
    program.load().map_err(io::Error::other)?;
    program.attach(&socket).map_err(io::Error::other)?;
    stamp_packets(socket.as_raw_fd())?;
    let stop = Arc::new(AtomicBool::new(false));
    let (queue, packets) = mpsc::sync_channel(QUEUE_LEN);
    let worker = {
        let sink = sink.clone();
        let stop = Arc::clone(&stop);
        thread::Builder::new()
            .name("netmetrics-linux-dns-names".to_owned())
            .spawn(move || name_senders(&packets, &sink, max_flows, &stop))?
    };
    let reader = {
        let stop = Arc::clone(&stop);
        thread::Builder::new()
            .name("netmetrics-linux-dns".to_owned())
            .spawn(move || {
                let _filter = filter;
                read(&socket, &queue, &sink, &stop);
            })
    };
    let reader = match reader {
        Ok(reader) => reader,
        Err(error) => {
            // The failed spawn dropped the queue's sender, so the worker ends too.
            let _ = worker.join();
            return Err(error);
        }
    };
    Ok(DnsSniffer {
        stop,
        threads: vec![reader, worker],
    })
}

/// Reads the nonblocking `socket` into `queue` until `stop` is set or the worker has ended,
/// and reports the packets a full queue had no room for. It never waits on anything but
/// the socket.
fn read(socket: &OwnedFd, queue: &SyncSender<Received>, sink: &EventSink, stop: &AtomicBool) {
    let mut buffer = vec![0_u8; PACKET_BUFFER_LEN];
    let mut drops = Drops::default();
    loop {
        netmetrics_sys::wait_readable(
            [socket.as_raw_fd()],
            Instant::now() + STOP_CHECK,
            STOP_CHECK,
        );
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Some(dropped) = drain(socket.as_raw_fd(), &mut buffer, queue) else {
            break;
        };
        drops.count(dropped, sink);
    }
    drops.report(sink);
}

/// Packets a full queue had no room for, reported as a
/// [`DegradeReason::BufferOverflow`] at once and then at most once every [`DROP_REPORT`]:
/// a queue that stays full would otherwise be reported each time the reader wakes, and
/// each report takes room among the collector's opens and closes. What is left
/// unreported when the reader ends is reported then.
#[derive(Debug, Default)]
struct Drops {
    unreported: u64,
    reported_at: Option<Instant>,
}

impl Drops {
    fn count(&mut self, dropped: u64, sink: &EventSink) {
        self.unreported += dropped;
        if self
            .reported_at
            .is_none_or(|reported_at| reported_at.elapsed() >= DROP_REPORT)
        {
            self.report(sink);
        }
    }

    fn report(&mut self, sink: &EventSink) {
        if self.unreported > 0 {
            sink.emit(BackendEvent::Degraded(DegradeReason::BufferOverflow {
                dropped: mem::take(&mut self.unreported),
            }));
            self.reported_at = Some(Instant::now());
        }
    }
}

/// Queues the packets waiting on `fd`, at most [`QUEUE_LEN`] of them before the reader
/// looks at its stop flag again. Returns how many found the queue full, or `None` once
/// the worker has ended.
fn drain(fd: RawFd, buffer: &mut [u8], queue: &SyncSender<Received>) -> Option<u64> {
    let mut dropped = 0;
    for _ in 0..QUEUE_LEN {
        let Some(received) = receive(fd, buffer) else {
            break;
        };
        match queue.try_send(received) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => dropped += 1,
            Err(TrySendError::Disconnected(_)) => return None,
        }
    }
    Some(dropped)
}

/// Makes events of the queued packets, in the order they were read, naming each query this
/// host sent by its sender. Ends when `stop` is set, whatever is still queued, or when the
/// reader has ended and the queue is empty.
fn name_senders(
    packets: &Receiver<Received>,
    sink: &EventSink,
    max_flows: usize,
    stop: &AtomicBool,
) {
    let mut owners = DnsOwners::new();
    let mut capture = DnsCapture::new(max_flows);
    while !stop.load(Ordering::Acquire) {
        let received = match packets.recv_timeout(STOP_CHECK) {
            Ok(received) => received,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        if received.packet.is_empty() {
            continue;
        }
        capture.observe(&received.packet, received.unix_ms, sink, |query| {
            DnsCallerIdentity {
                requesting_pid: received
                    .sent_here
                    .then(|| owners.pid(&sender_socket(query), received.at))
                    .filter(|pid| *pid != 0),
                ..DnsCallerIdentity::default()
            }
        });
    }
}

/// A packet read from the capture socket.
struct Received {
    packet: Vec<u8>,
    /// Whether this host sent it.
    sent_here: bool,
    /// When the kernel took it, on the endpoint-owner history's clock.
    at: Instant,
    /// When the kernel took it, in milliseconds since the epoch.
    unix_ms: u64,
}

/// Asks the kernel to stamp each packet `fd` receives with the time it took it
/// (`socket(7)`: `SO_TIMESTAMPNS`), which [`receive`] reads back.
#[expect(unsafe_code, reason = "calls setsockopt(2)")]
fn stamp_packets(fd: RawFd) -> io::Result<()> {
    let on: libc::c_int = 1;
    let len = libc::socklen_t::try_from(mem::size_of_val(&on)).expect("an int fits socklen_t");
    // SAFETY: setsockopt(2) reads `len` bytes from `on`, an int that lives across the
    // call. `fd` is the caller's open socket. Its result, -1 on error, is checked.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TIMESTAMPNS,
            (&raw const on).cast(),
            len,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The time the kernel took a packet, as Unix time: its `SCM_TIMESTAMPNS` control
/// message, or `None` when it has none. A message the kernel cut short, for want of room
/// in the buffer (`MSG_CTRUNC`), or shorter than a timespec, is not read, and a zero stamp
/// is none.
///
/// # Safety
///
/// `message` describes the control messages a successful recvmsg(2) wrote, in a buffer
/// that is still alive.
#[expect(unsafe_code, reason = "walks the control messages recvmsg(2) wrote")]
unsafe fn stamp_of(message: &libc::msghdr) -> Option<Duration> {
    if message.msg_flags & libc::MSG_CTRUNC != 0 {
        return None;
    }
    let stamp_len = libc::c_uint::try_from(mem::size_of::<libc::timespec>()).ok()?;
    // SAFETY: CMSG_LEN only computes a length.
    let whole = u64::from(unsafe { libc::CMSG_LEN(stamp_len) });
    // SAFETY: the caller's message holds control messages recvmsg(2) wrote; CMSG_FIRSTHDR
    // and CMSG_NXTHDR stay within `msg_controllen` and return null past its end.
    let mut header = unsafe { libc::CMSG_FIRSTHDR(message) };
    while !header.is_null() {
        // SAFETY: `header` is a control message header within the buffer.
        let current = unsafe { &*header };
        if current.cmsg_level == libc::SOL_SOCKET && current.cmsg_type == libc::SCM_TIMESTAMPNS {
            if u64::try_from(current.cmsg_len).ok()? < whole {
                return None;
            }
            // SAFETY: the message is long enough for the one timespec an SCM_TIMESTAMPNS
            // message carries (`socket(7)`), checked above, and was not cut short. The
            // timespec may not be aligned for its type, so it is read unaligned.
            let stamp: libc::timespec =
                unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(header).cast()) };
            return Some(Duration::new(
                u64::try_from(stamp.tv_sec).ok()?,
                u32::try_from(stamp.tv_nsec).ok()?,
            ))
            .filter(|stamp| !stamp.is_zero());
        }
        // SAFETY: as for CMSG_FIRSTHDR above.
        header = unsafe { libc::CMSG_NXTHDR(message, header) };
    }
    None
}

/// Reads one packet from the nonblocking `fd` into `buffer`, or `None` when there is none.
#[expect(unsafe_code, reason = "calls recvmsg(2)")]
fn receive(fd: RawFd, buffer: &mut [u8]) -> Option<Received> {
    let mut link = libc::sockaddr_ll {
        sll_family: 0,
        sll_protocol: 0,
        sll_ifindex: 0,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    };
    let mut data = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    let mut control = [0_u64; CONTROL_WORDS];
    // SAFETY: msghdr is plain data; the fields that matter are set below.
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    message.msg_name = (&raw mut link).cast();
    message.msg_namelen = libc::socklen_t::try_from(mem::size_of::<libc::sockaddr_ll>())
        .expect("sockaddr_ll fits socklen_t");
    message.msg_iov = &raw mut data;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = mem::size_of_val(&control);
    // SAFETY: recvmsg(2) writes at most `buffer.len()` bytes through `data`, which points
    // at `buffer`, at most `msg_namelen` bytes to `link`, which is that size, and at most
    // `msg_controllen` bytes to `control`, which is that size, and sets both lengths. All
    // of them outlive the call. `fd` is the caller's open socket. Its result, -1 on
    // error, is checked below.
    let count = unsafe { libc::recvmsg(fd, &raw mut message, 0) };
    let len = usize::try_from(count).ok()?;
    let read = ClockSample::realtime();
    // SAFETY: recvmsg(2) returned a message, so `message` describes the control messages
    // it wrote to `control`, which is still alive.
    let stamped = unsafe { stamp_of(&message) };
    let at = stamped
        .zip(read)
        .and_then(|(stamped, read)| read.event_time(stamped))
        .unwrap_or_else(Instant::now);
    let unix_ms = stamped
        .and_then(|stamped| u64::try_from(stamped.as_millis()).ok())
        .unwrap_or_else(unix_now_ms);
    // packet(7): a packet socket fills a whole `sockaddr_ll`, and `sll_pkttype` is
    // `PACKET_OUTGOING` for a packet this host sent. Only those name their sender through
    // a local socket: a query from another host can share a port number with one, and on
    // loopback the same query is seen a second time, arriving, as `PACKET_HOST`.
    let sent_here = usize::try_from(message.msg_namelen)
        .is_ok_and(|length| length >= mem::size_of::<libc::sockaddr_ll>())
        && link.sll_pkttype == libc::PACKET_OUTGOING;
    Some(Received {
        packet: buffer.get(..len)?.to_vec(),
        sent_here,
        at,
        unix_ms,
    })
}

/// The local socket that sent `query`, as the socket table keys it: a TCP socket by its
/// whole connection, a UDP one by its bind, whatever it sends to.
fn sender_socket(query: &DnsPacket) -> FlowKey {
    let (remote_addr, remote_port) = match query.protocol {
        Protocol::Tcp => (query.destination_addr, query.destination_port),
        Protocol::Udp => (unspecified_address(query.source_addr), 0),
    };
    FlowKey {
        protocol: query.protocol,
        local_addr: query.source_addr,
        local_port: query.source_port,
        remote_addr,
        remote_port,
        sharer: 0,
    }
}

/// Asks the endpoint-owner history who owned a local endpoint when a query was sent,
/// waiting at most the given time for the history to catch up with then.
type OwnerHistory = fn(Protocol, LocalEndpoint, Instant, Duration) -> EndpointOwner;

/// Senders of captured queries.
///
/// While the eBPF reader runs, its endpoint-owner history names the sender: the send probe
/// records the owner before the query leaves, so the answer is the owner at the time, even
/// for a socket that closed at once. `/proc` is read only when no history is running, as
/// in procfs mode.
///
/// A scan walks every process's file descriptors, so it runs on demand rather than on a
/// timer: a snapshot older than [`REFRESH`] is rescanned before use, so a port reused by
/// another process is not attributed to the old owner, and a miss rescans after
/// [`MISS_REFRESH`] to find a socket opened since. With no DNS traffic there are no scans.
struct DnsOwners {
    history: OwnerHistory,
    snapshot: SocketOwnerSnapshot,
    refreshed: Option<Instant>,
}

impl DnsOwners {
    fn new() -> Self {
        Self::with_history(endpoint_owner_at)
    }

    fn with_history(history: OwnerHistory) -> Self {
        Self {
            history,
            snapshot: SocketOwnerSnapshot::default(),
            refreshed: None,
        }
    }

    fn older_than(&self, age: Duration) -> bool {
        self.refreshed
            .is_none_or(|refreshed| refreshed.elapsed() >= age)
    }

    fn refresh(&mut self) {
        AttributionCounters::count(&ATTRIBUTION.procfs_fd_scans);
        self.snapshot = super::socket_owner_scan(None).owners;
        self.refreshed = Some(Instant::now());
    }

    /// The owner of `socket` when a query from it was seen at `sent_at`, or zero when no
    /// process is found owning it.
    fn pid(&mut self, socket: &FlowKey, sent_at: Instant) -> u32 {
        let endpoint = LocalEndpoint {
            address: socket.local_addr,
            port: socket.local_port,
        };
        // A query waits at most OWNER_WAIT from when it was sent, however long it queued.
        let wait = OWNER_WAIT.saturating_sub(sent_at.elapsed());
        match (self.history)(socket.protocol, endpoint, sent_at, wait) {
            EndpointOwner::Resolved(pid) => pid,
            EndpointOwner::Unavailable => self.scanned_pid(socket),
            EndpointOwner::NotFound | EndpointOwner::Untrusted | EndpointOwner::Behind => 0,
        }
    }

    /// The owner of `socket` in a `/proc` scan, or zero when no process is found owning it.
    fn scanned_pid(&mut self, socket: &FlowKey) -> u32 {
        if self.older_than(REFRESH) {
            self.refresh();
        }
        if let Some(pid) = self.snapshot.lookup_owner_pid(socket) {
            return pid;
        }
        if self.older_than(MISS_REFRESH) {
            self.refresh();
            if let Some(pid) = self.snapshot.lookup_owner_pid(socket) {
                return pid;
            }
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netmetrics_core::endpoint_owner::{EndpointOwnerFeed, SocketClaim};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::sync::LazyLock;

    /// A query for `example.test` from `source` to `destination`.
    fn query(protocol: Protocol, source: SocketAddr, destination: SocketAddr) -> DnsPacket {
        DnsPacket {
            protocol,
            source_addr: source.ip(),
            source_port: source.port(),
            destination_addr: destination.ip(),
            destination_port: destination.port(),
            id: 1,
            is_response: false,
            opcode: 0,
            rcode: 0,
            question: "example.test".to_owned(),
            qtype: 1,
            qclass: 1,
            answers: Vec::new(),
            ttl_ms: 0,
        }
    }

    #[test]
    fn owners_are_scanned_on_demand_and_reused_while_fresh() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let sender = sender_socket(&query(
            Protocol::Udp,
            socket.local_addr().expect("addr"),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)), 53),
        ));
        let mut owners = DnsOwners::new();
        assert!(
            owners.refreshed.is_none(),
            "nothing is scanned before a query needs it"
        );

        assert_eq!(owners.pid(&sender, Instant::now()), std::process::id());
        let scanned = owners.refreshed.expect("the lookup scanned");

        assert_eq!(owners.pid(&sender, Instant::now()), std::process::id());
        assert_eq!(
            owners.refreshed,
            Some(scanned),
            "a fresh snapshot is reused"
        );
    }

    /// The capture ends when its own stop flag is set. The backend sets it once the flow
    /// sources have returned, with an error or not, so it never waits on the collector's
    /// stop, which a source that failed leaves unset.
    #[test]
    fn the_capture_ends_once_its_own_stop_flag_is_set() {
        // A UDP socket stands in for the packet socket, which needs CAP_NET_RAW.
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        socket.set_nonblocking(true).expect("nonblocking");
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("sender")
            .send_to(b"not a DNS packet", socket.local_addr().expect("address"))
            .expect("send");
        let (sink, events) = EventSink::channel(16);
        let (queue, packets) = mpsc::sync_channel(16);
        let stop = Arc::new(AtomicBool::new(false));
        let capture = {
            let stop = Arc::clone(&stop);
            thread::spawn(move || read(&OwnedFd::from(socket), &queue, &sink, &stop))
        };
        thread::sleep(Duration::from_millis(100));
        assert!(!capture.is_finished(), "it runs until stopped");
        stop.store(true, Ordering::Release);
        let stopped = Instant::now();
        capture.join().expect("capture");
        assert!(stopped.elapsed() < Duration::from_secs(2));
        assert_eq!(packets.try_iter().count(), 1, "the datagram was queued");
        assert!(events.try_iter().next().is_none(), "nothing was reported");
    }

    /// The worker stops when the flag is set, with packets still queued: at shutdown the
    /// flow sources have gone, and a lookup for them would walk `/proc` instead.
    #[test]
    fn the_worker_ends_once_its_stop_flag_is_set_with_packets_left() {
        let (queue, packets) = mpsc::sync_channel(4);
        for _ in 0..4 {
            queue
                .send(Received {
                    packet: b"not a DNS packet".to_vec(),
                    sent_here: true,
                    at: Instant::now(),
                    unix_ms: 1,
                })
                .expect("queue");
        }
        let (sink, _events) = EventSink::channel(16);
        let stop = Arc::new(AtomicBool::new(true));
        let worker = {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                name_senders(&packets, &sink, 16, &stop);
                packets.try_iter().count()
            })
        };
        thread::sleep(Duration::from_millis(100));
        assert!(worker.is_finished(), "it does not wait for the queue");
        assert_eq!(worker.join().expect("worker"), 4, "none was looked at");
        drop(queue);
    }

    /// The reader ends when the worker has, rather than read on for no one.
    #[test]
    fn the_reader_ends_once_the_worker_has() {
        // A UDP socket stands in for the packet socket, which needs CAP_NET_RAW.
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        socket.set_nonblocking(true).expect("nonblocking");
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("sender")
            .send_to(b"not a DNS packet", socket.local_addr().expect("address"))
            .expect("send");
        let (sink, _events) = EventSink::channel(16);
        let (queue, packets) = mpsc::sync_channel(16);
        drop(packets);
        let stop = Arc::new(AtomicBool::new(false));
        let reader = {
            let stop = Arc::clone(&stop);
            thread::spawn(move || read(&OwnedFd::from(socket), &queue, &sink, &stop))
        };
        thread::sleep(Duration::from_millis(100));
        let finished = reader.is_finished();
        stop.store(true, Ordering::Release);
        reader.join().expect("reader");
        assert!(finished, "it ended without its stop flag");
    }

    /// The reader takes what waits on the socket without waiting on anything else: a
    /// packet the queue has no room for is counted, not held in the socket, where the
    /// kernel would drop the ones behind it unseen.
    #[test]
    fn a_full_queue_counts_the_packets_it_has_no_room_for() {
        // A UDP socket stands in for the packet socket, which needs CAP_NET_RAW.
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        socket.set_nonblocking(true).expect("nonblocking");
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("sender");
        for datagram in [b"1", b"2", b"3"] {
            sender
                .send_to(datagram, socket.local_addr().expect("address"))
                .expect("send");
        }
        let (queue, packets) = mpsc::sync_channel(1);
        let mut buffer = [0_u8; 16];

        assert_eq!(drain(socket.as_raw_fd(), &mut buffer, &queue), Some(2));
        let queued: Vec<_> = packets.try_iter().map(|received| received.packet).collect();
        assert_eq!(queued, [b"1".to_vec()]);
        assert_eq!(
            drain(socket.as_raw_fd(), &mut buffer, &queue),
            Some(0),
            "none left"
        );
    }

    /// A queue that stays full is reported once at first and then at most once a second,
    /// with what is left when the reader ends, rather than each time the reader wakes:
    /// each report takes room among the collector's lifecycle events.
    #[test]
    fn packets_dropped_for_a_full_queue_are_reported_at_most_once_a_second() {
        // A UDP socket stands in for the packet socket, which needs CAP_NET_RAW.
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        socket.set_nonblocking(true).expect("nonblocking");
        let address = socket.local_addr().expect("address");
        let (sink, events) = EventSink::channel(16);
        // A queue already full, whose worker never takes from it.
        let (queue, packets) = mpsc::sync_channel(1);
        queue
            .send(Received {
                packet: Vec::new(),
                sent_here: false,
                at: Instant::now(),
                unix_ms: 1,
            })
            .expect("fill the queue");
        let stop = Arc::new(AtomicBool::new(false));
        let reader = {
            let stop = Arc::clone(&stop);
            thread::spawn(move || read(&OwnedFd::from(socket), &queue, &sink, &stop))
        };
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("sender");
        for _ in 0..3 {
            sender.send_to(b"q", address).expect("send");
            thread::sleep(Duration::from_millis(50));
        }
        stop.store(true, Ordering::Release);
        reader.join().expect("reader");
        drop(packets);

        let reports: Vec<u64> = events
            .try_iter()
            .filter_map(|event| match event {
                BackendEvent::Degraded(DegradeReason::BufferOverflow { dropped }) => Some(dropped),
                _ => None,
            })
            .collect();
        assert_eq!(reports.iter().sum::<u64>(), 3, "{reports:?}");
        assert_eq!(
            reports.len(),
            2,
            "the first at once, the rest when it ended"
        );
    }

    #[test]
    #[expect(unsafe_code, reason = "asks CMSG_SPACE the room a timestamp needs")]
    fn the_control_buffer_holds_a_timestamp() {
        let stamp = libc::c_uint::try_from(mem::size_of::<libc::timespec>()).expect("fits");
        // SAFETY: CMSG_SPACE only computes a length.
        let space = unsafe { libc::CMSG_SPACE(stamp) };
        let room = mem::size_of::<[u64; CONTROL_WORDS]>();
        assert!(usize::try_from(space).expect("fits") <= room);
    }

    /// A stamp is read only from a whole control message: not from one the kernel cut
    /// short for want of room (`MSG_CTRUNC`), nor past the length the message gives, and a
    /// zero stamp is no stamp.
    #[test]
    #[expect(
        unsafe_code,
        reason = "builds the control message recvmsg(2) would write"
    )]
    fn a_stamp_is_read_only_from_a_whole_control_message() {
        let whole = mem::size_of::<libc::timespec>();
        let stamped = |data_len: usize, flags: libc::c_int, (tv_sec, tv_nsec)| {
            let mut control = [0_u64; CONTROL_WORDS];
            // SAFETY: msghdr is plain data; the fields that matter are set below.
            let mut message: libc::msghdr = unsafe { mem::zeroed() };
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = mem::size_of_val(&control);
            message.msg_flags = flags;
            let data_len = libc::c_uint::try_from(data_len).expect("fits");
            // SAFETY: `control` is aligned for cmsghdr and has room for one followed by a
            // timespec (`the_control_buffer_holds_a_timestamp`), so the header and its data
            // are written within it. It outlives `stamp_of`, which reads them.
            unsafe {
                let header = libc::CMSG_FIRSTHDR(&raw const message);
                (*header).cmsg_level = libc::SOL_SOCKET;
                (*header).cmsg_type = libc::SCM_TIMESTAMPNS;
                (*header).cmsg_len = libc::CMSG_LEN(data_len).try_into().expect("fits");
                std::ptr::write_unaligned(
                    libc::CMSG_DATA(header).cast(),
                    libc::timespec { tv_sec, tv_nsec },
                );
                stamp_of(&message)
            }
        };

        assert_eq!(stamped(whole, 0, (5, 7)), Some(Duration::new(5, 7)));
        assert_eq!(
            stamped(whole - 1, 0, (5, 7)),
            None,
            "shorter than a timespec"
        );
        assert_eq!(stamped(whole, libc::MSG_CTRUNC, (5, 7)), None, "cut short");
        assert_eq!(stamped(whole, 0, (0, 0)), None, "zero");
    }

    /// A lookup waits for the history only for what is left of [`OWNER_WAIT`] since the
    /// query was sent, so a queue that fell behind does not wait the whole time again.
    #[test]
    fn a_lookup_waits_only_for_what_is_left_of_its_time() {
        static WAITS: std::sync::Mutex<Vec<Duration>> = std::sync::Mutex::new(Vec::new());
        let mut owners = DnsOwners::with_history(|_, _, _, wait| {
            WAITS.lock().expect("waits").push(wait);
            EndpointOwner::NotFound
        });
        let source = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5_302);
        let resolver = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)), 53);
        let sender = sender_socket(&query(Protocol::Udp, source, resolver));
        let ago = |ms| {
            Instant::now()
                .checked_sub(Duration::from_millis(ms))
                .expect("ago")
        };

        assert_eq!(owners.pid(&sender, ago(80)), 0);
        assert_eq!(owners.pid(&sender, ago(200)), 0);
        let waits = WAITS.lock().expect("waits").clone();
        // 20 ms are left of the 100, less the moments the test took since `ago`.
        assert!(
            waits[0] <= Duration::from_millis(20) && waits[0] >= Duration::from_millis(10),
            "{waits:?}"
        );
        assert_eq!(waits[1], Duration::ZERO);
    }

    #[test]
    fn a_tcp_query_is_owned_by_the_process_holding_its_connection() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
        let server = listener.local_addr().expect("server address");
        let client = TcpStream::connect(server).expect("connect");
        let sender = sender_socket(&query(
            Protocol::Tcp,
            client.local_addr().expect("client address"),
            server,
        ));
        assert_eq!(
            DnsOwners::new().pid(&sender, Instant::now()),
            std::process::id()
        );
    }

    /// A packet is timed when the kernel took it, not when the capture read it. A capture
    /// that fell behind would otherwise ask the history about a later moment, after the
    /// sender's port may have passed to another process.
    #[test]
    fn a_packet_is_timed_when_the_kernel_took_it() {
        // A UDP socket stands in for the packet socket, which needs CAP_NET_RAW.
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        socket.set_nonblocking(true).expect("nonblocking");
        stamp_packets(socket.as_raw_fd()).expect("timestamps");
        // The first socket to ask turns stamping on for the host from a work queue
        // (`net_enable_timestamp`), and a packet that arrives before then is stamped when
        // it is read. The capture asks long before its first query.
        thread::sleep(Duration::from_millis(100));
        let sent = Instant::now();
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("sender")
            .send_to(b"q", socket.local_addr().expect("address"))
            .expect("send");
        let arrived = Instant::now();
        thread::sleep(Duration::from_millis(100));

        let mut buffer = [0_u8; 16];
        let received = receive(socket.as_raw_fd(), &mut buffer).expect("the datagram");
        assert_eq!(received.packet, b"q");
        assert!(!received.sent_here, "not a packet socket's outgoing packet");
        let tolerance = Duration::from_millis(5);
        assert!(
            received.at + tolerance >= sent && received.at <= arrived + tolerance,
            "timed {:?} after the send, read 100 ms after it",
            received.at.saturating_duration_since(sent)
        );
    }

    /// While a history runs, it names a query's sender even when the owner is recorded
    /// after the query was seen, and `/proc` is never walked (L5).
    #[test]
    fn the_running_history_names_a_sender_recorded_after_its_query() {
        static FEED: LazyLock<EndpointOwnerFeed> = LazyLock::new(EndpointOwnerFeed::default);
        let mut owners = DnsOwners::with_history(|protocol, endpoint, sent_at, wait| {
            FEED.owner_at(protocol, endpoint, sent_at, Instant::now() + wait)
        });
        let resolver = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)), 53);
        let source = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)), 5_300);
        let sender = sender_socket(&query(Protocol::Udp, source, resolver));
        let sent_at = Instant::now();
        let recorder = thread::spawn(move || {
            thread::sleep(Duration::from_millis(10));
            let endpoint = LocalEndpoint {
                address: source.ip(),
                port: source.port(),
            };
            FEED.received(
                sent_at,
                Some(SocketClaim {
                    protocol: Protocol::Udp,
                    endpoint,
                    pid: 4_242,
                    cookie: None,
                    start_key: 0,
                }),
                Instant::now(),
            );
            FEED.receiving(Instant::now());
        });

        assert_eq!(owners.pid(&sender, sent_at), 4_242);
        recorder.join().expect("recorder");
        let unseen = SocketAddr::new(source.ip(), 5_301);
        let unseen = sender_socket(&query(Protocol::Udp, unseen, resolver));
        assert_eq!(owners.pid(&unseen, Instant::now()), 0);
        assert!(owners.refreshed.is_none(), "/proc was never walked");
    }
}
