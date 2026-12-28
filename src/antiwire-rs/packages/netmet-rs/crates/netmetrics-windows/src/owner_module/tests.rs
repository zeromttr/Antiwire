use super::poller::{PendingUdpClose, emit_tcp_table_row, publish, tcp_table_event};
use super::tables::{
    AlignedBuffer, MAX_TCP_TABLE_BYTES, OWNER_PID_BUFFERS, count_established_connections,
    established_sockets, fetch_into_with, ingest_tcp, ingest_tcp_listeners, tcp_socket, tcp_state,
    tcp_table_size_ok,
};
use super::*;
use crate::filetime::TICKS_PER_MS;
use arc_swap::ArcSwap;
use netmetrics_core::test_support::moment;
use netmetrics_core::{Protocol, TcpState};
use netmetrics_sys::{BackendEvent, EventSink};
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    MIB_TCP_STATE, MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_CLOSING,
    MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1,
    MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_RESERVED,
    MIB_TCP_STATE_SYN_RCVD, MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT,
    MIB_TCPROW_OWNER_MODULE, MIB_TCPTABLE_OWNER_MODULE,
};

/// The `dwState` a row carries for `state`.
const fn dw_state(state: MIB_TCP_STATE) -> u32 {
    state.0.cast_unsigned()
}

const TCP_STATE_LISTEN: u32 = dw_state(MIB_TCP_STATE_LISTEN);
const TCP_STATE_ESTABLISHED: u32 = dw_state(MIB_TCP_STATE_ESTAB);
const TCP_STATE_CLOSE_WAIT: u32 = dw_state(MIB_TCP_STATE_CLOSE_WAIT);

/// Every state `MIB_TCPROW_OWNER_PID` documents for `dwState`, with the state it names.
const MIB_STATES: [(MIB_TCP_STATE, Option<TcpState>); 12] = [
    (MIB_TCP_STATE_CLOSED, Some(TcpState::Closed)),
    (MIB_TCP_STATE_LISTEN, Some(TcpState::Listen)),
    (MIB_TCP_STATE_SYN_SENT, Some(TcpState::SynSent)),
    (MIB_TCP_STATE_SYN_RCVD, Some(TcpState::SynReceived)),
    (MIB_TCP_STATE_ESTAB, Some(TcpState::Established)),
    (MIB_TCP_STATE_FIN_WAIT1, Some(TcpState::FinWait1)),
    (MIB_TCP_STATE_FIN_WAIT2, Some(TcpState::FinWait2)),
    (MIB_TCP_STATE_CLOSE_WAIT, Some(TcpState::CloseWait)),
    (MIB_TCP_STATE_CLOSING, Some(TcpState::Closing)),
    (MIB_TCP_STATE_LAST_ACK, Some(TcpState::LastAck)),
    (MIB_TCP_STATE_TIME_WAIT, Some(TcpState::TimeWait)),
    (MIB_TCP_STATE_DELETE_TCB, None),
];

#[test]
fn each_mib_state_is_its_tcp_state() {
    for (mib, state) in MIB_STATES {
        assert_eq!(tcp_state(dw_state(mib)), state, "{mib:?}");
    }
    for unlisted in [0, dw_state(MIB_TCP_STATE_RESERVED), u32::MAX] {
        assert_eq!(tcp_state(unlisted), None, "dwState {unlisted}");
    }
}

/// One owned row in each documented state: only the established and the close-wait one
/// are counted, and only they are listed by the IP Helper fallback.
#[test]
fn the_count_and_the_fallback_take_only_established_connections() {
    let rows: Vec<_> = MIB_STATES
        .iter()
        .map(|(mib, _)| tcp4_row(dw_state(*mib), 4242, 7))
        .collect();
    assert_eq!(count_established_connections(&rows), 2);
    assert_eq!(established_sockets(&rows).count(), 2);

    let unowned = [tcp4_row(TCP_STATE_ESTABLISHED, 0, 7)];
    assert_eq!(count_established_connections(&unowned), 0);
    assert_eq!(established_sockets(&unowned).count(), 0);
}

#[test]
#[cfg(target_arch = "x86_64")]
fn owns_local_endpoint_finds_this_process_tcp_and_udp_sockets() {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
    let client =
        std::net::TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
    let _accepted = listener.accept().expect("accept");
    let udp = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind udp");
    let pid = std::process::id();
    let tcp = client.local_addr().expect("tcp addr");
    let udp = udp.local_addr().expect("udp addr");

    // The address as well as the port: this process's UDP sockets, this test's and those of
    // tests running beside it, are bound to a wildcard and may share the TCP port's number.
    let at = |endpoint: std::net::SocketAddr| {
        move |addr: IpAddr, port: u16| addr == endpoint.ip() && port == endpoint.port()
    };
    assert_eq!(owns_local_endpoint(true, pid, at(tcp)), Ok(true));
    assert_eq!(owns_local_endpoint(false, pid, at(udp)), Ok(true));
    // The same endpoints under another owner, or the wrong protocol, are foreign.
    assert_eq!(owns_local_endpoint(true, pid + 1, at(tcp)), Ok(false));
    assert_eq!(owns_local_endpoint(false, pid, at(tcp)), Ok(false));
}

fn tcp4_row(state: u32, pid: u32, created: i64) -> MIB_TCPROW_OWNER_MODULE {
    MIB_TCPROW_OWNER_MODULE {
        dwState: state,
        dwLocalAddr: u32::from_ne_bytes([192, 0, 2, 10]),
        dwLocalPort: u32::from(u16::to_be(50_000)),
        dwRemoteAddr: u32::from_ne_bytes([198, 51, 100, 20]),
        dwRemotePort: u32::from(u16::to_be(443)),
        dwOwningPid: pid,
        liCreateTimestamp: created,
        OwningModuleInfo: [0; 16],
    }
}

#[test]
fn first_tcp_poll_opens_a_flow_and_later_polls_only_learn_the_cookie() {
    let key = FlowKey {
        protocol: Protocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        local_port: 50_000,
        remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        remote_port: 443,
        sharer: 0,
    };
    let cookie = SocketCookie {
        value: 7,
        source: CookieSource::WindowsCreateTimestamp,
    };
    let opened = tcp_table_event(true, key, 42, cookie, moment(1));
    assert!(matches!(opened, BackendEvent::Opened { pid: 42, .. }));
    let learned = tcp_table_event(false, key, 42, cookie, moment(2));
    assert!(matches!(
        learned,
        BackendEvent::CookieResolved { pid: 42, .. }
    ));
}

#[test]
fn startup_seed_opens_only_established_and_close_wait() {
    let mut established = HashMap::new();
    ingest_tcp(&[tcp4_row(TCP_STATE_ESTABLISHED, 42, 7)], &mut established);
    assert!(
        established
            .values()
            .next()
            .expect("established")
            .established
    );

    let mut close_wait = HashMap::new();
    ingest_tcp(&[tcp4_row(TCP_STATE_CLOSE_WAIT, 42, 7)], &mut close_wait);
    assert!(close_wait.values().next().expect("close-wait").established);

    // CLOSED, SYN_SENT, SYN_RCVD, FIN_WAIT1, FIN_WAIT2, CLOSING, LAST_ACK,
    // TIME_WAIT, DELETE_TCB. Listen is not a flow row.
    for state in [1, 3, 4, 6, 7, 9, 10, 11, 12] {
        let mut owners = HashMap::new();
        ingest_tcp(&[tcp4_row(state, 42, 7)], &mut owners);
        let seen = owners
            .values()
            .next()
            .expect("non-listen row stays in the owner map");
        assert!(
            !seen.established,
            "state {state} must not open a flow at startup"
        );
        let event = tcp_table_event(
            seen.established,
            seen_key(&owners),
            seen.pid,
            seen.cookie(),
            moment(1),
        );
        assert!(matches!(event, BackendEvent::CookieResolved { .. }));
    }
}

fn seen_key(owners: &HashMap<FlowKey, TcpSeen>) -> FlowKey {
    *owners.keys().next().expect("key")
}

#[test]
fn rejected_seed_open_is_retried_as_an_open() {
    let (sink, receiver) = EventSink::channel(1);
    let key = FlowKey {
        protocol: Protocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        local_port: 50_000,
        remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        remote_port: 443,
        sharer: 0,
    };
    let seen = TcpSeen {
        pid: 42,
        created: 7,
        established: true,
    };
    let mut pending = HashSet::new();
    assert!(sink.emit(tcp_table_event(
        true,
        key,
        seen.pid,
        seen.cookie(),
        moment(1)
    )));
    emit_tcp_table_row(&sink, &mut pending, true, key, seen, moment(2));
    assert!(pending.contains(&key));
    let _ = receiver.try_recv().expect("first event");
    emit_tcp_table_row(&sink, &mut pending, true, key, seen, moment(3));
    assert!(!pending.contains(&key));
    assert!(matches!(
        receiver.try_recv(),
        Ok(BackendEvent::Opened { .. })
    ));
}

/// A poller that takes over from an IP Helper fallback that announced `fallback_tcp`.
fn poller_after_fallback(fallback_tcp: HashSet<FlowKey>) -> CookiePoller {
    CookiePoller::new(
        Arc::new(ArcSwap::from_pointee(TcpOwnerSnapshot::default())),
        Arc::new(ArcSwap::from_pointee(UdpOwnerSnapshot::default())),
        Duration::from_secs(1),
        fallback_tcp,
    )
}

/// A connection the fallback announced, told from the others by `local_port`.
fn fallback_key(local_port: u16) -> FlowKey {
    FlowKey {
        protocol: Protocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        local_port,
        remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        remote_port: 443,
        sharer: 0,
    }
}

/// The fallback announced three connections. When ETW takes over, one is still
/// established, one has sent its FIN and one has left the table: the last two ended
/// where neither source could see it, and are closed. The first is ETW's to close.
#[test]
fn a_fallback_connection_that_ended_before_etw_started_is_closed() {
    let (sink, receiver) = EventSink::channel(8);
    let (alive, finishing, gone) = (fallback_key(1), fallback_key(2), fallback_key(3));
    let mut poller = poller_after_fallback(HashSet::from([alive, finishing, gone]));
    let seen = |established| TcpSeen {
        pid: 42,
        created: 7,
        established,
    };
    poller.working_tcp.insert(alive, seen(true));
    poller.working_tcp.insert(finishing, seen(false));

    poller.close_ended_fallback_flows(&sink, moment(9).at);
    let mut closed: Vec<u16> = receiver
        .try_iter()
        .map(|event| match event {
            BackendEvent::Closed { key, at, .. } if at == moment(9).at => key.local_port,
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    closed.sort_unstable();
    assert_eq!(closed, [2, 3]);
    assert!(poller.fallback_tcp.is_empty(), "each is settled once");

    poller.close_ended_fallback_flows(&sink, moment(10).at);
    assert!(receiver.try_recv().is_err());
}

#[test]
fn a_rejected_fallback_close_is_retried_at_the_next_poll() {
    let (sink, receiver) = EventSink::channel(1);
    let mut poller = poller_after_fallback(HashSet::from([fallback_key(1), fallback_key(2)]));

    poller.close_ended_fallback_flows(&sink, moment(9).at);
    assert_eq!(poller.fallback_tcp.len(), 1, "the full channel keeps one");
    assert!(matches!(
        receiver.try_recv(),
        Ok(BackendEvent::Closed { .. })
    ));

    poller.close_ended_fallback_flows(&sink, moment(10).at);
    assert!(poller.fallback_tcp.is_empty());
    assert!(matches!(
        receiver.try_recv(),
        Ok(BackendEvent::Closed { at, .. }) if at == moment(10).at
    ));
}

#[test]
fn rejected_udp_closes_are_retried_in_order_until_the_endpoint_is_bound_again() {
    let (sink, receiver) = EventSink::channel(1);
    let mut poller = poller_after_fallback(HashSet::new());
    let close = |port: u16| PendingUdpClose {
        key: (IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        cookie: None,
    };
    let port = |event: BackendEvent| match event {
        BackendEvent::LocalEndpointClosed { local_port, .. } => local_port,
        other => panic!("unexpected {other:?}"),
    };
    poller.pending_udp_closes = vec![close(1), close(2), close(3)];
    poller.emit_udp_closes(&sink);
    assert_eq!(port(receiver.try_recv().expect("first close")), 1);
    assert_eq!(
        poller.pending_udp_closes.len(),
        2,
        "the full channel keeps the rest"
    );

    // Port 2 was bound by a new socket before the retry.
    poller
        .working_udp
        .insert((IpAddr::V4(Ipv4Addr::LOCALHOST), 2), UdpBind::Ambiguous);
    poller.emit_udp_closes(&sink);
    assert_eq!(port(receiver.try_recv().expect("retried close")), 3);
    assert!(poller.pending_udp_closes.is_empty());
    assert!(receiver.try_recv().is_err());
}

#[test]
fn ingest_tcp4_writes_rows_directly_into_the_working_map() {
    let rows = [
        tcp4_row(5, 4242, 133_000_000),
        tcp4_row(TCP_STATE_LISTEN, 1, 1),
    ];
    let mut map = HashMap::new();
    ingest_tcp(&rows, &mut map);
    assert_eq!(map.len(), 1);
    let seen = map.values().next().expect("row");
    assert_eq!(seen.pid, 4242);
    assert_eq!(seen.created, 133_000_000);
}

const TICKS_PER_SECOND: i64 = 1_000 * TICKS_PER_MS;
/// [`PROCESS_CLOCK_SKEW`], as [`at`] counts.
const CLOCK_SKEW: i64 = PROCESS_CLOCK_SKEW.as_secs().cast_signed() * TICKS_PER_SECOND;

/// The moment `ticks` after the tests' timeline began, a while ago: what a system clock that
/// nothing has set dates `ticks`, as a `FILETIME`.
pub(crate) fn at(ticks: i64) -> Instant {
    static BEGAN: LazyLock<Instant> = LazyLock::new(|| {
        Instant::now()
            .checked_sub(Duration::from_secs(10))
            .expect("the system has been up for longer")
    });
    (*BEGAN + ticks_duration(ticks))
        .checked_sub(ticks_duration(-ticks))
        .expect("the system has been up for longer")
}

/// A reading at `valid_through`, by a system clock nothing has set.
fn reading(valid_through: i64) -> Reading {
    Reading {
        valid_through: at(valid_through),
        read_at: at(valid_through),
        dated: valid_through,
    }
}

/// Fills a snapshot as the poller does: from the one it replaces.
trait Repoll<K, V> {
    /// Makes this the snapshot of a poll at `now` that listed `live`, observed at
    /// `valid_through`.
    fn repoll_at(
        &mut self,
        live: &HashMap<K, V>,
        valid_through: i64,
        now: Instant,
        validity: Duration,
    );

    fn repoll(&mut self, live: &HashMap<K, V>, valid_through: i64, validity: Duration) {
        self.repoll_at(live, valid_through, Instant::now(), validity);
    }
}

impl Repoll<FlowKey, TcpSeen> for TcpOwnerSnapshot {
    fn repoll_at(
        &mut self,
        live: &HashMap<FlowKey, TcpSeen>,
        valid_through: i64,
        now: Instant,
        validity: Duration,
    ) {
        let previous = std::mem::take(self);
        let listeners = &previous.listeners;
        let reading = reading(valid_through);
        self.refresh(&previous, live, listeners, reading, now, validity);
    }
}

impl Repoll<(IpAddr, u16), UdpBind> for UdpOwnerSnapshot {
    fn repoll_at(
        &mut self,
        live: &HashMap<(IpAddr, u16), UdpBind>,
        valid_through: i64,
        now: Instant,
        validity: Duration,
    ) {
        let previous = std::mem::take(self);
        let binds = &previous.binds;
        self.binds
            .refresh(binds, live, reading(valid_through), now, validity);
    }
}

impl UdpOwnerSnapshot {
    /// The snapshot of a table read through `valid_through` that lists `sockets`, each a PID
    /// and a creation time, on the local end of `key`.
    pub(crate) fn listing(key: FlowKey, sockets: &[(u32, i64)], valid_through: i64) -> Self {
        let mut live = HashMap::new();
        for &(pid, created) in sockets {
            insert_udp_bind(
                &mut live,
                OwnedUdpEndpoint {
                    local_addr: key.local_addr,
                    local_port: key.local_port,
                    pid,
                    created,
                },
            );
        }
        let mut snapshot = Self::default();
        snapshot.repoll(&live, valid_through, Duration::ZERO);
        snapshot
    }
}

/// A snapshot with no sockets whose observation reaches `valid_until`.
fn listening_until(valid_until: i64) -> TcpOwnerSnapshot {
    let mut snapshot = TcpOwnerSnapshot::default();
    snapshot.repoll(&HashMap::new(), valid_until, Duration::ZERO);
    snapshot
}

fn tcp_owner_snapshot(created: i64, valid_through: i64) -> (TcpOwnerSnapshot, FlowKey) {
    let socket = tcp_socket(&tcp4_row(5, 4242, created)).expect("owned TCP socket");
    let mut live = HashMap::new();
    live.insert(
        socket.key,
        TcpSeen {
            pid: socket.pid,
            created: socket.created,
            established: false,
        },
    );
    let mut snapshot = TcpOwnerSnapshot::default();
    snapshot.repoll(&live, valid_through, Duration::ZERO);
    (snapshot, socket.key)
}

/// A live owner matches events from its creation to the poll's observation, give or take
/// what the event's clock can be off by.
#[test]
fn a_live_owner_matches_events_within_its_observed_lifetime() {
    let (tcp, key) = tcp_owner_snapshot(100, 200);
    let endpoint = udp_endpoint(4242, 100);
    let mut udp = UdpOwnerSnapshot::default();
    let live = HashMap::from([(endpoint.key(), UdpBind::Unique(endpoint))]);
    udp.repoll(&live, 200, Duration::ZERO);
    let (address, port) = endpoint.key();
    for (event, matches) in [
        (99 - CLOCK_SKEW, false),
        (100 - CLOCK_SKEW, true),
        (100, true),
        (200, true),
        (200 + CLOCK_SKEW, true),
        (201 + CLOCK_SKEW, false),
    ] {
        let pid = matches.then_some(4242);
        assert_eq!(
            tcp.lookup(&key, at(event)).map(|owner| owner.pid),
            pid,
            "TCP {event}"
        );
        assert_eq!(
            udp.lookup(address, port, at(event)).map(|owner| owner.pid),
            pid,
            "UDP {event}"
        );
    }
}

/// A row dates its socket by the system clock, which can be set between the socket's
/// creation, a poll, and the event. Its owner is still found, from the poll that lists the
/// socket to the one that no longer does, and no other event is taken for its own. Set
/// centuries ahead, it leaves a socket dated from before any moment an `Instant` can say.
#[test]
fn a_sockets_owner_is_found_however_the_system_clock_was_set() {
    const HOUR: i64 = 60 * 60 * TICKS_PER_SECOND;
    const CENTURIES: i64 = 400 * 365 * 24 * HOUR;
    let (_, key) = tcp_owner_snapshot(100, 200);
    let created = 10 * HOUR;
    let (listed, gone) = (
        created + 10 * TICKS_PER_SECOND,
        created + 20 * TICKS_PER_SECOND,
    );
    for clock_set_by in [0, HOUR, -HOUR, CENTURIES] {
        // Whether the clock was set before the socket was created or after.
        for dated in [created, created + clock_set_by] {
            let read = |at| Reading {
                dated: at + clock_set_by,
                ..reading(at)
            };
            let row = TcpSeen {
                pid: 4242,
                created: dated,
                established: true,
            };
            let mut open = TcpOwnerSnapshot::default();
            let (live, none) = (HashMap::from([(key, row)]), HashMap::new());
            let now = Instant::now();
            let previous = TcpOwnerSnapshot::default();
            let validity = Duration::from_secs(1);
            open.refresh(&previous, &live, &none, read(listed), now, validity);
            let mut closed = TcpOwnerSnapshot::default();
            closed.refresh(&open, &HashMap::new(), &none, read(gone), now, validity);
            for (table, last) in [(&open, listed + TICKS_PER_SECOND), (&closed, gone)] {
                let named = |time| table.lookup(&key, at(time)).map(|owner| owner.pid);
                let said = format!("set by {clock_set_by}, dated {dated}");
                assert_eq!(named(listed), Some(4242), "{said}");
                assert_eq!(named(last), Some(4242), "{said}");
                assert_eq!(named(last + CLOCK_SKEW + 1), None, "{said}");
                if dated == created + clock_set_by {
                    assert_eq!(named(created), Some(4242), "{said}");
                    assert_eq!(named(created - CLOCK_SKEW - 1), None, "{said}");
                }
            }
        }
    }
}

#[test]
fn tcp_owner_snapshot_names_one_end_of_an_ipv4_or_ipv6_connection() {
    let (mut snapshot, key4) = tcp_owner_snapshot(100, 200);
    let mut key6 = key4;
    key6.local_addr = IpAddr::V6(Ipv6Addr::LOCALHOST);
    key6.remote_addr = "2001:db8::1".parse().unwrap();
    snapshot.owners.live.insert(
        key6,
        TcpSeen {
            pid: 4242,
            created: 100,
            established: false,
        },
    );
    for key in [key4, key6] {
        assert_eq!(snapshot.lookup(&key, at(150)).unwrap().pid, 4242);
        assert!(snapshot.lookup(&key.reverse(), at(150)).is_none());
    }
    snapshot.repoll_at(&HashMap::new(), 300, Instant::now(), Duration::ZERO);
    for key in [key4, key6] {
        assert_eq!(snapshot.lookup(&key, at(250)).unwrap().pid, 4242);
        assert!(snapshot.lookup(&key.reverse(), at(250)).is_none());
        assert!(snapshot.lookup(&key, at(301 + CLOCK_SKEW)).is_none());
    }
}

#[test]
fn tcp_live_validity_is_bounded() {
    let (mut snapshot, key) = tcp_owner_snapshot(100, 200);
    let live = snapshot.owners.live.clone();
    let interval = Duration::from_nanos(5_000);
    snapshot.repoll(&live, 200, interval);
    assert!(snapshot.lookup(&key, at(250)).is_some());
    assert!(snapshot.lookup(&key, at(251 + CLOCK_SKEW)).is_none());
    assert!(snapshot.lookup(&key, at(99 - CLOCK_SKEW)).is_none());
    snapshot.repoll(&HashMap::new(), 300, interval);
    assert!(snapshot.lookup(&key, at(300)).is_some());
    assert!(snapshot.lookup(&key, at(301 + CLOCK_SKEW)).is_none());
    snapshot.repoll(&live, 200, Duration::MAX);
    assert!(snapshot.lookup(&key, at(i64::MAX)).is_some());
}

/// A check that reads neither table, because nothing happened since the last one, keeps both
/// published tables answering until past the next check, and no longer.
#[test]
fn a_check_that_skips_its_reads_keeps_the_published_tables_current() {
    let (tcp, key) = tcp_owner_snapshot(100, 200);
    let udp = UdpOwnerSnapshot::listing(key, &[(4242, 100)], 200);
    let tcp = Arc::new(ArcSwap::from_pointee(tcp));
    let udp = Arc::new(ArcSwap::from_pointee(udp));
    let interval = Duration::from_secs(1);
    let mut poller =
        CookiePoller::new(Arc::clone(&tcp), Arc::clone(&udp), interval, HashSet::new());
    let owners = |at| {
        let by_tuple = tcp.load().lookup(&key, at).map(|owner| owner.pid);
        let by_port = udp.load().lookup(key.local_addr, key.local_port, at);
        [by_tuple, by_port.map(|owner| owner.pid)]
    };
    let (sink, _receiver) = EventSink::channel(8);
    let now = Instant::now();
    assert_eq!(owners(now), [None, None], "read long ago");
    poller
        .poll(&sink, moment(1), false, false)
        .expect("reads nothing");
    let past_the_next = now + interval + Duration::from_millis(1);
    assert_eq!(owners(past_the_next), [Some(4242), Some(4242)]);
    assert_eq!(owners(now + interval * 60), [None, None]);
}

#[test]
fn tcp_owner_snapshot_requires_an_exact_full_tuple() {
    let (snapshot, key) = tcp_owner_snapshot(100, 200);
    let mut contradictory = key;
    contradictory.remote_addr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

    assert!(snapshot.lookup(&contradictory, at(150)).is_none());
}

/// A key a new socket took names the new owner for its events and the closed one for the
/// events before.
#[test]
fn a_reused_key_names_the_live_owner_for_new_events_and_the_closed_one_for_old() {
    let t0 = Instant::now();
    let (mut snapshot, key) = tcp_owner_snapshot(100, 200);
    let mut live = HashMap::new();
    live.insert(
        key,
        TcpSeen {
            pid: 8484,
            created: 500,
            established: false,
        },
    );
    snapshot.repoll_at(&live, 600, t0, Duration::ZERO);

    assert_eq!(
        snapshot.lookup(&key, at(550)).map(|owner| owner.pid),
        Some(8484)
    );
    assert_eq!(
        snapshot.lookup(&key, at(150)).map(|owner| owner.pid),
        Some(4242)
    );

    let old = udp_endpoint(4242, 100);
    let new = udp_endpoint(8484, 500);
    let mut udp = UdpOwnerSnapshot::default();
    udp.repoll_at(
        &HashMap::from([(old.key(), UdpBind::Unique(old))]),
        200,
        t0,
        Duration::ZERO,
    );
    udp.repoll_at(
        &HashMap::from([(new.key(), UdpBind::Unique(new))]),
        600,
        t0,
        Duration::ZERO,
    );
    let (address, port) = new.key();
    assert_eq!(udp.lookup(address, port, at(550)), Some(new));
    assert_eq!(udp.lookup(address, port, at(150)), Some(old));
}

/// An event between two sockets on one key, which only the clocks' skew lets either have, is
/// neither's when they are of different processes, and their process's when they are not.
/// One that a socket on a wildcard has outright is that one's, not the skew's.
#[test]
fn an_event_only_the_skew_places_between_two_processes_has_no_owner() {
    let old = udp_endpoint(4242, 100);
    let mut key = tcp_seen_on(old.local_port, 0).0;
    key.local_addr = old.local_addr;
    for (pid, owner) in [(8484, None), (4242, Some(4242))] {
        let seen = |pid, created| TcpSeen {
            pid,
            created,
            established: true,
        };
        let mut tcp = TcpOwnerSnapshot::default();
        tcp.repoll(
            &HashMap::from([(key, seen(4242, 100))]),
            200,
            Duration::ZERO,
        );
        tcp.repoll(&HashMap::from([(key, seen(pid, 500))]), 300, Duration::ZERO);
        assert_eq!(tcp.lookup(&key, at(400)).map(|owner| owner.pid), owner);

        let new = OwnedUdpEndpoint {
            pid,
            created: 500,
            ..old
        };
        let bind = |endpoint: OwnedUdpEndpoint| (endpoint.key(), UdpBind::Unique(endpoint));
        let mut udp = UdpOwnerSnapshot::default();
        udp.repoll(&HashMap::from([bind(old)]), 200, Duration::ZERO);
        udp.repoll(&HashMap::from([bind(new)]), 300, Duration::ZERO);
        let found = |udp: &UdpOwnerSnapshot| {
            udp.lookup(old.local_addr, old.local_port, at(400))
                .map(|owner| owner.pid)
        };
        assert_eq!(found(&udp), owner);

        let wildcard = OwnedUdpEndpoint {
            local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            pid: 11,
            ..old
        };
        let both = HashMap::from([bind(new), bind(wildcard)]);
        udp.repoll(&both, 450, Duration::ZERO);
        assert_eq!(found(&udp), Some(11));
    }
}

fn owner_pid_buffer_capacities() -> (usize, usize) {
    let buffers = OWNER_PID_BUFFERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    (buffers.v4.capacity_bytes(), buffers.v6.capacity_bytes())
}

/// The live table can grow between two reads, as any socket opened meanwhile makes it, so
/// only what a read cannot undo is asserted here: both buffers stay allocated. That a read
/// the buffer already fits reuses it is pinned by
/// `a_table_that_fits_the_buffer_is_read_into_it_without_growing_it`.
#[test]
fn counting_sockets_retains_owner_pid_buffers_across_reads() {
    count_owner_pid_tables().expect("the owner-PID tables can be read unelevated");
    let first = owner_pid_buffer_capacities();
    assert!(first.0 > 0 && first.1 > 0, "{first:?}");
    count_owner_pid_tables().expect("a second read");
    let second = owner_pid_buffer_capacities();
    assert!(
        second.0 >= first.0 && second.1 >= first.1,
        "{first:?} {second:?}"
    );
}

/// A query that reports a table of `bytes` bytes, as `GetExtendedTcpTable` does: too short
/// a size is refused with the size needed, and anything else is filled.
fn table_of(bytes: u32) -> impl FnMut(Option<*mut core::ffi::c_void>, &mut u32) -> u32 {
    move |_, size| {
        let fits = *size >= bytes;
        *size = bytes;
        if fits {
            NO_ERROR.0
        } else {
            ERROR_INSUFFICIENT_BUFFER.0
        }
    }
}

/// A table that fits the buffer is read into it in one call, even one larger than the last.
#[test]
fn a_table_that_fits_the_buffer_is_read_into_it_in_one_call() {
    let mut buffer = AlignedBuffer::new();
    let calls = std::cell::Cell::new(0);
    let read = |buffer: &mut AlignedBuffer, bytes| {
        calls.set(0);
        let mut table = table_of(bytes);
        fetch_into_with(buffer, |pointer, size| {
            calls.set(calls.get() + 1);
            table(pointer, size)
        })
        .expect("a read");
        calls.get()
    };
    assert_eq!(read(&mut buffer, 256), 2, "a sizing call first");
    let (capacity, words) = (buffer.capacity_bytes(), buffer.words.as_ptr());
    for bytes in [256, 128, 200] {
        assert_eq!(read(&mut buffer, bytes), 1, "{bytes}");
        assert_eq!(buffer.capacity_bytes(), capacity, "{bytes}");
        assert_eq!(buffer.words.as_ptr(), words, "{bytes}");
        assert_eq!(buffer.len, usize::try_from(bytes).expect("len"));
    }
    assert_eq!(
        read(&mut buffer, 512),
        2,
        "a larger table asks for more room"
    );
    assert!(buffer.capacity_bytes() >= 512);
    assert_eq!(buffer.len, 512);
}

#[test]
fn a_row_is_a_connection_a_listener_or_neither() {
    let local = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 50_000);
    // State, owning process, and whether the row is a connection or a listener.
    let rows = [
        (5, 4242, true, false),
        (TCP_STATE_LISTEN, 4242, false, true),
        (5, 0, false, false),
        (TCP_STATE_LISTEN, 0, false, false),
    ];
    for (state, pid, connection, listener) in rows {
        let row = tcp4_row(state, pid, 1);
        let socket = tcp_socket(&row);
        assert_eq!(
            socket.map(|socket| (socket.key.local_addr, socket.key.local_port, socket.pid)),
            connection.then_some((local.0, local.1, pid)),
            "state {state}, pid {pid}"
        );
        assert!(socket.is_none_or(|socket| socket.key.remote_port == 443));
        let mut listeners = HashMap::new();
        ingest_tcp_listeners(&[row], &mut listeners);
        let owner = TcpSeen {
            pid,
            created: 1,
            established: false,
        };
        assert_eq!(
            listeners.get(&local),
            listener.then_some(&Some(owner)),
            "state {state}, pid {pid}"
        );
    }
}

#[test]
fn listener_fallback_rejects_events_before_creation_and_after_snapshot_expiry() {
    let row = tcp4_row(TCP_STATE_LISTEN, 4242, 100);
    let key = tcp_socket(&tcp4_row(5, 4242, 100))
        .expect("a connection")
        .key;
    let mut snapshot = listening_until(250);
    ingest_tcp_listeners(&[row], &mut snapshot.listeners);
    assert!(
        snapshot.lookup(&key, at(99 - CLOCK_SKEW)).is_none(),
        "a replacement listener cannot own older events"
    );
    assert_eq!(snapshot.lookup(&key, at(100)).unwrap().pid, 4242);
    assert_eq!(snapshot.lookup(&key, at(250)).unwrap().created, 0);
    assert!(
        snapshot.lookup(&key, at(251 + CLOCK_SKEW)).is_none(),
        "failed polls cannot extend listener validity"
    );
}

#[test]
fn listener_fallback_rejects_missing_creation_time() {
    let key = tcp_socket(&tcp4_row(5, 4242, 100))
        .expect("a connection")
        .key;
    let mut snapshot = listening_until(250);
    ingest_tcp_listeners(
        &[tcp4_row(TCP_STATE_LISTEN, 4242, 0)],
        &mut snapshot.listeners,
    );
    assert!(snapshot.lookup(&key, at(150)).is_none());
}

#[test]
fn listener_fallback_attributes_inbound_when_the_tuple_is_absent() {
    let mut snapshot = listening_until(250);
    insert_tcp_listener(
        &mut snapshot.listeners,
        (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 50_000),
        TcpSeen {
            pid: 4242,
            created: 100,
            established: false,
        },
    );
    let inbound = FlowKey {
        protocol: Protocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        local_port: 50_000,
        remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        remote_port: 51_000,
        sharer: 0,
    };
    let owner = snapshot
        .lookup(&inbound, at(150))
        .expect("the listener owns the local port");
    assert_eq!(owner.pid, 4242);
    assert_eq!(
        owner.created, 0,
        "a listener must not fabricate a connection cookie"
    );

    let mut outbound = inbound;
    std::mem::swap(&mut outbound.local_addr, &mut outbound.remote_addr);
    std::mem::swap(&mut outbound.local_port, &mut outbound.remote_port);
    assert!(
        snapshot.lookup(&outbound, at(150)).is_none(),
        "a listener must not claim a flow on the peer's port"
    );
}

/// A listener bound to `[::]` without `IPV6_V6ONLY` accepts IPv4 too, so an IPv4 flow on
/// its port is its when no IPv4 socket has the port (#28). An IPv4 wildcard comes first.
#[test]
fn listener_fallback_reaches_a_dual_stack_listener() {
    let mut snapshot = listening_until(250);
    let listen = |snapshot: &mut TcpOwnerSnapshot, address: IpAddr, pid| {
        insert_tcp_listener(
            &mut snapshot.listeners,
            (address, 50_000),
            TcpSeen {
                pid,
                created: 100,
                established: false,
            },
        );
    };
    listen(&mut snapshot, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 6);
    let inbound = FlowKey {
        protocol: Protocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        local_port: 50_000,
        remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        remote_port: 51_000,
        sharer: 0,
    };
    let owner =
        |snapshot: &TcpOwnerSnapshot| snapshot.lookup(&inbound, at(150)).map(|owner| owner.pid);
    assert_eq!(owner(&snapshot), Some(6));
    listen(&mut snapshot, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 4_242);
    assert_eq!(
        owner(&snapshot),
        Some(4_242),
        "an IPv4 socket is the likelier owner"
    );
}

/// The same for UDP: an IPv4 datagram reaches a `[::]` bind when no IPv4 bind has the port,
/// and an IPv6 one never reaches `0.0.0.0` (#28).
#[test]
fn a_udp_bind_on_the_ipv6_wildcard_owns_ipv4_traffic() {
    let wildcard = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    let mut live = HashMap::new();
    live.insert(
        (wildcard, 5_353),
        UdpBind::Unique(OwnedUdpEndpoint {
            local_addr: wildcard,
            local_port: 5_353,
            pid: 66,
            created: 1,
        }),
    );
    live.insert(
        (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 5_354),
        UdpBind::Unique(OwnedUdpEndpoint {
            local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_port: 5_354,
            pid: 44,
            created: 1,
        }),
    );
    let mut snapshot = UdpOwnerSnapshot::default();
    snapshot.repoll(&live, 200, Duration::ZERO);
    let owner = |address: IpAddr, port| {
        snapshot
            .lookup(address, port, at(150))
            .map(|endpoint| endpoint.pid)
    };
    assert_eq!(
        owner(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 5_353),
        Some(66)
    );
    assert_eq!(owner("2001:db8::10".parse().expect("address"), 5_354), None);
}

#[test]
fn exact_socket_owner_wins_over_a_listener_fallback() {
    let (mut snapshot, key) = tcp_owner_snapshot(100, 200);
    insert_tcp_listener(
        &mut snapshot.listeners,
        (key.local_addr, key.local_port),
        TcpSeen {
            pid: 8484,
            created: 100,
            established: false,
        },
    );
    let owner = snapshot.lookup(&key, at(150)).expect("exact owner");
    assert_eq!(owner.pid, 4242);
    assert!(owner.created > 0, "an exact owner keeps its cookie");
}

#[test]
fn ambiguous_listener_is_not_attributed() {
    let mut snapshot = listening_until(250);
    let endpoint = (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 50_000);
    insert_tcp_listener(
        &mut snapshot.listeners,
        endpoint,
        TcpSeen {
            pid: 4242,
            created: 100,
            established: false,
        },
    );
    insert_tcp_listener(
        &mut snapshot.listeners,
        endpoint,
        TcpSeen {
            pid: 8484,
            created: 100,
            established: false,
        },
    );
    let inbound = FlowKey {
        protocol: Protocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        local_port: 50_000,
        remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        remote_port: 51_000,
        sharer: 0,
    };
    assert!(snapshot.lookup(&inbound, at(150)).is_none());
}

#[test]
#[ignore = "requires Windows; enumerates the live TCP table"]
fn live_table_returns_established_sockets_with_stable_cookies() {
    let first = snapshot().expect("owner-module snapshot");
    assert!(
        !first.is_empty(),
        "an interactive session should hold at least one established TCP socket"
    );
    for socket in &first {
        assert_ne!(socket.pid, 0);
        assert_ne!(socket.key.remote_port, 0);
    }

    eprintln!("established TCP sockets: {}", first.len());
    for socket in first.iter().take(3) {
        eprintln!(
            "  {}:{} -> {}:{} pid={} created={}",
            socket.key.local_addr,
            socket.key.local_port,
            socket.key.remote_addr,
            socket.key.remote_port,
            socket.pid,
            socket.created
        );
    }

    // A socket's creation timestamp is fixed, so re-reading must not look like a change.
    let second = snapshot().expect("second snapshot");
    for socket in &first {
        if let Some(later) = second.iter().find(|other| other.key == socket.key) {
            assert!(
                !socket.cookie().contradicts(later.cookie()),
                "a live socket changed cookie between reads: {:?}",
                socket.key
            );
        }
    }
}

#[test]
fn a_table_yields_the_rows_its_bytes_hold_and_no_more() {
    let header = std::mem::offset_of!(MIB_TCPTABLE_OWNER_MODULE, table);
    let row = size_of::<MIB_TCPROW_OWNER_MODULE>();
    // A table that claims 100 rows, read with room for `bytes`.
    let claiming_100 = |bytes: usize| {
        let mut buffer = AlignedBuffer::new();
        buffer.ensure(bytes.max(header));
        let mut first = [0; 8];
        first[..4].copy_from_slice(&100_u32.to_ne_bytes());
        buffer.words[0] = u64::from_ne_bytes(first);
        buffer.len = bytes;
        buffer
    };
    for (bytes, rows) in [
        (0, 0),
        (header - 1, 0),
        (header, 0),
        (header + row - 1, 0),
        (header + row, 1),
        (header + 2 * row + 1, 2),
        (header + 100 * row, 100),
        (header + 101 * row, 100),
    ] {
        let buffer = claiming_100(bytes);
        assert_eq!(
            buffer.rows::<MIB_TCPROW_OWNER_MODULE>().len(),
            rows,
            "{bytes} bytes"
        );
    }
    let mut beyond = claiming_100(header + row);
    beyond.len = usize::MAX;
    assert!(
        beyond.rows::<MIB_TCPROW_OWNER_MODULE>().len() <= beyond.capacity_bytes() / row,
        "a length past the buffer is cut to it"
    );
}

#[test]
fn oversized_table_requests_are_rejected_before_allocation() {
    assert!(tcp_table_size_ok(0).is_ok());
    assert!(tcp_table_size_ok(MAX_TCP_TABLE_BYTES).is_ok());
    assert!(tcp_table_size_ok(MAX_TCP_TABLE_BYTES + 1).is_err());
    assert!(tcp_table_size_ok(u32::MAX).is_err());
}

#[test]
fn fetch_retry_rejects_an_oversized_report_before_growing() {
    let mut buffer = AlignedBuffer::new();
    buffer.ensure(64);
    let capacity_before = buffer.capacity_bytes();
    let mut calls = 0_u32;
    let result = fetch_into_with(&mut buffer, |_, size| {
        calls += 1;
        *size = MAX_TCP_TABLE_BYTES + 1;
        ERROR_INSUFFICIENT_BUFFER.0
    });
    assert!(result.is_err());
    assert_eq!(calls, 1);
    assert_eq!(buffer.capacity_bytes(), capacity_before);
}

#[test]
fn fetch_retry_grows_only_after_the_cap_check() {
    let mut buffer = AlignedBuffer::new();
    let mut calls = 0_u32;
    let result = fetch_into_with(&mut buffer, |table, size| {
        calls += 1;
        if calls == 1 {
            *size = 256;
            return ERROR_INSUFFICIENT_BUFFER.0;
        }
        assert!(table.is_some());
        NO_ERROR.0
    });
    assert!(result.is_ok());
    assert_eq!(calls, 2);
    assert!(buffer.capacity_bytes() >= 256);
}

fn udp_endpoint(pid: u32, created: i64) -> OwnedUdpEndpoint {
    OwnedUdpEndpoint {
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        local_port: 53,
        pid,
        created,
    }
}

#[test]
fn conflicting_udp_binds_are_ambiguous_instead_of_last_write() {
    let mut map = HashMap::new();
    insert_udp_bind(&mut map, udp_endpoint(1, 10));
    insert_udp_bind(&mut map, udp_endpoint(2, 11));
    assert_eq!(
        map.get(&(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 53)),
        Some(&UdpBind::Ambiguous)
    );
    let mut snapshot = UdpOwnerSnapshot::default();
    snapshot.repoll(&map, 200, Duration::ZERO);
    let shared = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    assert!(snapshot.lookup(shared, 53, at(150)).is_none());
    // It names no owner because the port is shared, which a port nothing is bound to is not.
    assert!(snapshot.is_shared(shared, 53, at(150)));
    assert!(!snapshot.is_shared(shared, 54, at(150)));
}

#[test]
fn ambiguous_exact_bind_does_not_fall_back_to_a_wildcard_owner() {
    let specific = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let wildcard = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let mut live = HashMap::new();
    live.insert((specific, 53), UdpBind::Ambiguous);
    live.insert(
        (wildcard, 53),
        UdpBind::Unique(OwnedUdpEndpoint {
            local_addr: wildcard,
            local_port: 53,
            pid: 99,
            created: 1,
        }),
    );
    let mut snapshot = UdpOwnerSnapshot::default();
    snapshot.repoll(&live, 200, Duration::ZERO);
    assert!(
        snapshot.lookup(specific, 53, at(150)).is_none(),
        "an ambiguous exact bind must not inherit a wildcard owner"
    );
    assert!(snapshot.is_shared(specific, 53, at(150)));
    assert!(
        !snapshot.is_shared(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)), 53, at(150)),
        "another address has the wildcard's one owner"
    );
    assert_eq!(
        snapshot
            .lookup(wildcard, 53, at(150))
            .map(|endpoint| endpoint.pid),
        Some(99)
    );
    assert_eq!(
        snapshot
            .lookup(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)), 53, at(150))
            .map(|endpoint| endpoint.pid),
        Some(99),
        "a missing exact bind may still use a unique wildcard"
    );
}

#[test]
fn udp_validity_is_bounded_and_closed_generations_stay_strict() {
    for addr in [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    ] {
        let mut endpoint = udp_endpoint(42, 100);
        endpoint.local_addr = addr;
        let local = if addr.is_ipv4() {
            "192.0.2.10"
        } else {
            "2001:db8::1"
        }
        .parse()
        .unwrap();
        let live = HashMap::from([(endpoint.key(), UdpBind::Unique(endpoint))]);
        let mut snapshot = UdpOwnerSnapshot::default();
        let interval = Duration::from_nanos(5_000);
        snapshot.repoll(&live, 200, interval);
        for address in [addr, local] {
            assert!(
                snapshot
                    .lookup(address, endpoint.local_port, at(250))
                    .is_some()
            );
            assert!(
                snapshot
                    .lookup(address, endpoint.local_port, at(251 + CLOCK_SKEW))
                    .is_none()
            );
            assert!(
                snapshot
                    .lookup(address, endpoint.local_port, at(99 - CLOCK_SKEW))
                    .is_none()
            );
        }
        let replacement = OwnedUdpEndpoint {
            pid: 99,
            created: 300,
            ..endpoint
        };
        snapshot.repoll(
            &HashMap::from([(endpoint.key(), UdpBind::Unique(replacement))]),
            350,
            interval,
        );
        assert_eq!(
            snapshot
                .lookup(local, endpoint.local_port, at(400))
                .unwrap()
                .pid,
            99
        );
        assert_eq!(
            snapshot
                .lookup(local, endpoint.local_port, at(250))
                .unwrap()
                .pid,
            42
        );
        snapshot.repoll(&HashMap::new(), 450, interval);
        assert!(
            snapshot
                .lookup(local, endpoint.local_port, at(451 + CLOCK_SKEW))
                .is_none()
        );
        snapshot.repoll(&live, 200, Duration::MAX);
        let endless = snapshot.lookup(local, endpoint.local_port, at(i64::MAX));
        assert!(endless.is_some());
    }
}

/// Several sockets of one process on a bind name it, though none of their cookies: neither
/// while they are listed nor once they are gone.
#[test]
fn sockets_of_one_process_on_a_bind_name_it_without_a_cookie() {
    let mut map = HashMap::new();
    for created in [12, 10, 11] {
        insert_udp_bind(&mut map, udp_endpoint(1, created));
    }
    let bind = udp_endpoint(1, 10);
    assert_eq!(map.get(&bind.key()), Some(&UdpBind::OneProcess(bind)));
    let mut snapshot = UdpOwnerSnapshot::default();
    snapshot.repoll(&map, 200, Duration::ZERO);
    let at = |snapshot: &UdpOwnerSnapshot, time| {
        assert!(!snapshot.is_shared(bind.local_addr, bind.local_port, at(time)));
        snapshot
            .lookup(bind.local_addr, bind.local_port, at(time))
            .map(|owner| (owner.pid, owner.created))
    };
    assert_eq!(
        [at(&snapshot, 9 - CLOCK_SKEW), at(&snapshot, 150)],
        [None, Some((1, 0))]
    );
    snapshot.repoll(&HashMap::new(), 300, Duration::ZERO);
    assert_eq!(
        [at(&snapshot, 250), at(&snapshot, 301 + CLOCK_SKEW)],
        [Some((1, 0)), None]
    );

    insert_udp_bind(&mut map, udp_endpoint(2, 13));
    assert_eq!(map.get(&bind.key()), Some(&UdpBind::Ambiguous));
}

#[test]
fn identical_udp_rows_stay_unique() {
    let mut map = HashMap::new();
    insert_udp_bind(&mut map, udp_endpoint(1, 10));
    insert_udp_bind(&mut map, udp_endpoint(1, 10));
    assert!(matches!(
        map.get(&(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 53)),
        Some(UdpBind::Unique(_))
    ));
}

#[test]
fn newest_closed_udp_generation_replaces_the_older_one() {
    let t0 = Instant::now();
    let old = udp_endpoint(4242, 100);
    let new = udp_endpoint(8484, 500);
    let mut live = HashMap::new();
    live.insert(old.key(), UdpBind::Unique(old));
    let mut snapshot = UdpOwnerSnapshot::default();
    snapshot.repoll_at(&live, 200, t0, Duration::ZERO);
    live.insert(new.key(), UdpBind::Unique(new));
    snapshot.repoll_at(&live, 600, t0, Duration::ZERO);
    snapshot.repoll_at(&HashMap::new(), 700, t0, Duration::ZERO);

    assert_eq!(
        snapshot
            .lookup(new.local_addr, new.local_port, at(650))
            .map(|owner| owner.pid),
        Some(8484)
    );
}

fn cached_count(count: u32, sampled_at: Instant) -> CachedTcpCount {
    CachedTcpCount { count, sampled_at }
}

#[test]
fn a_tcp_count_is_reused_while_fresh_and_kept_as_stale_when_a_read_fails() {
    let now = Instant::now();
    let fresh = Some(cached_count(7, now));
    let old = now
        .checked_sub(TCP_COUNT_TTL + Duration::from_secs(1))
        .map(|sampled_at| cached_count(7, sampled_at));
    assert!(old.is_some(), "a clock that reaches back past the TTL");
    let read = |count: u32| move || Ok::<_, String>(count);
    let fails = || Err::<u32, _>("access denied".to_owned());

    let fresh_read = resolve_tcp_socket_count(fresh, now, TCP_COUNT_TTL, || {
        panic!("fresh cache must not walk OWNER_PID")
    });
    let cases = [
        (fresh_read, (SocketCount::fresh(7), None), "fresh cache"),
        (
            resolve_tcp_socket_count(old, now, TCP_COUNT_TTL, read(11)),
            (SocketCount::fresh(11), Some(11)),
            "stale cache, read",
        ),
        (
            resolve_tcp_socket_count(old, now, TCP_COUNT_TTL, fails),
            (SocketCount::stale(7), None),
            "stale cache, failed read",
        ),
        (
            resolve_tcp_socket_count(None, now, TCP_COUNT_TTL, read(4)),
            (SocketCount::fresh(4), Some(4)),
            "no cache, read",
        ),
        (
            resolve_tcp_socket_count(None, now, TCP_COUNT_TTL, fails),
            (SocketCount::UNAVAILABLE, None),
            "no cache, failed read",
        ),
    ];
    for (resolved, expected, case) in cases {
        assert_eq!(resolved, expected, "{case}");
    }
}

/// A TCP owner of `port` on a fixed tuple, created at `created`.
fn tcp_seen_on(port: u16, created: i64) -> (FlowKey, TcpSeen) {
    let key = FlowKey {
        protocol: Protocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        local_port: port,
        remote_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        remote_port: 443,
        sharer: 0,
    };
    let seen = TcpSeen {
        pid: 4242,
        created,
        established: true,
    };
    (key, seen)
}

/// A closed owner matches events from its creation to the poll that missed it, at later
/// polls too, until its grace ends.
#[test]
fn closed_owners_outlive_later_polls_until_their_grace_ends() {
    let t0 = Instant::now();
    let grace_ends = t0 + CLOSED_OWNER_GRACE;
    let just_before = t0 + CLOSED_OWNER_GRACE.saturating_sub(Duration::from_millis(1));

    let (key, seen) = tcp_seen_on(1, 100);
    let mut tcp = TcpOwnerSnapshot::default();
    tcp.repoll_at(&HashMap::from([(key, seen)]), 200, t0, Duration::ZERO);
    tcp.repoll_at(&HashMap::new(), 300, t0, Duration::ZERO);
    tcp.repoll_at(&HashMap::new(), 400, just_before, Duration::ZERO);
    for (event, pid) in [
        (99 - CLOCK_SKEW, None),
        (100, Some(4242)),
        (300, Some(4242)),
        (301 + CLOCK_SKEW, None),
    ] {
        assert_eq!(
            tcp.lookup(&key, at(event)).map(|owner| owner.pid),
            pid,
            "{event}"
        );
    }
    tcp.repoll_at(&HashMap::new(), 500, grace_ends, Duration::ZERO);
    assert!(tcp.lookup(&key, at(250)).is_none(), "its grace has ended");

    let endpoint = udp_endpoint(4242, 100);
    let mut udp = UdpOwnerSnapshot::default();
    let live = HashMap::from([(endpoint.key(), UdpBind::Unique(endpoint))]);
    udp.repoll_at(&live, 200, t0, Duration::ZERO);
    udp.repoll_at(&HashMap::new(), 300, t0, Duration::ZERO);
    udp.repoll_at(&HashMap::new(), 400, just_before, Duration::ZERO);
    let (address, port) = endpoint.key();
    for (event, owner) in [
        (99 - CLOCK_SKEW, None),
        (100, Some(endpoint)),
        (300, Some(endpoint)),
        (301 + CLOCK_SKEW, None),
    ] {
        assert_eq!(udp.lookup(address, port, at(event)), owner, "{event}");
    }
    udp.repoll_at(&HashMap::new(), 500, grace_ends, Duration::ZERO);
    assert!(
        udp.lookup(address, port, at(250)).is_none(),
        "its grace has ended"
    );
}

#[test]
fn at_the_closed_owner_bound_the_ones_whose_grace_ends_first_are_dropped() {
    let t0 = Instant::now();
    let grace = CLOSED_OWNER_GRACE;
    let bound = u16::try_from(MAX_CLOSED_OWNERS).expect("ports");
    // Ports 1 to the bound are closed already, each with a grace that ends a millisecond
    // after the last one's. The two ports above the bound close later than all of them.
    let keep_until = |port: u16| t0 + grace + Duration::from_millis(u64::from(port));
    let later = t0 + Duration::from_millis(u64::from(bound) + 5);
    let closing = [bound + 1, bound + 2];

    let mut tcp = TcpOwnerSnapshot::default();
    let live = closing.map(|port| tcp_seen_on(port, 100));
    tcp.repoll_at(&HashMap::from(live), 200, t0, Duration::ZERO);
    for port in 1..=bound {
        let (key, seen) = tcp_seen_on(port, 100);
        let closed = Closed {
            owner: seen,
            opened: Some(at(100)),
            valid_through: at(200),
            keep_until: keep_until(port),
        };
        tcp.owners.closed.insert(key, closed);
    }
    tcp.repoll_at(&HashMap::new(), 300, later, Duration::ZERO);
    assert_eq!(tcp.owners.closed.len(), MAX_CLOSED_OWNERS);
    for port in 1..=bound + 2 {
        let (key, _) = tcp_seen_on(port, 100);
        assert_eq!(
            tcp.lookup(&key, at(150)).is_some(),
            port > 2,
            "TCP port {port}"
        );
    }

    let on = |port| OwnedUdpEndpoint {
        local_port: port,
        ..udp_endpoint(4242, 100)
    };
    let mut udp = UdpOwnerSnapshot::default();
    let live = closing.map(|port| (on(port).key(), UdpBind::Unique(on(port))));
    udp.repoll_at(&HashMap::from(live), 200, t0, Duration::ZERO);
    for port in 1..=bound {
        let closed = Closed {
            owner: UdpBind::Unique(on(port)),
            opened: Some(at(100)),
            valid_through: at(200),
            keep_until: keep_until(port),
        };
        udp.binds.closed.insert(on(port).key(), closed);
    }
    udp.repoll_at(&HashMap::new(), 300, later, Duration::ZERO);
    assert_eq!(udp.binds.closed.len(), MAX_CLOSED_OWNERS);
    for port in 1..=bound + 2 {
        let (address, port_number) = on(port).key();
        assert_eq!(
            udp.lookup(address, port_number, at(150)).is_some(),
            port > 2,
            "UDP port {port}"
        );
    }
}

#[test]
fn a_published_snapshot_is_filled_again_once_no_reader_holds_it() {
    let first = Vec::<u32>::with_capacity(64);
    let first_buffer = first.as_ptr();
    let slot = ArcSwap::from_pointee(first);
    let mut spare = None;
    let fill = |next: &mut Vec<u32>, previous: &Vec<u32>| {
        next.clone_from(previous);
        next.push(1);
    };

    publish(&slot, &mut spare, fill);
    assert_eq!(**slot.load(), [1]);
    assert_eq!(spare.as_ref().map(Vec::as_ptr), Some(first_buffer));

    publish(&slot, &mut spare, fill);
    assert_eq!(**slot.load(), [1, 1]);
    assert_eq!(slot.load().as_ptr(), first_buffer, "the spare was filled");

    let reader = slot.load_full();
    publish(&slot, &mut spare, fill);
    assert_eq!(**slot.load(), [1, 1, 1]);
    assert!(spare.is_none(), "a snapshot a reader holds is not reused");
    drop(reader);
}

#[test]
fn a_complete_poll_supplies_both_protocols_with_original_capture_times() {
    use netmetrics_core::{LocalEndpoint, Ownership};
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut poller = poller_after_fallback(HashSet::new());
    let (sink, _events) = EventSink::channel(256);
    let since = Instant::now();
    poller.poll(&sink, moment(0), true, true).unwrap();
    for (protocol, addr) in [
        (Protocol::Tcp, listener.local_addr().unwrap()),
        (Protocol::Udp, udp.local_addr().unwrap()),
    ] {
        let (at, owners) = recent_socket_owners(protocol, since).unwrap();
        assert!(at >= since);
        let endpoint = LocalEndpoint {
            address: addr.ip(),
            port: addr.port(),
        };
        assert_eq!(
            owners.local_endpoint_owner(protocol, endpoint),
            Ownership::Resolved(std::process::id())
        );
        assert!(recent_socket_owners(protocol, Instant::now() + Duration::from_secs(1)).is_none());
    }
}
