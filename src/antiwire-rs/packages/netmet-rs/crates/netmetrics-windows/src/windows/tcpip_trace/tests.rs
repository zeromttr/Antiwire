use super::*;
use netmetrics_sys::BackendErrorKind;
use std::collections::HashMap;

/// An event's fields, as AT0 found them on build 26300 (`at0-20261207/inventory-A.txt`).
#[derive(Default)]
struct Fixture(HashMap<&'static str, Field>);

#[derive(Clone)]
enum Field {
    U32(u32),
    U64(u64),
    Bytes(Vec<u8>),
}

impl Fields for Fixture {
    fn u32(&self, name: &str) -> Option<u32> {
        match self.0.get(name)? {
            Field::U32(value) => Some(*value),
            _ => None,
        }
    }

    fn u64(&self, name: &str) -> Option<u64> {
        match self.0.get(name)? {
            Field::U64(value) => Some(*value),
            _ => None,
        }
    }

    fn bytes(&self, name: &str) -> Option<Vec<u8>> {
        match self.0.get(name)? {
            Field::Bytes(value) => Some(value.clone()),
            _ => None,
        }
    }
}

impl Fixture {
    fn with(mut self, name: &'static str, field: Field) -> Self {
        self.0.insert(name, field);
        self
    }

    fn without(mut self, name: &str) -> Self {
        self.0.remove(name);
        self
    }
}

/// A `SOCKADDR_IN` or `SOCKADDR_IN6` for `address`, as TCPIP logs it.
fn sockaddr(address: SocketAddr) -> Vec<u8> {
    let mut bytes = Vec::new();
    match address {
        SocketAddr::V4(v4) => {
            bytes.extend_from_slice(&AF_INET.0.to_le_bytes());
            bytes.extend_from_slice(&v4.port().to_be_bytes());
            bytes.extend_from_slice(&v4.ip().octets());
            bytes.extend_from_slice(&[0; 8]);
        }
        SocketAddr::V6(v6) => {
            bytes.extend_from_slice(&AF_INET6.0.to_le_bytes());
            bytes.extend_from_slice(&v6.port().to_be_bytes());
            bytes.extend_from_slice(&v6.flowinfo().to_ne_bytes());
            bytes.extend_from_slice(&v6.ip().octets());
            bytes.extend_from_slice(&v6.scope_id().to_le_bytes());
        }
    }
    bytes
}

/// The length TCPIP logs beside `address`: that of its `SOCKADDR_IN` or `SOCKADDR_IN6`.
fn length(address: SocketAddr) -> Field {
    Field::U32(u32::try_from(sockaddr(address).len()).unwrap())
}

const PID: u32 = 28_004;
/// A sequence number, as Kernel-Process names it.
const SEQUENCE: u64 = 0x1234;
/// The start key TCPIP logs for it: the boot's constant in the top 16 bits (0x26 on
/// AT0's boot).
const START_KEY: u64 = (0x26 << 48) | SEQUENCE;

fn local() -> SocketAddr {
    "172.28.0.1:60126".parse().unwrap()
}

fn remote() -> SocketAddr {
    "172.28.0.208:9100".parse().unwrap()
}

/// 1017 and 1033 v1: `LocalAddressLength, LocalAddress, RemoteAddressLength,
/// RemoteAddress, Status, ProcessId, Compartment, Tcb, ProcessStartKey`.
fn tcp(local: SocketAddr, remote: SocketAddr) -> Fixture {
    Fixture::default()
        .with("LocalAddressLength", length(local))
        .with("LocalAddress", Field::Bytes(sockaddr(local)))
        .with("RemoteAddressLength", length(remote))
        .with("RemoteAddress", Field::Bytes(sockaddr(remote)))
        .with("Status", Field::U32(0))
        .with("ProcessId", Field::U32(PID))
        .with("Compartment", Field::U32(1))
        .with("Tcb", Field::U64(0xffff_8000_0000_1000))
        .with("ProcessStartKey", Field::U64(START_KEY))
}

/// 1396 v1: `LocalAddressLength, LocalAddress, Status, Endpoint, Pid, ProcessStartKey`.
fn udp_bind(local: SocketAddr) -> Fixture {
    Fixture::default()
        .with("LocalAddressLength", length(local))
        .with("LocalAddress", Field::Bytes(sockaddr(local)))
        .with("Status", Field::U32(0))
        .with("Endpoint", Field::U64(ENDPOINT))
        .with("Pid", Field::U32(PID))
        .with("ProcessStartKey", Field::U64(START_KEY))
}

/// The address of a kernel UDP endpoint object, as TCPIP logs it.
const ENDPOINT: u64 = 0xffff_8000_0000_2000;

/// 1397 and 1398 v0: `LocalAddressLength, LocalAddress, Status, Endpoint`.
fn udp_close(local: SocketAddr) -> Fixture {
    Fixture::default()
        .with("LocalAddressLength", length(local))
        .with("LocalAddress", Field::Bytes(sockaddr(local)))
        .with("Status", Field::U32(0))
        .with("Endpoint", Field::U64(ENDPOINT))
}

/// What decoding `action`, taken by the fixtures' process, says.
fn owned(action: SocketAction) -> SocketEvent {
    let endpoint = match action {
        SocketAction::UdpBound { .. } => ENDPOINT,
        SocketAction::Connected { .. } | SocketAction::Accepted { .. } => 0,
    };
    SocketEvent::Owned(SocketOwner {
        action,
        pid: PID,
        start_key: SEQUENCE,
        endpoint,
    })
}

/// A connect names the process with its sequence number, the boot's bits masked off.
#[test]
fn a_connect_names_its_process_and_sequence_number() {
    assert_eq!(
        decode(TCP_CONNECT, 1, &tcp(local(), remote())),
        Ok(Some(owned(SocketAction::Connected {
            local: local(),
            remote: remote(),
        })))
    );
}

/// An accept names the listener's address as local, here on IPv6 link-local addresses,
/// whose scope ID is kept.
#[test]
fn an_accept_names_the_listener_as_local() {
    let listener: SocketAddr = "[fe80::1%12]:60148".parse().unwrap();
    let peer: SocketAddr = "[fe80::2%12]:60149".parse().unwrap();
    assert_eq!(sockaddr(listener).len(), 28);
    assert_eq!(
        decode(TCP_ACCEPT, 1, &tcp(listener, peer)),
        Ok(Some(owned(SocketAction::Accepted {
            local: listener,
            remote: peer,
        })))
    );
}

/// A UDP bind names its process in `Pid`, not `ProcessId`.
#[test]
fn a_udp_bind_names_its_process_in_pid() {
    let bound: SocketAddr = "0.0.0.0:55005".parse().unwrap();
    assert_eq!(
        decode(UDP_BIND, 1, &udp_bind(bound)),
        Ok(Some(owned(SocketAction::UdpBound { local: bound })))
    );
    let renamed = udp_bind(bound)
        .without("Pid")
        .with("ProcessId", Field::U32(PID));
    assert_eq!(decode(UDP_BIND, 1, &renamed), Err(missing("Pid")));
    assert_eq!(
        decode(UDP_BIND, 1, &udp_bind(bound).without("Endpoint")),
        Err(missing("Endpoint"))
    );
}

/// A UDP close names the socket by its local address and endpoint, in either event, at
/// version 0 only; a failed close names none, and the close of a socket with no address
/// (an empty one, or one of no family) is told apart.
#[test]
fn a_udp_close_names_its_socket_by_endpoint() {
    let bound: SocketAddr = "0.0.0.0:55005".parse().unwrap();
    for event_id in UDP_CLOSES {
        assert_eq!(
            decode(event_id, 0, &udp_close(bound)),
            Ok(Some(SocketEvent::UdpClosed {
                local: bound,
                endpoint: ENDPOINT,
            }))
        );
        assert_eq!(
            decode(event_id, 1, &udp_close(bound)),
            Err(UNVERIFIED.to_owned())
        );
        assert_eq!(
            decode(event_id, 0, &udp_close(bound).without("Endpoint")),
            Err(missing("Endpoint"))
        );
        let failed = udp_close(bound).with("Status", Field::U32(0xc000_0001));
        assert_eq!(decode(event_id, 0, &failed), Ok(None));
        for unbound in [Vec::new(), vec![0; 16]] {
            let unbound = udp_close(bound).with("LocalAddress", Field::Bytes(unbound));
            assert_eq!(
                decode(event_id, 0, &unbound),
                Ok(Some(SocketEvent::UdpClosedUnbound {
                    bound: event_id == 1397
                }))
            );
        }
    }
}

/// PID 0, which 1031 always names, and a failed action name no owner, whatever the
/// failed action's other fields hold.
#[test]
fn pid_zero_and_a_failed_action_name_no_owner() {
    let pid_zero = tcp(local(), remote()).with("ProcessId", Field::U32(0));
    assert_eq!(decode(TCP_CONNECT, 1, &pid_zero), Ok(None));
    let failed = tcp(local(), remote()).with("Status", Field::U32(0xc000_0236));
    assert_eq!(decode(TCP_CONNECT, 1, &failed), Ok(None));
    let failed_bind = udp_bind("0.0.0.0:1".parse().unwrap())
        .with("Status", Field::U32(0xc000_0001))
        .with("LocalAddress", Field::Bytes(Vec::new()));
    assert_eq!(decode(UDP_BIND, 1, &failed_bind), Ok(None));
    assert_eq!(decode(1031, 1, &tcp(local(), remote())), Ok(None));
}

/// A version the source was not verified on is not read as the one it was.
#[test]
fn an_unverified_version_is_not_read() {
    let unverified = Err(UNVERIFIED.to_owned());
    assert_eq!(decode(TCP_CONNECT, 2, &tcp(local(), remote())), unverified);
    assert_eq!(decode(TCP_ACCEPT, 0, &tcp(local(), remote())), unverified);
    assert_eq!(
        decode(UDP_BIND, 0, &udp_bind("0.0.0.0:1".parse().unwrap())),
        unverified
    );
}

/// A missing field, or an address of an unknown family or too short, does not decode, and
/// the error names the field.
#[test]
fn a_missing_field_or_a_bad_address_does_not_decode() {
    for field in [
        "LocalAddress",
        "RemoteAddress",
        "Status",
        "ProcessId",
        "ProcessStartKey",
    ] {
        assert_eq!(
            decode(TCP_CONNECT, 1, &tcp(local(), remote()).without(field)),
            Err(missing(field)),
            "{field}"
        );
    }
    let mut unknown_family = sockaddr(local());
    unknown_family[0] = 99;
    let short = sockaddr(local())[..6].to_vec();
    let length = sockaddr(local()).len();
    for (address, said) in [
        (unknown_family, format!("({length} bytes, family 99)")),
        (short, format!("(6 bytes, family {})", AF_INET.0)),
        (vec![1], "(1 bytes, family none)".to_owned()),
    ] {
        let fixture = tcp(local(), remote()).with("LocalAddress", Field::Bytes(address));
        assert_eq!(
            decode(TCP_CONNECT, 1, &fixture),
            Err(format!("field LocalAddress is not a socket address {said}")),
            "its length and family, not its address"
        );
    }
}

/// What `decode` says of a missing field `name`.
fn missing(name: &str) -> String {
    read::<u32>(None, name).expect_err("missing")
}

/// The source runs from build 26100, and not where the build cannot be read.
#[test]
fn the_source_runs_from_build_26100() {
    assert!(!supported(Some(26_099)));
    assert!(supported(Some(26_100)));
    assert!(supported(Some(26_300)));
    assert!(!supported(None));
}

/// The build is read: this test runs on Windows 10 or later.
#[test]
fn the_build_of_this_system_is_read() {
    let build = windows_build().expect("RtlGetVersion");
    assert!(build >= 10_240, "{build}");
}

fn owner(action: SocketAction, pid: u32, start_key: u64) -> SocketOwner {
    SocketOwner {
        action,
        pid,
        start_key,
        endpoint: 0,
    }
}

/// The self-test passes once TCPIP named each of its sockets for this process with a start
/// key, and not for another process's or one without a start key.
#[test]
fn the_self_test_passes_once_each_socket_is_named() {
    let watch = SelfTestWatch::new(PID);
    let actions = open_probe(&watch).expect("loopback sockets");
    for action in actions {
        watch.observe(&owner(action, PID + 1, SEQUENCE));
        watch.observe(&owner(action, PID, 0));
    }
    assert_eq!(watch.missing(&actions), actions);
    for action in actions {
        watch.observe(&owner(action, PID, SEQUENCE));
    }
    assert_eq!(
        await_actions(&watch, &actions, Duration::ZERO, &AtomicBool::new(false)),
        Ok(())
    );
}

/// A socket TCPIP did not name in time fails the self-test, naming what was missing.
#[test]
fn the_self_test_fails_when_a_socket_is_not_named_in_time() {
    let watch = SelfTestWatch::new(PID);
    let actions = open_probe(&watch).expect("loopback sockets");
    for action in &actions[..2] {
        watch.observe(&owner(*action, PID, SEQUENCE));
    }
    let failed = await_actions(
        &watch,
        &actions,
        Duration::from_millis(50),
        &AtomicBool::new(false),
    )
    .unwrap_err();
    assert!(failed.contains("UdpBound"), "{failed}");
    assert!(!failed.contains("Connected"), "{failed}");
}

/// The watch keeps only this process's actions on the probe's addresses, TCP and UDP each
/// on its own port, so the sockets of the rest of the system, however many, cannot crowd
/// the probe's out: not even a UDP bind on the TCP probe's port.
#[test]
fn the_watch_keeps_only_the_probes_actions() {
    let watch = SelfTestWatch::new(PID);
    let probe: SocketAddr = "127.0.0.1:50000".parse().unwrap();
    let udp: SocketAddr = "127.0.0.1:50002".parse().unwrap();
    let probe_actions = [
        SocketAction::Connected {
            local: "127.0.0.1:50001".parse().unwrap(),
            remote: probe,
        },
        SocketAction::Accepted {
            local: probe,
            remote: "127.0.0.1:50001".parse().unwrap(),
        },
        SocketAction::UdpBound { local: udp },
    ];
    watch.arm(ProbeAddresses { tcp: probe, udp });
    watch.observe(&owner(
        SocketAction::UdpBound { local: probe },
        PID,
        SEQUENCE,
    ));
    for port in 1..1_000 {
        let other = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
        for action in [
            SocketAction::Connected {
                local: probe,
                remote: other,
            },
            SocketAction::Accepted {
                local: other,
                remote: probe,
            },
            SocketAction::UdpBound { local: other },
        ] {
            watch.observe(&owner(action, PID, SEQUENCE));
        }
    }
    for action in probe_actions {
        watch.observe(&owner(action, PID, SEQUENCE));
    }
    assert_eq!(watch.missing(&probe_actions), []);
}

/// Nothing is kept while the self-test is not running.
#[test]
fn the_watch_keeps_nothing_unless_armed() {
    let watch = SelfTestWatch::new(PID);
    let action = SocketAction::UdpBound { local: local() };
    let named = owner(action, PID, SEQUENCE);
    watch.observe(&named);
    assert_eq!(watch.missing(&[action]), [action]);
    watch.arm(ProbeAddresses {
        tcp: local(),
        udp: local(),
    });
    watch.observe(&named);
    assert_eq!(watch.missing(&[action]), []);
    watch.disarm();
    assert_eq!(watch.missing(&[action]), [action]);
}

/// An accept that never comes gives up by its deadline instead of blocking.
#[test]
fn an_accept_gives_up_by_its_deadline() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let asked = Instant::now();
    let error = accept_by(&listener, asked + Duration::from_millis(50)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(
        asked.elapsed() < Duration::from_secs(2),
        "{:?}",
        asked.elapsed()
    );
}

/// The self-test runs on a thread of its own: a poll returns at once while it waits for
/// its sockets, and a later one returns its verdict, once.
#[test]
fn the_self_test_never_blocks_its_poll() {
    let wait = Duration::from_millis(300);
    let mut test = SelfTest::new(Arc::new(SelfTestWatch::new(PID)), wait);
    assert_eq!(
        test.poll(false),
        None,
        "nothing starts before the session runs"
    );
    assert!(matches!(test.run, SelfTestRun::Waiting));
    let polled = Instant::now();
    assert_eq!(test.poll(true), None);
    assert!(polled.elapsed() < wait, "{:?}", polled.elapsed());
    let verdict = loop {
        if let Some(verdict) = test.poll(true) {
            break verdict;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let failed = verdict.unwrap_err();
    assert!(failed.contains("were missing"), "{failed}");
    assert_eq!(test.poll(true), None, "a verdict is given once");
}

/// The `FILETIME` of `unix_ms`, as TCPIP's events carry it.
fn logged(unix_ms: u64) -> i64 {
    i64::try_from(crate::filetime::FILETIME_UNIX_EPOCH + unix_ms * 10_000).unwrap()
}

fn unverified_feed() -> OwnerFeed {
    OwnerFeed::new(Arc::default(), Arc::default())
}

/// What the callback of a source for process `pid` shows owners to, its feed unverified.
fn readers(pid: u32) -> Readers {
    Readers {
        watch: Arc::new(SelfTestWatch::new(pid)),
        feed: Arc::new(unverified_feed()),
    }
}

/// The feed records the owner of a TCP connection, keyed on IP and port as kernel ETW keys
/// it, and gives the collector its start key, only while verified; a UDP bind names no
/// connection, and is told to the collector by its local endpoint.
#[test]
fn the_feed_records_connection_owners_only_while_verified() {
    let _turn = publishing_turn();
    let (sink, receiver) = EventSink::channel(16);
    let feed = unverified_feed();
    let mapped: SocketAddr = "[::ffff:192.0.2.1]:50000".parse().unwrap();
    let scoped: SocketAddr = "[fe80::1%7]:50001".parse().unwrap();
    let connected = |local, remote| owner(SocketAction::Connected { local, remote }, PID, SEQUENCE);
    let v4 = connected(mapped, remote());
    feed.feed(&v4, logged(1_000), &sink);
    assert_eq!(receiver.try_iter().count(), 0);

    feed.owners.start_reading();
    feed.feed(&v4, logged(1_000), &sink);
    feed.feed(
        &connected(scoped, "[fe80::2%7]:443".parse().unwrap()),
        logged(1_000),
        &sink,
    );
    feed.feed(
        &owner(SocketAction::UdpBound { local: local() }, PID, SEQUENCE),
        logged(1_000),
        &sink,
    );
    let v4_key = FlowKey {
        protocol: Protocol::Tcp,
        local_addr: "192.0.2.1".parse().unwrap(),
        local_port: 50_000,
        remote_addr: remote().ip(),
        remote_port: remote().port(),
        sharer: 0,
    };
    let v6_key = FlowKey {
        protocol: Protocol::Tcp,
        local_addr: "fe80::1".parse().unwrap(),
        local_port: 50_001,
        remote_addr: "fe80::2".parse().unwrap(),
        remote_port: 443,
        sharer: 0,
    };
    let keyed = |key| BackendEvent::OwnerKeyed {
        key,
        pid: PID,
        start_key: SEQUENCE,
        timestamp: 1_000,
    };
    let bound = BackendEvent::UdpBound {
        local_addr: local().ip(),
        local_port: local().port(),
        pid: PID,
        start_key: SEQUENCE,
        timestamp: 1_000,
    };
    assert_eq!(
        receiver.try_iter().collect::<Vec<_>>(),
        [keyed(v4_key), keyed(v6_key), bound]
    );
    let mut owners = feed.flow_owners.lock().unwrap();
    for key in [v4_key, v6_key] {
        let recorded = owners.find(&key, Instant::now()).expect("recorded");
        assert_eq!(
            (
                recorded.owner.pid,
                recorded.owner.start_key,
                recorded.owner.logged_at
            ),
            (PID, SEQUENCE, 1_000)
        );
    }
}

/// A connection's record logged before another process's for the same addresses, which
/// arrives after it from another CPU, is dropped by the cache and keys no flow.
#[test]
fn a_record_the_cache_drops_keys_no_flow() {
    let _turn = publishing_turn();
    let (sink, receiver) = EventSink::channel(16);
    let feed = unverified_feed();
    feed.owners.start_reading();
    let connected = |pid, start_key| {
        let local = "192.0.2.1:50000".parse().unwrap();
        owner(
            SocketAction::Connected {
                local,
                remote: remote(),
            },
            pid,
            start_key,
        )
    };
    feed.feed(&connected(PID, SEQUENCE + 1), logged(2_000), &sink);
    feed.feed(&connected(PID, SEQUENCE), logged(1_000), &sink);
    let keys: Vec<u64> = receiver
        .try_iter()
        .filter_map(|event| match event {
            BackendEvent::OwnerKeyed { start_key, .. } => Some(start_key),
            _ => None,
        })
        .collect();
    assert_eq!(keys, [SEQUENCE + 1]);
}

/// A side session that runs until dropped.
struct Running;

impl SideSession for Running {
    fn processing_result(&self) -> Option<Result<(), String>> {
        None
    }

    fn report_losses(&mut self, _sink: &EventSink) -> bool {
        false
    }
}

fn unavailable_details(receiver: &std::sync::mpsc::Receiver<BackendEvent>) -> Vec<String> {
    receiver
        .try_iter()
        .map(|event| match event {
            BackendEvent::Degraded(DegradeReason::SourceUnavailable { source, detail }) => {
                assert_eq!(source, SOURCE);
                detail
            }
            other => panic!("unexpected {other:?}"),
        })
        .collect()
}

/// A TCPIP session that cannot start is reported under its own backend, as the ETW
/// failure it is, and is tried again on the self-test's schedule: a minute later, then
/// two, never every few seconds.
#[test]
fn a_tcpip_session_that_cannot_start_is_reported_and_retried_slowly() {
    let (sink, receiver) = EventSink::channel(16);
    let start = Instant::now();
    let refused = || {
        Err::<Running, _>(BackendError::new(
            BackendErrorKind::SessionLost,
            "TCPIP ETW",
            "the provider has eight sessions",
        ))
    };
    let lost = DegradeReason::SessionLost {
        backend: "windows-tcpip".to_owned(),
        detail: "the provider has eight sessions".to_owned(),
    };
    let mut source = TcpipSource::start(readers(PID), Duration::ZERO, &sink, start, refused);
    let reported: Vec<_> = receiver.try_iter().collect();
    assert_eq!(reported, [BackendEvent::Degraded(lost.clone())]);

    let minute = Duration::from_secs(60);
    let mut at = start;
    for wait in [minute, minute * 2] {
        for early in [
            Duration::ZERO,
            Duration::from_secs(5),
            wait.saturating_sub(Duration::from_millis(1)),
        ] {
            source.poll_with(&sink, at + early, || panic!("a retry came early"));
        }
        at += wait;
        source.poll_with(&sink, at, refused);
        let reported: Vec<_> = receiver.try_iter().collect();
        assert_eq!(reported, [BackendEvent::Degraded(lost.clone())]);
    }
    source.poll_with(&sink, at, || panic!("the failure is noted first"));
    source.poll_with(&sink, at + minute * 4, || Ok(Running));
    assert!(
        source
            .trace
            .as_ref()
            .is_some_and(|trace| trace.trace.is_some())
    );
}

/// Dropping a self-test that is waiting for its sockets cancels it, and waits for its
/// thread, which ends within a step. The test fails, rather than waits, when the thread
/// gives a verdict before it waits (its probe failed) or does not wait within 10 seconds.
#[test]
fn a_dropped_self_test_stops_its_thread() {
    let watch = Arc::new(SelfTestWatch::new(PID));
    let mut test = SelfTest::new(Arc::clone(&watch), Duration::from_secs(60));
    assert_eq!(test.poll(true), None);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !watch.armed.load(Ordering::Acquire) {
        if let Some(verdict) = test.poll(true) {
            panic!("the self-test ended before it waited: {verdict:?}");
        }
        assert!(Instant::now() < deadline, "the self-test never waited");
        std::thread::sleep(Duration::from_millis(5));
    }
    let dropped = Instant::now();
    drop(test);
    assert!(
        dropped.elapsed() < Duration::from_secs(2),
        "{:?}",
        dropped.elapsed()
    );
    assert!(
        !watch.armed.load(Ordering::Acquire),
        "the thread ran to its end"
    );
}

/// After a failed self-test the session is stopped and the source reported unavailable;
/// both are tried again a minute later, then after longer waits.
#[test]
fn a_failed_self_test_stops_the_session_until_a_retry() {
    let (sink, receiver) = EventSink::channel(16);
    let start = Instant::now();
    let mut source = TcpipSource::start(
        readers(PID),
        Duration::from_millis(50),
        &sink,
        start,
        || Ok(Running),
    );
    let fail = |source: &mut TcpipSource<Running>, at: Instant| {
        while source.trace.is_some() {
            source.poll_with(&sink, at, || panic!("a running session is not restarted"));
            std::thread::sleep(Duration::from_millis(10));
        }
        let reported = unavailable_details(&receiver);
        assert_eq!(reported.len(), 1, "{reported:?}");
        assert!(reported[0].contains("stopped"), "{}", reported[0]);
        assert!(!source.readers.feed.owners.verified());
    };
    fail(&mut source, start);

    let minute = Duration::from_secs(60);
    let mut at = start;
    for wait in [minute, minute * 2] {
        source.poll_with(
            &sink,
            at + wait.saturating_sub(Duration::from_millis(1)),
            || panic!("a retry came early"),
        );
        assert!(source.trace.is_none());
        at += wait;
        source.poll_with(&sink, at, || Ok(Running));
        assert!(
            source.trace.is_some(),
            "started again, with a new self-test"
        );
        fail(&mut source, at);
    }
}

/// The collector is told start keys are given once the source reads TCPIP's owners, and
/// that they are not once it stops, each change once.
#[test]
fn the_collector_is_told_when_start_keys_are_given() {
    let _turn = publishing_turn();
    let (sink, receiver) = EventSink::channel(16);
    let start = Instant::now();
    let mut source =
        TcpipSource::start(readers(PID), Duration::from_secs(60), &sink, start, || {
            Ok(Running)
        });
    let told = || {
        receiver
            .try_iter()
            .filter_map(|event| match event {
                BackendEvent::StartKeys { expected } => Some(expected),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let poll = |source: &mut TcpipSource<Running>| {
        source.poll_with(&sink, start, || {
            panic!("a running session is not restarted")
        });
    };
    poll(&mut source);
    assert_eq!(told(), [false; 0], "not read before the self-test passes");

    // As the self-test's pass does.
    source.readers.feed.owners.start_reading();
    poll(&mut source);
    poll(&mut source);
    assert_eq!(told(), [true]);

    source.stop_until_retry(start);
    poll(&mut source);
    poll(&mut source);
    assert_eq!(told(), [false]);
}

/// A word about start keys the full queue dropped is sent again at the next poll, so the
/// collector never keeps waiting for keys TCPIP no longer gives, or stops waiting for ones
/// it gives.
#[test]
fn a_dropped_word_about_start_keys_is_sent_again() {
    let _turn = publishing_turn();
    let (sink, receiver) = EventSink::channel(1);
    let start = Instant::now();
    let mut source =
        TcpipSource::start(readers(PID), Duration::from_secs(60), &sink, start, || {
            Ok(Running)
        });
    let filler = || BackendEvent::ProcessEventsReached {
        timestamp: 0,
        lost_since: None,
    };
    let told = || {
        receiver
            .try_iter()
            .filter_map(|event| match event {
                BackendEvent::StartKeys { expected } => Some(expected),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let poll = |source: &mut TcpipSource<Running>| {
        source.poll_with(&sink, start, || {
            panic!("a running session is not restarted")
        });
    };
    while sink.emit(filler()) {}
    source.readers.feed.owners.start_reading();
    poll(&mut source);
    assert_eq!(told(), [false; 0], "the full queue dropped it");
    poll(&mut source);
    assert_eq!(told(), [true]);

    while sink.emit(filler()) {}
    source.stop_until_retry(start);
    poll(&mut source);
    assert_eq!(told(), [false; 0], "the full queue dropped it");
    poll(&mut source);
    assert_eq!(told(), [false]);
}

/// On this system, TCPIP names the self-test's sockets in time, at the production flush
/// cadence.
#[test]
#[ignore = "requires Administrator; starts its own TCPIP ETW session"]
fn the_self_test_passes_on_this_system() {
    use crate::session_names::{SessionNames, SessionOwnerId};

    let names = SessionNames::for_run(SessionOwnerId::current().expect("this process"));
    let (sink, receiver) = EventSink::channel(16_384);
    let started = Instant::now();
    let mut source = TcpipSource::for_this_system(names.tcpip(), &sink, started, unverified_feed())
        .expect("build 26100 or later");
    let verdict = loop {
        assert!(
            source.trace.is_some() && started.elapsed() < Duration::from_secs(30),
            "{:?}",
            receiver.try_iter().collect::<Vec<_>>()
        );
        if matches!(source.self_test.run, SelfTestRun::Done) {
            break started.elapsed();
        }
        source.poll(names.tcpip(), &sink, Instant::now());
        std::thread::sleep(Duration::from_millis(250));
    };
    assert!(source.readers.feed.owners.verified());
    drop(source);
    let failures: Vec<_> = receiver
        .try_iter()
        .filter(|event| matches!(event, BackendEvent::Degraded(_)))
        .collect();
    assert!(failures.is_empty(), "{failures:?}");
    println!("the self-test passed within {verdict:?}");
}

/// TCPIP's UDP binds name each socket's process, PID and start key, for the times its
/// socket was bound, while TCPIP is read. A close ends only the socket its endpoint names,
/// from before it, so one delivered after a newer bind on its address, from another CPU's
/// buffer, leaves the newer socket's owner; and a pass of the self-test starts afresh.
#[test]
fn udp_binds_name_their_sockets_until_closed_by_endpoint() {
    let _turn = publishing_turn();
    let feed = unverified_feed();
    let owners = &feed.owners;
    let bound: SocketAddr = "192.0.2.1:55010".parse().unwrap();
    let local = endpoint_of(bound);
    let (sink, _receiver) = EventSink::channel(16);
    let bind = |pid, start_key, endpoint, at| {
        let owner = SocketOwner {
            endpoint,
            ..owner(SocketAction::UdpBound { local: bound }, pid, start_key)
        };
        feed.feed(&owner, at, &sink);
    };
    bind(PID, SEQUENCE, ENDPOINT, ago(4_000));
    assert_eq!(owners.udp_owner_at(local, ago(3_000)), None, "not read yet");

    owners.start_reading();
    bind(PID, SEQUENCE, ENDPOINT, ago(4_000));
    bind(PID + 1, SEQUENCE + 1, ENDPOINT + 1, ago(2_000));
    owners.udp_closed(bound, ENDPOINT, ago(3_000), &sink);
    assert_eq!(
        owners.udp_owner_at(local, ago(3_500)),
        Some((PID, SEQUENCE))
    );
    assert_eq!(owners.udp_owner_at(local, ago(2_500)), None);
    assert_eq!(
        owners.udp_owner_at(local, ago(1_000)),
        Some((PID + 1, SEQUENCE + 1))
    );

    owners.stop_reading();
    assert_eq!(owners.udp_owner_at(local, ago(1_000)), None);
    owners.start_reading();
    assert_eq!(owners.udp_owner_at(local, ago(1_000)), None);
}

/// The kernel can give a closed socket's endpoint object to the next socket bound on its
/// address, so one `Endpoint` names two sockets in turn: a bind after a close is a new
/// socket, a close delivered after the next bind ends only the socket bound before it,
/// and a close delivered before its own bind ends that bind once it comes. Each bind is
/// told to the collector.
#[test]
fn a_reused_endpoint_object_names_each_socket_in_turn() {
    let _turn = publishing_turn();
    let feed = unverified_feed();
    let owners = &feed.owners;
    let (sink, receiver) = EventSink::channel(16);
    let at = |bound: SocketAddr, ms| owners.udp_owner_at(endpoint_of(bound), ago(ms));
    let bind = |bound: SocketAddr, pid, start_key, ms| {
        let owner = SocketOwner {
            endpoint: ENDPOINT,
            ..owner(SocketAction::UdpBound { local: bound }, pid, start_key)
        };
        feed.feed(&owner, ago(ms), &sink);
    };
    owners.start_reading();

    // Bind A, close A, rebind on the same port with the same object.
    let rebound: SocketAddr = "192.0.2.1:55011".parse().unwrap();
    bind(rebound, PID, SEQUENCE, 4_000);
    owners.udp_closed(rebound, ENDPOINT, ago(3_000), &sink);
    bind(rebound, PID + 1, SEQUENCE + 1, 2_000);
    assert_eq!(at(rebound, 3_500), Some((PID, SEQUENCE)));
    assert_eq!(at(rebound, 2_500), None);
    assert_eq!(at(rebound, 1_000), Some((PID + 1, SEQUENCE + 1)));

    // B's bind delivered before A's close, by one process: B survives.
    let reordered: SocketAddr = "192.0.2.1:55012".parse().unwrap();
    bind(reordered, PID, SEQUENCE, 4_000);
    bind(reordered, PID, SEQUENCE, 2_000);
    owners.udp_closed(reordered, ENDPOINT, ago(3_000), &sink);
    assert_eq!(at(reordered, 2_500), None);
    assert_eq!(at(reordered, 1_000), Some((PID, SEQUENCE)));

    // A close delivered before its bind.
    let early: SocketAddr = "192.0.2.1:55013".parse().unwrap();
    owners.udp_closed(early, ENDPOINT, ago(3_000), &sink);
    bind(early, PID, SEQUENCE, 4_000);
    assert_eq!(at(early, 1_000), None);

    // A wildcard bind answers for a concrete IPv4 address, and `[::]` for IPv4 too.
    let wildcard: SocketAddr = "0.0.0.0:55014".parse().unwrap();
    let dual: SocketAddr = "[::]:55015".parse().unwrap();
    bind(wildcard, PID, SEQUENCE, 4_000);
    bind(dual, PID, SEQUENCE, 4_000);
    assert_eq!(
        at("192.0.2.1:55014".parse().unwrap(), 1_000),
        Some((PID, SEQUENCE))
    );
    assert_eq!(
        at("192.0.2.1:55015".parse().unwrap(), 1_000),
        Some((PID, SEQUENCE))
    );

    let told: Vec<_> = receiver
        .try_iter()
        .filter_map(|event| match event {
            BackendEvent::UdpBound {
                local_port,
                pid,
                start_key,
                ..
            } => Some((local_port, pid, start_key)),
            _ => None,
        })
        .collect();
    assert_eq!(told.len(), 7, "{told:?}");
    assert_eq!(told[0], (55_011, PID, SEQUENCE));
}

/// The close of the last UDP socket a process had on an endpoint is told to the collector,
/// with the process that bound it, while TCPIP is read.
#[test]
fn a_closed_udp_socket_is_told_with_its_process() {
    let _turn = publishing_turn();
    let feed = unverified_feed();
    let (sink, receiver) = EventSink::channel(16);
    let bound: SocketAddr = "192.0.2.1:55025".parse().unwrap();
    let closed_at = ago(1_000);
    let told = || {
        receiver
            .try_iter()
            .filter(|event| matches!(event, BackendEvent::UdpClosed(_)))
            .collect::<Vec<_>>()
    };
    feed.owners.udp_closed(bound, ENDPOINT, closed_at, &sink);
    assert_eq!(told(), [], "not read yet");

    feed.owners.start_reading();
    bind_udp(&feed, bound, 2_000, &sink);
    feed.owners.udp_closed(bound, ENDPOINT, closed_at, &sink);
    feed.owners.udp_closed(bound, ENDPOINT, ago(500), &sink);
    assert_eq!(
        told(),
        [BackendEvent::UdpClosed(ClosedUdpSocket {
            local_addr: bound.ip(),
            local_port: bound.port(),
            pid: PID,
            start_key: SEQUENCE,
            closed_at: timestamp_unix_ms(closed_at),
        })],
        "told once"
    );
    feed.owners.stop_reading();
}

/// The system clock was set back an hour after the session started, so every event it logs
/// is stamped an hour ahead. Its binds and closes are still recorded, each when it happened,
/// and none makes TCPIP forget the others.
#[test]
fn binds_stamped_ahead_of_the_system_clock_are_recorded() {
    let _turn = publishing_turn();
    let feed = unverified_feed();
    let owners = &feed.owners;
    let (sink, _receiver) = EventSink::channel(16);
    owners.start_reading();
    let ahead = |ms: i64| ago(ms - 60 * 60 * 1_000);
    let first: SocketAddr = "192.0.2.1:55023".parse().unwrap();
    let second: SocketAddr = "192.0.2.1:55024".parse().unwrap();
    // One of the session's events comes at once, which tells how far ahead it runs.
    owners.udp_closed(second, ENDPOINT + 1, ahead(0), &sink);
    for (local, ms) in [(first, 5_000), (second, 4_000)] {
        let bound = owner(SocketAction::UdpBound { local }, PID, SEQUENCE);
        feed.feed(
            &SocketOwner {
                endpoint: ENDPOINT,
                ..bound
            },
            ahead(ms),
            &sink,
        );
    }
    owners.udp_closed(first, ENDPOINT, ahead(2_000), &sink);
    let at = |local, ms| owners.udp_owner_at(endpoint_of(local), ago(ms));
    let named = Some((PID, SEQUENCE));
    assert_eq!(
        [at(first, 6_000), at(first, 3_000), at(first, 1_000)],
        [None, named, None]
    );
    assert_eq!([at(second, 4_500), at(second, 1_000)], [None, named]);
}

/// `ago` milliseconds before now, as a `FILETIME`.
fn ago(ms: i64) -> i64 {
    crate::filetime::filetime_now() - ms * 10_000
}

/// Binds the UDP socket at `local`, for this process, `ms` milliseconds ago, through `feed`.
fn bind_udp(feed: &OwnerFeed, local: SocketAddr, ms: i64, sink: &EventSink) {
    let owner = SocketOwner {
        endpoint: ENDPOINT,
        ..owner(SocketAction::UdpBound { local }, PID, SEQUENCE)
    };
    feed.feed(&owner, ago(ms), sink);
}

/// The endpoint of `local`.
fn endpoint_of(local: SocketAddr) -> LocalEndpoint {
    LocalEndpoint {
        address: local.ip(),
        port: local.port(),
    }
}

/// A datagram whose socket has no recorded bind asks for a flush of TCPIP, which delivers
/// a bind it has logged, once for its port: more on that port ask for none until a bind
/// on the port is recorded, so a socket bound before TCPIP was read does not keep TCPIP
/// flushed.
#[test]
fn a_missed_bind_asks_for_one_flush_for_its_port_until_a_bind() {
    let _turn = publishing_turn();
    let counters: &'static AttributionCounters = Box::leak(Box::default());
    let owners = TcpipOwners {
        counters,
        ..TcpipOwners::default()
    };
    let feed = OwnerFeed::new(Arc::new(owners), Arc::default());
    let owners = &feed.owners;
    let (sink, _receiver) = EventSink::channel(16);
    let flushes = || counters.snapshot().udp_bind_flushes;
    let first: SocketAddr = "192.0.2.1:55020".parse().unwrap();
    let second: SocketAddr = "192.0.2.1:55021".parse().unwrap();
    owners.start_reading();

    for _ in 0..3 {
        assert_eq!(owners.udp_owner_at(endpoint_of(first), ago(10)), None);
    }
    assert_eq!(flushes(), 1, "one port");
    assert_eq!(owners.udp_owner_at(endpoint_of(second), ago(10)), None);
    assert_eq!(flushes(), 2, "another port");

    bind_udp(&feed, first, 5, &sink);
    assert_eq!(
        owners.udp_owner_at(endpoint_of(first), ago(1)),
        Some((PID, SEQUENCE))
    );
    assert_eq!(flushes(), 2, "a hit");
    assert_eq!(owners.udp_owner_at(endpoint_of(first), ago(10)), None);
    assert_eq!(flushes(), 3, "a miss after the port's bind");
}

/// The closes of UDP sockets with no address are counted while TCPIP is read, a bound
/// socket's apart.
#[test]
fn closes_of_unbound_udp_sockets_are_counted_while_read() {
    let _turn = publishing_turn();
    let counters: &'static AttributionCounters = Box::leak(Box::default());
    let owners = TcpipOwners {
        counters,
        ..TcpipOwners::default()
    };
    owners.udp_closed_unbound(false);
    owners.udp_closed_unbound(true);
    owners.start_reading();
    owners.udp_closed_unbound(false);
    owners.udp_closed_unbound(false);
    owners.udp_closed_unbound(true);
    let counted = counters.snapshot();
    assert_eq!(
        (counted.udp_closes_unbound, counted.udp_bound_closes_unbound),
        (2, 1)
    );
}

/// A side session that reports a loss each time it is asked.
struct Losing;

impl SideSession for Losing {
    fn processing_result(&self) -> Option<Result<(), String>> {
        None
    }

    fn report_losses(&mut self, _sink: &EventSink) -> bool {
        true
    }
}

/// A session that lost events may have lost UDP closes, so the UDP owners recorded until
/// then are forgotten; one that lost none keeps them.
#[test]
fn a_session_that_lost_events_forgets_its_udp_owners() {
    fn kept<T: SideSession>(start: impl FnOnce() -> Result<T, BackendError>) -> bool {
        let (sink, _receiver) = EventSink::channel(16);
        let mut source = TcpipSource::start(
            readers(PID),
            Duration::from_secs(60),
            &sink,
            Instant::now(),
            start,
        );
        let feed = Arc::clone(&source.readers.feed);
        let bound: SocketAddr = "192.0.2.1:55022".parse().unwrap();
        feed.owners.start_reading();
        bind_udp(&feed, bound, 5, &sink);
        source.report_losses(&sink);
        feed.owners
            .udp_owner_at(endpoint_of(bound), ago(1))
            .is_some()
    }
    let _turn = publishing_turn();
    assert!(kept(|| Ok(Running)));
    assert!(!kept(|| Ok(Losing)));
}

/// Reading TCPIP publishes its owners for endpoint owner lookups, which the tests that
/// start reading share, so they take turns.
fn publishing_turn() -> MutexGuard<'static, ()> {
    static PUBLISHING: Mutex<()> = Mutex::new(());
    PUBLISHING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What an endpoint owner lookup of `local` at `ms` milliseconds ago answers, waiting up to
/// `wait` for TCPIP.
fn looked_up(local: SocketAddr, ms: i64, wait: Duration) -> netmetrics_core::EndpointOwner {
    let at = crate::filetime::filetime_instant(ago(ms)).expect("a recent time");
    netmetrics_core::endpoint_owner::endpoint_owner_at(Protocol::Udp, endpoint_of(local), at, wait)
}

/// Both protocols share the lifecycle of the verified session.
#[test]
fn endpoint_lookups_follow_the_verified_session() {
    use netmetrics_core::EndpointOwner;
    use netmetrics_core::endpoint_owner::endpoint_owners_available as available;

    let _turn = publishing_turn();
    let (sink, _receiver) = EventSink::channel(16);
    let mut source = TcpipSource::start(
        readers(PID),
        Duration::from_secs(60),
        &sink,
        Instant::now(),
        || Ok(Losing),
    );
    let feed = Arc::clone(&source.readers.feed);
    let bound: SocketAddr = "192.0.2.1:55030".parse().unwrap();
    let wait = Duration::from_millis(5);
    bind_udp(&feed, bound, 2_000, &sink);
    // Other tests leave feeds of their own published, so only this one's owner is checked.
    assert_ne!(
        looked_up(bound, 10, wait),
        EndpointOwner::Resolved(PID),
        "not read yet"
    );

    feed.owners.start_reading();
    assert!(available());
    let listener = remote();
    let connect = |pid, ms| {
        let action = SocketAction::Connected {
            local: bound,
            remote: listener,
        };
        feed.feed(&owner(action, pid, SEQUENCE), ago(ms), &sink);
    };
    let tcp = |address, ms| {
        let at = filetime_instant(ago(ms)).unwrap();
        netmetrics_core::endpoint_owner::endpoint_owner_at(
            Protocol::Tcp,
            endpoint_of(address),
            at,
            Duration::ZERO,
        )
    };
    // A late connect must still name an earlier query. The other side of a
    // loopback connection cannot establish the caller's ownership.
    connect(PID + 2, 1_000);
    connect(PID + 1, 3_000);
    let accept = SocketAction::Accepted {
        local: listener,
        remote: bound,
    };
    feed.feed(&owner(accept, PID + 3, SEQUENCE), ago(900), &sink);
    assert_eq!(tcp(listener, 100), EndpointOwner::Behind);
    assert_eq!(tcp(bound, 4_000), EndpointOwner::Behind);
    assert_eq!(tcp(bound, 2_000), EndpointOwner::Resolved(PID + 1));
    bind_udp(&feed, bound, 2_000, &sink);
    assert_eq!(looked_up(bound, 10, wait), EndpointOwner::Resolved(PID));
    assert_eq!(
        looked_up(bound, 4_000, wait),
        EndpointOwner::Behind,
        "binds prove nothing of TCPIP's progress, so a miss is never NotFound"
    );

    assert_eq!(tcp(bound, 100), EndpointOwner::Resolved(PID + 2));
    source.report_losses(&sink);
    assert_eq!(tcp(bound, 100), EndpointOwner::Behind);
    assert!(available(), "a loss forgets, and reading goes on");
    assert_eq!(looked_up(bound, 10, wait), EndpointOwner::Behind);

    bind_udp(&feed, bound, 2_000, &sink);
    feed.owners.stop_reading();
    assert!(!available());
    assert_eq!(tcp(bound, 100), EndpointOwner::Unavailable);
    feed.owners.start_reading();
    assert_eq!(
        looked_up(bound, 10, wait),
        EndpointOwner::Behind,
        "a new start records afresh"
    );

    drop(source);
    assert!(!available(), "dropping the source withdraws its owners");
}

/// A lookup the record does not answer asks for TCPIP's events to be delivered, and waits
/// for them: a bind delivered meanwhile answers it.
#[test]
fn a_waiting_lookup_is_answered_by_a_bind_delivered_meanwhile() {
    let _turn = publishing_turn();
    let feed = Arc::new(unverified_feed());
    let (sink, _receiver) = EventSink::channel(16);
    let bound: SocketAddr = "192.0.2.1:55031".parse().unwrap();
    feed.owners.start_reading();
    let late = {
        let feed = Arc::clone(&feed);
        let sink = sink.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            bind_udp(&feed, bound, 2_000, &sink);
        })
    };
    assert_eq!(
        looked_up(bound, 10, Duration::from_millis(500)),
        netmetrics_core::EndpointOwner::Resolved(PID)
    );
    late.join().expect("the late bind");
    feed.owners.stop_reading();
}

#[test]
fn a_close_without_a_usable_time_cannot_leave_an_old_owner_for_the_marker() {
    use netmetrics_core::EndpointOwner;
    let _turn = publishing_turn();
    let feed = unverified_feed();
    let (sink, _receiver) = EventSink::channel(16);
    let bound = "192.0.2.1:55032".parse().unwrap();
    feed.owners.start_reading();
    bind_udp(&feed, bound, 2_000, &sink);
    assert_eq!(
        looked_up(bound, 10, Duration::ZERO),
        EndpointOwner::Resolved(PID)
    );
    feed.owners.udp_closed(bound, ENDPOINT, 0, &sink);
    assert_eq!(looked_up(bound, 10, Duration::ZERO), EndpointOwner::Behind);
    feed.owners.stop_reading();
}

fn owner_poll_fixture() -> (TcpipOwners, crate::owner_module::CookiePoller) {
    let poller = crate::owner_module::CookiePoller::new(
        Arc::default(),
        Arc::default(),
        Duration::from_secs(1),
        std::collections::HashSet::new(),
    );
    (TcpipOwners::default(), poller)
}

#[test]
fn quiet_owner_polls_resume_on_activity_loss_retry_and_health_transitions() {
    let (owners, poller) = owner_poll_fixture();
    let start = Instant::now();
    let mut schedule = super::super::OwnerPolls::new(start, Duration::from_secs(1));
    let mut tick = |ms, lost, retry| {
        schedule.due(
            start + Duration::from_millis(ms),
            &owners,
            lost,
            retry,
            &poller,
        )
    };
    let both = Some((true, true));
    let neither = Some((false, false));
    assert_eq!(tick(0, false, false), both);
    assert_eq!(tick(500, false, false), None, "between checks");
    assert_eq!(tick(1000, false, false), both, "unverified");
    owners.verified.store(true, Ordering::Release);
    assert_eq!(tick(1100, false, false), both, "recovery");
    assert_eq!(tick(2100, false, false), neither);
    owners.mark_active(Protocol::Udp);
    assert_eq!(tick(2200, false, false), None);
    assert_eq!(tick(3100, false, false), Some((false, true)));
    owners.mark_active(Protocol::Tcp);
    assert_eq!(tick(4100, false, false), Some((true, false)));
    assert_eq!(tick(5100, false, false), neither);
    assert_eq!(tick(5200, true, false), both, "loss");
    assert_eq!(tick(6200, false, true), both, "failed poll");
    for t in 7..11 {
        assert_eq!(tick(t * 1000 + 200, false, false), neither);
    }
    assert_eq!(tick(11200, false, false), both, "quiet deadline");
    owners.verified.store(false, Ordering::Release);
    assert_eq!(tick(11300, false, false), both, "withdrawal");
}

#[test]
#[ignore = "diagnostic: real IP Helper reads over simulated quiet intervals"]
fn quiet_socket_poll_cost() {
    let (owners, mut poller) = owner_poll_fixture();
    owners.verified.store(true, Ordering::Release);
    let (sink, _events) = EventSink::channel(65536);
    let poll = |poller: &mut crate::owner_module::CookiePoller, tcp, udp| {
        poller
            .poll(&sink, netmetrics_core::unix_now_ms(), tcp, udp)
            .unwrap();
    };
    for _ in 0..3 {
        poll(&mut poller, true, true);
    }
    for seconds in [1, 5, 10, 30] {
        let started = Instant::now();
        let mut schedule = super::super::OwnerPolls::new(started, Duration::from_secs(1));
        schedule.quiet = Duration::from_secs(seconds);
        let mut both = 0;
        for t in 0..600 {
            let at = started + Duration::from_secs(t);
            if let Some((tcp, udp)) = schedule.due(at, &owners, false, false, &poller) {
                assert_eq!(tcp, udp);
                poll(&mut poller, tcp, udp);
                both += u64::from(tcp);
            }
        }
        println!(
            "quiet={seconds}s simulated=600s paired_polls={both} elapsed_us={}",
            started.elapsed().as_micros()
        );
        assert_eq!(both, 600 / seconds);
    }
}
