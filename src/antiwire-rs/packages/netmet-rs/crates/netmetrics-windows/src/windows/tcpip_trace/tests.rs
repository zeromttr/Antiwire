use super::*;
use crate::filetime::{TICKS_PER_MS, system_filetime_at};
use crate::windows::tests::FakeSession;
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
    let started = Instant::now();
    let mut test = SelfTest::start(Arc::new(SelfTestWatch::new(PID)), wait);
    assert_eq!(test.poll(), None);
    assert!(started.elapsed() < wait, "{:?}", started.elapsed());
    let verdict = loop {
        if let Some(verdict) = test.poll() {
            break verdict;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let failed = verdict.unwrap_err();
    assert!(failed.contains("were missing"), "{failed}");
    assert_eq!(test.poll(), None, "a verdict is given once");
}

/// The feed records the owner of a TCP connection while verified, keyed on IP and port as
/// kernel ETW keys it. An accept, which TCPIP logs after the kernel, also gives the collector
/// its start key; a connect, which it logs before, needs not.
#[test]
fn the_feed_records_connection_owners_only_while_verified() {
    let _turn = publishing_turn();
    let (sink, receiver) = EventSink::channel(16);
    let feed = OwnerFeed::default();
    let mapped: SocketAddr = "[::ffff:192.0.2.1]:50000".parse().unwrap();
    let scoped: SocketAddr = "[fe80::1%7]:50001".parse().unwrap();
    let connected = SocketAction::Connected {
        local: mapped,
        remote: remote(),
    };
    let accepted = SocketAction::Accepted {
        local: scoped,
        remote: "[fe80::2%7]:443".parse().unwrap(),
    };
    let logged = ago(1_000);
    let told = |action| {
        feed.feed(&owner(action, PID, SEQUENCE), logged, &sink);
        receiver.try_iter().collect::<Vec<_>>()
    };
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
    let recorded = |key: &FlowKey| {
        let mut owners = feed.flow_owners.lock().unwrap();
        owners
            .find(key, Instant::now())
            .map(|owner| (owner.pid, owner.start_key, owner.logged_at))
    };
    assert_eq!(told(accepted), []);
    assert_eq!(recorded(&v6_key), None, "not read yet");

    feed.owners.start_reading();
    assert_eq!(told(connected), []);
    assert_eq!(
        told(accepted),
        [BackendEvent::OwnerKeyed {
            key: v6_key,
            pid: PID,
            start_key: SEQUENCE,
            at: logged.at,
        }]
    );
    for key in [v4_key, v6_key] {
        assert_eq!(recorded(&key), Some((PID, SEQUENCE, logged.at)));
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

/// A provider ETW refuses is reported under its own backend, as the ETW failure it is, and is
/// tried again on the self-test's schedule: a minute later, then two, never every few seconds.
#[test]
fn a_refused_provider_is_reported_and_retried_slowly() {
    let (sink, receiver) = EventSink::channel(16);
    let session = FakeSession::refusing();
    let start = Instant::now();
    let lost = BackendEvent::Degraded(DegradeReason::SessionLost {
        backend: "windows-tcpip".to_owned(),
        detail: "no slot".to_owned(),
    });
    let reported = || receiver.try_iter().collect::<Vec<_>>();
    let mut source = TcpipSource::start(Readers::new(PID), Duration::ZERO, &session, &sink, start);
    assert_eq!(reported(), std::slice::from_ref(&lost));

    let minute = Duration::from_secs(60);
    let mut at = start;
    for wait in [minute, minute * 2] {
        let asked = session.asked.get();
        for early in [
            Duration::ZERO,
            Duration::from_secs(5),
            wait.saturating_sub(Duration::from_millis(1)),
        ] {
            source.poll(&session, &sink, at + early);
        }
        assert_eq!(session.asked.get(), asked, "a retry came early");
        at += wait;
        source.poll(&session, &sink, at);
        assert_eq!(reported(), std::slice::from_ref(&lost));
    }
    session.refuses.set(false);
    source.poll(&session, &sink, at + minute * 4);
    assert!(source.self_test.is_some());
    assert_eq!(*session.enabled.borrow(), [TCPIP.guid(), MARKERS.guid()]);
}

/// Dropping a self-test that is waiting for its sockets cancels it, and waits for its
/// thread, which ends within a step. The test fails, rather than waits, when the thread
/// gives a verdict before it waits (its probe failed) or does not wait within 10 seconds.
#[test]
fn a_dropped_self_test_stops_its_thread() {
    let watch = Arc::new(SelfTestWatch::new(PID));
    let mut test = SelfTest::start(Arc::clone(&watch), Duration::from_secs(60));
    let deadline = Instant::now() + Duration::from_secs(10);
    while !watch.armed.load(Ordering::Acquire) {
        if let Some(verdict) = test.poll() {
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

/// After a failed self-test the provider is disabled and reported unavailable; it is enabled
/// and tested again a minute later, then after longer waits.
#[test]
fn a_failed_self_test_disables_the_provider_until_a_retry() {
    let (sink, receiver) = EventSink::channel(16);
    let session = FakeSession::default();
    let start = Instant::now();
    let wait_for_sockets = Duration::from_millis(50);
    let mut source =
        TcpipSource::start(Readers::new(PID), wait_for_sockets, &session, &sink, start);
    let fail = |source: &mut TcpipSource, at: Instant| {
        assert_eq!(*session.enabled.borrow(), [TCPIP.guid(), MARKERS.guid()]);
        while source.self_test.is_some() {
            source.poll(&session, &sink, at);
            std::thread::sleep(Duration::from_millis(10));
        }
        let reported = unavailable_details(&receiver);
        assert_eq!(reported.len(), 1, "{reported:?}");
        assert!(reported[0].contains("disabled"), "{}", reported[0]);
        assert!(!source.readers.feed.owners.verified());
        assert_eq!(*session.enabled.borrow(), []);
    };
    fail(&mut source, start);

    let minute = Duration::from_secs(60);
    let mut at = start;
    for wait in [minute, minute * 2] {
        let early = at + wait.saturating_sub(Duration::from_millis(1));
        source.poll(&session, &sink, early);
        assert!(source.self_test.is_none(), "a retry came early");
        at += wait;
        source.poll(&session, &sink, at);
        fail(&mut source, at);
    }
}

/// On this system, TCPIP names the self-test's sockets in time, at the production flush
/// cadence.
#[test]
#[ignore = "requires Administrator; starts its own ETW session"]
fn the_self_test_passes_on_this_system() {
    use crate::windows::kernel_trace::SessionOwners;

    let owners = SessionOwners::new();
    let (sink, receiver) = EventSink::channel(65_536);
    let session = crate::windows::tests::live_session(&sink, &owners, &[]);
    let started = Instant::now();
    let mut source = TcpipSource::for_this_system(owners.tcpip.clone(), &session, &sink, started)
        .expect("build 26100 or later");
    while !owners.tcpip.feed.owners.verified() {
        assert!(
            source.self_test.is_some() && started.elapsed() < Duration::from_secs(30),
            "{:?}",
            receiver.try_iter().collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(5));
        source.poll(&session, &sink, Instant::now());
    }
    let passed = started.elapsed();
    drop(source);
    session.stop().expect("stop own session");
    let failures: Vec<_> = receiver
        .try_iter()
        .filter(|event| matches!(event, BackendEvent::Degraded(_)))
        .collect();
    assert!(failures.is_empty(), "{failures:?}");
    println!("the self-test passed within {passed:?}");
}

/// TCPIP's UDP binds name each socket's process, PID and start key, for the times its
/// socket was bound, while TCPIP is read. A close ends only the socket its endpoint names,
/// from before it, so one delivered after a newer bind on its address, from another CPU's
/// buffer, leaves the newer socket's owner; and a pass of the self-test starts afresh.
#[test]
fn udp_binds_name_their_sockets_until_closed_by_endpoint() {
    let _turn = publishing_turn();
    let feed = OwnerFeed::default();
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
    assert_eq!(
        owners.udp_owner_at(local, ago(3_000).at),
        None,
        "not read yet"
    );

    owners.start_reading();
    bind(PID, SEQUENCE, ENDPOINT, ago(4_000));
    bind(PID + 1, SEQUENCE + 1, ENDPOINT + 1, ago(2_000));
    owners.udp_closed(bound, ENDPOINT, ago(3_000), &sink);
    assert_eq!(
        owners.udp_owner_at(local, ago(3_500).at),
        Some((PID, SEQUENCE))
    );
    assert_eq!(owners.udp_owner_at(local, ago(2_500).at), None);
    assert_eq!(
        owners.udp_owner_at(local, ago(1_000).at),
        Some((PID + 1, SEQUENCE + 1))
    );

    owners.stop_reading();
    assert_eq!(owners.udp_owner_at(local, ago(1_000).at), None);
    owners.start_reading();
    assert_eq!(owners.udp_owner_at(local, ago(1_000).at), None);
}

/// The kernel can give a closed socket's endpoint object to the next socket bound on its
/// address, so one `Endpoint` names two sockets in turn: a bind after a close is a new
/// socket, a close delivered after the next bind ends only the socket bound before it,
/// and a close delivered before its own bind ends that bind once it comes.
#[test]
fn a_reused_endpoint_object_names_each_socket_in_turn() {
    let _turn = publishing_turn();
    let feed = OwnerFeed::default();
    let owners = &feed.owners;
    let (sink, _receiver) = EventSink::channel(16);
    let at = |bound: SocketAddr, ms| owners.udp_owner_at(endpoint_of(bound), ago(ms).at);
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
}

/// The close of the last UDP socket a process had on an endpoint is told to the collector,
/// with the process that bound it, while TCPIP is read.
#[test]
fn a_closed_udp_socket_is_told_with_its_process() {
    let _turn = publishing_turn();
    let feed = OwnerFeed::default();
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
            closed_at: closed_at.at,
        })],
        "told once"
    );
    feed.owners.stop_reading();
}

/// The system clock was set after the session started, forward or back, by a little or by
/// hours, so every event the session logs is stamped that far off. A socket bound, used and
/// closed within milliseconds is still its process's at each query it made, and nobody's
/// before its bind or after its close, and the collector is told when it did each.
#[test]
fn a_short_lived_socket_keeps_its_owner_however_the_system_clock_was_set() {
    const HOUR: i64 = 60 * 60 * 1_000;
    let _turn = publishing_turn();
    let feed = OwnerFeed::default();
    let owners = &feed.owners;
    let (sink, receiver) = EventSink::channel(64);
    owners.start_reading();
    let steps = [0, 390, 1_613, -400, -770, -1_946, 8 * HOUR, -8 * HOUR];
    for (port, set_by_ms) in (55_040..).zip(steps) {
        let clock = SessionClock::before_a_step(Duration::from_secs(10), set_by_ms);
        let now = system_filetime_at(Instant::now());
        let stamped = |ms: i64| clock.event_time(now - (ms + set_by_ms) * TICKS_PER_MS);
        let local = SocketAddr::new("192.0.2.1".parse().unwrap(), port);
        let bound = SocketOwner {
            endpoint: ENDPOINT,
            ..owner(SocketAction::UdpBound { local }, PID, SEQUENCE)
        };
        feed.feed(&bound, stamped(1_020), &sink);
        owners.udp_closed(local, ENDPOINT, stamped(1_000), &sink);
        let at = |ms| owners.udp_owner_at(endpoint_of(local), ago(ms).at);
        assert_eq!(
            [at(1_030), at(1_010), at(980)],
            [None, Some((PID, SEQUENCE)), None],
            "set by {set_by_ms} ms"
        );
        let told: Vec<_> = receiver.try_iter().collect();
        let [BackendEvent::UdpClosed(closed)] = told.as_slice() else {
            panic!("set by {set_by_ms} ms: {told:?}");
        };
        let error = netmetrics_core::time_between(closed.closed_at, ago(1_000).at);
        assert!(error < Duration::from_millis(500), "set by {set_by_ms} ms");
    }
    owners.stop_reading();
}

/// The time of an event of `ms` milliseconds ago.
fn ago(ms: u64) -> EventTime {
    EventTime::ago(ms)
}

/// Binds the UDP socket at `local`, for this process, `ms` milliseconds ago, through `feed`.
fn bind_udp(feed: &OwnerFeed, local: SocketAddr, ms: u64, sink: &EventSink) {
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

/// Reading TCPIP publishes its owners for endpoint owner lookups, which the tests that
/// start reading share, so they take turns.
fn publishing_turn() -> MutexGuard<'static, ()> {
    static PUBLISHING: Mutex<()> = Mutex::new(());
    PUBLISHING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What an endpoint owner lookup of `local` at `ms` milliseconds ago answers, waiting up to
/// `wait` for TCPIP.
fn looked_up(local: SocketAddr, ms: u64, wait: Duration) -> netmetrics_core::EndpointOwner {
    netmetrics_core::endpoint_owner::endpoint_owner_at(
        Protocol::Udp,
        endpoint_of(local),
        ago(ms).at,
        wait,
    )
}

/// Both protocols share the lifecycle of the verified session.
#[test]
fn endpoint_lookups_follow_the_verified_session() {
    use netmetrics_core::EndpointOwner;
    use netmetrics_core::endpoint_owner::endpoint_owners_available as available;

    let _turn = publishing_turn();
    let (sink, _receiver) = EventSink::channel(16);
    let source = TcpipSource::start(
        Readers::new(PID),
        Duration::from_secs(60),
        &FakeSession::default(),
        &sink,
        Instant::now(),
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
        netmetrics_core::endpoint_owner::endpoint_owner_at(
            Protocol::Tcp,
            endpoint_of(address),
            ago(ms).at,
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
    feed.owners.reset_endpoints();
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
    let feed = Arc::new(OwnerFeed::default());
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
            .poll(&sink, netmetrics_core::Timestamp::now(), tcp, udp)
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
