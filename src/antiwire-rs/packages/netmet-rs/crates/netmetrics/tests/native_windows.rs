#![allow(missing_docs)]
#![cfg(windows)]

//! Elevated Windows ETW integration coverage.

use netmetrics::{Collector, DegradeReason, FlowEvent, FlowKey, Protocol};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

mod common;

use common::wait_until;

const PAYLOAD_LEN: usize = 64 * 1024;

fn start_collector(dns_hints: bool) -> (Collector, Arc<Mutex<Vec<FlowEvent>>>) {
    let (collector, events) = common::start(
        Collector::builder()
            .ignore_loopback(false)
            .dns_hints(dns_hints),
    );
    // Collector startup is asynchronous; allow both ETW sessions to begin
    // processing before producing the events under test.
    thread::sleep(Duration::from_millis(750));
    (collector, events)
}

/// Fails unless the collector read ETW, which it can only when elevated: without
/// Administrator rights it reports why and lists sockets with IP Helper.
fn assert_native_etw(events: &[FlowEvent]) {
    const HINT: &str = "run this ignored test from an elevated Windows shell";
    assert!(
        !events.iter().any(|event| {
            matches!(
                event,
                FlowEvent::Degraded {
                    reason: DegradeReason::PermissionDenied { .. }
                }
            )
        }),
        "ETW reported PermissionDenied; {HINT}: {events:#?}"
    );
    assert!(
        !events.iter().any(|event| {
            matches!(
                event,
                FlowEvent::Degraded {
                    reason: DegradeReason::SnapshotOnly { source }
                } if source == "windows-ip-helper"
            )
        }),
        "the collector used the IP Helper fallback; {HINT}: {events:#?}"
    );
}

/// [`assert_native_etw`], and that every session the collector started ran until the
/// collector stopped. The process and DNS sessions report a failed start as `SessionLost`
/// and an early end as `SourceUnavailable`, while the kernel session goes on counting
/// bytes. Lost events (`BufferOverflow`) are not a failed session.
///
/// `SourceUnavailable` counts only from a source that is a session. The socket-owner tables
/// report a failed read the same way (`windows-owner-module`), and one failed read costs a
/// cookie, not a session.
fn assert_every_session_ran(events: &[FlowEvent]) {
    /// The sources of `SourceUnavailable` that are ETW sessions, as `netmetrics-windows`
    /// names them: the run that could not name its sessions, the process session and the
    /// DNS session.
    const SESSIONS: [&str; 3] = [
        "windows-etw-session",
        "windows-process-image",
        "windows-dns-client",
    ];
    assert_native_etw(events);
    let failed = |event: &FlowEvent| match event {
        FlowEvent::Degraded {
            reason: DegradeReason::SessionLost { .. },
        } => true,
        FlowEvent::Degraded {
            reason: DegradeReason::SourceUnavailable { source, .. },
        } => SESSIONS.contains(&source.as_str()),
        _ => false,
    };
    assert!(
        !events.iter().any(failed),
        "a session failed to start, or ended early: {events:#?}"
    );
}

/// Sends [`PAYLOAD_LEN`] bytes over a new loopback TCP connection and returns the flow as
/// the client sees it.
fn send_loopback_payload() -> FlowKey {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("listener");
    let server_address = listener.local_addr().expect("server address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        std::io::copy(&mut stream, &mut std::io::sink()).expect("copy");
    });
    let mut client = TcpStream::connect(server_address).expect("connect");
    let client_address = client.local_addr().expect("client address");
    client
        .write_all(&vec![7_u8; PAYLOAD_LEN])
        .expect("write payload");
    drop(client);
    server.join().expect("server");
    FlowKey {
        protocol: Protocol::Tcp,
        local_addr: client_address.ip(),
        local_port: client_address.port(),
        remote_addr: server_address.ip(),
        remote_port: server_address.port(),
        sharer: 0,
    }
}

/// The bytes `events` count as sent on `flow`.
fn sent_bytes(events: &[FlowEvent], flow: &FlowKey) -> u64 {
    events
        .iter()
        .filter_map(|event| match event {
            FlowEvent::Bytes(key, delta) if key == flow => Some(delta.sent),
            _ => None,
        })
        .fold(0_u64, u64::saturating_add)
}

/// Waits for a collector to count the whole payload as sent on `flow`, and returns what
/// it counted.
fn wait_for_payload(events: &Mutex<Vec<FlowEvent>>, flow: &FlowKey) -> u64 {
    let sent = || sent_bytes(&events.lock().expect("events"), flow);
    wait_until(Duration::from_secs(8), || sent() >= PAYLOAD_LEN as u64);
    sent()
}

/// Proves that elevated kernel ETW reports a precise TCP tuple, PID, byte
/// deltas, and process lifecycle instead of falling back to IP Helper.
#[test]
#[ignore = "requires Windows sudo or another elevated Windows runner"]
fn elevated_etw_observes_tcp_bytes_pid_and_process_lifecycle() {
    let (mut collector, events) = start_collector(false);

    let mut child = Command::new("cmd.exe")
        .args(["/D", "/C", "ping -n 2 127.0.0.1 >NUL"])
        .spawn()
        .expect("spawn child process");
    let child_pid = child.id();

    let expected = send_loopback_payload();
    assert!(child.wait().expect("wait for child").success());

    wait_until(Duration::from_secs(8), || {
        let events = events.lock().expect("events");
        let sent = sent_bytes(&events, &expected);
        let process_started = events
            .iter()
            .any(|event| matches!(event, FlowEvent::ProcessStarted { process, .. } if process.pid == child_pid));
        let process_stopped = events.iter().any(
            |event| matches!(event, FlowEvent::ProcessStopped { pid, .. } if *pid == child_pid),
        );
        sent >= PAYLOAD_LEN as u64 && process_started && process_stopped
    });

    collector.stop().expect("stop");
    let events = events.lock().expect("events");
    assert_native_etw(&events);
    assert!(
        events.iter().any(
            |event| matches!(event, FlowEvent::Opened(key, meta) if *key == expected && meta.owner.pid() == Some(std::process::id()))
        ),
        "missing attributed TCP open for {expected:?}: {events:#?}"
    );
    let sent = sent_bytes(&events, &expected);
    assert!(
        sent >= PAYLOAD_LEN as u64,
        "expected at least {PAYLOAD_LEN} sent bytes for {expected:?}, observed {sent}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, FlowEvent::ProcessStarted { process, .. } if process.pid == child_pid)),
        "missing ProcessStarted for child PID {child_pid}"
    );
    // The start identity remains usable after the child has exited.
    let identity = events
        .iter()
        .find_map(|event| match event {
            FlowEvent::ProcessStarted { process, .. } if process.pid == child_pid => {
                Some(&process.identity)
            }
            _ => None,
        })
        .expect("child start identity");
    assert!(
        identity.has_path(),
        "expected full image path: {identity:?}"
    );
    assert!(std::path::Path::new(&identity.executable).exists());
    assert!(
        events.iter().any(
            |event| matches!(event, FlowEvent::ProcessStopped { pid, .. } if *pid == child_pid)
        ),
        "missing ProcessStopped for child PID {child_pid}"
    );
}

/// A connection is reported once it is established. One refused at every try is never
/// reported, and one taken at a later try is reported from when it connects, under the
/// process that made it.
#[test]
#[ignore = "requires an elevated Windows shell"]
fn elevated_a_connection_is_a_flow_only_once_it_connects() {
    let (mut collector, events) = start_collector(false);
    // Below the ports Windows gives out, so no other socket is given one meanwhile.
    let mut free = (20_000..).filter(|port| TcpListener::bind(("127.0.0.1", *port)).is_ok());
    let (refused, late) = (free.next().expect("port"), free.next().expect("port"));

    let refusal = thread::spawn(move || TcpStream::connect(("127.0.0.1", refused)));
    // Windows tries a refused connection again after half a second, and gives up after two.
    let listener = thread::spawn(move || {
        thread::sleep(Duration::from_millis(700));
        let listener = TcpListener::bind(("127.0.0.1", late)).expect("listen");
        let listening = Instant::now();
        listener.accept().expect("accept");
        listening
    });
    let client = TcpStream::connect(("127.0.0.1", late)).expect("connect at a later try");
    let local_port = client.local_addr().expect("client address").port();
    let listening = listener.join().expect("listener");
    drop(client);
    assert!(refusal.join().expect("refused client").is_err());

    let on = |key: &FlowKey, port| [key.local_port, key.remote_port].contains(&port);
    // The refused tries were logged before this connection was, so they are delivered by then.
    let last = send_loopback_payload();
    wait_for_payload(&events, &last);
    collector.stop().expect("stop");
    let events = events.lock().expect("events");
    assert_every_session_ran(&events);

    let opened = |of: &dyn Fn(&FlowKey) -> bool| -> Vec<_> {
        let opened = events.iter().filter_map(|event| match event {
            FlowEvent::Opened(key, meta) if of(key) => Some((*key, meta.clone())),
            _ => None,
        });
        opened.collect()
    };
    let never = opened(&|key| on(key, refused));
    assert!(never.is_empty(), "reported though refused: {never:#?}");
    let connected = opened(&|key| key.local_port == local_port && key.remote_port == late);
    assert!(!connected.is_empty(), "the later try was not reported");
    for (_, meta) in connected {
        assert_eq!(meta.owner.pid(), Some(std::process::id()));
        assert!(meta.opened.at >= listening, "reported before it connected");
    }
}

/// Proves that the optional DNS-Client ETW session publishes a successful
/// address-bearing lookup while running elevated.
#[test]
#[ignore = "requires Windows sudo, DNS access, and an elevated Windows runner"]
fn elevated_dns_etw_emits_resolved_answers() {
    let (mut collector, events) = start_collector(true);
    let caller_pid = std::process::id();
    let queries = ["example.com", "iana.org", "one.one.one.one"];
    let mut resolved = false;
    for query in queries {
        if (query, 443).to_socket_addrs().is_ok() {
            resolved = true;
        }
    }
    assert!(resolved, "none of the DNS test names resolved");

    wait_until(Duration::from_secs(8), || {
        events.lock().expect("events").iter().any(|event| {
            matches!(
                event,
                FlowEvent::DnsResolvedWithMetadata { query, answers, .. }
                    if queries.contains(&query.as_str()) && !answers.is_empty()
            )
        })
    });
    collector.stop().expect("stop");

    let events = events.lock().expect("events");
    assert_native_etw(&events);
    assert!(
        events.iter().any(|event| {
            matches!(
                event,
                FlowEvent::DnsResolvedWithMetadata { query, answers, .. }
                    if queries.contains(&query.as_str())
                        && answers.iter().any(|answer| answer.parse::<IpAddr>().is_ok())
            )
        }),
        "DNS-Client ETW did not publish an address-bearing result: {events:#?}"
    );
    assert!(
        events.iter().any(|event| {
            matches!(
                event,
                FlowEvent::DnsQuery(query)
                    if query.name == queries[0]
                        && query.caller.logging_pid == Some(caller_pid)
                        && query.caller.requesting_pid == Some(caller_pid)
                        && query.caller.resolver_pid.is_none()
            )
        }),
        "no DNS query event kept this process as both its logging and requesting process: {events:#?}"
    );
}

/// Proves that two collectors in one process, with nothing configured to tell them apart,
/// each run their own kernel, process and DNS sessions: both count the same transfer,
/// stopping one leaves the other counting, and no session of either fails.
#[test]
#[ignore = "requires an elevated Windows shell; runs two collectors' ETW sessions at once"]
fn elevated_two_collectors_in_one_process_both_count_bytes() {
    let (mut first, first_events) = start_collector(true);
    let (mut second, second_events) = start_collector(true);

    let together = send_loopback_payload();
    let first_together = wait_for_payload(&first_events, &together);
    let second_together = wait_for_payload(&second_events, &together);
    second.stop().expect("stop the second collector");
    let alone = send_loopback_payload();
    let first_alone = wait_for_payload(&first_events, &alone);
    first.stop().expect("stop the first collector");

    assert_every_session_ran(&first_events.lock().expect("events"));
    assert_every_session_ran(&second_events.lock().expect("events"));
    assert!(
        first_together >= PAYLOAD_LEN as u64,
        "the first collector counted {first_together} bytes while the second ran"
    );
    assert!(
        second_together >= PAYLOAD_LEN as u64,
        "the second collector counted {second_together} bytes while the first ran"
    );
    assert!(
        first_alone >= PAYLOAD_LEN as u64,
        "the first collector counted {first_alone} bytes after the second stopped"
    );
}

/// Set in the second process of [`elevated_two_processes_both_count_bytes`].
const SECOND_PROCESS_ENV: &str = "NETMETRICS_NATIVE_WINDOWS_SECOND_PROCESS";
/// What the second process writes before the bytes it counted.
const SECOND_PROCESS_COUNTED: &str = "netmetrics-second-process-counted: ";

/// Proves that collectors in two processes run at once: each counts a transfer while the
/// other's sessions are running, the first still counts after the second has stopped, and
/// no kernel, process or DNS session of either fails.
///
/// The second process is this test binary running this test with [`SECOND_PROCESS_ENV`]
/// set. It starts the same collector as the first, counts a transfer, reports the count,
/// and keeps its collector running until its input closes.
#[test]
#[ignore = "requires an elevated Windows shell; runs ETW sessions in this process and in a child"]
fn elevated_two_processes_both_count_bytes() {
    let (mut collector, events) = start_collector(true);

    if std::env::var_os(SECOND_PROCESS_ENV).is_some() {
        let counted = wait_for_payload(&events, &send_loopback_payload());
        println!("{SECOND_PROCESS_COUNTED}{counted}");
        std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).expect("wait for the input");
        collector.stop().expect("stop");
        assert_every_session_ran(&events.lock().expect("events"));
        return;
    }

    let mut second = Command::new(std::env::current_exe().expect("this test binary"))
        .args([
            "--exact",
            "elevated_two_processes_both_count_bytes",
            "--ignored",
            "--nocapture",
        ])
        .env(SECOND_PROCESS_ENV, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn this test binary as the second process");
    let mut output = BufReader::new(second.stdout.take().expect("child output")).lines();
    // The test harness may write the test's name on the same line first.
    let second_counted: u64 = output
        .by_ref()
        .find_map(|line| {
            let line = line.expect("read the second process's output");
            let (_, counted) = line.split_once(SECOND_PROCESS_COUNTED)?;
            Some(counted.trim().parse().expect("a byte count"))
        })
        .expect("the second process exited before it counted a transfer");

    let first_while_both_run = wait_for_payload(&events, &send_loopback_payload());
    drop(second.stdin.take());
    // Read to the end, so the second process can always write what remains.
    for line in output {
        line.expect("read the second process's output");
    }
    let second_status = second.wait().expect("wait for the second process");
    let first_after = wait_for_payload(&events, &send_loopback_payload());
    collector.stop().expect("stop");

    assert_every_session_ran(&events.lock().expect("events"));
    assert!(
        second_status.success(),
        "the second process failed: {second_status}"
    );
    assert!(
        second_counted >= PAYLOAD_LEN as u64,
        "the second process counted {second_counted} bytes while the first ran"
    );
    assert!(
        first_while_both_run >= PAYLOAD_LEN as u64,
        "the first process counted {first_while_both_run} bytes while the second ran"
    );
    assert!(
        first_after >= PAYLOAD_LEN as u64,
        "the first process counted {first_after} bytes after the second stopped"
    );
}

/// The collector already read the owner-module tables. Point-in-time
/// lookups for sockets opened before that poll should need no new scans.
#[test]
#[ignore = "requires Administrator and kernel ETW"]
fn elevated_collector_shares_live_tcp_and_udp_owners() {
    use netmetrics::{LocalEndpoint, Ownership, SocketOwnerCache, owner_cache::Wait};
    let (mut collector, events) = start_collector(false);
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let udp = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let since = std::time::Instant::now();
    let before = netmetrics::attribution_stats();
    // A poll that was already running at bind time may miss the new sockets.
    wait_until(Duration::from_secs(12), || {
        let stats = netmetrics::attribution_stats();
        stats.tcp_owner_polls >= before.tcp_owner_polls + 2
            && stats.udp_owner_polls >= before.udp_owner_polls + 2
    });
    let cache = SocketOwnerCache::shared();
    let scans = cache.scans();
    let tcp = cache
        .snapshot_since(Protocol::Tcp, since, Wait::Never)
        .unwrap();
    let from = client.local_addr().unwrap();
    let to = server.local_addr().unwrap();
    let key = FlowKey {
        protocol: Protocol::Tcp,
        local_addr: from.ip(),
        local_port: from.port(),
        remote_addr: to.ip(),
        remote_port: to.port(),
        sharer: 0,
    };
    assert!(tcp.owners().contains_established_tcp(&key));
    let addr = udp.local_addr().unwrap();
    let endpoint = LocalEndpoint {
        address: addr.ip(),
        port: addr.port(),
    };
    assert_eq!(
        cache.owner(Protocol::Udp, endpoint, since, Wait::Never),
        Ok(Ownership::Resolved(std::process::id()))
    );
    assert_eq!(cache.scans(), scans);
    let after = netmetrics::attribution_stats();
    assert!(after.owner_snapshot_reuses >= before.owner_snapshot_reuses + 2);
    println!(
        "tcp_polls={} udp_polls={} reuses={} new_scans={}",
        after.tcp_owner_polls - before.tcp_owner_polls,
        after.udp_owner_polls - before.udp_owner_polls,
        after.owner_snapshot_reuses - before.owner_snapshot_reuses,
        cache.scans() - scans
    );
    collector.stop().expect("stop");
    assert_every_session_ran(&events.lock().expect("events"));
}
