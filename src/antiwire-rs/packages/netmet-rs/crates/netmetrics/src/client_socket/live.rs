//! Elevated loopback checks of how a client's owner is found on Windows. The UDP workloads
//! report accuracy, queue pressure and latency with and without a collector.

use super::*;
use crate::{Collector, FlowConsumer, FlowEvent, attribution_stats};
use std::io::{BufRead, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};

const TARGET: &str = "NETMETRICS_LIVE_CLIENT_TARGET";
const COUNT: &str = "NETMETRICS_LIVE_CLIENT_COUNT";
const PACE: &str = "NETMETRICS_LIVE_CLIENT_PACE_MS";
const MODE: &str = "NETMETRICS_LIVE_CLIENT_MODE";
/// What a port-reusing child prints when it has been answered and closed its socket.
const REUSED: &str = "NETMETRICS_LIVE_CLIENT_REUSED";
/// Lookups that wait to be finished, as many as a server would keep.
const QUEUE: usize = 1_024;
/// How long a client waits for its answer.
const PATIENCE: Duration = Duration::from_secs(5);
/// How many rounds of every workload to serve.
const ROUNDS: usize = 3;
/// How a run's clients use their sockets.
#[derive(Clone, Copy)]
enum Shape {
    /// `children` processes and this one asking `pace` apart, each query from a fresh
    /// socket closed once answered, or each client from one socket it keeps (`reused`).
    Clients {
        own: usize,
        children: usize,
        child_queries: usize,
        pace: Duration,
        reused: bool,
    },
    /// `pairs` times: this process asks from a port and closes it, a child binds the same
    /// port at once and asks, then this process binds it again and asks.
    PortReuse { pairs: usize },
    /// This process asks from `ports` sockets and keeps them for `hold`, so their binds
    /// are in the record; then it closes them, a child binds each port at once and asks,
    /// and this process binds each again and asks. The record still names this process
    /// for the child's queries until their closes and binds are delivered.
    StaleReuse { ports: usize, hold: Duration },
    /// This process asks from sockets it bound before the collector started, which the
    /// record never saw bound.
    Prebound { queries: usize, pace: Duration },
}

impl Shape {
    fn queries(self) -> usize {
        match self {
            Self::Clients {
                own,
                children,
                child_queries,
                ..
            } => own + children * child_queries,
            Self::PortReuse { pairs } => pairs * 3,
            Self::StaleReuse { ports, .. } => ports * 3,
            Self::Prebound { queries, .. } => queries,
        }
    }
}

/// Nine stub resolvers asking at once.
const BURST: Shape = Shape::Clients {
    own: 200,
    children: 8,
    child_queries: 25,
    pace: Duration::ZERO,
    reused: false,
};
/// Nine asking steadily, together about 180 queries a second.
const PACED: Shape = Shape::Clients {
    own: 40,
    children: 8,
    child_queries: 10,
    pace: Duration::from_millis(50),
    reused: false,
};
/// Three asking now and then, together under ten queries a second.
const SPARSE: Shape = Shape::Clients {
    own: 10,
    children: 2,
    child_queries: 10,
    pace: Duration::from_millis(400),
    reused: false,
};
/// Five long-lived sockets asking steadily.
const REUSED_SOCKETS: Shape = Shape::Clients {
    own: 30,
    children: 4,
    child_queries: 30,
    pace: Duration::from_millis(50),
    reused: true,
};
const PORT_REUSE: Shape = Shape::PortReuse { pairs: 40 };
const STALE_REUSE: Shape = Shape::StaleReuse {
    ports: 20,
    hold: Duration::from_millis(2_500),
};
const PREBOUND: Shape = Shape::Prebound {
    queries: 40,
    pace: Duration::from_millis(50),
};

const WORKLOADS: [(&str, Shape); 7] = [
    ("burst", BURST),
    ("paced", PACED),
    ("sparse", SPARSE),
    ("reused", REUSED_SOCKETS),
    ("port_reuse", PORT_REUSE),
    ("stale_reuse", STALE_REUSE),
    ("prebound", PREBOUND),
];

/// A stub resolver: `count` queries `pace` apart, each from a fresh socket closed once
/// answered, or all from one.
fn ask(target: SocketAddr, count: usize, pace: Duration, reused: bool) {
    let bind = || {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client socket");
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        socket
    };
    let kept = reused.then(bind);
    for _ in 0..count {
        let fresh = kept.is_none().then(bind);
        ask_from(fresh.as_ref().or(kept.as_ref()).expect("a socket"), target);
        drop(fresh);
        std::thread::sleep(pace);
    }
}

/// Asks `target` once from `socket`, naming this process, and waits for the answer.
fn ask_from(socket: &UdpSocket, target: SocketAddr) {
    socket
        .send_to(&std::process::id().to_le_bytes(), target)
        .expect("query");
    let mut reply = [0; 4];
    let _ = socket.recv(&mut reply);
}

/// Binds `port` on loopback, retrying briefly while the port's last socket lets go.
fn bind_port(port: u16) -> Option<UdpSocket> {
    (0..50).find_map(|_| {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, port))
            .inspect_err(|_| std::thread::sleep(Duration::from_millis(1)))
            .ok()
    })
}

/// The client child processes run; it does nothing unless a parent named its target.
#[test]
#[ignore = "a client the elevated measurement starts"]
fn client() {
    let Ok(target) = std::env::var(TARGET) else {
        return;
    };
    let target: SocketAddr = target.parse().expect("target");
    let env = |name| {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
    };
    let mode = std::env::var(MODE).unwrap_or_default();
    if mode == "tcp" {
        let mut stream =
            TcpStream::connect_timeout(&target, Duration::from_secs(3)).expect("connect");
        stream
            .write_all(&std::process::id().to_le_bytes())
            .expect("send");
        return;
    }
    if mode == "port_reuse" {
        // Written straight to the pipe, past the test harness's capture.
        let mut out = std::io::stdout();
        for line in std::io::stdin().lock().lines() {
            let Ok(port) = line.expect("stdin").trim().parse::<u16>() else {
                break;
            };
            if let Some(socket) = bind_port(port) {
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .expect("timeout");
                ask_from(&socket, target);
            }
            writeln!(out, "{REUSED}").expect("stdout");
            out.flush().expect("stdout");
        }
        return;
    }
    ask(
        target,
        env(COUNT).map_or(1, |count| usize::try_from(count).expect("count")),
        env(PACE).map_or(Duration::ZERO, Duration::from_millis),
        mode == "reused",
    );
}

fn child(target: SocketAddr, mode: &str, count: usize, pace: Duration) -> std::process::Command {
    let mut command = std::process::Command::new(std::env::current_exe().expect("test binary"));
    command
        .args([
            "--exact",
            "client_socket::live::client",
            "--ignored",
            "--test-threads=1",
        ])
        .env(TARGET, target.to_string())
        .env(MODE, mode)
        .env(COUNT, count.to_string())
        .env(PACE, pace.as_millis().to_string());
    command
}

/// Runs `shape`'s clients, other than the server, against `target`.
fn drive(shape: Shape, target: SocketAddr, prebound: &Arc<Vec<UdpSocket>>) {
    match shape {
        Shape::Clients {
            own,
            children,
            child_queries,
            pace,
            reused,
        } => {
            let mode = if reused { "reused" } else { "fresh" };
            let children: Vec<_> = (0..children)
                .map(|_| {
                    child(target, mode, child_queries, pace)
                        .stdout(std::process::Stdio::null())
                        .spawn()
                        .expect("client process")
                })
                .collect();
            ask(target, own, pace, reused);
            for mut child in children {
                let _ = child.wait();
            }
        }
        Shape::PortReuse { pairs } => {
            let mut other = Reuser::start(target);
            for _ in 0..pairs {
                let port = free_port();
                drop(asked_on(port, target));
                other.ask_on(&[port]);
                drop(asked_on(port, target));
                std::thread::sleep(Duration::from_millis(20));
            }
            other.finish();
        }
        Shape::StaleReuse { ports, hold } => {
            let mut other = Reuser::start(target);
            let held: Vec<_> = (0..ports)
                .filter_map(|_| asked_on(free_port(), target))
                .collect();
            std::thread::sleep(hold);
            let ports: Vec<_> = held
                .iter()
                .map(|socket| socket.local_addr().expect("local address").port())
                .collect();
            drop(held);
            other.ask_on(&ports);
            for port in ports {
                drop(asked_on(port, target));
            }
            other.finish();
        }
        Shape::Prebound { queries, pace } => {
            for at in 0..queries {
                ask_from(&prebound[at % prebound.len()], target);
                std::thread::sleep(pace);
            }
        }
    }
}

/// A port no socket holds now.
fn free_port() -> u16 {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|socket| socket.local_addr())
        .expect("a free port")
        .port()
}

/// Binds `port` and asks `target` from it, returning the socket still open.
fn asked_on(port: u16, target: SocketAddr) -> Option<UdpSocket> {
    let socket = bind_port(port)?;
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    ask_from(&socket, target);
    Some(socket)
}

/// A child process that asks from the ports it is given, each from a socket it binds and
/// closes once answered.
struct Reuser {
    process: std::process::Child,
    to: std::process::ChildStdin,
    from: std::io::BufReader<std::process::ChildStdout>,
}

impl Reuser {
    fn start(target: SocketAddr) -> Self {
        let mut process = child(target, "port_reuse", 0, Duration::ZERO)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("client process");
        Self {
            to: process.stdin.take().expect("stdin"),
            from: std::io::BufReader::new(process.stdout.take().expect("stdout")),
            process,
        }
    }

    /// Asks from each of `ports` in turn, and returns once every socket has closed.
    fn ask_on(&mut self, ports: &[u16]) {
        for port in ports {
            writeln!(self.to, "{port}").expect("to the other client");
        }
        let mut line = String::new();
        for _ in ports {
            line.clear();
            while !line.contains(REUSED) {
                line.clear();
                assert_ne!(
                    self.from
                        .read_line(&mut line)
                        .expect("from the other client"),
                    0,
                    "the other client exited"
                );
            }
        }
    }

    fn finish(self) {
        let Self {
            mut process, to, ..
        } = self;
        drop(to);
        let _ = process.wait();
    }
}

/// One query and the owner found for it.
struct Answered {
    expected: u32,
    owner: Ownership,
    /// The owner the reply path named provisionally, before the record caught up.
    provisional: Option<u32>,
    /// Whether the reply path already had the final answer.
    final_on_reply_path: bool,
    reply_path: Duration,
    owner_after: Duration,
}

/// The owner of the client at `address`, whose request has just arrived, as far as it can
/// be told before the answer, running the read of the tables that needs.
fn begin(protocol: Protocol, address: SocketAddr, asked_at: Instant) -> OwnerLookup {
    let client = ClientSocket::new(protocol, address, asked_at, asked_at + PATIENCE);
    let (lookup, read) = client.owner(TableUse::Everywhere);
    if let Some(read) = read {
        read.run();
    }
    lookup
}

/// A query that was answered, and the lookup of who sent it.
struct Query {
    lookup: OwnerLookup,
    asked_at: Instant,
    expected: u32,
    reply_path: Duration,
}

impl Query {
    fn finish(self) -> Answered {
        let (provisional, final_on_reply_path) = match &self.lookup.0 {
            Progress::Open(open) => (open.provisional, open.table.is_some()),
            Progress::Known(_) => (None, true),
        };
        Answered {
            expected: self.expected,
            owner: self.lookup.finish(),
            provisional,
            final_on_reply_path,
            reply_path: self.reply_path,
            owner_after: self.asked_at.elapsed(),
        }
    }
}

/// Serves `shape`'s queries, finishing the lookup of each sender on another thread. Returns
/// the queries and how many of them the full queue refused.
fn serve(shape: Shape, prebound: &Arc<Vec<UdpSocket>>) -> (Vec<Answered>, usize) {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("server");
    server
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let target = server.local_addr().expect("server address");
    let (queue, queries) = sync_channel::<Query>(QUEUE);
    let finishing =
        std::thread::spawn(move || queries.into_iter().map(Query::finish).collect::<Vec<_>>());
    let clients = {
        let prebound = Arc::clone(prebound);
        std::thread::spawn(move || drive(shape, target, &prebound))
    };
    let mut dropped = 0;
    let mut buffer = [0; 4];
    for _ in 0..shape.queries() {
        let Ok((_, client)) = server.recv_from(&mut buffer) else {
            break;
        };
        let asked_at = Instant::now();
        let lookup = begin(Protocol::Udp, client, asked_at);
        let reply_path = asked_at.elapsed();
        let _ = server.send_to(&buffer, client);
        let query = Query {
            lookup,
            asked_at,
            expected: u32::from_le_bytes(buffer),
            reply_path,
        };
        if queue.try_send(query).is_err() {
            dropped += 1;
        }
    }
    clients.join().expect("clients");
    drop(queue);
    (finishing.join().expect("lookups"), dropped)
}

/// Milliseconds at `permille` thousandths of the way through `samples`.
fn ms_at(samples: &[Duration], permille: usize) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let last = sorted.len().saturating_sub(1);
    sorted
        .get(last * permille / 1_000)
        .map_or(f64::NAN, |at| at.as_secs_f64() * 1e3)
}

/// Serves `shape` and prints how its queries were attributed.
fn measure(label: &str, shape: Shape, prebound: &Arc<Vec<UdpSocket>>) {
    let before = attribution_stats();
    let started = Instant::now();
    let (answered, dropped) = serve(shape, prebound);
    let elapsed = started.elapsed();
    let after = attribution_stats();
    let named = |row: &Answered, pid: u32| pid == row.expected;
    let correct = answered
        .iter()
        .filter(|row| row.owner.resolved_pid().is_some_and(|pid| named(row, pid)))
        .count();
    let wrong = answered
        .iter()
        .filter(|row| row.owner.resolved_pid().is_some_and(|pid| !named(row, pid)))
        .count();
    let wrong_on_reply_path = answered
        .iter()
        .filter(|row| row.final_on_reply_path)
        .filter(|row| row.owner.resolved_pid().is_some_and(|pid| !named(row, pid)))
        .count();
    let provisional: Vec<_> = answered
        .iter()
        .filter_map(|row| row.provisional.map(|pid| named(row, pid)))
        .collect();
    let provisional_wrong = provisional.iter().filter(|right| !**right).count();
    let reply_path: Vec<_> = answered.iter().map(|row| row.reply_path).collect();
    let owner_after: Vec<_> = answered
        .iter()
        .filter(|row| row.owner.resolved_pid().is_some())
        .map(|row| row.owner_after)
        .collect();
    println!(
        "live_attribution {label}: queries={} correct={correct} wrong={wrong} \
         unknown={} dropped={dropped} final_on_reply_path={} \
         wrong_on_reply_path={wrong_on_reply_path} \
         provisional={} provisional_wrong={provisional_wrong} table_scans={} \
         reply_path_ms p50={:.3} p95={:.3} p99={:.3} max={:.3} \
         owner_ms p50={:.1} p95={:.1} p99={:.1} max={:.1} \
         wall_ms={} \
         recorded={} behind={} table_resolved={} table_unresolved={} table_rebound={} \
         provisional_confirmed={} provisional_overturned={}",
        answered.len() + dropped,
        answered.len() - correct - wrong,
        answered
            .iter()
            .filter(|row| row.final_on_reply_path)
            .count(),
        provisional.len(),
        after.socket_table_scans - before.socket_table_scans,
        ms_at(&reply_path, 500),
        ms_at(&reply_path, 950),
        ms_at(&reply_path, 990),
        ms_at(&reply_path, 1_000),
        ms_at(&owner_after, 500),
        ms_at(&owner_after, 950),
        ms_at(&owner_after, 990),
        ms_at(&owner_after, 1_000),
        elapsed.as_millis(),
        after.client_recorded - before.client_recorded,
        after.client_behind - before.client_behind,
        after.client_table_resolved - before.client_table_resolved,
        after.client_table_unresolved - before.client_table_unresolved,
        after.client_table_rebound - before.client_table_rebound,
        after.client_provisional_confirmed - before.client_provisional_confirmed,
        after.client_provisional_overturned - before.client_provisional_overturned,
    );
}

/// A collector started for its recorded owners, once TCPIP's owners are published.
fn recording_collector() -> Collector {
    let mut collector = Collector::builder().build().expect("collector");
    collector.start(Box::new(Discard)).expect("start");
    let started = Instant::now();
    while !endpoint_owners_available() {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "TCPIP's owners were never published: not elevated, build before 26100, \
             or a failed self-test"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    collector
}

struct Discard;

impl FlowConsumer for Discard {
    fn on_batch(&mut self, events: &mut Vec<FlowEvent>) {
        events.clear();
    }
}

/// A separate process connects, sends its PID, and exits. By the time we
/// finish attribution neither a live socket nor the listener PID can help.
#[test]
#[ignore = "requires Administrator; starts a collector with its own TCPIP ETW session"]
fn closed_loopback_clients_are_named_from_history() {
    let mut collector = recording_collector();
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("TCP server");
    tcp.set_nonblocking(true).expect("nonblocking accept");
    let udp = UdpSocket::bind(tcp.local_addr().unwrap()).expect("UDP server");
    let limit = Duration::from_secs(5);
    udp.set_read_timeout(Some(limit)).unwrap();
    let scans = attribution_stats().socket_table_scans;
    let mut lookups = Vec::new();
    for mode in ["tcp", "fresh"] {
        let mut client = child(udp.local_addr().unwrap(), mode, 1, Duration::ZERO)
            .spawn()
            .expect("client process");
        let mut pid = [0; 4];
        let (peer, connection) = if mode == "tcp" {
            let started = Instant::now();
            let (mut stream, peer) = loop {
                match tcp.accept() {
                    Ok(pair) => break pair,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && started.elapsed() < limit =>
                    {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => panic!("accept: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(limit)).unwrap();
            stream.read_exact(&mut pid).expect("TCP client PID");
            let server = tcp.local_addr().unwrap();
            (peer, Some(Arc::new(TcpConnection::new(peer, server))))
        } else {
            let (len, peer) = udp.recv_from(&mut pid).expect("UDP client PID");
            assert_eq!(len, pid.len());
            (peer, None)
        };
        let asked_at = Instant::now();
        let lookup = if let Some(connection) = &connection {
            let client = ClientSocket::new(Protocol::Tcp, peer, asked_at, asked_at + PATIENCE);
            client
                .on_connection(connection)
                .owner(TableUse::Everywhere)
                .0
        } else {
            begin(Protocol::Udp, peer, asked_at)
        };
        assert!(
            matches!(&lookup.0, Progress::Open(open) if open.table.is_none()),
            "the record is not final yet"
        );
        if mode == "fresh" {
            udp.send_to(&pid, peer).unwrap();
        }
        let expected = client.id();
        assert_eq!(u32::from_le_bytes(pid), expected);
        assert!(client.wait().unwrap().success());
        lookups.push((mode, lookup, expected, asked_at, connection));
    }
    for (mode, lookup, expected, asked_at, connection) in lookups {
        let owner = lookup.finish();
        assert_eq!(owner, Ownership::Resolved(expected), "{mode} client");
        println!("{mode} resolved in {:?}", asked_at.elapsed());
        if let Some(connection) = connection {
            assert_eq!(
                connection.cached(),
                Some(expected),
                "TCP marker never confirmed"
            );
        }
    }
    let stats = attribution_stats();
    println!("{stats:?}");
    assert!(stats.tcpip_markers > 0);
    assert_eq!(stats.socket_table_scans, scans);
    collector.stop().expect("stop");
    assert!(!endpoint_owners_available());
}

/// How long after a query its client's bind is in the record, polled every
/// millisecond: without asking for a flush, and with a lookup that asks for one.
#[test]
#[ignore = "requires Administrator; starts a collector with its own TCPIP ETW session"]
fn bind_delivery_latency() {
    let mut collector = recording_collector();
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("server");
    let target = server.local_addr().expect("server address");
    for hurried in [false, true, false, true] {
        let mut found = Vec::new();
        let mut lost = 0;
        for _ in 0..40 {
            let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client");
            client.send_to(b"q", target).expect("send");
            let mut buffer = [0; 1];
            let (_, from) = server.recv_from(&mut buffer).expect("recv");
            let received_at = Instant::now();
            drop(client);
            let endpoint = LocalEndpoint {
                address: from.ip(),
                port: from.port(),
            };
            let wait = if hurried {
                Duration::from_millis(1)
            } else {
                Duration::ZERO
            };
            let looked = |wait| endpoint_owner_at(Protocol::Udp, endpoint, received_at, wait);
            let mut owner = looked(wait);
            while owner != EndpointOwner::Resolved(std::process::id())
                && received_at.elapsed() < Duration::from_secs(3)
            {
                std::thread::sleep(Duration::from_millis(1));
                owner = looked(Duration::ZERO);
            }
            if owner == EndpointOwner::Resolved(std::process::id()) {
                found.push(received_at.elapsed());
            } else {
                lost += 1;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let at = |permille| ms_at(&found, permille);
        println!(
            "bind_delivery hurried={hurried}: found={} lost={lost} ms min={:.1} p50={:.1} p90={:.1} max={:.1}",
            found.len(),
            at(0),
            at(500),
            at(900),
            at(1_000)
        );
    }
    collector.stop().expect("stop");
}

/// Exercise the table fallback first, then the verified history.
#[test]
#[ignore = "requires Administrator; starts a collector with its own TCPIP ETW session"]
fn udp_client_attribution() {
    // Bound before the collector starts, so the record never sees them bound.
    let prebound = Arc::new(
        (0..4)
            .map(|_| {
                let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("prebound");
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .expect("timeout");
                socket
            })
            .collect::<Vec<_>>(),
    );
    let run = |phase: &str, round: usize, workloads: &[(&str, Shape)]| {
        for (name, shape) in workloads {
            measure(&format!("{phase} {name} round={round}"), *shape, &prebound);
            // Let the session deliver closes before the next run binds.
            std::thread::sleep(Duration::from_millis(2_500));
        }
    };
    assert!(!endpoint_owners_available());
    run("no_collector", 0, &WORKLOADS[..2]);
    let ready = Instant::now();
    let mut collector = recording_collector();
    println!(
        "live_attribution: owners published after {:?}",
        ready.elapsed()
    );
    for round in 0..ROUNDS {
        run("collector", round, &WORKLOADS);
    }
    collector.stop().expect("stop");
    assert!(
        !endpoint_owners_available(),
        "stopping the collector withdraws its owners"
    );
}

/// The collector already read the owner-module tables. Point-in-time
/// lookups for sockets opened before that poll should need no new scans.
#[test]
#[ignore = "requires Administrator and kernel ETW"]
fn elevated_collector_shares_live_tcp_and_udp_owners() {
    let mut collector = Collector::builder().build().expect("collector");
    collector.start(Box::new(Discard)).expect("start");
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let udp = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let since = Instant::now();
    let before = attribution_stats();
    // A poll that was already running at bind time may miss the new sockets.
    let polled_twice = || {
        let stats = attribution_stats();
        stats.tcp_owner_polls >= before.tcp_owner_polls + 2
            && stats.udp_owner_polls >= before.udp_owner_polls + 2
    };
    while !polled_twice() && since.elapsed() < Duration::from_secs(12) {
        std::thread::sleep(Duration::from_millis(25));
    }
    let cache = SocketOwnerCache::shared();
    let scans = attribution_stats().socket_table_scans;
    let tcp = cache
        .snapshot_since(Protocol::Tcp, since, since + PATIENCE)
        .unwrap();
    let from = client.local_addr().unwrap();
    let to = server.local_addr().unwrap();
    let key = netmetrics_core::FlowKey {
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
        cache.owner(Protocol::Udp, endpoint, since, since + PATIENCE),
        Ok(Ownership::Resolved(std::process::id()))
    );
    let after = attribution_stats();
    assert_eq!(after.socket_table_scans, scans);
    assert!(after.owner_snapshot_reuses >= before.owner_snapshot_reuses + 2);
    println!(
        "tcp_polls={} udp_polls={} reuses={}",
        after.tcp_owner_polls - before.tcp_owner_polls,
        after.udp_owner_polls - before.udp_owner_polls,
        after.owner_snapshot_reuses - before.owner_snapshot_reuses,
    );
    collector.stop().expect("stop");
}

/// What one read of each protocol's tables costs, which says how freely a lookup may ask
/// for one.
#[test]
#[ignore = "a measurement; needs no privilege"]
fn socket_table_read_cost() {
    const SAMPLES: u32 = 25;
    for protocol in [Protocol::Udp, Protocol::Tcp] {
        let read = || std::hint::black_box(crate::platform::socket_owner_scan(Some(protocol)));
        read();
        let started = Instant::now();
        for _ in 0..SAMPLES {
            read();
        }
        println!(
            "socket_table_read tables={protocol:?} samples={SAMPLES} us/read={}",
            started.elapsed().as_micros() / u128::from(SAMPLES)
        );
    }
}
