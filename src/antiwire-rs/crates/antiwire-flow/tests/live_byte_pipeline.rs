//! Elevated: does live traffic reach the store, with its bytes and the script it came from?
//!
//! Runs the production path — real collector, real bridge, real `FlowTracker` — and reports
//! what actually lands in the store, so a loss can be pinned to a specific layer.
#![cfg(any(windows, target_os = "linux"))]

#[path = "../src/test_support/fixtures.rs"]
mod test_support;
use antiwire_events::TrafficStreamingHub;
use antiwire_flow::{AppIdResolver, FlowProcessor, FlowTracker, HistoryWriter, NetmetBridge};
use antiwire_store::{ConnectionLog, ConnectionLogQuery, Store};
use antiwire_tuning::{FLOW_EVENT_QUEUE_CAPACITY, MAX_LOG_PAGE_SIZE};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What the pipeline made of the traffic of a while.
struct Recorded {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    processor: Arc<FlowProcessor>,
    tracker: Arc<FlowTracker<HistoryWriter>>,
    /// How many events of each kind the tracker was given.
    events: BTreeMap<&'static str, usize>,
    /// The bytes sent and received that those told of.
    bytes: (u64, u64),
}

impl Recorded {
    fn logs(&self) -> Vec<ConnectionLog> {
        self.store
            .query_connection_logs(&ConnectionLogQuery {
                limit: MAX_LOG_PAGE_SIZE.unsigned_abs(),
                ..ConnectionLogQuery::default()
            })
            .expect("query logs")
            .logs
    }
}

/// Runs the pipeline until `traffic` returns. One at a time: each has a session of its own.
fn record(traffic: impl FnOnce()) -> Recorded {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (dir, store) = test_support::fixture();
    let traffic_hub = TrafficStreamingHub::with_capacity(16);
    let (processor, _, history) = test_support::build_processor(
        store.clone(),
        traffic_hub.clone(),
        antiwire_policy::RuleEngine::new(),
        16,
    );
    let processor = Arc::new(processor);

    let tracker = Arc::new(FlowTracker::new(history, Arc::clone(&processor)));

    let mut bridge = NetmetBridge::new();
    let rx = bridge
        .start(FLOW_EVENT_QUEUE_CAPACITY, Arc::clone(&processor))
        .expect("bridge start");

    // Drain the bridge here rather than via `run`, so the events the tracker actually sees
    // can be counted alongside what ends up in the store.
    let runner = Arc::clone(&tracker);
    let counts: Arc<Mutex<BTreeMap<&'static str, usize>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let seen = Arc::clone(&counts);
    let byte_totals = Arc::new(Mutex::new((0_u64, 0_u64)));
    let totals = Arc::clone(&byte_totals);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");

    let handle = runtime.spawn(async move {
        let mut rx = rx;
        while let Some(event) = rx.recv().await {
            let name = match &event {
                netmetrics::FlowEvent::Opened(..) => "opened",
                netmetrics::FlowEvent::OwnerChanged(..) => "owner changed",
                netmetrics::FlowEvent::Closed(..) => "closed",
                netmetrics::FlowEvent::Bytes(_, delta) => {
                    let mut t = totals.lock().unwrap();
                    t.0 += delta.sent;
                    t.1 += delta.received;
                    "bytes"
                }
                netmetrics::FlowEvent::DnsResolvedWithMetadata { .. } => "dns",
                netmetrics::FlowEvent::Degraded { .. } => "degraded",
                netmetrics::FlowEvent::Restored { .. } => "restored",
                netmetrics::FlowEvent::Finishing(_) => "finishing",
            };
            *seen.lock().unwrap().entry(name).or_default() += 1;
            runner.handle_event(&event);
        }
    });

    traffic();

    drain_bridge(&mut bridge, &runtime, handle);
    // What the daemon does as it stops: the flows still open and those whose owner is
    // still awaited are written too.
    tracker.save_unsaved();

    let events = counts.lock().unwrap().clone();
    let bytes = *byte_totals.lock().unwrap();
    Recorded {
        _dir: dir,
        store,
        processor,
        tracker,
        events,
        bytes,
    }
}

#[test]
#[ignore = "requires elevation; records the traffic of this computer from its kernel"]
fn live_traffic_reaches_the_store_with_byte_deltas() {
    let recorded = record(|| std::thread::sleep(Duration::from_secs(15)));
    let writes = recorded.logs();
    let total_sent: i64 = writes.iter().map(|log| log.bytes_sent).sum();
    let total_received: i64 = writes.iter().map(|log| log.bytes_received).sum();
    let nonzero = writes
        .iter()
        .filter(|log| log.bytes_sent > 0 || log.bytes_received > 0)
        .count();

    println!("=== events delivered to tracker ===");
    for (name, count) in &recorded.events {
        println!("  {name}: {count}");
    }
    let observed = recorded.bytes;
    println!(
        "=== bytes seen by tracker: sent={} received={} ===",
        observed.0, observed.1
    );
    println!("=== store writes: {} ===", writes.len());
    println!("=== rows with bytes: {nonzero} ===");
    println!("=== totals: sent={total_sent} received={total_received} ===");
    println!(
        "=== tracked flows: {} ===",
        recorded.tracker.tracked_flow_count()
    );
    println!(
        "=== system attribution: {:?} ===",
        recorded.processor.system_attribution_stats()
    );
    print_app_breakdown(&writes, &recorded.store);
    print_top_rows(&writes);
}

/// Each process sends one datagram and ends, so nothing is left to ask by the time its
/// connection is heard of. The addresses are of a network for documentation (RFC 5737).
#[test]
#[ignore = "requires elevation and curl; records the traffic of this computer from its kernel"]
fn a_process_that_ends_at_once_is_named_with_its_script_and_what_started_it() {
    /// Where `curl`, a program that runs no script, sends its datagram.
    const PLAIN: &str = "192.0.2.4";
    /// Where a script sends one after what started it has ended.
    const LATE: &str = "192.0.2.5";
    let folder = tempfile::tempdir().expect("tempdir");
    let scripts = [
        #[cfg(target_os = "linux")]
        (
            "bash",
            &[][..],
            "test.sh",
            "192.0.2.1",
            "echo x > /dev/udp/192.0.2.1/9",
        ),
        #[cfg(windows)]
        (
            "powershell",
            &["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"][..],
            "test.ps1",
            "192.0.2.1",
            "[void][Net.Sockets.UdpClient]::new().Send([byte[]](1), 1, '192.0.2.1', 9)",
        ),
        (
            "bun",
            &[],
            "test.mjs",
            "192.0.2.2",
            "import dgram from 'node:dgram';
             const socket = dgram.createSocket('udp4');
             socket.send('x', 9, '192.0.2.2', () => socket.close());",
        ),
        (
            if cfg!(windows) { "python" } else { "python3" },
            &["-B"],
            "test.py",
            "192.0.2.3",
            "import socket\n\
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('192.0.2.3', 9))",
        ),
    ];
    let mut ran = Vec::new();
    let recorded = record(|| {
        std::thread::sleep(Duration::from_secs(3));
        for (runtime, options, name, address, code) in scripts {
            let path = folder.path().join(name);
            std::fs::write(&path, code).expect("script");
            let status = Command::new(runtime).args(options).arg(&path).status();
            if status.is_ok_and(|status| status.success()) {
                ran.push((runtime, name, address, path));
            } else {
                println!("{runtime} is not installed");
            }
        }
        // It ends without an answer, which fails it.
        Command::new("curl")
            .args(["--silent", "--max-time", "1", &format!("tftp://{PLAIN}/x")])
            .status()
            .expect("curl");
        if cfg!(target_os = "linux") {
            let path = |name: &str| folder.path().join(name);
            let late = format!("sleep 1; echo x > /dev/udp/{LATE}/9");
            std::fs::write(path("late.sh"), late).expect("script");
            std::fs::write(path("start.sh"), "bash \"${0%/*}/late.sh\" &").expect("script");
            let status = Command::new("bash").arg(path("start.sh")).status();
            assert!(status.is_ok_and(|status| status.success()));
        }
        std::thread::sleep(Duration::from_secs(3));
    });

    assert_eq!(ran[0].1, scripts[0].2, "it is a part of the system");
    let this = std::env::current_exe().expect("this program");
    let logs = recorded.logs();
    let origin_of = |address| {
        let log = logs.iter().find(|log| log.dst_ip == address);
        let log = log.unwrap_or_else(|| panic!("no connection to {address}"));
        let origin = log.origin.as_ref();
        let origin = &origin.unwrap_or_else(|| panic!("{log:?} has none")).origin;
        println!("{}: {origin:?}", log.app_path);
        assert_eq!(origin.program, log.app_path, "it is filed under itself");
        // A launcher can be in between, as that of a Python environment is.
        assert!(
            origin
                .parents
                .iter()
                .any(|parent| Path::new(&parent.path) == this),
            "this program is not in {:?}",
            origin.parents
        );
        origin
    };
    for (runtime, name, address, path) in ran {
        let script = origin_of(address).script.as_ref().expect("its script");
        assert_eq!(script.runtime, runtime.trim_end_matches('3'));
        assert_eq!(script.name, name);
        assert_eq!(Path::new(&script.path), path);
    }
    assert_eq!(origin_of(PLAIN).script, None);
    if cfg!(target_os = "linux") {
        let late = origin_of(LATE);
        assert_eq!(late.script.as_ref().expect("its script").name, "late.sh");
        assert_eq!(late.parents[0].script, "start.sh");
    }
}

fn drain_bridge(
    bridge: &mut NetmetBridge,
    runtime: &tokio::runtime::Runtime,
    handle: tokio::task::JoinHandle<()>,
) {
    bridge.stop().expect("bridge stop");
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("forwarding worker must drain and close the channel")
            .expect("event consumer");
    });
}

/// Prints the largest rows so a live run shows what actually carried bytes.
fn print_top_rows(writes: &[ConnectionLog]) {
    for log in writes
        .iter()
        .filter(|l| l.bytes_sent > 0 || l.bytes_received > 0)
        .take(5)
    {
        println!(
            "  {} {}:{} -> {}:{} sent={} recv={} app={}",
            log.protocol,
            log.src_ip,
            log.src_port,
            log.dst_ip,
            log.dst_port,
            log.bytes_sent,
            log.bytes_received,
            log.app_id
        );
    }
    for log in writes.iter().take(5) {
        println!(
            "  ZERO? {} {}:{} sent={} recv={} app={}",
            log.protocol, log.dst_ip, log.dst_port, log.bytes_sent, log.bytes_received, log.app_id
        );
    }
}

/// Groups the rows by application so a live run shows which bucket —
/// `System` included — actually received the traffic.
fn print_app_breakdown(writes: &[ConnectionLog], store: &antiwire_store::Store) {
    let apps: std::collections::HashMap<i32, (String, String)> = store
        .list_applications()
        .map(|apps| {
            apps.into_iter()
                .map(|app| (app.id, (app.app_name, app.app_path)))
                .collect()
        })
        .unwrap_or_default();
    let mut by_app: BTreeMap<i32, (u64, i64, i64)> = BTreeMap::new();
    for log in writes {
        let entry = by_app.entry(log.app_id).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 += log.bytes_sent;
        entry.2 += log.bytes_received;
    }
    println!("=== rows by application ===");
    for (app_id, (rows, sent, received)) in &by_app {
        let (name, path) = apps
            .get(app_id)
            .cloned()
            .unwrap_or_else(|| ("<missing>".to_owned(), String::new()));
        println!("  app_id={app_id} {name} [{path}] rows={rows} sent={sent} received={received}");
    }
}
