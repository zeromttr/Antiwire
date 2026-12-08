//! What a full flow table costs: its two whole-table scans, and one byte event.
//!
//! A started process ([`FlowTable::update_process`]) and a UDP bind that went away
//! ([`FlowTable::close_local_endpoint`]) each look at every flow: the table has no index by
//! PID or by local port. This measures whether it needs one. A byte event
//! ([`FlowTable::add_attributed_bytes_ref`]) is what the table does most.

use super::*;
use std::hint::black_box;
use std::time::{Duration, Instant};

/// As many flows as a collector keeps (`MAX_FLOWS` in `netmetrics-sys`).
const FLOWS: usize = 65_536;
/// The flows are spread over this many local ports, each bound by a process of its own.
const PORTS: u16 = 4_096;
const FLOWS_PER_PORT: u16 = 16;
const FIRST_PORT: u16 = 10_000;
const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
/// A process that owns no flow.
const ABSENT_PID: u32 = 1;
const ROUNDS: u16 = 200;

fn pid_of(port: u16) -> u32 {
    u32::from(port)
}

/// The mean and the longest of the calls timed so far.
#[derive(Default)]
struct Cost {
    total: Duration,
    longest: Duration,
    calls: u32,
}

impl Cost {
    fn add(&mut self, took: Duration) {
        self.total += took;
        self.longest = self.longest.max(took);
        self.calls += 1;
    }

    fn report(&self, what: &str) {
        println!(
            "{what}: mean {:.1} us, longest {:.1} us over {} calls",
            (self.total / self.calls).as_secs_f64() * 1e6,
            self.longest.as_secs_f64() * 1e6,
            self.calls
        );
    }
}

/// The keys of a full table: [`FLOWS_PER_PORT`] flows on each of [`PORTS`] local ports.
fn keys() -> impl Iterator<Item = FlowKey> {
    (FIRST_PORT..FIRST_PORT + PORTS).flat_map(|port| {
        (0..FLOWS_PER_PORT).map(move |remote| FlowKey {
            protocol: Protocol::Udp,
            local_addr: LOCAL,
            local_port: port,
            remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            remote_port: 1_024 + remote,
        })
    })
}

fn full_table() -> FlowTable {
    let mut table = FlowTable::new(FLOWS);
    for key in keys() {
        table.open(key, pid_of(key.local_port), None, None, 10);
    }
    assert_eq!(table.len(), FLOWS);
    table
}

/// Run it optimised, where the numbers mean something:
/// `cargo test -p netmetrics-core --release -- --ignored --nocapture byte_events_on_a_full_table`.
#[test]
#[ignore = "a measurement, not a check: it prints what one byte event costs"]
fn byte_events_on_a_full_table() {
    const PASSES: u32 = 20;
    let mut table = full_table();
    let as_stored: Vec<FlowKey> = keys().collect();
    let reversed: Vec<FlowKey> = as_stored.iter().map(|key| key.reverse()).collect();
    for (what, keys) in [
        ("under the stored key", &as_stored),
        ("reversed", &reversed),
    ] {
        let began = Instant::now();
        for pass in 0..PASSES {
            for key in keys {
                let outcome = table.add_attributed_bytes_ref(
                    black_box(*key),
                    pid_of(key.local_port.min(key.remote_port)),
                    None,
                    20 + u64::from(pass),
                    None,
                );
                assert!(!black_box(outcome).inserted);
            }
        }
        let events = PASSES * u32::try_from(FLOWS).expect("flows");
        println!(
            "a byte event for a flow {what}: {:.1} ns, the mean of {events}",
            began.elapsed().as_secs_f64() * 1e9 / f64::from(events)
        );
    }
    assert_eq!(table.len(), FLOWS);
}

/// Run it optimised, where the numbers mean something:
/// `cargo test -p netmetrics-core --release -- --ignored --nocapture scans_of_a_full_table`.
#[test]
#[ignore = "a measurement, not a check: it prints what the two whole-table scans cost"]
fn scans_of_a_full_table() {
    let mut table = full_table();
    let identity = ProcessIdentity {
        executable: "/bin/example".to_owned(),
        name: "example".to_owned(),
        start_ts: 5,
    };

    let mut started_without_flows = Cost::default();
    let mut started_with_flows = Cost::default();
    let mut unbound = Cost::default();
    for port in FIRST_PORT..FIRST_PORT + ROUNDS {
        let began = Instant::now();
        let updated = table.update_process(black_box(ABSENT_PID), &identity);
        started_without_flows.add(began.elapsed());
        assert_eq!(updated, 0);

        let began = Instant::now();
        let updated = table.update_process(black_box(pid_of(port)), &identity);
        started_with_flows.add(began.elapsed());
        assert_eq!(updated, usize::from(FLOWS_PER_PORT));

        let began = Instant::now();
        let closed = table.close_local_endpoint(Protocol::Udp, LOCAL, black_box(port), None);
        unbound.add(began.elapsed());
        assert_eq!(closed.len(), usize::from(FLOWS_PER_PORT));
        // Opened again, outside the timing, so every scan is of a full table.
        for record in closed {
            table.open(record.key, record.meta.pid, None, None, 10);
        }
    }

    println!("{FLOWS} flows, {FLOWS_PER_PORT} to a local port and a process:");
    started_without_flows.report("a process that owns no flow starts");
    started_with_flows.report("a process that owns flows starts");
    unbound.report("a UDP bind with flows goes away");
}
