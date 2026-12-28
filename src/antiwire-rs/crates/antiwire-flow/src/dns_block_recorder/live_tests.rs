//! A blocked lookup through the real DNS-Client trace, from a program that asks
//! to the evidence that names it.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use antiwire_dns::DnsBlockSink;
use antiwire_events::TrafficStreamingHub;
use antiwire_store::ConnectionLogQuery;
use antiwire_tuning::{DNS_BLOCK_RECONCILIATION_MS, FLOW_EVENT_QUEUE_CAPACITY};
use netmetrics::Ownership;
use time::OffsetDateTime;

use super::DnsBlockRecorder;
use super::attribution::attributed_requesting_pid;
use crate::NetmetBridge;
use crate::correlator::DnsQueryCorrelator;
use crate::test_support::{processor_with_correlator, saved_fixture};

const LOOKUPS: usize = 8;

/// The process of the DNS Client service, which sends every program's queries.
fn dns_client_pid() -> u32 {
    let output = Command::new("sc.exe")
        .args(["queryex", "Dnscache"])
        .output()
        .expect("sc.exe");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("PID")?
                .split(':')
                .nth(1)?
                .trim()
                .parse()
                .ok()
        })
        .expect("the DNS Client service runs")
}

/// The regression this guards: the event naming who asked waited out a
/// one-second timer, then its turn behind every event the tracker had yet to
/// take, and a block recorded before it arrived was blamed on the DNS service.
///
/// Nothing reads the bridge's channel here, as if the tracker were stalled.
/// The lookups stay on this machine: they only ask the resolver's cache.
#[test]
#[ignore = "requires Administrator; starts a collector with its own ETW sessions"]
fn a_blocked_lookup_names_who_asked_while_the_tracker_is_stalled() {
    let fixture = saved_fixture();
    let correlator = Arc::new(DnsQueryCorrelator::default());
    let processor = processor_with_correlator(
        &fixture,
        TrafficStreamingHub::new(),
        Arc::clone(&correlator),
    );
    let recorder = DnsBlockRecorder::with_correlator(
        Arc::clone(&fixture.resolver),
        Arc::clone(&fixture.store),
        fixture.publisher.clone(),
        fixture.siem.clone(),
        Arc::clone(&correlator),
    );
    let mut bridge = NetmetBridge::new();
    let _unread = bridge
        .start(FLOW_EVENT_QUEUE_CAPACITY, processor)
        .expect("start collecting");
    let dns_client = dns_client_pid();

    let script = format!(
        "1..{LOOKUPS} | % {{ $name = \"antiwire-$PID-$_.invalid\"; \
         Resolve-DnsName $name -CacheOnly -DnsOnly -ErrorAction SilentlyContinue; \
         $name; Start-Sleep -Milliseconds 730 }}"
    );
    let mut asking = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &script])
        .stdout(Stdio::piped())
        .spawn()
        .expect("powershell.exe");
    let mut waits = Vec::new();
    for line in BufReader::new(asking.stdout.take().expect("piped")).lines() {
        let name = line.expect("a looked up name");
        let (blocked_at, blocked) = (OffsetDateTime::now_utc(), Instant::now());
        recorder.record_blocked_query(
            &name,
            Ownership::Resolved(dns_client),
            &[],
            blocked_at,
            blocked,
        );
        while attributed_requesting_pid(correlator.correlate(&name, 0, Some(blocked_at)))
            != Some(asking.id())
        {
            assert!(
                blocked.elapsed() < Duration::from_millis(DNS_BLOCK_RECONCILIATION_MS),
                "nothing named who asked for {name}; earlier waits: {waits:?}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        waits.push(blocked.elapsed());
    }
    asking.wait().expect("powershell.exe");
    println!("evidence arrived after {waits:?}");
    assert_eq!(waits.len(), LOOKUPS);
    // The lookups fall anywhere in the timer's second, so without a flush some
    // of them would wait most of it.
    assert!(
        waits.iter().all(|wait| *wait < Duration::from_millis(750)),
        "evidence waited for the trace's timer: {waits:?}"
    );

    std::thread::sleep(Duration::from_millis(DNS_BLOCK_RECONCILIATION_MS + 500));
    let logs = fixture
        .store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query logs")
        .logs;
    assert_eq!(logs.len(), LOOKUPS);
    for log in logs {
        assert!(
            log.app_path.to_lowercase().ends_with("powershell.exe"),
            "{} was blamed on {}",
            log.dst_domain,
            log.app_path
        );
    }
    bridge.stop().expect("stop collecting");
}
