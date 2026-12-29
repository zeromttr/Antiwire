//! A blocked lookup through the real DNS-Client trace, from a program that asks
//! to the evidence that names it.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use antiwire_dns::DnsBlockSink;
use antiwire_events::TrafficStreamingHub;
use antiwire_store::{ConnectionLogQuery, SettingsFeed};
use antiwire_tuning::{DNS_BLOCK_RECONCILIATION_DELAY, FLOW_EVENT_QUEUE_CAPACITY};
use netmetrics::Ownership;
use netmetrics_core::Timestamp;

use super::DnsBlockRecorder;
use crate::NetmetBridge;
use crate::test_support::{history_writer, processor, saved_fixture};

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
    let processor = processor(&fixture, TrafficStreamingHub::new());
    let recorder = DnsBlockRecorder::new(
        Arc::clone(&fixture.resolver),
        Arc::clone(&fixture.store),
        SettingsFeed::load(Arc::clone(&fixture.store)).expect("settings"),
        history_writer(&fixture.store, &fixture.resolver),
        fixture.publisher.clone(),
        fixture.siem.clone(),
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
        let blocked_at = Timestamp::now();
        let blocked = blocked_at.at;
        recorder.record_blocked_query(&name, Ownership::Resolved(dns_client), &[], blocked_at);
        let asker = || {
            let owners = fixture.resolver.processes().owners();
            owners
                .asker(&name, Ownership::NotFound, blocked, false)
                .owner
        };
        while asker().pid() != Some(asking.id()) {
            assert!(
                blocked.elapsed() < DNS_BLOCK_RECONCILIATION_DELAY,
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

    std::thread::sleep(DNS_BLOCK_RECONCILIATION_DELAY + Duration::from_millis(500));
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
