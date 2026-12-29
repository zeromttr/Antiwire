//! Unit tests for the flow tracker.

use super::attribution::{application_identity, is_unowned};
use super::degradation::degradation_key;
use super::persistence::should_defer_unknown_persist;

use super::*;
use crate::processor::FlowProcessor;
use crate::store::StoreFlowAdapter;
use crate::test_support;
use crate::test_support::{
    dhcp_key, dhcp_server_key, instant_of, owner, ownerless_meta, test_processor, timestamp_of,
    user_app,
};
use antiwire_events::TrafficStreamingHub;
use antiwire_tuning::FLOW_FLUSH_INTERVAL;
use futures_util::FutureExt;

use antiwire_policy::RuleEngine;
use antiwire_store::ConnectionLogQuery;
use antiwire_store::Store;
use netmetrics_core::test_support::moment;
use netmetrics_core::{CookieSource, FlowMeta, ProcessIdentity};

use antiwire_store::test_support::tempdir;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use antiwire_events::AlertKind;

const UPGRADE_PATH: &str = if cfg!(windows) {
    r"C:\apps\upgrade.exe"
} else {
    "/opt/antiwire-tests/apps/upgrade.exe"
};
const BROWSER_PATH: &str = if cfg!(windows) {
    r"C:\apps\browser.exe"
} else {
    "/opt/antiwire-tests/apps/browser.exe"
};
const CLOSE_HEAL_PATH: &str = if cfg!(windows) {
    r"C:\apps\close-heal.exe"
} else {
    "/opt/antiwire-tests/apps/close-heal.exe"
};

fn sample_key() -> FlowKey {
    test_support::sample_key(Ipv4Addr::new(203, 0, 113, 5))
}

fn store_error(message: &str) -> crate::FlowError {
    crate::FlowError::Store(antiwire_store::StoreError::Database(message.to_owned()))
}

#[test]
fn the_row_of_an_unowned_flow_is_put_off_for_the_write_delay() {
    let mut flow = active_flow();
    assert!(should_defer_unknown_persist(&flow));

    flow.heard_at -= UNOWNED_FLOW_WRITE_DELAY + Duration::from_millis(1);
    assert!(!should_defer_unknown_persist(&flow));
}

/// The periodic flush defers a young unattributed flow so the socket table can
/// name it; the shutdown flush has no later tick, so it must write the bytes.
#[test]
fn the_final_flush_writes_a_deferred_unknown_flow() {
    let written = Arc::new(Mutex::new(Vec::<NewConnectionLog>::new()));
    let sink = Arc::clone(&written);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        sink.lock().extend_from_slice(logs);
        Ok(())
    });
    let key = sample_key();
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 100,
            received: 0,
        },
    ));
    let deferred = tracker
        .active
        .lock()
        .get(&key)
        .is_some_and(should_defer_unknown_persist);
    assert!(deferred, "a fresh unattributed flow starts deferred");

    tracker.flush_active_flows().expect("periodic flush");
    assert!(written.lock().is_empty(), "the periodic flush waits");

    tracker.flush_active_flows_final().expect("final flush");
    let written = written.lock();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].bytes_sent, 100);
}

#[test]
fn zero_pid_open_never_downgrades_known_flow() {
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()));
    let key = sample_key();
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(12_345, None),
            opened: moment(1),
            cookie: None,
        },
    ));

    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(0, None),
            opened: moment(2),
            cookie: None,
        },
    ));

    assert_eq!(tracker.flow_pid_for_test(&key), Some(12_345));
}

#[test]
fn duplicate_ownerless_open_never_displaces_a_real_owner() {
    let (_dir, store) = test_support::fixture();
    let tracker = system_tracker(&store);
    let key = dhcp_key();
    let pid = 459_301;
    let (vpn_path, vpn_name) = user_app();
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(
                pid,
                Some(ProcessIdentity {
                    executable: vpn_path.to_owned(),
                    name: vpn_name.to_owned(),
                    start_ts: 0,
                    replaced: false,
                    start_key: 0,
                }),
            ),
            opened: Timestamp::now(),
            cookie: None,
        },
    ));
    let (app_id, app_path, app_name) = tracker.flow_identity_for_test(&key).expect("flow");
    assert_eq!(app_path, vpn_path);
    assert_eq!(app_name, vpn_name);

    // A stale duplicate open without owner evidence (e.g. re-emitted after
    // a backend restart) names no application and must not rewind the owner.
    tracker.handle_event(&FlowEvent::Opened(key, ownerless_meta()));
    let (still_id, still_path, still_name) = tracker.flow_identity_for_test(&key).expect("flow");
    assert_eq!(
        (still_id, still_path.as_str(), still_name.as_str()),
        (app_id, app_path.as_str(), app_name.as_str())
    );
    assert_eq!(tracker.flow_pid_for_test(&key), Some(pid));

    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 64,
            received: 0,
        },
    ));
    tracker.flush_active_flows().expect("flush active");
    tracker.flush().expect("flush");
    let page = store
        .query_connection_logs(&antiwire_store::ConnectionLogQuery::default())
        .expect("query logs");
    assert_eq!(page.logs.len(), 1);
    assert_eq!(page.logs[0].app_id, app_id);
}

#[test]
fn an_ownerless_open_does_not_block_a_later_owner() {
    let (_dir, store) = test_support::fixture();
    let tracker = system_tracker(&store);
    let key = dhcp_key();
    // An ownerless open names no application, whatever its wire shape.
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(0, None),
            opened: Timestamp::now(),
            cookie: None,
        },
    ));
    let (_, path, _) = tracker.flow_identity_for_test(&key).expect("flow");
    assert_ne!(path, "System");

    // A later real owner must still adopt: the ownerless open proved
    // nothing and blocks nothing.
    let pid = 459_401;
    let (vpn_path, vpn_name) = user_app();
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(
                pid,
                Some(ProcessIdentity {
                    executable: vpn_path.to_owned(),
                    name: vpn_name.to_owned(),
                    start_ts: 1_000,
                    replaced: false,
                    start_key: 0,
                }),
            ),
            opened: Timestamp::now(),
            cookie: None,
        },
    ));
    let (app_id, app_path, app_name) = tracker.flow_identity_for_test(&key).expect("flow");
    assert!(app_id > 0);
    assert_eq!(app_path, vpn_path);
    assert_eq!(app_name, vpn_name);
    assert_eq!(tracker.flow_pid_for_test(&key), Some(pid));
}

#[test]
fn a_system_identity_without_a_store_id_has_its_owner() {
    // A folded System identity whose store id is still pending (the
    // sighting write failed transiently) already has its owner: the id is
    // retried at flush time.
    let folded = ActiveFlow {
        app_path: "System".to_owned(),
        app_name: "system".to_owned(),
        ..active_flow()
    };
    assert!(!is_unowned(&folded));

    let empty = ActiveFlow {
        app_id: 0,
        app_path: String::new(),
        app_name: String::new(),
        ..folded
    };
    assert!(is_unowned(&empty));
}

#[test]
fn coalescing_flush_does_not_scan_or_persist_active_flows() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        writes_clone.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    });
    let key = sample_key();
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(100, None),
            opened: Timestamp::now(),
            cookie: None,
        },
    ));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 100,
            received: 200,
        },
    ));

    tracker.flush().expect("flush closed queue");

    assert!(writes.lock().expect("lock").is_empty());
    assert_eq!(tracker.tracked_flow_count(), 1);
}

#[test]
fn failed_store_write_remains_queued_for_retry() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let attempts_clone = Arc::clone(&attempts);
    let writes_clone = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        if attempts_clone.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(store_error("injected failure"));
        }
        writes_clone.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    });
    let key = sample_key();
    let meta = FlowMeta {
        owner: owner(100, None),
        opened: Timestamp::now(),
        cookie: None,
    };
    tracker.handle_event(&FlowEvent::Opened(key, meta.clone()));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 100,
            received: 200,
        },
    ));
    tracker.handle_event(&FlowEvent::Closed(key, meta));

    assert!(tracker.flush().is_err());
    tracker.flush().expect("retry succeeds");

    let writes = writes.lock().expect("lock");
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].bytes_sent, 100);
    assert_eq!(writes[0].bytes_received, 200);
}

fn system_tracker(store: &Arc<Store>) -> FlowTracker<StoreFlowAdapter> {
    let traffic_hub = TrafficStreamingHub::with_capacity(4);
    let processor = Arc::new(test_processor(Arc::clone(store), traffic_hub.clone()));
    FlowTracker::with_processor(StoreFlowAdapter::new(Arc::clone(store)), Some(processor))
}

/// A flow first heard of by its bytes is opened with no owner and counted. Its wire
/// shape alone does not make it the system's.
#[test]
fn an_ownerless_dhcp_flow_stays_unknown() {
    let (_dir, store) = test_support::fixture();
    let tracker = system_tracker(&store);
    let key = dhcp_key();

    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 317,
            received: 0,
        },
    ));

    let (_, app_path, _) = tracker.flow_identity_for_test(&key).expect("flow");
    assert_ne!(app_path, "System");
    tracker.flush_active_flows().expect("flush active");

    // The reply arrives on the same key, then the flow closes: one row.
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 0,
            received: 300,
        },
    ));
    tracker.handle_event(&FlowEvent::Closed(key, ownerless_meta()));
    tracker.flush().expect("flush");

    let page = store
        .query_connection_logs(&antiwire_store::ConnectionLogQuery::default())
        .expect("query logs");
    assert_eq!(page.logs.len(), 1);
    assert_eq!(page.logs[0].bytes_sent, 317);
    assert_eq!(page.logs[0].bytes_received, 300);
    assert!(page.logs[0].closed_at.is_some());
    assert!(
        store
            .find_application_by_name("system")
            .expect("application lookup")
            .is_none()
    );
    assert_eq!(tracker.inferred_opens(), 1, "the reply found the flow open");
}

#[tokio::test]
async fn rogue_dhcp_server_keeps_app_and_alerts() {
    let (_dir, store) = test_support::fixture();
    let traffic_hub = TrafficStreamingHub::with_capacity(4);
    let (processor, publisher) = test_support::build_processor(
        Arc::clone(&store),
        traffic_hub.clone(),
        RuleEngine::new(),
        8,
    );
    let mut events = publisher.subscribe();
    let tracker = FlowTracker::with_processor(
        StoreFlowAdapter::new(Arc::clone(&store)),
        Some(Arc::new(processor)),
    );

    let (evil_path, evil_name) = {
        #[cfg(windows)]
        {
            (r"C:\apps\evil.exe", "evil.exe")
        }
        #[cfg(not(windows))]
        {
            ("/tmp/evil.exe", "evil.exe")
        }
    };
    let key = dhcp_server_key();
    let meta = FlowMeta {
        owner: owner(
            459_202,
            Some(ProcessIdentity {
                executable: evil_path.to_owned(),
                name: evil_name.to_owned(),
                start_ts: 0,
                replaced: false,
                start_key: 0,
            }),
        ),
        opened: Timestamp::now(),
        cookie: None,
    };
    tracker.handle_event(&FlowEvent::Opened(key, meta.clone()));

    let (app_id, app_path, app_name) = tracker.flow_identity_for_test(&key).expect("flow");
    assert!(app_id > 0);
    assert_eq!(app_path, evil_path);
    assert_eq!(app_name, evil_name);

    let mut alert = None;
    for _ in 0..8 {
        match tokio::time::timeout(std::time::Duration::from_millis(50), events.recv()).await {
            Ok(Some(event)) if event.kind == AlertKind::SystemServiceImpersonation => {
                alert = Some(event);
                break;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let alert = alert.expect("impersonation alert");
    assert!(alert.message.contains("evil.exe"));
    assert!(alert.message.contains("DHCPv4 server"));

    // The persisted record keeps the real application, not System.
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 300,
            received: 0,
        },
    ));
    tracker.handle_event(&FlowEvent::Closed(key, meta));
    tracker.flush().expect("flush");
    let page = store
        .query_connection_logs(&antiwire_store::ConnectionLogQuery::default())
        .expect("query logs");
    assert_eq!(page.logs.len(), 1);
    assert_eq!(page.logs[0].app_id, app_id);
}

#[test]
fn periodic_flush_on_empty_tracker_is_noop() {
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()));
    tracker.flush_active_flows().expect("flush active");
}

#[test]
fn periodic_flush_persists_active_flow_bytes() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        writes_clone.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    });

    let key = sample_key();
    let meta = FlowMeta {
        owner: owner(100, None),
        opened: Timestamp::now(),
        cookie: None,
    };

    tracker.handle_event(&FlowEvent::Opened(key, meta));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 100,
            received: 5_000_000,
        },
    ));
    tracker.flush_active_flows().expect("flush active");

    let batch = writes.lock().expect("lock");
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].bytes_sent, 100);
    assert_eq!(batch[0].bytes_received, 5_000_000);
    assert_eq!(tracker.tracked_flow_count(), 1);
    drop(batch);

    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 50,
            received: 3_000_000,
        },
    ));
    tracker.flush_active_flows().expect("flush active again");

    let batch = writes.lock().expect("lock");
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[1].bytes_sent, 50);
    assert_eq!(batch[1].bytes_received, 3_000_000);
}

/// The skip-before-enrich filter must not strand a flow that is persisted
/// before its DNS answer arrives: a later zero-byte tick still backfills it.
#[test]
fn late_domain_still_backfills_an_already_persisted_active_flow() {
    let (_dir, store) = test_support::fixture();
    let traffic_hub = TrafficStreamingHub::with_capacity(4);
    let processor = Arc::new(test_processor(Arc::clone(&store), traffic_hub));
    let tracker =
        FlowTracker::with_processor(StoreFlowAdapter::new(Arc::clone(&store)), Some(processor));
    let key = sample_key();
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(71_004, None),
            opened: moment(1),
            cookie: None,
        },
    ));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 64,
            received: 128,
        },
    ));
    // No resolver cache entry is relied on: expire the unknown-flow
    // grace window so the provisional row is written on the first flush.
    tracker.expire_unknown_grace_for_test(&key);
    tracker
        .flush_active_flows()
        .expect("persist before the domain is known");

    // The answer arrives the way every answer does. It is what prompts the
    // flow to be looked up again: an idle flow is not retried on a timer.
    let processor = tracker.processor.as_ref().expect("processor");
    insert_dns_metadata(processor, &key, 0, "late.example");

    tracker
        .flush_active_flows()
        .expect("backfill domain on a zero-byte tick");

    let page = store
        .query_connection_logs(&antiwire_store::ConnectionLogQuery::default())
        .expect("query logs");
    assert_eq!(page.logs.len(), 1);
    assert_eq!(page.logs[0].dst_domain, "late.example (inferred)");
}

/// Builds a tracker with one attributed, already-persisted active flow.
fn enriched_flow_setup(
    pid: u32,
) -> (
    tempfile::TempDir,
    Arc<Store>,
    Arc<FlowProcessor>,
    FlowTracker<StoreFlowAdapter>,
    FlowKey,
) {
    enriched_flow_setup_with_policy(
        pid,
        timestamp_of(a_minute_ago()),
        RuleEngine::new(),
        TrafficStreamingHub::with_capacity(4),
    )
}

/// A minute ago, in Unix epoch milliseconds: a flow opened and heard of then has every DNS
/// answer from before it in, so the names the tests give it are final as they come.
fn a_minute_ago() -> u64 {
    netmetrics_core::unix_now_ms() - 60_000
}

/// [`enriched_flow_setup`], for a flow whose open event says it opened at `opened`, under
/// the rules of `engine`.
fn enriched_flow_setup_with_policy(
    pid: u32,
    opened: Timestamp,
    engine: RuleEngine,
    traffic_hub: TrafficStreamingHub,
) -> (
    tempfile::TempDir,
    Arc<Store>,
    Arc<FlowProcessor>,
    FlowTracker<StoreFlowAdapter>,
    FlowKey,
) {
    let (dir, store) = test_support::fixture();
    let processor = Arc::new(test_support::test_processor_with_policy(
        Arc::clone(&store),
        traffic_hub,
        engine,
    ));
    let tracker = FlowTracker::with_processor(
        StoreFlowAdapter::new(Arc::clone(&store)),
        Some(Arc::clone(&processor)),
    );
    let key = sample_key();
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(
                pid,
                Some(ProcessIdentity {
                    executable: UPGRADE_PATH.to_owned(),
                    name: "upgrade.exe".to_owned(),
                    start_ts: 1,
                    replaced: false,
                    start_key: 0,
                }),
            ),
            opened,
            cookie: None,
        },
    ));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 64,
            received: 128,
        },
    ));
    tracker.heard_of_for_test(&key, a_minute_ago());
    tracker.flush_active_flows().expect("persist initial bytes");
    (dir, store, processor, tracker, key)
}

fn insert_dns_metadata(processor: &FlowProcessor, key: &FlowKey, pid: u32, domain: &str) {
    insert_dns_metadata_at(processor, key, pid, domain, Timestamp::now());
}

/// [`insert_dns_metadata`], for an answer given at `observed_at`.
fn insert_dns_metadata_at(
    processor: &FlowProcessor,
    key: &FlowKey,
    pid: u32,
    domain: &str,
    observed_at: Timestamp,
) {
    processor.handle_event(&FlowEvent::DnsResolvedWithMetadata {
        attribution: if pid == 0 {
            crate::test_support::owner(0, None)
        } else {
            crate::test_support::owner(pid, None)
        },
        query: domain.to_owned(),
        answers: vec![key.remote_addr.to_string()],
        ttl_ms: 60_000,
        observed_at,
    });
}

fn single_persisted_domain(store: &Store) -> String {
    let page = store
        .query_connection_logs(&antiwire_store::ConnectionLogQuery::default())
        .expect("query logs");
    assert_eq!(page.logs.len(), 1, "one connection must map to one row");
    page.logs[0].dst_domain.clone()
}

#[test]
fn persisted_inferred_domain_upgrades_without_new_bytes() {
    let (_dir, store, processor, tracker, key) = enriched_flow_setup(71_010);
    insert_dns_metadata(&processor, &key, 0, "inferred.example");
    tracker.flush_active_flows().expect("persist inferred");
    assert_eq!(
        single_persisted_domain(&store),
        "inferred.example (inferred)"
    );

    insert_dns_metadata(&processor, &key, 71_010, "inferred.example");
    tracker
        .flush_active_flows()
        .expect("upgrade on a zero-byte tick");

    assert_eq!(
        single_persisted_domain(&store),
        "inferred.example",
        "process-scoped evidence must drop the (inferred) suffix"
    );
    assert_eq!(processor.domain_upgrade_count(), 1);
}

/// The moment `unix_ms` dates, dated by a system clock that has since been set by
/// `set_by_ms`.
fn dated_after_a_step(unix_ms: u64, set_by_ms: i64) -> Timestamp {
    let mut moment = timestamp_of(unix_ms);
    moment.unix_ms = moment.unix_ms.saturating_add_signed(set_by_ms);
    moment
}

/// How far the tests set the system clock, in milliseconds.
const STEP_MS: i64 = 60 * 60_000;

/// The system clock was set between the answer a process was given and the flow it opened a
/// second later, or before both and after the tracker dates its rows by it. The answer
/// still names the flow, and one that had expired by then still does not compete with it.
#[test]
fn a_flow_is_named_by_the_answer_just_before_it_however_the_system_clock_was_set() {
    let steps = [(0, 0), (0, STEP_MS), (0, -STEP_MS), (-STEP_MS, -STEP_MS)];
    for (pid, (answer_set_by, open_set_by)) in (71_050..).zip(steps) {
        // Ahead, so that a host just started can say what was before it.
        let opened = netmetrics_core::unix_now_ms() + 120_000;
        let (_dir, store, processor, tracker, key) = enriched_flow_setup_with_policy(
            pid,
            dated_after_a_step(opened, open_set_by),
            RuleEngine::new(),
            TrafficStreamingHub::with_capacity(4),
        );
        for (name, ago_ms) in [("expired.example", 90_000), ("valid.example", 1_000)] {
            let answered = dated_after_a_step(opened - ago_ms, answer_set_by);
            insert_dns_metadata_at(&processor, &key, pid, name, answered);
        }
        tracker.flush_active_flows().expect("flush");

        assert_eq!(
            single_persisted_domain(&store),
            "valid.example",
            "answers set by {answer_set_by} ms, flow by {open_set_by} ms"
        );
    }
}

/// The system clock was set after a process was given an answer and exited, and before
/// another process with its PID started. What the first asked for is no evidence of what
/// the second connects to, whether the answer is delivered before the start or after.
#[test]
fn a_reused_pid_takes_no_name_from_the_process_before_however_the_clock_was_set() {
    let cases = [0, STEP_MS, -STEP_MS]
        .into_iter()
        .flat_map(|set_by_ms| [(set_by_ms, false), (set_by_ms, true)]);
    for (pid, (set_by_ms, delivered_late)) in (71_060..).zip(cases) {
        let (_dir, store) = test_support::fixture();
        let hub = TrafficStreamingHub::with_capacity(4);
        let processor = Arc::new(test_processor(Arc::clone(&store), hub));
        let tracker = FlowTracker::with_processor(
            StoreFlowAdapter::new(Arc::clone(&store)),
            Some(Arc::clone(&processor)),
        );
        let key = sample_key();
        let opened = netmetrics_core::unix_now_ms();
        let answered = timestamp_of(opened - 10_000);
        let answer =
            || insert_dns_metadata_at(&processor, &key, pid, "predecessor.example", answered);
        if !delivered_late {
            answer();
        }
        let started = dated_after_a_step(opened - 5_000, set_by_ms);
        let identity = ProcessIdentity {
            executable: UPGRADE_PATH.to_owned(),
            name: "upgrade.exe".to_owned(),
            start_ts: started.unix_ms,
            replaced: false,
            start_key: 0,
        };
        assert!(processor.take_evidence(&FlowEvent::ProcessStarted {
            process: netmetrics_core::ProcessInfo {
                pid,
                identity: identity.clone(),
            },
            seen: started,
        }));
        if delivered_late {
            answer();
        }
        tracker.handle_event(&FlowEvent::Opened(
            key,
            FlowMeta {
                owner: owner(pid, Some(identity)),
                opened: dated_after_a_step(opened, set_by_ms),
                cookie: None,
            },
        ));
        tracker.flush_active_flows().expect("flush");

        assert_eq!(
            single_persisted_domain(&store),
            "predecessor.example (inferred)",
            "set by {set_by_ms} ms, delivered late: {delivered_late}"
        );
    }
}

/// The system clock was set back while a flow was open. Its row still ends no earlier than
/// it opened.
#[test]
fn a_row_ends_no_earlier_than_it_opened_when_the_clock_was_set_back() {
    let written = Arc::new(Mutex::new(Vec::<NewConnectionLog>::new()));
    let sink = Arc::clone(&written);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        sink.lock().extend_from_slice(logs);
        Ok(())
    });
    let key = sample_key();
    tracker.handle_event(&FlowEvent::Opened(key, ownerless_meta()));
    tracker
        .active
        .lock()
        .get_mut(&key)
        .expect("the flow is open")
        .opened_at += time::Duration::seconds(2);
    tracker.handle_event(&FlowEvent::Closed(key, ownerless_meta()));
    tracker.flush().expect("flush the closed flow");

    let written = written.lock();
    let [log] = written.as_slice() else {
        panic!("one row: {written:?}");
    };
    assert_eq!(log.last_seen, log.timestamp);
}

/// The regression this guards: every active flow without a confirmed name
/// was looked up again on each flush that carried bytes, and at least every
/// five seconds otherwise, for as long as it lived. In a 15-minute capture
/// 90% of 8,004 lookups found nothing, most of them repeats.
#[test]
fn an_unconfirmed_flow_is_looked_up_again_only_when_evidence_arrives_for_its_address() {
    let (_dir, store, processor, tracker, key) = enriched_flow_setup(71_040);
    let lookups = || {
        let stats = processor.domain_lookup_stats();
        stats.process_hint
            + stats.application_hint
            + stats.retained_process_hint
            + stats.retained_application_hint
            + stats.shared_hint
            + stats.address_answer
            + stats.ambiguous
            + stats.unresolved
    };
    let baseline = lookups();
    assert!(
        baseline >= 1,
        "the flow is looked up when it is first written"
    );
    assert_eq!(single_persisted_domain(&store), "");

    // Time passing and bytes moving say nothing new about the address.
    for _ in 0..5 {
        tracker.handle_event(&FlowEvent::Bytes(
            key,
            ByteDelta {
                sent: 10,
                received: 10,
            },
        ));
        tracker.flush_active_flows().expect("persist bytes");
    }
    assert_eq!(lookups(), baseline, "no lookup without new evidence");

    // Nor does an answer for some other address.
    let mut elsewhere = key;
    elsewhere.remote_addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    insert_dns_metadata(&processor, &elsewhere, 71_040, "elsewhere.example");
    tracker.flush_active_flows().expect("flush");
    assert_eq!(lookups(), baseline);

    // An answer for its address, from another process, names it by inference.
    insert_dns_metadata(&processor, &key, 71_041, "site.example");
    tracker.flush_active_flows().expect("flush");
    assert_eq!(lookups(), baseline + 1);
    assert_eq!(single_persisted_domain(&store), "site.example (inferred)");
    tracker.flush_active_flows().expect("flush");
    assert_eq!(
        lookups(),
        baseline + 1,
        "and that settles it until more arrives"
    );

    // One from its own process confirms it, after which it is never looked up.
    insert_dns_metadata(&processor, &key, 71_040, "site.example");
    tracker.flush_active_flows().expect("flush");
    assert_eq!(lookups(), baseline + 2);
    assert_eq!(single_persisted_domain(&store), "site.example");
    insert_dns_metadata(&processor, &key, 71_041, "other.example");
    tracker.flush_active_flows().expect("flush");
    assert_eq!(lookups(), baseline + 2);
}

/// A flow whose own names competed when it opened is named once those names
/// are all in, and is then left alone however much more arrives for its address.
#[test]
fn a_flow_whose_names_competed_is_not_looked_up_again_once_settled() {
    let pid = 71_050;
    let (_dir, store, processor, tracker, first) = enriched_flow_setup(pid);
    let lookups = || {
        let stats = processor.domain_lookup_stats();
        (
            stats.nearest_hint,
            stats.ambiguous + stats.unresolved + stats.address_answer,
        )
    };
    let now_ms = netmetrics_core::unix_now_ms();
    let opened_at = now_ms - 10_000;
    let mut key = first;
    key.remote_addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50));
    key.local_port = first.local_port + 1;
    let hint = |from: u32, query: &str, observed_at| {
        processor.handle_event(&FlowEvent::DnsResolvedWithMetadata {
            attribution: crate::test_support::owner(from, None),
            query: query.to_owned(),
            answers: vec![key.remote_addr.to_string()],
            ttl_ms: 300_000,
            observed_at: timestamp_of(observed_at),
        });
    };
    hint(pid, "earlier.example", opened_at - 60_000);
    hint(pid, "just-asked.example", opened_at - 100);

    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(
                pid,
                Some(ProcessIdentity {
                    executable: UPGRADE_PATH.to_owned(),
                    name: "upgrade.exe".to_owned(),
                    start_ts: 1,
                    replaced: false,
                    start_key: 0,
                }),
            ),
            opened: timestamp_of(opened_at),
            cookie: None,
        },
    ));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 64,
            received: 128,
        },
    ));
    tracker.heard_of_for_test(&key, opened_at);
    let before = lookups();
    tracker.flush_active_flows().expect("persist the flow");
    assert_eq!(
        lookups().0,
        before.0 + 1,
        "named by the name just asked for"
    );
    let domains: Vec<String> = store
        .query_connection_logs(&antiwire_store::ConnectionLogQuery::default())
        .expect("query logs")
        .logs
        .into_iter()
        .map(|log| log.dst_domain)
        .collect();
    assert!(
        domains.contains(&"just-asked.example (inferred)".to_owned()),
        "{domains:?}"
    );

    // More evidence for the address, from its own process and from another.
    let settled = lookups();
    hint(pid, "asked-much-later.example", now_ms);
    hint(pid + 1, "someone-else.example", now_ms);
    for _ in 0..3 {
        tracker.flush_active_flows().expect("flush");
    }
    assert_eq!(lookups(), settled, "a settled name is not looked up again");
}

/// A second flow of `pid` to an address of its own, opened at `opened_at` by its open event
/// and heard of at `heard_ms`, with its first row written.
fn flow_opened_ago(
    tracker: &FlowTracker<StoreFlowAdapter>,
    first: FlowKey,
    pid: u32,
    opened_at: u64,
    heard_ms: u64,
) -> FlowKey {
    let mut key = first;
    key.remote_addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90));
    key.local_port = first.local_port + 1;
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(
                pid,
                Some(ProcessIdentity {
                    executable: UPGRADE_PATH.to_owned(),
                    name: "upgrade.exe".to_owned(),
                    start_ts: 1,
                    replaced: false,
                    start_key: 0,
                }),
            ),
            opened: timestamp_of(opened_at),
            cookie: None,
        },
    ));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 64,
            received: 128,
        },
    ));
    tracker.heard_of_for_test(&key, heard_ms);
    tracker.flush_active_flows().expect("first write");
    key
}

fn hint_at(processor: &FlowProcessor, key: &FlowKey, pid: u32, query: &str, observed_at: u64) {
    processor.handle_event(&FlowEvent::DnsResolvedWithMetadata {
        attribution: crate::test_support::owner(pid, None),
        query: query.to_owned(),
        answers: vec![key.remote_addr.to_string()],
        ttl_ms: 300_000,
        observed_at: timestamp_of(observed_at),
    });
}

fn domain_of(store: &Store, key: &FlowKey) -> String {
    let mut rows: Vec<_> = store
        .query_connection_logs(&antiwire_store::ConnectionLogQuery::default())
        .expect("query logs")
        .logs
        .into_iter()
        .filter(|log| log.dst_ip == key.remote_addr.to_string())
        .collect();
    assert_eq!(rows.len(), 1, "one connection must map to one row");
    rows.remove(0).dst_domain
}

/// The regression this guards: a flow is looked up within a tenth of a second
/// of opening, and a confirmed answer was final. A DNS-Client event can be
/// delivered a second after it was stamped, so a flow whose process already
/// held another name for the address kept that name, though the hint for the
/// name it had just asked for was stamped before it opened.
#[test]
fn a_hint_from_before_the_opening_that_arrives_late_corrects_a_confirmed_name() {
    let pid = 71_090;
    let (_dir, store, processor, tracker, first) = enriched_flow_setup(pid);
    let opened_at = netmetrics_core::unix_now_ms() - 300;
    let mut address = first;
    address.remote_addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90));
    hint_at(
        &processor,
        &address,
        pid,
        "earlier.example",
        opened_at - 60_000,
    );
    let key = flow_opened_ago(&tracker, first, pid, opened_at, opened_at);
    assert_eq!(
        domain_of(&store, &key),
        "earlier.example",
        "the only name known when the flow is first written"
    );

    hint_at(&processor, &key, pid, "just-asked.example", opened_at - 100);
    tracker.flush_active_flows().expect("flush");
    assert_eq!(domain_of(&store, &key), "just-asked.example (inferred)");

    // A name asked for after the flow opened says nothing about it.
    let lookups = processor.domain_lookup_stats().nearest_hint;
    hint_at(
        &processor,
        &key,
        pid,
        "asked-later.example",
        netmetrics_core::unix_now_ms(),
    );
    tracker.flush_active_flows().expect("flush");
    assert_eq!(domain_of(&store, &key), "just-asked.example (inferred)");
    assert_eq!(
        processor.domain_lookup_stats().nearest_hint,
        lookups + 1,
        "though while the name is provisional it is looked at"
    );
}

/// The same where the system clock was set an hour ahead after the flow's events were given
/// their times: whether a hint from before the opening may still arrive is judged from when
/// the tracker heard of the flow, which no clock being set moves.
#[test]
fn a_late_hint_corrects_a_confirmed_name_when_the_clock_was_set_ahead() {
    let pid = 71_093;
    let (_dir, store, processor, tracker, first) = enriched_flow_setup(pid);
    let heard_ms = netmetrics_core::unix_now_ms() - 300;
    let opened_at = heard_ms - 60 * 60_000;
    let mut address = first;
    address.remote_addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90));
    hint_at(
        &processor,
        &address,
        pid,
        "earlier.example",
        opened_at - 60_000,
    );
    let key = flow_opened_ago(&tracker, first, pid, opened_at, heard_ms);
    assert_eq!(domain_of(&store, &key), "earlier.example");

    hint_at(&processor, &key, pid, "just-asked.example", opened_at - 100);
    tracker.flush_active_flows().expect("flush");
    assert_eq!(domain_of(&store, &key), "just-asked.example (inferred)");
}

/// Where the system clock was set back an hour after the flow's events were given their
/// times, a confirmed name is final once the hints from before the opening have had their
/// time to arrive after the tracker heard of the flow, not an hour later.
#[test]
fn a_confirmed_name_is_final_soon_after_it_was_heard_of_when_the_clock_was_set_back() {
    let pid = 71_094;
    let (_dir, store, processor, tracker, first) = enriched_flow_setup(pid);
    let heard_ms = netmetrics_core::unix_now_ms() - 10_000;
    let opened_at = heard_ms + 60 * 60_000;
    let mut address = first;
    address.remote_addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90));
    hint_at(
        &processor,
        &address,
        pid,
        "earlier.example",
        opened_at - 60_000,
    );
    let key = flow_opened_ago(&tracker, first, pid, opened_at, heard_ms);
    assert_eq!(domain_of(&store, &key), "earlier.example");

    hint_at(&processor, &key, pid, "just-asked.example", opened_at - 100);
    tracker.flush_active_flows().expect("flush");
    assert_eq!(domain_of(&store, &key), "earlier.example");
}

/// The same for a flow that closed before the hint arrived: no log follows
/// the one that closes a row, so the correction is written to the row itself.
#[test]
fn a_hint_from_before_the_opening_that_arrives_after_the_close_corrects_the_row() {
    let pid = 71_091;
    let (_dir, store, processor, tracker, first) = enriched_flow_setup(pid);
    let opened_at = netmetrics_core::unix_now_ms() - 300;
    let mut address = first;
    address.remote_addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90));
    hint_at(
        &processor,
        &address,
        pid,
        "earlier.example",
        opened_at - 60_000,
    );
    let key = flow_opened_ago(&tracker, first, pid, opened_at, opened_at);
    tracker.handle_event(&FlowEvent::Closed(
        key,
        FlowMeta {
            owner: owner(pid, None),
            opened: timestamp_of(opened_at),
            cookie: None,
        },
    ));
    // The hint arrives before the log that closes the row has been written.
    // That log carries the name the flow closed with, so the correction has
    // to wait for it, or the log would put the old name back.
    hint_at(&processor, &key, pid, "just-asked.example", opened_at - 100);
    tracker.flush_active_flows().expect("flush");
    assert_eq!(domain_of(&store, &key), "earlier.example");
    tracker.flush().expect("flush the closed flow");
    assert_eq!(domain_of(&store, &key), "earlier.example");

    tracker.flush_active_flows().expect("flush");
    assert_eq!(domain_of(&store, &key), "just-asked.example (inferred)");
    assert_eq!(processor.domain_lookup_stats().late_upgrades, 1);
}

/// A flow opened ten seconds ago whose only name, `opened-with.example`, is
/// confirmed and past correcting, and a hint for `just-asked.example` stamped
/// before the opening. Recording that hint now dates it far too late; the
/// caller says when it really arrived. Returns the flow and when it opened.
fn settled_flow_and_a_hint_from_before_it_opened(
    pid: u32,
) -> (
    tempfile::TempDir,
    Arc<Store>,
    Arc<FlowProcessor>,
    FlowTracker<StoreFlowAdapter>,
    FlowKey,
    u64,
) {
    let (dir, store, processor, tracker, first) = enriched_flow_setup(pid);
    let opened_at = netmetrics_core::unix_now_ms() - 10_000;
    let mut address = first;
    address.remote_addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90));
    hint_at(
        &processor,
        &address,
        pid,
        "opened-with.example",
        opened_at - 60_000,
    );
    let key = flow_opened_ago(&tracker, first, pid, opened_at, opened_at);
    assert_eq!(domain_of(&store, &key), "opened-with.example");
    hint_at(&processor, &key, pid, "just-asked.example", opened_at - 100);
    (dir, store, processor, tracker, key, opened_at)
}

/// The regression this guards: evidence was dated when a flush noticed it,
/// not when it arrived. A hint that arrived just inside the time a name can
/// be corrected in, with the next flush just outside it, found the name
/// already final.
#[test]
fn evidence_that_arrived_in_time_corrects_a_name_however_late_the_flush() {
    let (_dir, store, processor, tracker, key, opened_at) =
        settled_flow_and_a_hint_from_before_it_opened(71_093);
    // The hint arrived three seconds after the opening, and no flush has
    // run since.
    processor.note_named_at([key.remote_addr], instant_of(opened_at + 3_000));

    tracker.flush_active_flows().expect("flush");
    assert_eq!(domain_of(&store, &key), "just-asked.example (inferred)");
}

/// The same for a flow that closes before the next flush: nothing has told
/// it of the evidence yet, and no later flush will find it to tell.
#[test]
fn evidence_that_arrived_in_time_corrects_a_flow_that_closes_before_the_flush() {
    let pid = 71_094;
    let (_dir, store, processor, tracker, key, opened_at) =
        settled_flow_and_a_hint_from_before_it_opened(pid);
    processor.note_named_at([key.remote_addr], instant_of(opened_at + 3_000));

    tracker.handle_event(&FlowEvent::Closed(
        key,
        FlowMeta {
            owner: owner(pid, None),
            opened: timestamp_of(opened_at),
            cookie: None,
        },
    ));
    tracker.flush().expect("flush the closed flow");
    assert_eq!(domain_of(&store, &key), "just-asked.example (inferred)");
}

/// A confirmed name that every hint from the opening has had time to
/// contradict is final: what arrives later is not even looked at.
#[test]
fn a_confirmed_name_is_final_once_every_hint_from_the_opening_is_in() {
    let pid = 71_092;
    let (_dir, store, processor, tracker, first) = enriched_flow_setup(pid);
    let now_ms = netmetrics_core::unix_now_ms();
    let opened_at = now_ms - 10_000;
    let mut address = first;
    address.remote_addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90));
    hint_at(
        &processor,
        &address,
        pid,
        "opened-with.example",
        opened_at - 1_000,
    );
    let key = flow_opened_ago(&tracker, first, pid, opened_at, opened_at);
    assert_eq!(domain_of(&store, &key), "opened-with.example");

    let lookups = processor.domain_lookup_stats().process_hint;
    // Stamped before the opening, but far too late to be believed in time.
    hint_at(
        &processor,
        &key,
        pid,
        "stale-arrival.example",
        opened_at - 100,
    );
    hint_at(&processor, &key, pid, "asked-later.example", now_ms);
    for _ in 0..3 {
        tracker.flush_active_flows().expect("flush");
    }
    assert_eq!(domain_of(&store, &key), "opened-with.example");
    let stats = processor.domain_lookup_stats();
    assert_eq!(
        (stats.process_hint, stats.nearest_hint, stats.ambiguous),
        (lookups, 0, 0),
        "a final name is not looked up again"
    );
}

/// The regression this guards: a short connection closed before the ETW
/// hint naming it for its own process arrived, about a second later, so its
/// closed row kept an inferred name for good.
#[test]
fn a_late_hint_for_the_process_confirms_a_closed_row() {
    let (_dir, store, processor, tracker, key) = enriched_flow_setup(71_030);
    insert_dns_metadata(&processor, &key, 0, "late.example");
    tracker.handle_event(&FlowEvent::Closed(
        key,
        FlowMeta {
            owner: owner(71_030, None),
            opened: moment(1),
            cookie: None,
        },
    ));
    tracker.flush().expect("flush closed flow");
    assert_eq!(single_persisted_domain(&store), "late.example (inferred)");

    insert_dns_metadata(&processor, &key, 71_031, "other-process.example");
    tracker.flush_active_flows().expect("flush");
    assert_eq!(
        single_persisted_domain(&store),
        "late.example (inferred)",
        "another process's hint must not confirm the row"
    );

    insert_dns_metadata(&processor, &key, 71_030, "late.example");
    tracker.flush_active_flows().expect("flush");
    assert_eq!(single_persisted_domain(&store), "late.example");
    assert_eq!(processor.domain_lookup_stats().late_upgrades, 1);
}

fn domain_upgrade_blocking_engine() -> RuleEngine {
    let mut builder = antiwire_policy::BlocklistBuilder::new(10);
    builder.add_from_list("upgrade_test", "upgrade-blocked.example");
    let mut engine = RuleEngine::new();
    engine.publish_blocklist(builder.prepare().expect("prepare blocklist"));
    engine
}

#[test]
fn domain_upgrade_without_new_bytes_preserves_observed_allowed_action() {
    let (_dir, store, processor, tracker, key) = enriched_flow_setup_with_policy(
        71_017,
        timestamp_of(a_minute_ago()),
        domain_upgrade_blocking_engine(),
        TrafficStreamingHub::with_capacity(4),
    );
    insert_dns_metadata(&processor, &key, 0, "before-upgrade.example");
    tracker
        .flush_active_flows()
        .expect("persist inferred domain");

    insert_dns_metadata(&processor, &key, 71_017, "upgrade-blocked.example");
    tracker
        .flush_active_flows()
        .expect("upgrade without new bytes");

    let page = store
        .query_connection_logs(&antiwire_store::ConnectionLogQuery::default())
        .expect("query logs");
    assert_eq!(page.logs.len(), 1);
    let log = &page.logs[0];
    assert_eq!(log.dst_domain, "upgrade-blocked.example");
    assert_eq!(log.blocklist_names, "upgrade_test");
    assert_eq!((log.bytes_sent, log.bytes_received), (64, 128));
    assert_eq!(
        log.action_taken, "ALLOWED",
        "observed transferred bytes survive metadata-only updates"
    );
}

#[tokio::test]
async fn close_after_flushed_bytes_publishes_observed_allowed_action() {
    let traffic_hub = TrafficStreamingHub::with_capacity(4);
    let (_dir, _store, processor, tracker, key) = enriched_flow_setup_with_policy(
        71_018,
        timestamp_of(a_minute_ago()),
        domain_upgrade_blocking_engine(),
        traffic_hub.clone(),
    );
    insert_dns_metadata(&processor, &key, 71_018, "upgrade-blocked.example");
    let mut subscription = traffic_hub.subscribe();
    tracker.handle_event(&FlowEvent::Closed(
        key,
        FlowMeta {
            owner: owner(71_018, None),
            opened: moment(1),
            cookie: None,
        },
    ));
    tracker.flush().expect("flush closed flow");

    let event = tokio::time::timeout(Duration::from_secs(1), subscription.recv())
        .await
        .expect("close publication timeout")
        .expect("close event");
    assert_eq!(
        event.action, "ALLOWED",
        "closing after a byte flush must not imply blocking"
    );
    assert_eq!((event.bytes_sent, event.bytes_received), (64, 128));
}

#[test]
fn inferred_domain_is_replaced_by_a_different_confirmed_domain() {
    let (_dir, store, processor, tracker, key) = enriched_flow_setup(71_011);
    insert_dns_metadata(&processor, &key, 0, "first.example");
    tracker.flush_active_flows().expect("persist inferred");

    insert_dns_metadata(&processor, &key, 71_011, "second.example");
    tracker.flush_active_flows().expect("replace inferred");

    assert_eq!(single_persisted_domain(&store), "second.example");
    assert_eq!(processor.domain_upgrade_count(), 1);
}

#[test]
fn shared_evidence_never_upgrades_an_inferred_domain() {
    let (_dir, store, processor, tracker, key) = enriched_flow_setup(71_012);
    insert_dns_metadata(&processor, &key, 0, "shared.example");
    tracker.flush_active_flows().expect("persist inferred");

    // Another shared answer, even for a different name, is the same tier.
    insert_dns_metadata(&processor, &key, 0, "other.example");
    tracker.flush_active_flows().expect("zero-byte tick");

    assert_eq!(single_persisted_domain(&store), "shared.example (inferred)");
    assert_eq!(processor.domain_upgrade_count(), 0);
}

#[test]
fn evidence_for_another_pid_never_upgrades_an_inferred_domain() {
    let (_dir, store, processor, tracker, key) = enriched_flow_setup(71_013);
    insert_dns_metadata(&processor, &key, 0, "shared.example");
    tracker.flush_active_flows().expect("persist inferred");

    insert_dns_metadata(&processor, &key, 999_999, "process.example");
    tracker.flush_active_flows().expect("zero-byte tick");

    assert_eq!(single_persisted_domain(&store), "shared.example (inferred)");
    assert_eq!(processor.domain_upgrade_count(), 0);
}

#[test]
fn an_existing_confirmed_domain_remains_stable() {
    let (_dir, store, processor, tracker, key) = enriched_flow_setup(71_014);
    insert_dns_metadata(&processor, &key, 71_014, "stable.example");
    tracker.flush_active_flows().expect("persist confirmed");
    assert_eq!(single_persisted_domain(&store), "stable.example");

    insert_dns_metadata(&processor, &key, 0, "later.example");
    tracker.flush_active_flows().expect("zero-byte tick");

    assert_eq!(single_persisted_domain(&store), "stable.example");
    assert_eq!(processor.domain_upgrade_count(), 0);
}

#[test]
fn repeated_identical_evidence_produces_no_extra_write() {
    let (_dir, store) = test_support::fixture();
    let processor = Arc::new(test_processor(
        Arc::clone(&store),
        TrafficStreamingHub::with_capacity(4),
    ));
    let writes = Arc::new(AtomicUsize::new(0));
    let real = Arc::clone(&store);
    let counter = Arc::clone(&writes);
    let tracker = FlowTracker::with_processor(
        move |logs: &[NewConnectionLog]| {
            counter.fetch_add(1, Ordering::SeqCst);
            real.insert_connection_logs(logs).map_err(Into::into)
        },
        Some(Arc::clone(&processor)),
    );
    let key = sample_key();
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(
                71_015,
                Some(ProcessIdentity {
                    executable: UPGRADE_PATH.to_owned(),
                    name: "upgrade.exe".to_owned(),
                    start_ts: 1,
                    replaced: false,
                    start_key: 0,
                }),
            ),
            opened: moment(1),
            cookie: None,
        },
    ));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 64,
            received: 128,
        },
    ));
    insert_dns_metadata(&processor, &key, 0, "repeat.example");
    tracker.flush_active_flows().expect("persist inferred");
    assert_eq!(writes.load(Ordering::SeqCst), 1);
    assert_eq!(single_persisted_domain(&store), "repeat.example (inferred)");

    insert_dns_metadata(&processor, &key, 0, "repeat.example");
    tracker.flush_active_flows().expect("zero-byte tick");

    assert_eq!(
        writes.load(Ordering::SeqCst),
        1,
        "identical evidence must not rewrite the row"
    );
    assert_eq!(processor.domain_upgrade_count(), 0);
}

/// The collector publishes an answer as shared when its completion arrives
/// before the request that names the caller, and again for the process once
/// the request supplies it. That later answer must be able to correct an
/// already-persisted inferred domain.
#[test]
fn recovered_process_caller_triggers_persisted_domain_upgrade() {
    let (_dir, store, processor, tracker, key) = enriched_flow_setup(71_016);
    insert_dns_metadata(&processor, &key, 0, "recovered.example");
    tracker.flush_active_flows().expect("persist inferred");
    assert_eq!(
        single_persisted_domain(&store),
        "recovered.example (inferred)"
    );

    insert_dns_metadata(&processor, &key, 71_016, "recovered.example");
    tracker
        .flush_active_flows()
        .expect("upgrade the persisted domain");

    assert_eq!(single_persisted_domain(&store), "recovered.example");
    assert_eq!(processor.domain_upgrade_count(), 1);
}

#[test]
fn batches_closed_flow_writes() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let store = move |logs: &[NewConnectionLog]| {
        writes_clone.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    };

    let tracker = FlowTracker::new(store);
    let key = sample_key();
    let meta = FlowMeta {
        owner: owner(100, None),
        opened: Timestamp::now(),
        cookie: None,
    };

    tracker.handle_event(&FlowEvent::Opened(key, meta.clone()));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 200,
            received: 50,
        },
    ));
    tracker.handle_event(&FlowEvent::Closed(key, meta));
    tracker.flush().expect("flush");

    let batch = writes.lock().expect("lock");
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].bytes_sent, 200);
    assert_eq!(batch[0].bytes_received, 50);
    assert_eq!(batch[0].dst_port, 443);
}

#[test]
fn active_count_tracks_open_and_closed_flows() {
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()));
    let key_a = sample_key();
    let key_b = FlowKey {
        local_port: 50_001,
        ..sample_key()
    };
    let meta = FlowMeta {
        owner: owner(100, None),
        opened: Timestamp::now(),
        cookie: None,
    };

    assert_eq!(tracker.tracked_flow_count(), 0);

    tracker.handle_event(&FlowEvent::Opened(key_a, meta.clone()));
    tracker.handle_event(&FlowEvent::Opened(key_b, meta.clone()));
    assert_eq!(tracker.tracked_flow_count(), 2);

    tracker.handle_event(&FlowEvent::Closed(key_a, meta.clone()));
    assert_eq!(tracker.tracked_flow_count(), 1);

    tracker.handle_event(&FlowEvent::Closed(key_b, meta));
    assert_eq!(tracker.tracked_flow_count(), 0);
}

#[test]
fn active_application_count_counts_distinct_owned_apps() {
    let (_dir, store) = test_support::fixture();
    let tracker = system_tracker(&store);
    let (vpn_path, vpn_name) = user_app();
    let owned = |pid: u32| FlowMeta {
        owner: owner(
            pid,
            Some(ProcessIdentity {
                executable: vpn_path.to_owned(),
                name: vpn_name.to_owned(),
                start_ts: 0,
                replaced: false,
                start_key: 0,
            }),
        ),
        opened: Timestamp::now(),
        cookie: None,
    };
    let key = |port: u16| FlowKey {
        local_port: port,
        ..sample_key()
    };

    assert_eq!(tracker.active_application_count(), 0);

    // Two connections from one application count once.
    tracker.handle_event(&FlowEvent::Opened(key(50_010), owned(459_401)));
    tracker.handle_event(&FlowEvent::Opened(key(50_011), owned(459_401)));
    assert_eq!(tracker.tracked_flow_count(), 2);
    assert_eq!(tracker.active_application_count(), 1);

    // A flow with no owner evidence is not an application.
    tracker.handle_event(&FlowEvent::Opened(key(50_012), ownerless_meta()));
    assert_eq!(tracker.active_application_count(), 1);

    tracker.handle_event(&FlowEvent::Closed(key(50_010), owned(459_401)));
    assert_eq!(tracker.active_application_count(), 1);
    tracker.handle_event(&FlowEvent::Closed(key(50_011), owned(459_401)));
    assert_eq!(tracker.active_application_count(), 0);
}

#[test]
fn active_applications_group_live_flows_and_keep_closed_bytes() {
    let (_dir, store) = test_support::fixture();
    let tracker = system_tracker(&store);
    let (vpn_path, vpn_name) = user_app();
    let owned = |pid: u32| FlowMeta {
        owner: owner(
            pid,
            Some(ProcessIdentity {
                executable: vpn_path.to_owned(),
                name: vpn_name.to_owned(),
                start_ts: 0,
                replaced: false,
                start_key: 0,
            }),
        ),
        opened: Timestamp::now(),
        cookie: None,
    };
    let key = |port: u16| FlowKey {
        local_port: port,
        ..sample_key()
    };
    let bytes = |sent: u64, received: u64| ByteDelta { sent, received };

    assert_eq!(tracker.active_applications(), []);

    tracker.handle_event(&FlowEvent::Opened(key(50_020), owned(459_402)));
    tracker.handle_event(&FlowEvent::Opened(key(50_021), owned(459_402)));
    tracker.handle_event(&FlowEvent::Opened(key(50_022), ownerless_meta()));
    tracker.handle_event(&FlowEvent::Bytes(key(50_020), bytes(100, 1_000)));
    tracker.handle_event(&FlowEvent::Bytes(key(50_021), bytes(10, 20)));

    let apps = tracker.active_applications();
    assert_eq!(apps.len(), 1, "the ownerless flow is not an application");
    let app = &apps[0];
    assert_eq!(app.connection_count, 2);
    assert_eq!((app.total_sent, app.total_received), (110, 1_020));
    // Both flows share one destination IP until a domain is known.
    assert_eq!(app.destination_count, 1);
    assert_eq!(
        app.top_destinations,
        vec![sample_key().remote_addr.to_string()]
    );

    // Closing a connection keeps its bytes in the running total.
    tracker.handle_event(&FlowEvent::Closed(key(50_020), owned(459_402)));
    let apps = tracker.active_applications();
    assert_eq!(apps[0].connection_count, 1);
    assert_eq!((apps[0].total_sent, apps[0].total_received), (110, 1_020));

    tracker.handle_event(&FlowEvent::Closed(key(50_021), owned(459_402)));
    assert_eq!(tracker.active_applications(), []);
}

/// A connection that is no longer established is not one of its application's
/// connections any more, but stays the application's until it closes: what it
/// still receives is the application's, and its row is written once.
#[test]
fn a_finishing_flow_is_not_counted_and_keeps_its_bytes() {
    let (_dir, store) = test_support::fixture();
    let tracker = system_tracker(&store);
    let (vpn_path, vpn_name) = user_app();
    let owned = FlowMeta {
        owner: owner(
            459_403,
            Some(ProcessIdentity {
                executable: vpn_path.to_owned(),
                name: vpn_name.to_owned(),
                start_ts: 0,
                replaced: false,
                start_key: 0,
            }),
        ),
        opened: Timestamp::now(),
        cookie: None,
    };
    let key = |port: u16| FlowKey {
        local_port: port,
        ..sample_key()
    };
    let received = |received: u64| ByteDelta { sent: 0, received };

    tracker.handle_event(&FlowEvent::Opened(key(50_030), owned.clone()));
    tracker.handle_event(&FlowEvent::Opened(key(50_031), owned.clone()));
    tracker.handle_event(&FlowEvent::Bytes(key(50_030), received(100)));
    assert_eq!(tracker.active_applications()[0].connection_count, 2);

    tracker.handle_event(&FlowEvent::Finishing(key(50_030)));
    tracker.handle_event(&FlowEvent::Bytes(key(50_030), received(900)));
    let apps = tracker.active_applications();
    assert_eq!(apps[0].connection_count, 1);
    assert_eq!(apps[0].total_received, 1_000);
    assert_eq!(
        tracker.active.lock().len(),
        2,
        "no flow was opened for the bytes"
    );

    // A later update of the flow's owner does not make it a connection again.
    tracker.handle_event(&FlowEvent::Opened(key(50_030), owned.clone()));
    assert_eq!(tracker.active_applications()[0].connection_count, 1);

    tracker.handle_event(&FlowEvent::Closed(key(50_031), owned.clone()));
    let apps = tracker.active_applications();
    assert_eq!(apps.len(), 1, "the application is still receiving");
    assert_eq!(apps[0].connection_count, 0);

    tracker.handle_event(&FlowEvent::Closed(key(50_030), owned));
    assert_eq!(tracker.active_applications(), []);
}

#[test]
fn application_identity_skips_unattributed_owners() {
    let (vpn_path, vpn_name) = user_app();
    assert!(application_identity(vpn_path, vpn_name).is_some());
    let unknown = crate::process_resolver::UNKNOWN_APP_NAME.to_uppercase();
    for (path, name) in [("", "vpn.exe"), ("  ", "vpn.exe"), (vpn_path, &unknown)] {
        assert_eq!(application_identity(path, name), None);
    }
}

#[test]
fn application_flows_return_only_the_named_application() {
    let (_dir, store) = test_support::fixture();
    let tracker = system_tracker(&store);
    let (vpn_path, vpn_name) = user_app();
    let owned = |path: &str, name: &str, pid: u32| FlowMeta {
        owner: owner(
            pid,
            Some(ProcessIdentity {
                executable: path.to_owned(),
                name: name.to_owned(),
                start_ts: 0,
                replaced: false,
                start_key: 0,
            }),
        ),
        opened: Timestamp::now(),
        cookie: None,
    };
    let key = |port: u16| FlowKey {
        local_port: port,
        ..sample_key()
    };

    assert_eq!(tracker.application_flows(vpn_path), []);

    tracker.handle_event(&FlowEvent::Opened(
        key(50_030),
        owned(vpn_path, vpn_name, 459_403),
    ));
    tracker.handle_event(&FlowEvent::Opened(
        key(50_031),
        owned(vpn_path, vpn_name, 459_403),
    ));
    tracker.handle_event(&FlowEvent::Opened(
        key(50_032),
        owned("/opt/antiwire-tests/apps/other.exe", "other.exe", 459_404),
    ));
    tracker.handle_event(&FlowEvent::Opened(key(50_033), ownerless_meta()));

    let mut ports: Vec<u16> = tracker
        .application_flows(vpn_path)
        .iter()
        .map(|flow| flow.local_port)
        .collect();
    ports.sort_unstable();
    assert_eq!(ports, vec![50_030, 50_031]);

    let other_case = vpn_path.to_ascii_uppercase();
    assert_eq!(
        tracker.application_flows(&other_case).len() == 2,
        cfg!(windows),
        "paths compare case-insensitively on Windows only"
    );
    assert_eq!(tracker.application_flows(""), [] as [FlowKey; 0]);
    assert_eq!(tracker.application_flows("  "), [] as [FlowKey; 0]);
}

#[test]
fn inferred_flow_persists_as_unknown_no_owner_not_app_id_zero() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let (_dir, store) = test_support::fixture();

    let traffic_hub = TrafficStreamingHub::with_capacity(4);
    let processor = Arc::new(test_processor(store.clone(), traffic_hub));
    let unknown_app_id = processor.unknown_no_owner().0;
    assert!(unknown_app_id > 0);

    let tracker = FlowTracker::with_processor(
        move |logs: &[NewConnectionLog]| {
            writes_clone.lock().expect("lock").extend_from_slice(logs);
            Ok(())
        },
        Some(processor),
    );

    let key = sample_key();
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 400,
            received: 800,
        },
    ));
    tracker.handle_event(&FlowEvent::Closed(
        key,
        FlowMeta {
            owner: owner(0, None),
            opened: Timestamp::now(),
            cookie: None,
        },
    ));
    tracker.flush().expect("flush");

    let batch = writes.lock().expect("lock");
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].app_id, unknown_app_id);
    assert_eq!(batch[0].bytes_sent, 400);
    assert_eq!(batch[0].bytes_received, 800);
    assert_eq!(batch[0].src_ip, key.local_addr.to_string());
    assert_eq!(batch[0].src_port, i32::from(key.local_port));
    assert_eq!(batch[0].dst_ip, key.remote_addr.to_string());
    assert_eq!(batch[0].dst_port, i32::from(key.remote_port));
    assert_eq!(batch[0].protocol, "TCP");
    assert_eq!(batch[0].action_taken, "ALLOWED");
}

#[test]
fn unattributed_flow_still_surfaces_as_unknown_in_persisted_logs() {
    let (_dir, store) = test_support::fixture();
    let traffic_hub = TrafficStreamingHub::with_capacity(4);
    let processor = Arc::new(test_processor(Arc::clone(&store), traffic_hub));
    let unknown = processor.unknown_no_owner();
    let tracker =
        FlowTracker::with_processor(StoreFlowAdapter::new(Arc::clone(&store)), Some(processor));

    // Port 443: no system signature matches, so this stays the unknown path.
    let key = FlowKey {
        protocol: Protocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        local_port: 52_946,
        remote_addr: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
        remote_port: 443,
        sharer: 0,
    };
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 80,
            received: 240,
        },
    ));
    tracker.handle_event(&FlowEvent::Closed(
        key,
        FlowMeta {
            owner: owner(0, None),
            opened: Timestamp::now(),
            cookie: None,
        },
    ));
    tracker.flush().expect("flush");

    let page = store
        .query_connection_logs(&antiwire_store::ConnectionLogQuery::default())
        .expect("query logs");
    assert_eq!(page.logs.len(), 1, "the flow must still be persisted");
    assert_eq!(page.logs[0].app_id, unknown.0);
    assert_eq!(page.logs[0].src_ip, "192.0.2.10");
    assert_eq!(page.logs[0].src_port, 52_946);
    assert_eq!(page.logs[0].dst_ip, "9.9.9.9");
    assert_eq!(page.logs[0].dst_port, 443);
    assert_eq!(page.logs[0].bytes_sent, 80);
    assert_eq!(page.logs[0].bytes_received, 240);

    let summaries = store
        .query_application_log_summaries(&antiwire_store::ApplicationLogSummaryQuery::default())
        .expect("query summaries");
    assert!(
        summaries.iter().any(|row| {
            row.app_id == unknown.0
                && row
                    .app_name
                    .eq_ignore_ascii_case(crate::process_resolver::UNKNOWN_APP_NAME)
                && row.app_path == "Unknown (No Owner)"
                && row.connection_count == 1
        }),
        "the unknown application / Unknown (No Owner) must remain a visible application row: {summaries:?}"
    );
}

#[test]
fn late_pid_attribution_moves_already_persisted_unknown_row() {
    let (_dir, store) = test_support::fixture();
    let traffic_hub = TrafficStreamingHub::with_capacity(4);
    let processor = Arc::new(test_processor(Arc::clone(&store), traffic_hub.clone()));
    let unknown_app_id = processor.unknown_no_owner().0;
    let tracker = FlowTracker::with_processor(
        StoreFlowAdapter::new(Arc::clone(&store)),
        Some(Arc::clone(&processor)),
    );
    let key = sample_key();
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 400,
            received: 800,
        },
    ));
    tracker.expire_unknown_grace_for_test(&key);
    tracker
        .flush_active_flows()
        .expect("persist provisional row");

    let provisional = store
        .query_connection_logs(&antiwire_store::ConnectionLogQuery::default())
        .expect("query provisional");
    assert_eq!(provisional.logs.len(), 1);
    assert_eq!(provisional.logs[0].app_id, unknown_app_id);

    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(
                71_001,
                Some(ProcessIdentity {
                    executable: BROWSER_PATH.to_owned(),
                    name: "browser.exe".to_owned(),
                    start_ts: 1,
                    replaced: false,
                    start_key: 0,
                }),
            ),
            opened: moment(1),
            cookie: None,
        },
    ));
    tracker
        .flush_active_flows()
        .expect("apply late attribution");

    let resolved_app_id = store
        .find_application_by_name("browser.exe")
        .expect("find application")
        .expect("resolved application")
        .id;
    let resolved = store
        .query_connection_logs(&antiwire_store::ConnectionLogQuery::default())
        .expect("query resolved");
    assert_eq!(resolved.logs.len(), 1);
    assert_eq!(resolved.logs[0].app_id, resolved_app_id);
    assert_eq!(resolved.logs[0].bytes_sent, 400);
    assert_eq!(resolved.logs[0].bytes_received, 800);
    assert_ne!(resolved.logs[0].app_id, unknown_app_id);
}

/// A reopened tuple is a new connection even though every flow-tuple field
/// matches: the second session must start its own row rather than
/// accumulating onto the first connection's totals.
#[test]
fn reopened_tuple_starts_a_new_connection_row() {
    let (_dir, store) = test_support::fixture();
    let tracker = FlowTracker::new(StoreFlowAdapter::new(Arc::clone(&store)));
    let key = sample_key();
    let meta = FlowMeta {
        owner: owner(100, None),
        opened: Timestamp::now(),
        cookie: None,
    };

    tracker.handle_event(&FlowEvent::Opened(key, meta.clone()));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 10,
            received: 20,
        },
    ));
    tracker.handle_event(&FlowEvent::Closed(key, meta.clone()));
    tracker.flush().expect("flush first connection");

    tracker.handle_event(&FlowEvent::Opened(key, meta.clone()));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 30,
            received: 40,
        },
    ));
    tracker.handle_event(&FlowEvent::Closed(key, meta));
    tracker.flush().expect("flush second connection");

    let page = store
        .query_connection_logs(&antiwire_store::ConnectionLogQuery::default())
        .expect("query logs");
    assert_eq!(page.logs.len(), 2);
    let mut by_conn: Vec<(i64, i64, i64)> = page
        .logs
        .iter()
        .map(|log| (log.conn_id, log.bytes_sent, log.bytes_received))
        .collect();
    by_conn.sort_unstable();
    assert_ne!(by_conn[0].0, by_conn[1].0, "sessions must differ");
    assert_ne!(by_conn[0].0, 0, "sessions are never unattributed");
    assert_eq!((by_conn[0].1, by_conn[0].2), (10, 20));
    assert_eq!((by_conn[1].1, by_conn[1].2), (30, 40));
}

/// Closing a fully flushed flow still records its end in the store: one
/// row, lifetime totals, and a close time.
#[test]
fn close_of_fully_flushed_flow_records_close_in_store() {
    let (_dir, store) = test_support::fixture();
    let tracker = FlowTracker::new(StoreFlowAdapter::new(Arc::clone(&store)));
    let key = sample_key();
    let meta = FlowMeta {
        owner: owner(100, None),
        opened: Timestamp::now(),
        cookie: None,
    };

    tracker.handle_event(&FlowEvent::Opened(key, meta.clone()));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 100,
            received: 200,
        },
    ));
    tracker.flush_active_flows().expect("flush bytes");
    tracker.handle_event(&FlowEvent::Closed(key, meta));
    tracker.flush().expect("flush close");

    let page = store
        .query_connection_logs(&antiwire_store::ConnectionLogQuery::default())
        .expect("query logs");
    assert_eq!(page.logs.len(), 1);
    assert_eq!(page.logs[0].bytes_sent, 100);
    assert_eq!(page.logs[0].bytes_received, 200);
    assert!(
        page.logs[0].closed_at.is_some(),
        "the close must be recorded even with an empty final delta"
    );
}

#[test]
fn an_unknown_flow_takes_the_owner_its_close_names() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let (_dir, store) = test_support::fixture();

    let traffic_hub = TrafficStreamingHub::with_capacity(4);
    let processor = Arc::new(test_processor(store, traffic_hub));
    let tracker = FlowTracker::with_processor(
        move |logs: &[NewConnectionLog]| {
            writes_clone.lock().expect("lock").extend_from_slice(logs);
            Ok(())
        },
        Some(processor),
    );

    let key = sample_key();
    let open_meta = FlowMeta {
        owner: owner(71_002, None),
        opened: Timestamp::now(),
        cookie: None,
    };
    let close_meta = FlowMeta {
        owner: owner(
            71_002,
            Some(ProcessIdentity {
                executable: r"C:\Windows\System32\curl.exe".to_owned(),
                name: "curl.exe".to_owned(),
                start_ts: 0,
                replaced: false,
                start_key: 0,
            }),
        ),
        opened: Timestamp::now(),
        cookie: None,
    };

    tracker.handle_event(&FlowEvent::Opened(key, open_meta));
    tracker.handle_event(&FlowEvent::Closed(key, close_meta));
    tracker.flush().expect("flush");

    let batch = writes.lock().expect("lock");
    assert_eq!(batch.len(), 1);
    assert!(batch[0].app_id > 0);
}

/// Opens a flow whose process is known only by its name: the "Path
/// unavailable" placeholder, with `start_ts` as its creation evidence (zero
/// for none). Windows names such a process by its bare image name in the
/// flow; elsewhere only a process start without a path names it.
fn open_placeholder_flow(
    tracker: &FlowTracker<impl crate::store::FlowStore>,
    key: FlowKey,
    pid: u32,
    name: &str,
    start_ts: u64,
) {
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(
                pid,
                Some(ProcessIdentity {
                    executable: name.to_owned(),
                    name: name.to_owned(),
                    start_ts,
                    replaced: false,
                    start_key: 0,
                }),
            ),
            opened: Timestamp::now(),
            cookie: None,
        },
    ));
    let (_, path, _) = tracker.flow_identity_for_test(&key).expect("flow");
    assert_eq!(path, antiwire_policy::BASENAME_FALLBACK_PATH);
}

#[test]
fn placeholder_flow_upgrades_at_close_with_creation_time_evidence() {
    let (_dir, store) = test_support::fixture();
    let traffic_hub = TrafficStreamingHub::with_capacity(4);
    let processor = Arc::new(test_processor(Arc::clone(&store), traffic_hub.clone()));
    let tracker =
        FlowTracker::with_processor(StoreFlowAdapter::new(Arc::clone(&store)), Some(processor));

    let pid = 451_005;
    let key = sample_key();
    open_placeholder_flow(&tracker, key, pid, "close-heal.exe", 555_000);
    tracker.handle_event(&FlowEvent::Closed(
        key,
        FlowMeta {
            owner: owner(
                pid,
                Some(ProcessIdentity {
                    executable: CLOSE_HEAL_PATH.to_owned(),
                    name: "close-heal.exe".to_owned(),
                    start_ts: 555_000,
                    replaced: false,
                    start_key: 0,
                }),
            ),
            opened: Timestamp::now(),
            cookie: None,
        },
    ));
    tracker.flush().expect("flush");

    let apps = store.list_applications().expect("apps");
    let real = apps
        .iter()
        .find(|app| app.app_path == CLOSE_HEAL_PATH)
        .expect("real application row");
    let logs = store
        .query_connection_logs(&ConnectionLogQuery {
            app_name: Some("close-heal.exe".to_owned()),
            ..ConnectionLogQuery::default()
        })
        .expect("logs");
    assert_ne!(logs.logs, []);
    assert!(
        logs.logs.iter().all(|log| log.app_id == real.id),
        "every persisted row must carry the upgraded identity"
    );
}

#[test]
fn a_flow_takes_the_owner_netmet_names_it_again_for() {
    let (_dir, store) = test_support::fixture();
    let tracker = system_tracker(&store);
    let key = sample_key();
    let pid = 452_001;
    let named = |pid: u32, executable: &str, name: &str, start_ts: u64| FlowMeta {
        owner: owner(
            pid,
            Some(ProcessIdentity {
                executable: executable.to_owned(),
                name: name.to_owned(),
                start_ts,
                replaced: false,
                start_key: 0,
            }),
        ),
        opened: Timestamp::now(),
        cookie: None,
    };
    let path = |tracker: &FlowTracker<StoreFlowAdapter>| {
        tracker.flow_identity_for_test(&key).expect("flow").1
    };
    tracker.handle_event(&FlowEvent::Opened(
        key,
        named(pid, CLOSE_HEAL_PATH, "earlier.exe", 111_000),
    ));
    assert_eq!(path(&tracker), CLOSE_HEAL_PATH);

    // The PID was reused, and the flow was opened by its later process, whose
    // start netmet heard of late.
    tracker.handle_event(&FlowEvent::Opened(
        key,
        named(pid, UPGRADE_PATH, "later.exe", 222_000),
    ));
    assert_eq!(path(&tracker), UPGRADE_PATH);
    assert_eq!(
        tracker
            .active
            .lock()
            .get(&key)
            .expect("flow")
            .process_start_ts,
        Some(222_000)
    );

    // Events that are not netmet's word on this flow: no process, and another's.
    tracker.handle_event(&FlowEvent::Opened(key, ownerless_meta()));
    let other = named(pid + 1, CLOSE_HEAL_PATH, "other.exe", 333_000);
    tracker.handle_event(&FlowEvent::Opened(key, other.clone()));
    assert_eq!(path(&tracker), UPGRADE_PATH);
    assert_eq!(tracker.flow_pid_for_test(&key), Some(pid));

    // The close has the owner the flow ended with.
    let flow = tracker.active.lock().remove(&key).expect("flow");
    let kept = tracker.take_closing_owner(flow, &key, &other);
    assert_eq!(kept.app_path, UPGRADE_PATH, "another process's close");
    let closed = tracker.take_closing_owner(kept, &key, &named(pid, "", "", 0));
    assert_eq!(
        closed.app_path, "Unknown (Exited)",
        "the flow's process is one netmet knows nothing of"
    );
    assert_eq!(closed.pid, pid);
}

#[test]
fn a_renamed_flow_leaves_the_application_ids_other_flows_hold() {
    let dir = tempdir().expect("tempdir");
    let store = Arc::new(Store::open(dir.path().join("db.sqlite")).expect("store"));
    let processor = Arc::new(test_processor(
        Arc::clone(&store),
        TrafficStreamingHub::with_capacity(4),
    ));
    let tracker = FlowTracker::with_processor(
        StoreFlowAdapter::new(Arc::clone(&store)),
        Some(Arc::clone(&processor)),
    );
    let key = sample_key();
    open_placeholder_flow(&tracker, key, 453_001, "shared.exe", 111_000);
    let old_id = tracker.flow_identity_for_test(&key).expect("flow").0;
    tracker.flush_active_flows().expect("first persistence");
    let mut other = key;
    other.local_port += 1;
    open_placeholder_flow(&tracker, other, 453_002, "shared.exe", 0);
    // netmet names the process in full, and publishes the flow again under it.
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(
                453_001,
                Some(ProcessIdentity {
                    executable: UPGRADE_PATH.to_owned(),
                    name: "shared.exe".to_owned(),
                    start_ts: 111_000,
                    replaced: false,
                    start_key: 0,
                }),
            ),
            opened: Timestamp::now(),
            cookie: None,
        },
    ));
    assert_eq!(
        tracker.flow_identity_for_test(&key).expect("flow").1,
        UPGRADE_PATH
    );
    tracker
        .flush_active_flows()
        .expect("recovery and pending persistence");
    assert!(
        store
            .list_applications()
            .expect("apps")
            .iter()
            .any(|app| app.id == old_id),
        "an unflushed flow still owns this ID"
    );
    let again = processor
        .resolve_app(&FlowMeta {
            owner: owner(
                453_003,
                Some(ProcessIdentity {
                    executable: "shared.exe".to_owned(),
                    name: "shared.exe".to_owned(),
                    start_ts: 0,
                    replaced: false,
                    start_key: 0,
                }),
            ),
            opened: Timestamp::now(),
            cookie: None,
        })
        .app_id;
    assert!(
        store
            .list_applications()
            .expect("apps")
            .iter()
            .any(|app| app.id == again),
        "the placeholder's application still exists"
    );
}

/// The two rows of two processes that searched for devices over SSDP each showed as received
/// what their own datagrams delivered to a listener on this host. Both ends of a connection
/// between two addresses of this host showed the other's bytes. The reverse of a flow is a
/// flow of its own, whether or not the sockets of the two are known.
#[test]
fn the_reverse_of_a_flow_is_a_flow_of_its_own() {
    let group = FlowKey {
        protocol: Protocol::Udp,
        remote_port: 1_900,
        ..test_support::sample_key(Ipv4Addr::new(239, 255, 255, 250))
    };
    for (key, sender, listener) in [
        (group, None, None),
        (sample_key(), None, None),
        (sample_key(), Some(1), Some(2)),
    ] {
        let writes = Arc::new(StdMutex::new(Vec::new()));
        let writes_clone = Arc::clone(&writes);
        let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
            writes_clone.lock().expect("lock").extend_from_slice(logs);
            Ok(())
        });
        let flow = |pid, cookie: Option<u64>| FlowMeta {
            owner: owner(pid, None),
            opened: Timestamp::now(),
            cookie: cookie.map(|value| SocketCookie {
                value,
                source: CookieSource::WindowsCreateTimestamp,
            }),
        };
        tracker.handle_event(&FlowEvent::Opened(key, flow(100, sender)));
        tracker.handle_event(&FlowEvent::Bytes(
            key,
            ByteDelta {
                sent: 680,
                received: 0,
            },
        ));
        tracker.handle_event(&FlowEvent::Opened(key.reverse(), flow(200, listener)));
        tracker.handle_event(&FlowEvent::Bytes(
            key.reverse(),
            ByteDelta {
                sent: 0,
                received: 680,
            },
        ));
        tracker.handle_event(&FlowEvent::Closed(key.reverse(), flow(200, listener)));
        tracker.handle_event(&FlowEvent::Closed(key, flow(100, sender)));
        tracker.flush().expect("flush");

        let mut moved: Vec<_> = writes
            .lock()
            .expect("lock")
            .iter()
            .map(|log| (log.bytes_sent, log.bytes_received))
            .collect();
        moved.sort_unstable();
        assert_eq!(moved, [(0, 680), (680, 0)]);
    }
}

/// netmet gives each process that shares a UDP port a flow of its own on the same addresses,
/// and each has a row with its own bytes.
#[test]
fn processes_that_share_a_udp_port_have_a_row_each() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        writes_clone.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    });
    let shared = FlowKey {
        protocol: Protocol::Udp,
        ..sample_key()
    };
    let apart = FlowKey {
        sharer: 200,
        ..shared
    };
    let flow = |pid| FlowMeta {
        owner: owner(pid, None),
        opened: Timestamp::now(),
        cookie: None,
    };
    for (key, pid, received) in [(shared, 100, 30), (apart, 200, 50)] {
        tracker.handle_event(&FlowEvent::Opened(key, flow(pid)));
        tracker.handle_event(&FlowEvent::Bytes(key, ByteDelta { sent: 0, received }));
    }
    assert_eq!(tracker.tracked_flow_count(), 2);
    tracker.handle_event(&FlowEvent::Closed(shared, flow(100)));
    tracker.handle_event(&FlowEvent::Closed(apart, flow(200)));
    tracker.flush().expect("flush");

    let rows = writes.lock().expect("lock");
    let received: Vec<_> = rows
        .iter()
        .map(|log| (log.app_id, log.bytes_received))
        .collect();
    assert_eq!(received, [(100, 30), (200, 50)]);
}

#[tokio::test]
async fn publishes_attributed_update_after_opened_and_bytes() {
    let (_dir, store) = test_support::fixture();

    let traffic_hub = TrafficStreamingHub::with_capacity(4);
    let mut subscription = traffic_hub.subscribe();
    let processor = Arc::new(test_processor(store, traffic_hub.clone()));
    let tracker = FlowTracker::with_processor(
        |_logs: &[NewConnectionLog]| Ok(()),
        Some(Arc::clone(&processor)),
    );

    let key = sample_key();
    let meta = FlowMeta {
        owner: owner(
            71_003,
            Some(ProcessIdentity {
                executable: BROWSER_PATH.to_owned(),
                name: "browser.exe".to_owned(),
                start_ts: 0,
                replaced: false,
                start_key: 0,
            }),
        ),
        opened: Timestamp::now(),
        cookie: None,
    };

    tracker.handle_event(&FlowEvent::Opened(key, meta));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 100,
            received: 900,
        },
    ));

    let event = subscription.recv().await.expect("traffic event");
    assert_eq!(event.action, "UPDATE");
    assert_eq!(event.bytes_sent, 100);
    assert_eq!(event.bytes_received, 900);
    assert_eq!(event.app_name, "browser.exe");
    assert_eq!(event.app_path, BROWSER_PATH);
}

/// The naming tests above call the flush themselves. This one leaves it to
/// the tracker's own loop, which is what decides when the connections a hint
/// may name are looked up: a hint that arrives after a flow closed has to
/// reach its row, and one from before a flow opened has to correct the name
/// the flow was first given, with nothing but the loop's ticks to prompt it.
#[tokio::test]
async fn the_event_loop_names_closed_and_open_flows_from_hints_that_arrive_late() {
    let (_dir, store) = test_support::fixture();
    let processor = Arc::new(test_processor(
        Arc::clone(&store),
        TrafficStreamingHub::with_capacity(4),
    ));
    let tracker = Arc::new(FlowTracker::with_processor(
        StoreFlowAdapter::new(Arc::clone(&store)),
        Some(Arc::clone(&processor)),
    ));
    let (tx, rx) = mpsc::channel(32);
    let running = tokio::spawn({
        let tracker = Arc::clone(&tracker);
        async move { tracker.run(rx).await }
    });

    let pid = 98_771;
    // The open flow's name is corrected only while it is provisional, which
    // is counted from here. The steps below take a few of the loop's ticks.
    let opened_at = netmetrics_core::unix_now_ms();
    let meta = FlowMeta {
        owner: owner(
            pid,
            Some(ProcessIdentity {
                executable: UPGRADE_PATH.to_owned(),
                name: "upgrade.exe".to_owned(),
                start_ts: 1,
                replaced: false,
                start_key: 0,
            }),
        ),
        opened: timestamp_of(opened_at),
        cookie: None,
    };
    let closed = sample_key();
    let mut open = closed;
    open.remote_addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91));
    open.local_port = closed.local_port + 1;
    let bytes = ByteDelta {
        sent: 10,
        received: 20,
    };
    let hint = |key: &FlowKey, query: &str, observed_at| FlowEvent::DnsResolvedWithMetadata {
        attribution: crate::test_support::owner(pid, None),
        query: query.to_owned(),
        answers: vec![key.remote_addr.to_string()],
        ttl_ms: 300_000,
        observed_at: timestamp_of(observed_at),
    };
    let send = |event| {
        let tx = tx.clone();
        async move { tx.send(event).await.expect("the loop is running") }
    };
    let domain_soon = |key: FlowKey, wanted: &'static str| {
        let store = Arc::clone(&store);
        let tracker = Arc::clone(&tracker);
        async move {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                // A flow whose process cannot be identified, as this made-up
                // one cannot on every platform, is not written until it has
                // had five seconds to be. That would outlast the time the
                // open flow's name stays provisional.
                tracker.expire_unknown_grace_for_test(&key);
                let found: Vec<String> = store
                    .query_connection_logs(&antiwire_store::ConnectionLogQuery::default())
                    .expect("query logs")
                    .logs
                    .into_iter()
                    .filter(|log| log.dst_ip == key.remote_addr.to_string())
                    .map(|log| log.dst_domain)
                    .collect();
                if found == [wanted] {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "wanted {wanted:?}, the row has {found:?}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };

    // A flow that closes with no name, and one that stays open under the only
    // name its process is known to hold.
    send(hint(&open, "earlier.example", opened_at - 60_000)).await;
    send(FlowEvent::Opened(closed, meta.clone())).await;
    send(FlowEvent::Bytes(closed, bytes)).await;
    send(FlowEvent::Closed(closed, meta.clone())).await;
    send(FlowEvent::Opened(open, meta.clone())).await;
    send(FlowEvent::Bytes(open, bytes)).await;
    domain_soon(closed, "").await;
    domain_soon(open, "earlier.example").await;

    // The hints for both arrive now, stamped before the flows opened.
    send(hint(&closed, "late.example", opened_at - 100)).await;
    send(hint(&open, "just-asked.example", opened_at - 100)).await;
    domain_soon(closed, "late.example").await;
    domain_soon(open, "just-asked.example (inferred)").await;
    assert_eq!(processor.domain_lookup_stats().late_upgrades, 1);

    drop(tx);
    running.await.expect("join").expect("tracker run");
}

#[test]
fn losing_byte_accounting_is_reported_to_the_ipc_layer() {
    let health = Arc::new(CollectorHealth::default());
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()))
        .with_collector_health(Arc::clone(&health));

    assert!(health.snapshot().byte_accounting_available);

    // The Windows backend reports the cause first, then the fallback it dropped into.
    tracker.handle_event(&FlowEvent::Degraded {
        reason: DegradeReason::PermissionDenied {
            source: "kernel ETW".to_owned(),
        },
    });
    tracker.handle_event(&FlowEvent::Degraded {
        reason: DegradeReason::SnapshotOnly {
            source: "windows-ip-helper".to_owned(),
        },
    });

    assert!(!health.snapshot().byte_accounting_available);
    assert!(
        health.snapshot().detail.contains("Administrator"),
        "the actionable cause must survive the later fallback report, got {:?}",
        health.snapshot().detail
    );
}

fn snapshot_only() -> FlowEvent {
    FlowEvent::Degraded {
        reason: DegradeReason::SnapshotOnly {
            source: "macos-socket-table".to_owned(),
        },
    }
}

fn restored() -> FlowEvent {
    FlowEvent::Restored {
        source: "macos-socket-table".to_owned(),
    }
}

/// The collector's native source can come back after a fallback, and fail again later.
/// The dashboard has to follow it both ways.
#[test]
fn a_fallback_is_retracted_when_the_native_source_is_back_and_reported_again_later() {
    let health = Arc::new(CollectorHealth::default());
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()))
        .with_collector_health(Arc::clone(&health));

    tracker.handle_event(&snapshot_only());
    assert!(!health.snapshot().byte_accounting_available);

    tracker.handle_event(&restored());
    assert!(
        health.snapshot().byte_accounting_available,
        "still claiming {:?}",
        health.snapshot().detail
    );

    tracker.handle_event(&snapshot_only());
    assert!(
        !health.snapshot().byte_accounting_available,
        "a second loss must be reported despite the de-duplication of the first"
    );
}

/// A source coming back does not grant the daemon the privilege it lacked.
#[test]
fn a_restored_source_leaves_a_missing_privilege_reported() {
    let health = Arc::new(CollectorHealth::default());
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()))
        .with_collector_health(Arc::clone(&health));

    tracker.handle_event(&FlowEvent::Degraded {
        reason: DegradeReason::PermissionDenied {
            source: "pktap-bpf".to_owned(),
        },
    });
    tracker.handle_event(&snapshot_only());
    tracker.handle_event(&restored());

    assert!(!health.snapshot().byte_accounting_available);
    assert!(health.snapshot().detail.contains("Administrator"));
}

#[test]
fn unrelated_degradation_leaves_byte_accounting_alone() {
    let health = Arc::new(CollectorHealth::default());
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()))
        .with_collector_health(Arc::clone(&health));

    tracker.handle_event(&FlowEvent::Degraded {
        reason: DegradeReason::BufferOverflow { dropped: 3 },
    });

    assert!(health.snapshot().byte_accounting_available);
}

#[test]
fn degradation_deduplication_ignores_changing_overflow_counts() {
    assert_eq!(
        degradation_key(&DegradeReason::BufferOverflow { dropped: 1 }),
        degradation_key(&DegradeReason::BufferOverflow { dropped: 65_536 }),
        "overflow deltas belong to one stable warning category"
    );
    assert_ne!(
        degradation_key(&DegradeReason::BufferOverflow { dropped: 1 }),
        degradation_key(&DegradeReason::CapacityExceeded { evicted: 1 })
    );
}

fn meta_with_cookie(pid: u32, cookie: u64) -> FlowMeta {
    FlowMeta {
        owner: owner(pid, None),
        opened: Timestamp::now(),
        cookie: Some(SocketCookie {
            value: cookie,
            source: CookieSource::LinuxSockCookie,
        }),
    }
}

#[test]
fn recycled_tuple_with_a_new_cookie_splits_into_separate_logs() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        writes_clone.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    });
    let key = sample_key();

    tracker.handle_event(&FlowEvent::Opened(key, meta_with_cookie(100, 1)));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 100,
            received: 200,
        },
    ));

    // The ephemeral port is recycled onto a different socket, with no close observed.
    let second = meta_with_cookie(101, 2);
    tracker.handle_event(&FlowEvent::Opened(key, second.clone()));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 7,
            received: 9,
        },
    ));
    tracker.handle_event(&FlowEvent::Closed(key, second));
    tracker.flush().expect("flush");

    let writes = writes.lock().expect("lock");
    assert_eq!(writes.len(), 2, "each socket must produce its own log row");
    assert_eq!(writes[0].bytes_sent, 100);
    assert_eq!(writes[0].bytes_received, 200);
    assert_eq!(
        writes[1].bytes_sent, 7,
        "the replacement must not inherit the previous socket's bytes"
    );
    assert_eq!(writes[1].bytes_received, 9);
}

#[test]
fn repeated_open_with_the_same_cookie_stays_one_flow() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        writes_clone.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    });
    let key = sample_key();

    tracker.handle_event(&FlowEvent::Opened(key, meta_with_cookie(100, 1)));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 50,
            received: 0,
        },
    ));
    tracker.handle_event(&FlowEvent::Opened(key, meta_with_cookie(100, 1)));
    tracker.handle_event(&FlowEvent::Closed(key, meta_with_cookie(100, 1)));
    tracker.flush().expect("flush");

    let writes = writes.lock().expect("lock");
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].bytes_sent, 50);
}

#[test]
fn open_without_a_cookie_never_splits_an_existing_flow() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        writes_clone.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    });
    let key = sample_key();

    tracker.handle_event(&FlowEvent::Opened(key, meta_with_cookie(100, 1)));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 50,
            received: 0,
        },
    ));

    // Backends that cannot resolve a cookie must never look like a socket change.
    let no_cookie = FlowMeta {
        owner: owner(100, None),
        opened: Timestamp::now(),
        cookie: None,
    };
    tracker.handle_event(&FlowEvent::Opened(key, no_cookie.clone()));
    tracker.handle_event(&FlowEvent::Closed(key, no_cookie));
    tracker.flush().expect("flush");

    let writes = writes.lock().expect("lock");
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].bytes_sent, 50);
}

#[test]
fn a_late_cookie_is_adopted_without_splitting() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        writes_clone.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    });
    let key = sample_key();

    // Mirrors Windows: ETW opens the flow, and the IP Helper poller supplies the cookie
    // one interval later.
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(100, None),
            opened: Timestamp::now(),
            cookie: None,
        },
    ));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 20,
            received: 0,
        },
    ));
    tracker.handle_event(&FlowEvent::Opened(key, meta_with_cookie(100, 42)));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 5,
            received: 0,
        },
    ));
    tracker.handle_event(&FlowEvent::Closed(key, meta_with_cookie(100, 42)));
    tracker.flush().expect("flush");

    let writes = writes.lock().expect("lock");
    assert_eq!(writes.len(), 1, "adopting a cookie is not a socket change");
    assert_eq!(writes[0].bytes_sent, 25);
}

/// Builds `count` distinct flows and drives them open-then-closed through `run`.
async fn drive_open_close_flows<S: crate::store::FlowStore + 'static>(
    tracker: &Arc<FlowTracker<S>>,
    count: u16,
) {
    let (tx, rx) = tokio::sync::mpsc::channel(usize::from(count) * 2 + 8);
    for index in 0..count {
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            local_port: 40_000 + index,
            remote_addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            remote_port: 443,
            sharer: 0,
        };
        let meta = FlowMeta {
            owner: owner(71_100, None),
            opened: Timestamp::now(),
            cookie: None,
        };
        tx.send(FlowEvent::Opened(key, meta.clone()))
            .await
            .expect("send open");
        tx.send(FlowEvent::Closed(key, meta))
            .await
            .expect("send close");
    }
    drop(tx);
    let _ = tracker.run(rx).await;
}

/// The regression this guards: one panicking flush ended `run`, and
/// connection logging stayed off until the daemon restarted.
#[tokio::test]
async fn a_panicking_flush_does_not_end_the_event_loop() {
    let calls = Arc::new(AtomicUsize::new(0));
    let written = Arc::new(AtomicUsize::new(0));
    let (calls_clone, written_clone) = (Arc::clone(&calls), Arc::clone(&written));
    let tracker = Arc::new(FlowTracker::new(move |rows: &[NewConnectionLog]| {
        assert!(
            calls_clone.fetch_add(1, Ordering::SeqCst) > 0,
            "first flush panics"
        );
        written_clone.fetch_add(rows.len(), Ordering::SeqCst);
        Ok(())
    }));

    let flows = u16::try_from(FLOW_WRITE_BATCH_SIZE).expect("batch size") * 3;
    drive_open_close_flows(&tracker, flows).await;

    assert!(calls.load(Ordering::SeqCst) > 1);
    assert!(written.load(Ordering::SeqCst) > 0);
}

/// A store that keeps failing must not end the event loop.
///
/// `run` used to `?` the flush error straight out, so the task logged one line
/// and exited: every later connection went unrecorded, the UI showed zeros, and
/// nothing said why. The loop now has to drain every event and report the
/// outage through `CollectorHealth` instead.
#[tokio::test]
async fn a_failing_store_does_not_end_the_event_loop() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = Arc::clone(&attempts);

    let tracker = Arc::new(FlowTracker::new(move |_: &[NewConnectionLog]| {
        attempts_clone.fetch_add(1, Ordering::SeqCst);
        Err(store_error("disk is on fire"))
    }));

    // Enough flows to cross the batch threshold several times over, so the
    // pre-fix code would have bailed out around the first quarter of them.
    let flows = u16::try_from(FLOW_WRITE_BATCH_SIZE).expect("batch size") * 3;
    drive_open_close_flows(&tracker, flows).await;

    assert!(
        attempts.load(Ordering::SeqCst) > 1,
        "the loop must keep flushing after the first failure, got {} attempt(s)",
        attempts.load(Ordering::SeqCst)
    );
    assert_eq!(
        tracker.pending.lock().len(),
        usize::from(flows),
        "every event must still have been handled once the store started failing"
    );
}

/// A tracker that dies while the daemon is running has to say so, because the
/// dashboard would otherwise keep claiming byte accounting is available.
#[tokio::test]
async fn a_panicking_tracker_is_reported_through_collector_health() {
    let health = Arc::new(CollectorHealth::default());
    let tracker = Arc::new(FlowTracker::new(|_: &[NewConnectionLog]| -> Result<()> {
        panic!("store exploded")
    }));
    let (tx, rx) = mpsc::channel(8);
    let key = sample_key();
    let meta = FlowMeta {
        owner: owner(4242, None),
        opened: moment(1),
        cookie: None,
    };
    tx.send(FlowEvent::Opened(key, meta.clone()))
        .await
        .expect("open");
    tx.send(FlowEvent::Closed(key, meta)).await.expect("close");
    drop(tx);
    let shutdown = tokio_util::sync::CancellationToken::new();

    tracker
        .spawn_supervised(rx, Arc::clone(&health), shutdown)
        .await
        .expect("supervisor task");

    assert!(!health.snapshot().byte_accounting_available);
    assert!(
        health.snapshot().detail.contains("restart the daemon"),
        "unexpected detail: {:?}",
        health.snapshot().detail
    );
}

/// A tracker that ends during shutdown must not be reported as a failure.
#[tokio::test]
async fn a_tracker_that_stops_with_shutdown_reports_healthy() {
    let health = Arc::new(CollectorHealth::default());
    let tracker = Arc::new(FlowTracker::new(|_: &[NewConnectionLog]| Ok(())));
    let (tx, rx) = mpsc::channel(1);
    drop(tx);
    let shutdown = tokio_util::sync::CancellationToken::new();
    shutdown.cancel();

    tracker
        .spawn_supervised(rx, Arc::clone(&health), shutdown)
        .await
        .expect("supervisor task");

    assert!(health.snapshot().byte_accounting_available);
    assert_eq!(health.snapshot().detail, "");
}

/// An exit while the daemon is still running is a fault even without a panic:
/// the bridge closed its channel, so nothing else can reach the store.
#[tokio::test]
async fn an_early_tracker_exit_is_reported_without_a_panic() {
    let health = Arc::new(CollectorHealth::default());
    let tracker = Arc::new(FlowTracker::new(|_: &[NewConnectionLog]| Ok(())));
    let (tx, rx) = mpsc::channel(1);
    drop(tx);
    let shutdown = tokio_util::sync::CancellationToken::new();

    tracker
        .spawn_supervised(rx, Arc::clone(&health), shutdown)
        .await
        .expect("supervisor task");

    assert!(!health.snapshot().byte_accounting_available);
}

/// Aborting the supervisor must stop the tracker itself, not just detach it, and
/// must not report a fault: abort is the teardown path after a drain timeout.
#[tokio::test]
async fn an_aborted_supervisor_stops_the_tracker_without_a_fault() {
    let health = Arc::new(CollectorHealth::default());
    let tracker = Arc::new(FlowTracker::new(|_: &[NewConnectionLog]| Ok(())));
    // Holding the sender keeps the tracker running until it is aborted.
    let (_tx, rx) = mpsc::channel(1);
    let shutdown = tokio_util::sync::CancellationToken::new();

    let task = tracker.spawn_supervised(rx, Arc::clone(&health), shutdown);
    task.abort();

    let join_error = task
        .await
        .expect_err("an aborted supervisor cannot complete");
    assert!(join_error.is_cancelled());
    assert!(
        health.snapshot().byte_accounting_available,
        "teardown abort is not a tracker fault"
    );
}

/// A tracker wedged in a store call is reported once the stall threshold passes,
/// and retracted as soon as it makes progress again.
#[tokio::test]
async fn a_wedged_tracker_is_reported_and_clears_when_progress_resumes() {
    let health = Arc::new(CollectorHealth::default());
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let blocked = Arc::new(std::sync::Mutex::new(Some(release_rx)));
    let mut tracker = FlowTracker::new(move |_: &[NewConnectionLog]| -> Result<()> {
        if let Some(rx) = blocked.lock().expect("unpoisoned").take() {
            let _ = rx.recv();
        }
        Ok(())
    });
    // Flush as soon as the batch is handled, so the wedge is deterministic rather
    // than waiting out the coalescing deadline.
    tracker.batch_size = 1;
    // Sample fast enough to see the stall without sleeping out the production
    // cadence; the stall rule itself is the production one.
    tracker.watchdog = WatchdogTiming {
        interval: Duration::from_millis(50),
        ..WatchdogTiming::default()
    };
    let tracker = Arc::new(tracker);

    let (tx, rx) = mpsc::channel(8);
    let key = sample_key();
    let meta = FlowMeta {
        owner: owner(4242, None),
        opened: moment(1),
        cookie: None,
    };
    tx.send(FlowEvent::Opened(key, meta.clone()))
        .await
        .expect("open");
    tx.send(FlowEvent::Closed(key, meta)).await.expect("close");
    let shutdown = tokio_util::sync::CancellationToken::new();
    let task = Arc::clone(&tracker).spawn_supervised(rx, Arc::clone(&health), shutdown);

    // The first batch flush blocks in the store, so progress stops; the watchdog
    // reports the stall once the threshold passes.
    wait_until(Duration::from_secs(5), || {
        !health.snapshot().byte_accounting_available
    })
    .await;
    assert!(health.snapshot().detail.contains("not making progress"));

    release_tx.send(()).expect("release the store");
    wait_until(Duration::from_secs(5), || {
        health.snapshot().byte_accounting_available
    })
    .await;

    drop(tx);
    task.await.expect("supervisor task");
}

/// Waits for a condition, bounded by real time.
async fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !condition() {
        assert!(Instant::now() < deadline, "condition never became true");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A sustained outage reaches the UI, a blip does not, and recovery retracts it.
///
/// Driven directly rather than through `run`, because the retry cadence is
/// deliberately slow once the store starts failing — reaching the threshold in a
/// live loop takes seconds of wall time that a unit test should not spend.
#[test]
fn a_sustained_outage_is_reported_and_retracted_when_writes_recover() {
    let health = Arc::new(antiwire_events::CollectorHealth::default());
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()))
        .with_collector_health(Arc::clone(&health));

    for _ in 0..FLOW_FLUSH_FAILURES_BEFORE_DEGRADED - 1 {
        tracker.note_flush_outcome("test", Err(store_error("busy")));
    }
    assert!(
        health.snapshot().byte_accounting_available,
        "a couple of transient failures are not an outage"
    );

    tracker.note_flush_outcome("test", Err(store_error("busy")));
    assert!(!health.snapshot().byte_accounting_available);
    assert!(
        health.snapshot().detail.contains("local database"),
        "the reported detail must name the cause: {:?}",
        health.snapshot().detail
    );

    // Recovery has to retract the report, or a few seconds of disk trouble leaves
    // the UI wrong for the rest of the daemon's life.
    tracker.note_flush_outcome("test", Ok(true));
    assert_eq!(tracker.queue_flush_failures.load(Ordering::Relaxed), 0);
    assert!(
        health.snapshot().byte_accounting_available,
        "the outage report must clear once writes succeed again"
    );
    assert_eq!(health.snapshot().detail, "");
}

/// A store outage must never mask, or be cleared alongside, a collector fault —
/// "run as Administrator" is still true after the database comes back.
#[test]
fn a_store_recovery_does_not_clear_a_collector_fault() {
    let health = Arc::new(antiwire_events::CollectorHealth::default());
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()))
        .with_collector_health(Arc::clone(&health));

    tracker.on_degraded(&DegradeReason::PermissionDenied {
        source: "kernel-etw".to_owned(),
    });
    for _ in 0..FLOW_FLUSH_FAILURES_BEFORE_DEGRADED {
        tracker.note_flush_outcome("test", Err(store_error("busy")));
    }

    tracker.note_flush_outcome("test", Ok(true));

    assert!(
        !health.snapshot().byte_accounting_available,
        "the collector still needs elevation"
    );
    assert!(
        health.snapshot().detail.contains("Administrator"),
        "the actionable cause must survive: {:?}",
        health.snapshot().detail
    );
}

/// Every flow still reaches the store when it is healthy, and health stays clean.
#[tokio::test]
async fn a_healthy_store_receives_every_flow_and_stays_healthy() {
    let seen = Arc::new(AtomicUsize::new(0));
    let seen_clone = Arc::clone(&seen);
    let health = Arc::new(antiwire_events::CollectorHealth::default());
    let tracker = Arc::new(
        FlowTracker::new(move |logs: &[NewConnectionLog]| {
            seen_clone.fetch_add(logs.len(), Ordering::SeqCst);
            Ok(())
        })
        .with_collector_health(Arc::clone(&health)),
    );

    let flows = 64_u16;
    drive_open_close_flows(&tracker, flows).await;

    assert_eq!(seen.load(Ordering::SeqCst), usize::from(flows));
    assert!(health.snapshot().byte_accounting_available);
    assert_eq!(health.snapshot().detail, "");
}

/// The backlog is bounded, so an unwritable store cannot grow it without limit.
#[test]
fn the_pending_backlog_is_capped() {
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Err(store_error("unavailable")));

    let overflow = tracker.pending_cap + 128;
    for index in 0..overflow {
        tracker.push_pending_log(NewConnectionLog {
            replace_domain: false,
            updates: 1,
            is_close: false,
            conn_pid: 0,
            conn_id: 0,
            timestamp: OffsetDateTime::now_utc(),
            app_id: 1,
            app_path: String::new(),
            protocol: "TCP".to_owned(),
            src_ip: "10.0.0.2".to_owned(),
            src_port: 40_000,
            dst_ip: format!("203.0.113.{}", index % 250),
            dst_port: 443,
            dst_domain: String::new(),
            bytes_sent: 1,
            bytes_received: 1,
            action_taken: "ALLOWED".to_owned(),
            last_seen: OffsetDateTime::now_utc(),
            country_code: String::new(),
            isp: String::new(),
            blocklist_names: String::new(),
        });
    }

    assert_eq!(tracker.pending.lock().len(), tracker.pending_cap);
    assert_eq!(tracker.shed_records.load(Ordering::Relaxed), 128);
}

fn meta_with_inode_cookie(pid: u32, cookie: u64) -> FlowMeta {
    FlowMeta {
        cookie: Some(SocketCookie {
            value: cookie,
            source: CookieSource::LinuxInode,
        }),
        ..meta_with_cookie(pid, cookie)
    }
}

/// A later, more trustworthy cookie source must replace the stored one so a recycled
/// tuple is still detectable.
#[test]
fn a_sock_cookie_upgrades_a_stored_inode_cookie() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        writes_clone.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    });
    let key = sample_key();

    tracker.handle_event(&FlowEvent::Opened(key, meta_with_inode_cookie(100, 1)));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 11,
            received: 0,
        },
    ));
    // The side channel resolves the boot-unique cookie; it must be adopted.
    tracker.handle_event(&FlowEvent::Opened(key, meta_with_cookie(100, 2)));
    // A third socket on the same tuple now contradicts the adopted cookie and splits.
    tracker.handle_event(&FlowEvent::Opened(key, meta_with_cookie(100, 3)));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 7,
            received: 0,
        },
    ));
    tracker.handle_event(&FlowEvent::Closed(key, meta_with_cookie(100, 3)));
    tracker.flush().expect("flush");

    let writes = writes.lock().expect("lock");
    assert_eq!(
        writes.len(),
        2,
        "the upgrade must make the split observable"
    );
    assert_eq!(writes[0].bytes_sent, 11);
    assert_eq!(writes[1].bytes_sent, 7);
}

/// A known non-zero PID is sticky, mirroring `FlowTable`: a later open carrying a
/// different PID must not overwrite it.
#[test]
fn a_different_nonzero_pid_does_not_overwrite_a_known_pid() {
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()));
    let key = sample_key();
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(111, None),
            opened: moment(1),
            cookie: None,
        },
    ));
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(222, None),
            opened: moment(2),
            cookie: None,
        },
    ));

    assert_eq!(tracker.flow_pid_for_test(&key), Some(111));
}

/// On Windows the System process, PID 4, sends for others: a flow first owned by it takes
/// the first user owner netmet republishes it with, and keeps that one, as `FlowTable` does
/// (#27). Elsewhere PID 4 is a process like any other.
#[test]
fn a_flow_first_owned_by_system_takes_a_later_user_owner_once() {
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()));
    let key = sample_key();
    for (pid, opened_ms) in [(4, 1), (42, 2), (4, 3), (43, 4)] {
        tracker.handle_event(&FlowEvent::Opened(
            key,
            FlowMeta {
                owner: owner(pid, None),
                opened: moment(opened_ms),
                cookie: None,
            },
        ));
    }

    let expected = if cfg!(windows) { 42 } else { 4 };
    assert_eq!(tracker.flow_pid_for_test(&key), Some(expected));
    let (app_id, ..) = tracker.flow_identity_for_test(&key).expect("flow");
    assert_eq!(
        app_id,
        i32::try_from(expected).expect("pid"),
        "System's identity goes with its PID"
    );
}

/// The same when the first user owner comes with the close (#27).
#[test]
fn a_flow_first_owned_by_system_takes_a_user_owner_from_its_close() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        writes_clone.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    });
    let key = sample_key();
    let meta = |pid| FlowMeta {
        owner: owner(pid, None),
        opened: moment(1),
        cookie: None,
    };
    tracker.handle_event(&FlowEvent::Opened(key, meta(4)));
    tracker.handle_event(&FlowEvent::Closed(key, meta(42)));
    tracker.flush().expect("flush");

    let expected = if cfg!(windows) { 42 } else { 4 };
    let writes = writes.lock().expect("lock");
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].app_id, expected);
}

/// A later open from another process is another socket on the tuple: the flow keeps its
/// identity along with its PID, whether that process is the System process or any other.
/// The other process started within the tolerance of the owner's start, so the start
/// times alone cannot tell the two apart.
#[test]
fn another_processs_open_keeps_the_flows_identity() {
    let (_dir, store) = test_support::fixture();
    let tracker = system_tracker(&store);
    let key = sample_key();
    let (owner, other) = (459_242, 459_243);
    let open = |pid, process| {
        tracker.handle_event(&FlowEvent::Opened(
            key,
            FlowMeta {
                owner: crate::test_support::owner(pid, process),
                opened: moment(3_000),
                cookie: None,
            },
        ));
    };
    open(
        owner,
        Some(ProcessIdentity {
            executable: UPGRADE_PATH.to_owned(),
            name: "upgrade.exe".to_owned(),
            start_ts: 1_000,
            replaced: false,
            start_key: 0,
        }),
    );
    let (_, path, _) = tracker.flow_identity_for_test(&key).expect("flow");
    assert_eq!(path, UPGRADE_PATH);

    let identity = || {
        let (_, path, name) = tracker.flow_identity_for_test(&key).expect("flow");
        (tracker.flow_pid_for_test(&key), path, name)
    };
    let owners = (
        Some(owner),
        UPGRADE_PATH.to_owned(),
        "upgrade.exe".to_owned(),
    );

    open(
        other,
        Some(ProcessIdentity {
            executable: BROWSER_PATH.to_owned(),
            name: "browser.exe".to_owned(),
            start_ts: 1_500,
            replaced: false,
            start_key: 0,
        }),
    );
    assert_eq!(identity(), owners, "after another process's open");
    open(4, None);
    assert_eq!(identity(), owners, "after PID 4's open");
}

/// A flush that never touched the store must not be mistaken for recovery.
#[test]
fn an_empty_flush_does_not_clear_a_lasting_outage() {
    let health = Arc::new(antiwire_events::CollectorHealth::default());
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()))
        .with_collector_health(Arc::clone(&health));

    for _ in 0..FLOW_FLUSH_FAILURES_BEFORE_DEGRADED {
        tracker.note_flush_outcome("test", Err(store_error("busy")));
    }
    assert!(!health.snapshot().byte_accounting_available);

    tracker.note_active_flush_outcome(Ok(false));
    tracker.note_flush_outcome("retry", Ok(false));

    assert_eq!(
        tracker.queue_flush_failures.load(Ordering::Relaxed),
        FLOW_FLUSH_FAILURES_BEFORE_DEGRADED,
        "a no-op flush must not reset the failure streak"
    );
    assert!(
        !health.snapshot().byte_accounting_available,
        "the outage report must survive an empty flush"
    );
}

/// A rejected re-attribution must not abort the byte persistence behind it.
struct ReattributeFailingStore {
    writes: Arc<StdMutex<Vec<NewConnectionLog>>>,
}

impl crate::store::FlowStore for ReattributeFailingStore {
    fn insert_batch(&self, logs: &[NewConnectionLog]) -> crate::Result<()> {
        self.writes.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    }

    fn reattribute(&self, _attributions: &[ConnectionLogAttribution]) -> crate::Result<()> {
        Err(store_error("reattribute rejected"))
    }
}

#[test]
fn a_rejected_reattribution_does_not_block_byte_persistence() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let tracker = FlowTracker::new(ReattributeFailingStore {
        writes: Arc::clone(&writes),
    });
    let key = sample_key();
    tracker.active.lock().insert(
        key,
        ActiveFlow {
            open_pid: 100,
            app_id: 2,
            app_path: r"C:\apps\browser.exe".to_owned(),
            app_name: "browser.exe".to_owned(),
            pid: 100,
            bytes_received: 200,
            db_row_created: true,
            persisted_app_id: 1,
            ..active_flow()
        },
    );

    assert!(
        tracker.flush_active_flows().is_err(),
        "the rejected re-attribution must still be reported"
    );

    {
        let writes = writes.lock().expect("lock");
        assert_eq!(writes.len(), 1, "byte persistence must proceed regardless");
        assert_eq!(writes[0].bytes_sent, 100);
        assert_eq!(writes[0].bytes_received, 200);
    }

    // The byte write advanced the row and left its owner alone, so the
    // correction is still owed and the next flush tries it again.
    assert_eq!(
        tracker
            .active
            .lock()
            .get(&key)
            .expect("flow")
            .persisted_app_id,
        1,
        "a byte write must not record a rejected correction as made"
    );
    assert!(
        tracker.flush_active_flows().is_err(),
        "the rejected re-attribution must be retried"
    );
}

/// Closing a flow that was just flushed must not re-queue the same bytes,
/// but it must still record the end of the connection.
#[test]
fn failed_chunk_retries_do_not_repeat_successful_byte_writes() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let saved = Arc::clone(&writes);
    let calls = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::clone(&calls);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        assert!(logs.len() <= 128);
        if attempts.fetch_add(1, Ordering::Relaxed) == 1 {
            return Err(store_error("second chunk rejected"));
        }
        saved.lock().unwrap().extend_from_slice(logs);
        Ok(())
    });
    let key = sample_key();
    tracker.on_opened(
        key,
        &FlowMeta {
            owner: owner(42, None),
            opened: Timestamp::now(),
            cookie: None,
        },
    );
    let log = FlowTracker::<StoreFlowAdapter>::build_connection_log(
        &key,
        tracker.active.lock().get(&key).unwrap(),
    );
    for id in 1..=300 {
        let mut log = log.clone();
        log.conn_id = id;
        tracker.push_pending_log(log);
    }
    assert!(tracker.flush().is_err());
    assert_eq!(writes.lock().unwrap().len(), 128);
    assert_eq!(tracker.pending.lock().len(), 172);
    tracker.flush().unwrap();
    let writes = writes.lock().unwrap();
    assert_eq!(writes.len(), 300);
    assert_eq!(
        writes
            .iter()
            .map(|log| log.conn_id)
            .collect::<HashSet<_>>()
            .len(),
        300
    );
}

/// The regression this guards: new rows were written in the order of the map
/// that holds the flows, so a burst of them touched pages all over the indexes.
#[test]
fn new_rows_are_written_in_the_order_their_flows_opened() {
    let written = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&written);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        sink.lock().extend(logs.iter().map(|log| log.src_port));
        Ok(())
    });
    let ports = 1_000..1_300;
    for local_port in ports.clone() {
        tracker.handle_event(&FlowEvent::Opened(
            FlowKey {
                local_port,
                ..sample_key()
            },
            FlowMeta {
                owner: owner(100, None),
                opened: Timestamp::now(),
                cookie: None,
            },
        ));
    }

    tracker.flush_active_flows().expect("flush");

    assert_eq!(*written.lock(), ports.map(i32::from).collect::<Vec<_>>());
}

type Written = Arc<Mutex<Vec<NewConnectionLog>>>;

/// A tracker of one flow, on [`sample_key`], that has just had its row and its first
/// bytes written, and what the tracker writes from then on.
fn flow_with_bytes_just_written(
    processor: Option<Arc<FlowProcessor>>,
) -> (FlowTracker<impl FlowStore>, Written) {
    let written = Written::default();
    let sink = Arc::clone(&written);
    let tracker = FlowTracker::with_processor(
        move |logs: &[NewConnectionLog]| {
            sink.lock().extend_from_slice(logs);
            Ok(())
        },
        processor,
    );
    tracker.handle_event(&FlowEvent::Opened(
        sample_key(),
        FlowMeta {
            owner: owner(100, None),
            opened: Timestamp::now(),
            cookie: None,
        },
    ));
    tracker.expire_unknown_grace_for_test(&sample_key());
    tracker.flush_new_about_active_flows().expect("the row");
    sends(&tracker, 1);
    tracker.flush_new_about_active_flows().expect("its bytes");
    let first: Vec<_> = written.lock().drain(..).map(|log| log.bytes_sent).collect();
    assert_eq!(first, [0, 1], "neither the row nor its first bytes wait");
    (tracker, written)
}

fn sends(tracker: &FlowTracker<impl FlowStore>, sent: u64) {
    tracker.handle_event(&FlowEvent::Bytes(
        sample_key(),
        ByteDelta { sent, received: 0 },
    ));
}

/// The bytes and the update count of each write.
fn bytes_and_updates(written: &Written) -> Vec<(i64, u32)> {
    let written = written.lock();
    written
        .iter()
        .map(|log| (log.bytes_sent, log.updates))
        .collect()
}

/// The regression this guards: a connection that kept carrying bytes had its row
/// written on every pass, ten times a second.
#[test]
fn the_bytes_of_a_busy_flow_wait_for_the_pass_that_writes_every_flows() {
    let (tracker, written) = flow_with_bytes_just_written(None);
    for _ in 0..3 {
        sends(&tracker, 10);
        assert!(!tracker.flush_new_about_active_flows().expect("flush"));
    }
    assert!(written.lock().is_empty());

    tracker.flush_active_flows().expect("flush");
    assert_eq!(bytes_and_updates(&written), [(30, 3)]);
    tracker.flush_active_flows().expect("flush");
    assert_eq!(written.lock().len(), 1, "nothing is left to write");
}

#[test]
fn bytes_after_a_quiet_interval_are_written_by_the_next_pass() {
    let (tracker, written) = flow_with_bytes_just_written(None);
    if let Some(flow) = tracker.active.lock().get_mut(&sample_key()) {
        flow.byte_saves.saved_at = Instant::now().checked_sub(FLOW_BYTE_SAVE_INTERVAL);
    }
    sends(&tracker, 10);
    tracker.flush_new_about_active_flows().expect("flush");
    assert_eq!(bytes_and_updates(&written), [(10, 1)]);
}

#[test]
fn a_flow_that_closes_takes_the_bytes_put_off_with_it() {
    let (tracker, written) = flow_with_bytes_just_written(None);
    sends(&tracker, 10);
    tracker.flush_new_about_active_flows().expect("flush");
    sends(&tracker, 5);
    tracker.handle_event(&FlowEvent::Closed(sample_key(), ownerless_meta()));
    tracker.flush().expect("flush");
    assert_eq!(bytes_and_updates(&written), [(15, 2)]);
    assert!(written.lock()[0].is_close);
}

/// Bytes the store turned away are not put off: the next pass tries them again, so
/// an outage is noticed, and is over, as soon as it was when every pass wrote them.
#[test]
fn bytes_the_store_rejected_are_tried_again_on_the_next_pass() {
    let writes = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |_: &[NewConnectionLog]| {
        if attempts.fetch_add(1, Ordering::Relaxed) < 3 {
            return Err(store_error("busy"));
        }
        Ok(())
    });
    sends(&tracker, 10);
    tracker.expire_unknown_grace_for_test(&sample_key());
    for _ in 0..3 {
        assert!(tracker.flush_new_about_active_flows().is_err());
    }
    assert!(tracker.flush_new_about_active_flows().expect("recovered"));
    assert!(!tracker.flush_new_about_active_flows().expect("no change"));
    assert_eq!(writes.load(Ordering::Relaxed), 4);
}

/// Subscribers read the rows again when bytes are published, which is before bytes
/// that were put off are written. On a quiet machine nothing else would tell them.
#[test]
fn subscribers_hear_when_bytes_put_off_are_written() {
    let (_dir, store) = test_support::fixture();
    let hub = TrafficStreamingHub::with_capacity(16);
    let mut subscription = hub.subscribe();
    let mut heard = move || {
        let mut deltas = Vec::new();
        while let Some(Some(event)) = subscription.recv().now_or_never() {
            deltas.push((event.dst_ip, event.bytes_sent));
        }
        deltas
    };
    let (tracker, _) =
        flow_with_bytes_just_written(Some(Arc::new(test_processor(Arc::clone(&store), hub))));
    let to = || sample_key().remote_addr.to_string();
    assert_eq!(heard(), [(to(), 1)], "bytes written at once are told once");

    sends(&tracker, 10);
    tracker.flush_new_about_active_flows().expect("flush");
    assert_eq!(heard(), [(to(), 10)]);
    tracker.flush_active_flows().expect("flush");
    assert_eq!(heard(), [(to(), 0)]);
    tracker.flush_active_flows().expect("flush");
    assert_eq!(heard(), []);
}

/// A name that changes is written at once, and the bytes put off go with it. The
/// activity count is what it was when each of the two was a write of its own.
#[test]
fn a_changed_name_is_written_at_once_with_the_bytes_put_off() {
    let (_dir, store, processor, tracker, key) = enriched_flow_setup(71_011);
    let updates_so_far = || {
        let now = OffsetDateTime::now_utc();
        let hour = time::Duration::hours(1);
        let buckets = store
            .query_activity_buckets(now - hour, now + hour)
            .expect("activity");
        buckets.iter().map(|bucket| bucket.event_count).sum::<u64>()
    };
    let before = updates_so_far();
    sends(&tracker, 10);
    assert!(!tracker.flush_new_about_active_flows().expect("flush"));

    insert_dns_metadata(&processor, &key, 71_011, "named.example");
    tracker.flush_new_about_active_flows().expect("flush");

    assert_eq!(single_persisted_domain(&store), "named.example");
    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("logs");
    assert_eq!(page.logs[0].bytes_sent, 64 + 10);
    assert_eq!(updates_so_far() - before, 2, "the bytes, and the name");
}

/// The regression this guards: bytes put off were written after the user deleted the
/// history, so the connection was back with traffic from before. So was a flow whose row
/// was put off for its owner.
#[test]
fn deleted_history_does_not_come_back_with_traffic_from_before() {
    let (_dir, store, _processor, tracker, _key) = enriched_flow_setup(71_012);
    let tracker = Arc::new(tracker);
    let counter = crate::TrackerActiveConnectionCounter::new(Arc::clone(&tracker));
    let bytes_sent = || {
        let page = store
            .query_connection_logs(&ConnectionLogQuery::default())
            .expect("logs");
        page.logs
            .iter()
            .map(|log| log.bytes_sent)
            .collect::<Vec<_>>()
    };
    let unowned = FlowKey {
        local_port: 7,
        ..sample_key()
    };
    let sent = |key, sent| {
        tracker.handle_event(&FlowEvent::Bytes(key, ByteDelta { sent, received: 0 }));
    };
    sent(sample_key(), 10);
    sent(unowned, 20);
    tracker.flush_new_about_active_flows().expect("flush");
    assert_eq!(bytes_sent(), [64], "the rest is put off");

    antiwire_events::ActiveConnectionCounter::save_unsaved(&counter);
    store.delete_history(None).expect("delete");
    tracker.expire_unknown_grace_for_test(&unowned);
    tracker.flush_active_flows().expect("flush");
    assert_eq!(bytes_sent(), [] as [i64; 0]);

    sent(sample_key(), 5);
    tracker.flush_active_flows().expect("flush");
    assert_eq!(bytes_sent(), [5], "only the traffic from after");
}

/// Saving on another thread must not come in the middle of a unit of the loop's work:
/// both would write the same bytes.
#[test]
fn the_event_loop_waits_for_whoever_holds_the_unit() {
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let tracker = Arc::new(FlowTracker::new(|_: &[NewConnectionLog]| Ok(())));
    let (tx, rx) = mpsc::channel(4);
    let running = runtime.spawn({
        let tracker = Arc::clone(&tracker);
        async move { tracker.run(rx).await }
    });
    let held = tracker.unit.lock();
    tx.blocking_send(FlowEvent::Opened(sample_key(), ownerless_meta()))
        .expect("the loop is running");
    std::thread::sleep(FLOW_FLUSH_INTERVAL * 3);
    assert_eq!(tracker.tracked_flow_count(), 0);

    let saving = std::thread::spawn({
        let tracker = Arc::clone(&tracker);
        move || tracker.save_unsaved()
    });
    std::thread::sleep(FLOW_FLUSH_INTERVAL);
    assert!(!saving.is_finished(), "a save waits for it too");
    drop(held);
    saving.join().expect("save");
    drop(tx);
    runtime
        .block_on(running)
        .expect("join")
        .expect("tracker run");
    assert_eq!(tracker.tracked_flow_count(), 1);
}

/// The tests above call the passes themselves. This one leaves it to the tracker's
/// loop, which decides when the bytes of every flow are written.
#[tokio::test]
async fn the_event_loop_writes_a_busy_flows_bytes_once_a_second() {
    let written = Written::default();
    let sink = Arc::clone(&written);
    let tracker = Arc::new(FlowTracker::new(move |logs: &[NewConnectionLog]| {
        sink.lock().extend_from_slice(logs);
        Ok(())
    }));
    let (tx, rx) = mpsc::channel(32);
    let running = tokio::spawn({
        let tracker = Arc::clone(&tracker);
        async move { tracker.run(rx).await }
    });
    let meta = FlowMeta {
        owner: owner(100, None),
        opened: Timestamp::now(),
        cookie: None,
    };
    let sent = ByteDelta {
        sent: 10,
        received: 0,
    };
    tx.send(FlowEvent::Opened(sample_key(), meta))
        .await
        .expect("the loop is running");
    let started = Instant::now();
    for _ in 0..25 {
        tx.send(FlowEvent::Bytes(sample_key(), sent))
            .await
            .expect("the loop is running");
        tokio::time::sleep(FLOW_FLUSH_INTERVAL).await;
    }
    drop(tx);
    running.await.expect("join").expect("tracker run");

    let written = bytes_and_updates(&written);
    assert_eq!(written.iter().map(|(sent, _)| sent).sum::<i64>(), 250);
    // Besides one a second: the row, its first bytes, the pass the first second starts
    // with, and the last bytes as the loop ends.
    let most = started.elapsed().as_secs() + 4;
    assert!(
        written.len() as u64 <= most,
        "more than {most} writes: {written:?}"
    );
}

/// A rejected chunk of active flows used to end the pass, so the flows in
/// the chunks behind it were not written until the store took that one.
#[test]
fn a_rejected_active_chunk_does_not_hold_back_the_chunks_behind_it() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let saved = Arc::clone(&writes);
    let calls = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::clone(&calls);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        assert!(logs.len() <= 128);
        if attempts.fetch_add(1, Ordering::Relaxed) == 0 {
            return Err(store_error("first chunk rejected"));
        }
        saved.lock().unwrap().extend_from_slice(logs);
        Ok(())
    });
    let meta = FlowMeta {
        owner: owner(100, None),
        opened: Timestamp::now(),
        cookie: None,
    };
    for local_port in 50_000..50_300 {
        let key = FlowKey {
            local_port,
            ..sample_key()
        };
        tracker.handle_event(&FlowEvent::Opened(key, meta.clone()));
        let bytes = ByteDelta {
            sent: 10,
            received: 20,
        };
        tracker.handle_event(&FlowEvent::Bytes(key, bytes));
    }

    assert!(
        tracker.flush_active_flows().is_err(),
        "the rejected chunk must still be reported"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 3, "every chunk is offered");
    assert_eq!(writes.lock().unwrap().len(), 172);

    // Only the rejected chunk's flows are still owed, and each is written once.
    tracker.flush_active_flows().unwrap();
    let writes = writes.lock().unwrap();
    assert_eq!(writes.len(), 300);
    assert_eq!(
        writes
            .iter()
            .map(|log| log.conn_id)
            .collect::<HashSet<_>>()
            .len(),
        300
    );
    assert!(writes.iter().all(|log| log.bytes_sent == 10));
}

#[test]
fn closing_after_an_active_flush_does_not_double_count() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        writes_clone.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    });
    let key = sample_key();
    let meta = FlowMeta {
        owner: owner(100, None),
        opened: Timestamp::now(),
        cookie: None,
    };
    tracker.handle_event(&FlowEvent::Opened(key, meta.clone()));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 100,
            received: 200,
        },
    ));
    tracker.flush_active_flows().expect("active flush");
    tracker.handle_event(&FlowEvent::Closed(key, meta));
    tracker.flush().expect("close flush");

    let writes = writes.lock().expect("lock");
    assert_eq!(writes.len(), 2, "bytes plus the close marker");
    assert_eq!(writes[0].bytes_sent, 100);
    assert_eq!(writes[0].bytes_received, 200);
    assert!(!writes[0].is_close);
    assert_eq!(
        writes[1].bytes_sent, 0,
        "the close must not repeat flushed bytes"
    );
    assert_eq!(writes[1].bytes_received, 0);
    assert!(writes[1].is_close);
    assert_eq!(writes[1].conn_id, writes[0].conn_id);
}

#[test]
fn prefer_dst_domain_keeps_strength_ordering() {
    assert_eq!(
        antiwire_store::prefer_dst_domain("a.example", "b.example"),
        "a.example"
    );
    assert_eq!(
        antiwire_store::prefer_dst_domain("203.0.113.5", "b.example"),
        "b.example",
        "a resolved name replaces an IP placeholder"
    );
    assert_eq!(
        antiwire_store::prefer_dst_domain("a.example", ""),
        "a.example"
    );
    assert_eq!(
        antiwire_store::prefer_dst_domain("", "a.example"),
        "a.example"
    );
    assert_eq!(
        antiwire_store::prefer_dst_domain("a.example (inferred)", "a.example"),
        "a.example",
        "confirmed evidence upgrades an inferred name"
    );
    assert_eq!(
        antiwire_store::prefer_dst_domain("a.example", "a.example (inferred)"),
        "a.example",
        "inferred evidence never downgrades a confirmed name"
    );
    assert_eq!(
        antiwire_store::prefer_dst_domain("a.example (inferred)", "b.example (inferred)"),
        "a.example (inferred)",
        "an inferred name does not replace another inferred name"
    );
}

/// How long the tests of the idle sweep have a flow be quiet: a host that has only just
/// started cannot say an `Instant` from the real [`FLOW_IDLE_TIMEOUT_MS`] ago.
const TEST_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Says `flow` was last heard from longer ago than [`TEST_IDLE_TIMEOUT`].
fn make_idle(flow: &mut ActiveFlow) {
    flow.active_at -= TEST_IDLE_TIMEOUT + Duration::from_millis(1);
}

/// The system clock says nothing of how long a flow has been quiet: it may have been set
/// since. The date on the fresh flow's row is hours old, and that on the stale one's is new.
#[test]
fn evict_idle_finalizes_stale_flows_and_keeps_fresh_ones() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let mut tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        writes_clone.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    });
    tracker.idle_timeout = TEST_IDLE_TIMEOUT;
    let meta = |pid| FlowMeta {
        owner: owner(pid, None),
        opened: Timestamp::now(),
        cookie: None,
    };
    let stale_key = sample_key();
    let fresh_key = FlowKey {
        local_port: 50_001,
        ..sample_key()
    };

    tracker.handle_event(&FlowEvent::Opened(stale_key, meta(100)));
    tracker.handle_event(&FlowEvent::Bytes(
        stale_key,
        ByteDelta {
            sent: 11,
            received: 22,
        },
    ));
    tracker.handle_event(&FlowEvent::Opened(fresh_key, meta(100)));
    tracker.handle_event(&FlowEvent::Bytes(
        fresh_key,
        ByteDelta {
            sent: 1,
            received: 2,
        },
    ));

    // Age only the first flow beyond the idle timeout.
    {
        let mut active = tracker.active.lock();
        make_idle(active.get_mut(&stale_key).expect("stale flow"));
        active.get_mut(&fresh_key).expect("fresh flow").last_seen -= time::Duration::hours(8);
    }

    tracker.evict_idle();
    tracker.flush().expect("flush evicted flow");

    assert!(tracker.active.lock().contains_key(&fresh_key));
    assert!(!tracker.active.lock().contains_key(&stale_key));
    let writes = writes.lock().expect("lock");
    assert_eq!(writes.len(), 1, "only the idle flow must be finalized");
    assert_eq!(writes[0].bytes_sent, 11);
    assert_eq!(writes[0].bytes_received, 22);
}

#[test]
fn idle_sweep_shares_hits_and_rechecks_all_misses_together() {
    use super::persistence::idle_tcp_snapshot;
    use netmetrics::owner_cache::Wait;
    let first = FlowKey {
        protocol: Protocol::Tcp,
        ..sample_key()
    };
    let second = FlowKey {
        local_port: first.local_port + 1,
        ..first
    };
    let third = FlowKey {
        local_port: first.local_port + 2,
        ..first
    };
    let calls = std::cell::Cell::new(0);
    let cache = netmetrics::SocketOwnerCache::with_scanner(Duration::from_secs(60), |_| {
        calls.set(calls.get() + 1);
        let mut rows = netmetrics_core::SocketOwnerSnapshot::default();
        rows.insert_tcp(first, 42);
        if calls.get() > 1 {
            rows.insert_tcp(second, 43);
        }
        rows
    });
    assert!(
        idle_tcp_snapshot(
            &[FlowKey {
                protocol: Protocol::Udp,
                ..first
            }],
            &cache
        )
        .is_none()
    );
    assert_eq!(cache.scans(), 0);
    let before = cache
        .snapshot_since(Protocol::Tcp, std::time::Instant::now(), Wait::Never)
        .unwrap();
    let reused = idle_tcp_snapshot(&[first], &cache).unwrap();
    assert!(Arc::ptr_eq(&before, &reused));
    let refreshed = idle_tcp_snapshot(&[first, second, third], &cache).unwrap();
    assert_eq!(cache.scans(), 2);
    assert!(refreshed.owners().contains_established_tcp(&second));
    assert!(!refreshed.owners().contains_established_tcp(&third));
}

#[test]
fn evict_idle_keeps_a_quiet_tcp_connection_that_is_still_established() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let client =
        std::net::TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
    let accepted = listener.accept().expect("accept");
    let local = client.local_addr().expect("local");
    let remote = client.peer_addr().expect("peer");
    let mut tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()));
    tracker.idle_timeout = TEST_IDLE_TIMEOUT;
    let key = FlowKey {
        protocol: Protocol::Tcp,
        local_addr: local.ip(),
        local_port: local.port(),
        remote_addr: remote.ip(),
        remote_port: remote.port(),
        sharer: 0,
    };
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(100, None),
            opened: Timestamp::now(),
            cookie: None,
        },
    ));
    make_idle(tracker.active.lock().get_mut(&key).expect("live flow"));

    tracker.evict_idle();

    assert!(
        tracker.active.lock().contains_key(&key),
        "a TCP tuple still in the socket table must survive the idle sweep"
    );
    let _hold = (listener, client, accepted);
}

#[test]
fn evict_idle_still_finalizes_a_quiet_udp_flow() {
    let mut tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()));
    tracker.idle_timeout = TEST_IDLE_TIMEOUT;
    let key = FlowKey {
        protocol: Protocol::Udp,
        ..sample_key()
    };
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(100, None),
            opened: Timestamp::now(),
            cookie: None,
        },
    ));
    make_idle(tracker.active.lock().get_mut(&key).expect("udp flow"));

    tracker.evict_idle();

    assert!(
        !tracker.active.lock().contains_key(&key),
        "UDP keeps the idle sweep even when no TCP socket matches"
    );
}

/// netmet still has an evicted flow open and names its owner no second time, so bytes it
/// carries later are filed under the owner it had, on a record of their own, until it closes.
#[test]
fn an_evicted_flow_that_carries_bytes_again_keeps_its_owner() {
    let (_dir, store) = test_support::fixture();
    let processor = test_processor(store, TrafficStreamingHub::with_capacity(4));
    let mut tracker =
        FlowTracker::with_processor(|_: &[NewConnectionLog]| Ok(()), Some(Arc::new(processor)));
    tracker.idle_timeout = TEST_IDLE_TIMEOUT;
    let flow = |local_port| FlowKey {
        protocol: Protocol::Udp,
        local_port,
        ..sample_key()
    };
    let (owned, ownerless) = (flow(50_001), flow(50_002));
    let meta = FlowMeta {
        owner: owner(
            453_010,
            Some(ProcessIdentity {
                executable: BROWSER_PATH.to_owned(),
                name: "browser.exe".to_owned(),
                start_ts: 111_000,
                replaced: false,
                start_key: 0,
            }),
        ),
        opened: Timestamp::now(),
        cookie: None,
    };
    let carry = |key| {
        tracker.handle_event(&FlowEvent::Bytes(
            key,
            ByteDelta {
                sent: 5,
                received: 0,
            },
        ));
    };
    let evict = || {
        for flow in tracker.active.lock().values_mut() {
            make_idle(flow);
        }
        tracker.evict_idle();
        assert_eq!(tracker.tracked_flow_count(), 0);
    };
    tracker.handle_event(&FlowEvent::Opened(owned, meta.clone()));
    tracker.handle_event(&FlowEvent::Opened(ownerless, ownerless_meta()));
    let before = tracker.active.lock()[&owned].conn_id;

    evict();
    carry(owned);
    {
        let active = tracker.active.lock();
        let flow = &active[&owned];
        assert_eq!(
            (flow.pid, flow.app_path.as_str(), flow.process_start_ts),
            (453_010, BROWSER_PATH, Some(111_000))
        );
        assert_eq!(flow.bytes_sent, 5);
        assert_ne!(flow.conn_id, before);
    }
    assert_eq!(tracker.inferred_opens(), 0);
    carry(ownerless);
    assert!(is_unowned(&tracker.active.lock()[&ownerless]));
    assert_eq!(tracker.inferred_opens(), 1);

    // Its close forgets it: what comes on the tuple later is another socket's.
    evict();
    tracker.handle_event(&FlowEvent::Closed(owned, meta));
    carry(owned);
    assert!(is_unowned(&tracker.active.lock()[&owned]));
    assert!(tracker.evicted_owners.lock().is_empty());
}

/// Once the active-flow map reaches its hard cap, opening another flow must
/// evict the oldest one and persist it rather than growing without bound.
#[test]
fn active_flow_cap_evicts_and_persists_the_oldest_flow() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let writes_clone = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        writes_clone.lock().expect("lock").extend_from_slice(logs);
        Ok(())
    });
    let cap = FLOW_ACTIVE_FLOWS_HARD_CAP;
    let flow = |index| FlowKey {
        protocol: Protocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        local_port: u16::try_from(index).expect("distinct port within the cap"),
        remote_addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        remote_port: 443,
        sharer: 0,
    };

    for index in 0..=cap {
        tracker.handle_event(&FlowEvent::Opened(
            flow(index),
            FlowMeta {
                owner: owner(100, None),
                opened: Timestamp::now(),
                cookie: None,
            },
        ));
    }

    assert_eq!(
        tracker.tracked_flow_count(),
        u32::try_from(cap).expect("cap")
    );
    tracker.flush().expect("flush evicted flow");
    assert_eq!(
        writes.lock().expect("lock").len(),
        1,
        "the evicted flow must be queued for persistence"
    );

    // Whichever went, it is tracked again under its owner once it carries bytes.
    let evicted = (0..=cap)
        .map(flow)
        .find(|key| !tracker.active.lock().contains_key(key))
        .expect("the evicted flow");
    tracker.handle_event(&FlowEvent::Bytes(evicted, ByteDelta::default()));
    assert_eq!(tracker.flow_pid_for_test(&evicted), Some(100));
    assert_eq!(
        tracker.tracked_flow_count(),
        u32::try_from(cap).expect("cap")
    );
}

#[test]
fn attribution_backlog_is_capped() {
    let mut tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()));
    tracker.attribution_cap = 1;
    let attribution = |to_app_id| ConnectionLogAttribution {
        conn_pid: 0,
        from_app_id: 1,
        to_app_id,
        conn_id: 7,
        conn_start: OffsetDateTime::UNIX_EPOCH,
    };

    tracker.queue_attribution(attribution(2));
    tracker.queue_attribution(attribution(3));

    assert_eq!(tracker.pending_attributions.lock().len(), 1);
    assert_eq!(tracker.shed_records.load(Ordering::Relaxed), 1);
}

/// An opening heard of just now, for the tests of [`NameLookup`].
fn named_opening() -> Opening {
    Opening::at(Instant::now())
}

/// `ms` milliseconds after `opening` was heard of.
fn after(opening: Opening, ms: u64) -> Instant {
    opening.heard_at + Duration::from_millis(ms)
}

/// What a lookup says of its answer: complete five seconds after `opening`, and final then
/// or not.
fn naming(opening: Opening, lasting: bool) -> Naming {
    Naming {
        complete_at: after(opening, 5_000),
        lasting,
    }
}

#[test]
fn a_name_lookup_is_due_only_for_new_evidence_or_a_new_owner() {
    let opening = named_opening();
    let mut lookup = NameLookup::default();
    assert!(lookup.due(7, 3), "a flow that was never looked up is due");
    assert_eq!(
        lookup.request(7, 3, opening),
        NameRequest::replacing(opening)
    );
    lookup.made(7, 3, naming(opening, false));
    assert!(!lookup.due(7, 3));
    assert_eq!(lookup.request(7, 3, opening), NameRequest::Keep);
    assert!(
        lookup.due(8, 3),
        "another process may have hints of its own"
    );
    assert!(lookup.due(7, 4), "so may another application");
    assert_eq!(
        lookup.request(8, 3, opening),
        NameRequest::replacing(opening),
        "the name was judged for another owner"
    );

    lookup.note_evidence(after(opening, 8_000));
    assert!(lookup.due(7, 3));
    assert_eq!(
        lookup.request(7, 3, opening),
        NameRequest::adding(opening),
        "evidence from after the answer was complete can only strengthen it"
    );
    lookup.made(7, 3, naming(opening, false));
    assert!(!lookup.due(7, 3));
}

/// The regression this guards: a confirmed name was final from the lookup
/// that found it, so a hint from before the flow opened that arrived a
/// moment later could not correct it.
#[test]
fn evidence_noticed_while_a_name_is_provisional_replaces_it() {
    let opening = named_opening();
    let mut lookup = NameLookup::default();
    lookup.made(7, 3, naming(opening, true));
    lookup.note_evidence(after(opening, 4_999));
    assert!(lookup.due(7, 3), "a confirmed name is not final yet");
    assert_eq!(
        lookup.request(7, 3, opening),
        NameRequest::replacing(opening)
    );
    // What was noticed first decides, however late the lookup is made.
    lookup.note_evidence(after(opening, 59_000));
    assert_eq!(
        lookup.request(7, 3, opening),
        NameRequest::replacing(opening)
    );
}

#[test]
fn a_final_name_is_not_looked_up_again_for_new_evidence() {
    let opening = named_opening();
    let mut lookup = NameLookup::default();
    lookup.made(7, 3, naming(opening, true));
    lookup.note_evidence(after(opening, 5_000));
    assert!(!lookup.due(7, 3), "more evidence cannot change it");
    assert_eq!(lookup.request(7, 3, opening), NameRequest::Keep);
    assert!(
        lookup.due(8, 3),
        "but it was final for that process, and another has its own hints"
    );
    lookup.made(8, 3, naming(opening, false));
    lookup.note_evidence(after(opening, 5_000));
    assert!(lookup.due(8, 3), "a new owner's name is open again");
}

#[test]
fn a_closing_flow_is_looked_up_once_more_unless_its_name_is_final() {
    let opening = named_opening();
    let request = |lookup: &NameLookup, after_ms| {
        lookup.closing_request(7, 3, opening, after(opening, after_ms))
    };
    let mut lookup = NameLookup::default();
    assert_eq!(
        request(&lookup, 8_000),
        NameRequest::replacing(opening),
        "never looked up"
    );

    lookup.made(7, 3, naming(opening, false));
    assert_eq!(
        request(&lookup, 8_000),
        NameRequest::adding(opening),
        "an unconfirmed name may yet be confirmed"
    );
    assert_eq!(
        request(&lookup, 4_000),
        NameRequest::replacing(opening),
        "closed while its name was provisional"
    );

    lookup.made(7, 3, naming(opening, true));
    assert_eq!(request(&lookup, 8_000), NameRequest::Keep);
    assert_eq!(request(&lookup, 4_000), NameRequest::replacing(opening));
    lookup.note_evidence(after(opening, 4_000));
    assert_eq!(
        request(&lookup, 8_000),
        NameRequest::replacing(opening),
        "evidence noticed while it was provisional is still to be looked at"
    );
}

fn queued_log(conn_id: i64) -> NewConnectionLog {
    NewConnectionLog {
        replace_domain: false,
        updates: 1,
        is_close: true,
        conn_pid: 7,
        conn_id,
        timestamp: OffsetDateTime::now_utc(),
        app_id: 1,
        app_path: String::new(),
        protocol: "TCP".to_owned(),
        src_ip: "10.0.0.2".to_owned(),
        src_port: 40_000,
        dst_ip: "203.0.113.9".to_owned(),
        dst_port: 443,
        dst_domain: String::new(),
        bytes_sent: 1,
        bytes_received: 1,
        action_taken: "ALLOWED".to_owned(),
        last_seen: OffsetDateTime::now_utc(),
        country_code: String::new(),
        isp: String::new(),
        blocklist_names: String::new(),
    }
}

/// Active-flow writes succeeding must not reset an outage the queued writes are in.
#[test]
fn a_working_active_flush_does_not_hide_a_failing_queue_flush() {
    let health = Arc::new(antiwire_events::CollectorHealth::default());
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()))
        .with_collector_health(Arc::clone(&health));

    for _ in 0..FLOW_FLUSH_FAILURES_BEFORE_DEGRADED {
        tracker.note_active_flush_outcome(Ok(true));
        tracker.note_flush_outcome("retry", Err(store_error("rejected")));
    }
    assert!(!health.snapshot().byte_accounting_available);
    assert!(!tracker.store_is_healthy());

    tracker.note_active_flush_outcome(Ok(true));
    assert!(
        !health.snapshot().byte_accounting_available,
        "only the failing path's own success may retract the outage"
    );

    tracker.note_flush_outcome("retry", Ok(true));
    assert!(health.snapshot().byte_accounting_available);
    assert!(tracker.store_is_healthy());
}

/// One row the store always rejects must not hold back the rows queued behind it.
#[test]
fn a_row_the_store_keeps_rejecting_is_dropped_once_failures_persist() {
    const POISON: i64 = 666;
    let writes = Arc::new(StdMutex::new(Vec::<i64>::new()));
    let sink = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        if logs.iter().any(|log| log.conn_id == POISON) {
            return Err(store_error("constraint failed"));
        }
        sink.lock()
            .expect("lock")
            .extend(logs.iter().map(|log| log.conn_id));
        Ok(())
    });
    for conn_id in [1, POISON, 2, 3] {
        tracker.push_pending_log(queued_log(conn_id));
    }

    for _ in 0..FLOW_FLUSH_FAILURES_BEFORE_DEGRADED - 1 {
        let result = tracker.flush();
        assert!(
            result.is_err(),
            "the whole chunk fails until isolation starts"
        );
        tracker.note_flush_outcome("retry", result);
    }
    assert!(writes.lock().expect("lock").is_empty());

    let result = tracker.flush();
    assert!(
        result.is_ok(),
        "isolation drops the rejected row: {result:?}"
    );
    assert_eq!(*writes.lock().expect("lock"), vec![1, 2, 3]);
    assert!(tracker.pending.lock().is_empty());
}

/// The regression this guards: two rejected rows side by side read as an
/// outage. Both went back to the front of the queue on every flush, nothing
/// behind them was ever written, and once the queue filled new records were
/// shed.
#[test]
fn rows_the_store_keeps_rejecting_side_by_side_are_dropped_together() {
    let writes = Arc::new(StdMutex::new(Vec::<i64>::new()));
    let sink = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        if logs.iter().any(|log| log.conn_id >= 666) {
            return Err(store_error("constraint failed"));
        }
        sink.lock()
            .expect("lock")
            .extend(logs.iter().map(|log| log.conn_id));
        Ok(())
    });
    for conn_id in [1, 666, 667, 668, 2, 3] {
        tracker.push_pending_log(queued_log(conn_id));
    }

    for _ in 0..FLOW_FLUSH_FAILURES_BEFORE_DEGRADED - 1 {
        let result = tracker.flush();
        assert!(
            result.is_err(),
            "the whole chunk fails until isolation starts"
        );
        tracker.note_flush_outcome("retry", result);
    }
    assert!(writes.lock().expect("lock").is_empty());

    let result = tracker.flush();
    assert!(
        result.is_ok(),
        "isolation drops the rejected rows: {result:?}"
    );
    assert_eq!(*writes.lock().expect("lock"), vec![1, 2, 3]);
    assert!(tracker.pending.lock().is_empty());
}

/// Rows rejected with none accepted after them may be an outage that began
/// part way through, so they are kept, in order, for the next flush.
#[test]
fn rows_rejected_with_none_accepted_after_them_stay_queued() {
    let writes = Arc::new(StdMutex::new(Vec::<i64>::new()));
    let sink = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        if logs.iter().any(|log| log.conn_id >= 666) {
            return Err(store_error("constraint failed"));
        }
        sink.lock()
            .expect("lock")
            .extend(logs.iter().map(|log| log.conn_id));
        Ok(())
    });
    for conn_id in [1, 666, 2, 667, 668] {
        tracker.push_pending_log(queued_log(conn_id));
    }
    for _ in 0..FLOW_FLUSH_FAILURES_BEFORE_DEGRADED {
        let result = tracker.flush();
        assert!(result.is_err());
        tracker.note_flush_outcome("retry", result);
    }
    assert_eq!(*writes.lock().expect("lock"), vec![1, 2]);
    let pending: Vec<i64> = tracker
        .pending
        .lock()
        .iter()
        .map(|log| log.conn_id)
        .collect();
    assert_eq!(pending, vec![667, 668]);
}

/// A store that takes its time to say no, as a busy database does, is not
/// asked about every queued row in turn: that would hold up every other
/// write for as long.
#[test]
fn slow_rejections_end_an_isolating_flush_early() {
    let single_row_writes = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::clone(&single_row_writes);
    let tracker = FlowTracker::new(move |logs: &[NewConnectionLog]| {
        if logs.len() == 1 {
            attempts.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(antiwire_tuning::FLOW_ISOLATION_BUDGET);
        }
        Err(store_error("database is locked"))
    });
    for conn_id in 1..=4 {
        tracker.push_pending_log(queued_log(conn_id));
    }
    for _ in 0..FLOW_FLUSH_FAILURES_BEFORE_DEGRADED - 1 {
        let result = tracker.flush();
        tracker.note_flush_outcome("retry", result);
    }
    assert_eq!(single_row_writes.load(Ordering::Relaxed), 0);

    assert!(tracker.flush().is_err());
    assert_eq!(
        single_row_writes.load(Ordering::Relaxed),
        1,
        "one slow rejection uses up the time a flush has for them"
    );
    let pending: Vec<i64> = tracker
        .pending
        .lock()
        .iter()
        .map(|log| log.conn_id)
        .collect();
    assert_eq!(pending, vec![1, 2, 3, 4]);
}

/// When every row is rejected, isolation keeps them all: that is an outage.
#[test]
fn isolation_keeps_every_row_when_the_store_rejects_them_all() {
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Err(store_error("disk full")));
    for conn_id in 1..=4 {
        tracker.push_pending_log(queued_log(conn_id));
    }
    for _ in 0..=FLOW_FLUSH_FAILURES_BEFORE_DEGRADED {
        let result = tracker.flush();
        tracker.note_flush_outcome("retry", result);
    }
    let pending: Vec<i64> = tracker
        .pending
        .lock()
        .iter()
        .map(|log| log.conn_id)
        .collect();
    assert_eq!(pending, vec![1, 2, 3, 4]);
}

/// Rejects re-attributions for one connection and records the rest.
struct PoisonedAttributionStore {
    applied: Arc<StdMutex<Vec<i64>>>,
}

impl crate::store::FlowStore for PoisonedAttributionStore {
    fn insert_batch(&self, _logs: &[NewConnectionLog]) -> crate::Result<()> {
        Ok(())
    }

    fn reattribute(&self, attributions: &[ConnectionLogAttribution]) -> crate::Result<()> {
        let conn_ids = attributions.iter().map(|attribution| attribution.conn_id);
        if conn_ids.clone().any(|conn_id| conn_id == 666) {
            return Err(store_error("constraint failed"));
        }
        self.applied.lock().expect("lock").extend(conn_ids);
        Ok(())
    }
}

/// A queued move of connection `conn_id` to application `to_app_id`.
fn queued_attribution(conn_id: i64, to_app_id: i32) -> ConnectionLogAttribution {
    ConnectionLogAttribution {
        from_app_id: 1,
        to_app_id,
        conn_id,
        conn_pid: 7,
        conn_start: OffsetDateTime::now_utc(),
    }
}

/// One re-attribution the store always rejects must not hold back the queue.
#[test]
fn a_reattribution_the_store_keeps_rejecting_is_dropped_once_failures_persist() {
    let applied = Arc::new(StdMutex::new(Vec::new()));
    let tracker = FlowTracker::new(PoisonedAttributionStore {
        applied: Arc::clone(&applied),
    });
    for conn_id in [666, 1, 2] {
        tracker.queue_attribution(queued_attribution(conn_id, 2));
    }

    for _ in 0..FLOW_FLUSH_FAILURES_BEFORE_DEGRADED - 1 {
        let result = tracker.flush();
        assert!(
            result.is_err(),
            "the head entry blocks until isolation starts"
        );
        tracker.note_flush_outcome("retry", result);
    }
    assert!(applied.lock().expect("lock").is_empty());

    let result = tracker.flush();
    assert!(
        result.is_ok(),
        "isolation drops the rejected entry: {result:?}"
    );
    assert_eq!(*applied.lock().expect("lock"), vec![1, 2]);
    assert!(tracker.pending_attributions.lock().is_empty());
}

/// Corrections are written many to a transaction. One the store rejects, which
/// takes its whole transaction with it, must not cost the other flows theirs.
#[test]
fn an_active_flow_the_store_rejects_does_not_cost_the_others_their_owner() {
    let applied = Arc::new(StdMutex::new(Vec::new()));
    let tracker = FlowTracker::new(PoisonedAttributionStore {
        applied: Arc::clone(&applied),
    });
    let flows = 300;
    for conn_id in 1..=flows {
        let key = FlowKey {
            local_port: u16::try_from(conn_id).expect("small"),
            ..sample_key()
        };
        let flow = ActiveFlow {
            conn_id: if conn_id == flows { 666 } else { conn_id },
            app_id: 2,
            db_row_created: true,
            persisted_app_id: 1,
            ..active_flow()
        };
        tracker.active.lock().insert(key, flow);
    }

    assert!(tracker.flush_active_flows().is_err());

    let mut moved = applied.lock().expect("lock").clone();
    moved.sort_unstable();
    let others: Vec<i64> = (1..300).collect();
    assert_eq!(moved, others, "each of the others is moved once");
    let owed: Vec<u64> = tracker
        .active
        .lock()
        .values()
        .filter(|flow| flow.persisted_app_id != 2)
        .map(|flow| flow.conn_id)
        .collect();
    assert_eq!(owed, [666], "only the rejected one is still owed");
}

/// The regression this guards: as with connection logs, two rejected entries
/// side by side stopped the pass, so neither was ever dropped and nothing
/// behind them was applied.
#[test]
fn reattributions_the_store_keeps_rejecting_side_by_side_are_dropped_together() {
    let applied = Arc::new(StdMutex::new(Vec::new()));
    let tracker = FlowTracker::new(PoisonedAttributionStore {
        applied: Arc::clone(&applied),
    });
    // Two moves of the rejected connection, then two the store takes, then
    // one more it rejects with nothing after it.
    for (conn_id, to_app_id) in [(666, 2), (666, 3), (1, 2), (2, 2), (666, 4)] {
        tracker.queue_attribution(queued_attribution(conn_id, to_app_id));
    }

    for _ in 0..FLOW_FLUSH_FAILURES_BEFORE_DEGRADED - 1 {
        let result = tracker.flush();
        assert!(
            result.is_err(),
            "the head entry blocks until isolation starts"
        );
        tracker.note_flush_outcome("retry", result);
    }
    assert!(applied.lock().expect("lock").is_empty());

    assert!(
        tracker.flush().is_err(),
        "the entry rejected last is still owed"
    );
    assert_eq!(*applied.lock().expect("lock"), vec![1, 2]);
    let pending: Vec<i32> = tracker
        .pending_attributions
        .lock()
        .iter()
        .map(|attribution| attribution.to_app_id)
        .collect();
    assert_eq!(
        pending,
        vec![4],
        "an entry rejected with none accepted after it may be an outage"
    );
}

fn active_flow() -> ActiveFlow {
    ActiveFlow {
        conn_id: 1,
        open_pid: 0,
        app_id: 0,
        app_path: "Unknown (Exited)".to_owned(),
        app_name: crate::process_resolver::UNKNOWN_APP_NAME.to_owned(),
        pid: 0,
        bytes_sent: 100,
        bytes_received: 0,
        persisted_sent: 0,
        persisted_received: 0,
        byte_saves: ByteSaves::default(),
        db_row_created: false,
        cookie: None,
        persisted_app_id: 0,
        persisted_domain: String::new(),
        geo: None,
        name_lookup: NameLookup::default(),
        traffic_template: None,
        process_start_ts: None,
        process_started: None,
        open_at: Instant::now(),
        finishing: false,
        opened_at: OffsetDateTime::now_utc(),
        heard_at: Instant::now(),
        last_seen: OffsetDateTime::now_utc(),
        active_at: Instant::now(),
    }
}
