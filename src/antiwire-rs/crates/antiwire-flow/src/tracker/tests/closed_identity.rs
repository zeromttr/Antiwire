use super::*;
use crate::test_support::owner;

const LATE_PATH: &str = if cfg!(windows) {
    r"C:\apps\late-image.exe"
} else {
    "/opt/antiwire-tests/late-image.exe"
};
const AMBIGUOUS_PATH: &str = if cfg!(windows) {
    r"C:\apps\ambiguous-image.exe"
} else {
    "/opt/antiwire-tests/ambiguous-image.exe"
};

#[test]
fn ownerless_close_can_recover_the_original_verified_process_instance() {
    let dir = tempdir().expect("tempdir");
    let keystore = UnixSecureFileKeyProvider::new(dir.path().join("key"));
    let store = Arc::new(
        Store::open_with_keystore(dir.path().join("db.sqlite"), &keystore).expect("store"),
    );
    let processor = Arc::new(test_processor(
        Arc::clone(&store),
        TrafficStreamingHub::with_capacity(4),
    ));
    let tracker =
        FlowTracker::with_processor(StoreFlowAdapter::new(Arc::clone(&store)), Some(processor));
    let pid = 916_001;
    let key = sample_key();
    open_placeholder_flow(&tracker, key, pid, "late-image.exe", 77_000);
    tracker.flush_active_flows().expect("persist original");
    tracker
        .processes_for_test()
        .seed_cache(pid, LATE_PATH, "late-image.exe", 77_000);
    tracker.handle_event(&FlowEvent::Closed(
        key,
        FlowMeta {
            owner: owner(0, None),
            open_ts: 0,
            cookie: None,
        },
    ));
    tracker.flush().expect("flush close");
    let logs = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("logs")
        .logs;
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].app_path, LATE_PATH);
    assert!(logs[0].closed_at.is_some());
}

#[test]
fn closed_placeholder_recovers_exact_record_without_recounting_bytes() {
    for (persist_before_evidence, real_app_already_known) in
        [(false, false), (true, false), (true, true)]
    {
        let dir = tempdir().expect("tempdir");
        let keystore = UnixSecureFileKeyProvider::new(dir.path().join("key"));
        let store = Arc::new(
            Store::open_with_keystore(dir.path().join("db.sqlite"), &keystore).expect("store"),
        );
        let processor = Arc::new(test_processor(
            Arc::clone(&store),
            TrafficStreamingHub::with_capacity(4),
        ));
        let tracker = FlowTracker::with_processor(
            StoreFlowAdapter::new(Arc::clone(&store)),
            Some(Arc::clone(&processor)),
        );
        let pid = 912_001 + u32::from(persist_before_evidence) + u32::from(real_app_already_known);
        let known_app = real_app_already_known.then(|| {
            store
                .record_application_sighting(
                    "late-image.exe",
                    LATE_PATH,
                    true,
                    OffsetDateTime::now_utc(),
                )
                .expect("known app")
                .app_id
        });
        let key = sample_key();
        insert_dns_metadata(&processor, &key, pid, "late.example");
        open_placeholder_flow(&tracker, key, pid, "late-image.exe", 77_000);
        tracker.handle_event(&FlowEvent::Bytes(
            key,
            ByteDelta {
                sent: 150,
                received: 230,
            },
        ));
        tracker.handle_event(&FlowEvent::Closed(
            key,
            FlowMeta {
                owner: owner(pid, None),
                open_ts: 0,
                cookie: None,
            },
        ));
        if persist_before_evidence {
            tracker.flush().expect("initial flush");
        }
        let event = process_started_event(pid, LATE_PATH, "late-image.exe", 77_000);
        tracker.handle_event(&event);
        tracker.handle_event(&event);
        tracker.flush().expect("recovery flush");
        let logs = store
            .query_connection_logs(&ConnectionLogQuery::default())
            .expect("logs")
            .logs;
        assert_eq!(logs.len(), 1, "late evidence must update the original row");
        assert_eq!(logs[0].app_path, LATE_PATH);
        assert_eq!(logs[0].dst_domain, "late.example");
        if let Some(app_id) = known_app {
            assert_eq!(logs[0].app_id, app_id);
        }
        assert_eq!((logs[0].bytes_sent, logs[0].bytes_received), (150, 230));
        assert!(logs[0].closed_at.is_some());
        let totals = tracker.closed_app_bytes.lock();
        let identity = application_identity(LATE_PATH, "late-image.exe").expect("identity");
        assert_eq!(totals.get(&identity), Some(&(150, 230)));
    }
}

#[test]
fn closed_placeholder_never_recovers_from_a_different_process_instance() {
    for (index, original_ts, evidence_pid_offset, evidence_ts) in [
        (0, 77_000, 1, 77_000),
        (1, 77_000, 0, 77_001),
        (2, 0, 0, 77_000),
    ] {
        let dir = tempdir().expect("tempdir");
        let keystore = UnixSecureFileKeyProvider::new(dir.path().join("key"));
        let store = Arc::new(
            Store::open_with_keystore(dir.path().join("db.sqlite"), &keystore).expect("store"),
        );
        let processor = Arc::new(test_processor(
            Arc::clone(&store),
            TrafficStreamingHub::with_capacity(4),
        ));
        let tracker =
            FlowTracker::with_processor(StoreFlowAdapter::new(Arc::clone(&store)), Some(processor));
        let pid = 913_000 + index * 10;
        let key = sample_key();
        open_placeholder_flow(&tracker, key, pid, "ambiguous-image.exe", original_ts);
        tracker.handle_event(&FlowEvent::Closed(
            key,
            FlowMeta {
                owner: owner(pid, None),
                open_ts: 0,
                cookie: None,
            },
        ));
        tracker.handle_event(&process_started_event(
            pid + evidence_pid_offset,
            AMBIGUOUS_PATH,
            "ambiguous-image.exe",
            evidence_ts,
        ));
        tracker.flush().expect("flush");
        let logs = store
            .query_connection_logs(&ConnectionLogQuery::default())
            .expect("logs")
            .logs;
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].app_path, "Path unavailable");
    }
}

#[test]
fn closed_identity_queue_expires_candidates_and_evicts_oldest_at_capacity() {
    let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = Arc::clone(&writes);
    let tracker = FlowTracker::new(move |batch: &[NewConnectionLog]| {
        capture.lock().expect("writes").extend_from_slice(batch);
        Ok(())
    });
    let key = sample_key();
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(914_001, None),
            open_ts: 0,
            cookie: None,
        },
    ));
    let mut flow = tracker.active.lock().get(&key).expect("flow").clone();
    flow.pid = 914_001;
    flow.process_start_ts = Some(11_000);
    let now = Instant::now();
    let mut queue = ClosedIdentityQueue::new(2, Duration::from_secs(5));
    for pid in [914_001, 914_002, 914_003] {
        flow.pid = pid;
        queue.remember(key, flow.clone(), now);
    }
    assert_eq!(queue.len(), 2);
    assert!(queue.take_for(914_001, 11_000, now).is_empty());
    assert!(queue.take_for(914_002, 11_001, now).is_empty());
    assert_eq!(queue.take_for(914_002, 11_000, now).len(), 1);
    assert!(queue
        .take_for(914_003, 11_000, now + Duration::from_secs(5))
        .is_empty());
    assert_eq!(queue.len(), 0);
}

/// A process's candidates are taken whole; one it closes afterwards must not
/// be mistaken for the taken ones when the oldest is evicted.
#[test]
fn a_process_closing_again_after_recovery_keeps_its_new_candidate() {
    let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()));
    let key = sample_key();
    tracker.handle_event(&FlowEvent::Opened(
        key,
        FlowMeta {
            owner: owner(915_001, None),
            open_ts: 0,
            cookie: None,
        },
    ));
    let mut flow = tracker.active.lock().get(&key).expect("flow").clone();
    flow.process_start_ts = Some(12_000);
    let now = Instant::now();
    let mut queue = ClosedIdentityQueue::new(2, Duration::from_secs(5));

    flow.pid = 915_001;
    queue.remember(key, flow.clone(), now);
    assert_eq!(queue.take_for(915_001, 12_000, now).len(), 1);
    queue.remember(key, flow.clone(), now);
    flow.pid = 915_002;
    queue.remember(key, flow.clone(), now);
    // Full: the next one evicts the oldest still held, 915_001's new one.
    flow.pid = 915_003;
    queue.remember(key, flow.clone(), now);

    assert_eq!(queue.len(), 2);
    assert!(queue.take_for(915_001, 12_000, now).is_empty());
    assert_eq!(queue.take_for(915_002, 12_000, now).len(), 1);
    assert_eq!(queue.take_for(915_003, 12_000, now).len(), 1);
    assert_eq!(queue.len(), 0);
}

type TrackerWithStore = (
    tempfile::TempDir,
    Arc<Store>,
    Arc<FlowProcessor>,
    FlowTracker<StoreFlowAdapter>,
);

/// A tracker that writes to a store of its own, and the processor it resolves with.
fn tracker_with_store() -> TrackerWithStore {
    let dir = tempdir().expect("tempdir");
    let keystore = UnixSecureFileKeyProvider::new(dir.path().join("key"));
    let store = Arc::new(
        Store::open_with_keystore(dir.path().join("db.sqlite"), &keystore).expect("store"),
    );
    let processor = Arc::new(test_processor(
        Arc::clone(&store),
        TrafficStreamingHub::with_capacity(4),
    ));
    let tracker = FlowTracker::with_processor(
        StoreFlowAdapter::new(Arc::clone(&store)),
        Some(Arc::clone(&processor)),
    );
    (dir, store, processor, tracker)
}

/// Metadata naming `pid`, and nothing of its process, for a flow opened at `open_ts`.
fn pid_only(pid: u32, open_ts: u64) -> FlowMeta {
    FlowMeta {
        owner: owner(pid, None),
        open_ts,
        cookie: None,
    }
}

/// A tracker with one closed, flushed connection of `pid`, opened at
/// `opened_at` with nothing known of the process that had the PID.
fn closed_connection_of_an_unknown_process(pid: u32, opened_at: u64) -> TrackerWithStore {
    closed_connection(pid, pid, opened_at)
}

/// A tracker with one closed, flushed connection opened at `opened_at`. Its
/// open named `open_pid` and its close `close_pid`, zero for no owner, and
/// nothing is known of the process that had either.
fn closed_connection(open_pid: u32, close_pid: u32, opened_at: u64) -> TrackerWithStore {
    let (dir, store, processor, tracker) = tracker_with_store();
    let key = sample_key();
    tracker.handle_event(&FlowEvent::Opened(key, pid_only(open_pid, opened_at)));
    tracker.handle_event(&FlowEvent::Bytes(
        key,
        ByteDelta {
            sent: 150,
            received: 230,
        },
    ));
    tracker.handle_event(&FlowEvent::Closed(key, pid_only(close_pid, 0)));
    tracker.flush().expect("flush the closed connection");
    (dir, store, processor, tracker)
}

/// Delivers a lifecycle event as the tracker's event loop does: to the
/// processor, which records it, and then to the tracker.
fn deliver(processor: &FlowProcessor, tracker: &FlowTracker<StoreFlowAdapter>, event: &FlowEvent) {
    processor.handle_event(event);
    tracker.handle_event(event);
    tracker.flush().expect("flush");
}

fn only_log(store: &Store) -> antiwire_store::ConnectionLog {
    let mut logs = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("logs")
        .logs;
    assert_eq!(logs.len(), 1, "late evidence must update the original row");
    logs.remove(0)
}

/// The regression this guards: a process that connected and exited before
/// its start event was delivered had its connection looked at with nothing
/// known of the PID and no process left to ask. The connection closed as
/// unknown, and the lifecycle events that followed could not repair it,
/// because a closed connection was only found again by a creation time it
/// never had.
#[test]
fn a_connection_closed_before_its_process_was_known_is_attributed_when_its_lifecycle_arrives() {
    let pid = 917_001;
    let opened_at = netmetrics_core::unix_now_ms() - 5_000;
    let (_dir, store, processor, tracker) = closed_connection_of_an_unknown_process(pid, opened_at);
    assert!(
        only_log(&store).app_path.starts_with("Unknown"),
        "nothing is known of the process yet"
    );

    let started = process_started_event(pid, LATE_PATH, "late-image.exe", opened_at - 1_000);
    deliver(&processor, &tracker, &started);
    assert!(
        only_log(&store).app_path.starts_with("Unknown"),
        "started in time, but it may have exited before the connection opened"
    );

    let stopped = FlowEvent::ProcessStopped {
        pid,
        stop_ts: opened_at + 500,
    };
    deliver(&processor, &tracker, &stopped);
    let log = only_log(&store);
    assert_eq!(log.app_path, LATE_PATH);
    assert_eq!((log.bytes_sent, log.bytes_received), (150, 230));
    assert!(log.closed_at.is_some());
}

/// A PID is reused. Of two processes that had it, only the one running when
/// the connection opened may be given the connection.
#[test]
fn a_process_that_exited_before_the_connection_opened_is_not_given_it() {
    let pid = 917_002;
    let opened_at = netmetrics_core::unix_now_ms() - 5_000;
    let (_dir, store, processor, tracker) = closed_connection_of_an_unknown_process(pid, opened_at);

    // An earlier process with the PID: started and gone well before.
    let earlier = process_started_event(
        pid,
        AMBIGUOUS_PATH,
        "ambiguous-image.exe",
        opened_at - 60_000,
    );
    deliver(&processor, &tracker, &earlier);
    deliver(
        &processor,
        &tracker,
        &FlowEvent::ProcessStopped {
            pid,
            stop_ts: opened_at - 30_000,
        },
    );
    assert!(only_log(&store).app_path.starts_with("Unknown"));

    // The one that opened the connection.
    let owner = process_started_event(pid, LATE_PATH, "late-image.exe", opened_at - 200);
    deliver(&processor, &tracker, &owner);
    deliver(
        &processor,
        &tracker,
        &FlowEvent::ProcessStopped {
            pid,
            stop_ts: opened_at + 300,
        },
    );
    assert_eq!(only_log(&store).app_path, LATE_PATH);

    // A later process with the PID changes nothing.
    let later = process_started_event(
        pid,
        AMBIGUOUS_PATH,
        "ambiguous-image.exe",
        opened_at + 2_000,
    );
    deliver(&processor, &tracker, &later);
    assert_eq!(only_log(&store).app_path, LATE_PATH);
}

/// The regression this guards: a connection opened with no owner whose close
/// was the first to name its PID lost that PID when the process could not be
/// named there and then. The row said no owner, and no lifecycle event could
/// find it again.
#[test]
fn a_pid_first_learned_at_close_is_named_by_its_start_and_stop() {
    let pid = 917_003;
    let opened_at = netmetrics_core::unix_now_ms() - 5_000;
    let (_dir, store, processor, tracker) = closed_connection(0, pid, opened_at);
    assert_eq!(
        only_log(&store).app_path,
        "Unknown (Exited)",
        "the connection had an owner, which is gone"
    );
    assert_eq!(tracker.closed_identities.lock().len(), 1);

    let started = process_started_event(pid, LATE_PATH, "late-image.exe", opened_at - 1_000);
    deliver(&processor, &tracker, &started);
    deliver(
        &processor,
        &tracker,
        &FlowEvent::ProcessStopped {
            pid,
            stop_ts: opened_at + 500,
        },
    );
    let log = only_log(&store);
    assert_eq!(log.app_path, LATE_PATH);
    assert_eq!((log.bytes_sent, log.bytes_received), (150, 230));
    assert!(log.closed_at.is_some());
}

/// A PID learned at close is held to the same proof as one learned at open: a
/// process that started after the connection opened did not have it.
#[test]
fn a_pid_first_learned_at_close_is_not_given_to_a_later_process() {
    let pid = 917_004;
    let opened_at = netmetrics_core::unix_now_ms() - 5_000;
    let (_dir, store, processor, tracker) = closed_connection(0, pid, opened_at);

    let later = process_started_event(
        pid,
        AMBIGUOUS_PATH,
        "ambiguous-image.exe",
        opened_at + 2_000,
    );
    deliver(&processor, &tracker, &later);
    deliver(
        &processor,
        &tracker,
        &FlowEvent::ProcessStopped {
            pid,
            stop_ts: opened_at + 3_000,
        },
    );
    assert_eq!(only_log(&store).app_path, "Unknown (Exited)");
}

/// The regression this guards: a stop that arrived before its process's start
/// was dropped, since nothing was known of the PID yet. The start that
/// followed then described a process never seen to stop, which vouches for no
/// past moment, and the connection stayed unknown.
#[test]
fn a_stop_delivered_before_its_start_still_brackets_the_connection() {
    let pid = 917_005;
    let opened_at = netmetrics_core::unix_now_ms() - 5_000;
    let (_dir, store, processor, tracker) = closed_connection_of_an_unknown_process(pid, opened_at);

    deliver(
        &processor,
        &tracker,
        &FlowEvent::ProcessStopped {
            pid,
            stop_ts: opened_at + 500,
        },
    );
    assert!(only_log(&store).app_path.starts_with("Unknown"));

    let started = process_started_event(pid, LATE_PATH, "late-image.exe", opened_at - 1_000);
    deliver(&processor, &tracker, &started);
    let log = only_log(&store);
    assert_eq!(log.app_path, LATE_PATH);
    assert_eq!((log.bytes_sent, log.bytes_received), (150, 230));
}

/// A stop kept without its start belongs to whichever process had the PID
/// then. One that started after it is a later process, still running.
#[test]
fn an_early_stop_is_not_joined_to_a_process_that_started_after_it() {
    let pid = 917_006;
    let opened_at = netmetrics_core::unix_now_ms() - 5_000;
    let (_dir, store, processor, tracker) = closed_connection_of_an_unknown_process(pid, opened_at);

    // An earlier process's stop, then the start of the one that followed it.
    deliver(
        &processor,
        &tracker,
        &FlowEvent::ProcessStopped {
            pid,
            stop_ts: opened_at - 30_000,
        },
    );
    let owner = process_started_event(pid, LATE_PATH, "late-image.exe", opened_at - 200);
    deliver(&processor, &tracker, &owner);
    assert!(
        only_log(&store).app_path.starts_with("Unknown"),
        "nothing says this process was still running when the connection opened"
    );

    deliver(
        &processor,
        &tracker,
        &FlowEvent::ProcessStopped {
            pid,
            stop_ts: opened_at + 300,
        },
    );
    assert_eq!(only_log(&store).app_path, LATE_PATH);
}

/// The regression this guards: a process gone before it could be asked is
/// reported by name, with its creation time and no path. Recovery wanted a
/// path, so the connection stayed unknown though the process was known.
#[test]
fn a_process_known_only_by_name_names_its_closed_connection() {
    for executable in ["", "late-image.exe"] {
        let pid = 917_007;
        let opened_at = netmetrics_core::unix_now_ms() - 5_000;
        let started_at = opened_at - 1_000;
        let (_dir, store, processor, tracker) =
            closed_connection_of_an_unknown_process(pid, opened_at);

        let named = process_started_event(pid, executable, "late-image.exe", started_at);
        deliver(&processor, &tracker, &named);
        assert!(
            only_log(&store).app_path.starts_with("Unknown"),
            "named, but it may have exited before the connection opened"
        );
        deliver(
            &processor,
            &tracker,
            &FlowEvent::ProcessStopped {
                pid,
                stop_ts: opened_at + 500,
            },
        );
        let log = only_log(&store);
        assert_eq!(log.app_path, "Path unavailable");
        assert_eq!((log.bytes_sent, log.bytes_received), (150, 230));

        // The name again changes nothing, and another process's path is not this one's.
        deliver(&processor, &tracker, &named);
        let other = process_started_event(
            pid,
            AMBIGUOUS_PATH,
            "ambiguous-image.exe",
            started_at + 10_000,
        );
        deliver(&processor, &tracker, &other);
        assert_eq!(only_log(&store).app_path, "Path unavailable");
    }
}

/// A name is not the last word: the same process can still report its path.
#[test]
fn a_connection_named_without_a_path_takes_the_path_the_same_process_reports() {
    let pid = 917_008;
    let opened_at = netmetrics_core::unix_now_ms() - 5_000;
    let started_at = opened_at - 1_000;
    let (_dir, store, processor, tracker) = closed_connection_of_an_unknown_process(pid, opened_at);
    deliver(
        &processor,
        &tracker,
        &process_started_event(pid, "", "late-image.exe", started_at),
    );
    deliver(
        &processor,
        &tracker,
        &FlowEvent::ProcessStopped {
            pid,
            stop_ts: opened_at + 500,
        },
    );
    assert_eq!(only_log(&store).app_path, "Path unavailable");

    let full = process_started_event(pid, LATE_PATH, "late-image.exe", started_at);
    deliver(&processor, &tracker, &full);
    let log = only_log(&store);
    assert_eq!(log.app_path, LATE_PATH);
    assert_eq!((log.bytes_sent, log.bytes_received), (150, 230));
    let totals = tracker.closed_app_bytes.lock();
    let identity = application_identity(LATE_PATH, "late-image.exe").expect("identity");
    assert_eq!(
        totals.get(&identity),
        Some(&(150, 230)),
        "its bytes are credited once"
    );
}

/// The regression this guards: the start of a later process with the PID gave
/// its creation time to a connection opened before that process existed. The
/// connection's own process, named by the close, was then turned away as a
/// different one.
#[test]
fn a_later_process_does_not_date_a_connection_opened_before_it_started() {
    let pid = 917_009;
    let opened_at = netmetrics_core::unix_now_ms() - 60_000;
    let (_dir, store, processor, tracker) = tracker_with_store();
    let key = sample_key();
    tracker.handle_event(&FlowEvent::Opened(key, pid_only(pid, opened_at)));

    let later = process_started_event(
        pid,
        AMBIGUOUS_PATH,
        "ambiguous-image.exe",
        opened_at + 20_000,
    );
    deliver(&processor, &tracker, &later);

    tracker.handle_event(&FlowEvent::Closed(
        key,
        FlowMeta {
            owner: owner(
                pid,
                Some(ProcessIdentity {
                    executable: LATE_PATH.to_owned(),
                    name: "late-image.exe".to_owned(),
                    start_ts: opened_at - 1_000,
                    replaced: false,
                    start_key: 0,
                }),
            ),
            ..pid_only(pid, opened_at)
        },
    ));
    tracker.flush().expect("flush the close");
    assert_eq!(only_log(&store).app_path, LATE_PATH);
}

/// The regression this guards: asking about an earlier process with a PID
/// erased what was known of the process that has it now, and the next
/// connection of that process had no owner to be given.
#[test]
fn asking_about_an_earlier_process_keeps_what_is_known_of_the_current_one() {
    let pid = 917_010;
    let opened_at = netmetrics_core::unix_now_ms() - 5_000;
    let (_dir, store, processor, tracker) = tracker_with_store();
    let started = process_started_event(pid, LATE_PATH, "late-image.exe", opened_at - 1_000);
    deliver(&processor, &tracker, &started);
    deliver(
        &processor,
        &tracker,
        &FlowEvent::ProcessStopped {
            pid,
            stop_ts: opened_at + 500,
        },
    );

    // A delayed connection of the process that had the PID before.
    let delayed = FlowKey {
        local_port: 50_001,
        ..sample_key()
    };
    tracker.handle_event(&FlowEvent::Opened(
        delayed,
        FlowMeta {
            owner: owner(
                pid,
                Some(ProcessIdentity {
                    executable: String::new(),
                    name: String::new(),
                    start_ts: opened_at - 60_000,
                    replaced: false,
                    start_key: 0,
                }),
            ),
            ..pid_only(pid, opened_at - 50_000)
        },
    ));

    let key = sample_key();
    tracker.handle_event(&FlowEvent::Opened(key, pid_only(pid, opened_at)));
    tracker.handle_event(&FlowEvent::Closed(key, pid_only(pid, 0)));
    tracker.flush().expect("flush");
    let logs = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("logs")
        .logs;
    let log = logs
        .iter()
        .find(|log| log.src_port == i32::from(key.local_port))
        .expect("the current process's connection");
    assert_eq!(log.app_path, LATE_PATH);
}

/// A connection is stored as opened when its open event says, to the millisecond, not
/// when the tracker heard of it: the collector can hold a new flow before publishing it.
/// Later evidence still finds the row by that time.
#[test]
fn a_connection_is_stored_as_opened_when_its_open_event_says() {
    let pid = 917_101;
    let opened_at = netmetrics_core::unix_now_ms() - 5_123;
    let (_dir, store, processor, tracker) = closed_connection_of_an_unknown_process(pid, opened_at);
    assert_eq!(
        crate::timestamps::unix_ms(only_log(&store).timestamp),
        opened_at
    );

    deliver(
        &processor,
        &tracker,
        &process_started_event(pid, LATE_PATH, "late-image.exe", opened_at - 1_000),
    );
    let stopped = FlowEvent::ProcessStopped {
        pid,
        stop_ts: opened_at + 500,
    };
    deliver(&processor, &tracker, &stopped);
    let log = only_log(&store);
    assert_eq!(crate::timestamps::unix_ms(log.timestamp), opened_at);
    assert_eq!(
        log.app_path, LATE_PATH,
        "the row is found again by its time"
    );
}

/// An open event stamped after the tracker heard of it, by a clock ahead of this one, is
/// dated no later than then; one stamped longer before then than an event takes to arrive,
/// or with no time, is dated when the tracker heard of it.
#[test]
fn a_connection_is_stored_as_opened_when_it_was_seen_when_its_open_time_is_not_believed() {
    let now = netmetrics_core::unix_now_ms();
    let hour = 60 * 60_000;
    for open_ts in [now + 60_000, now - hour, 0] {
        let before = netmetrics_core::unix_now_ms();
        let (_dir, store, _processor, _tracker) =
            closed_connection_of_an_unknown_process(917_102, open_ts);
        let after = netmetrics_core::unix_now_ms();
        let stored = crate::timestamps::unix_ms(only_log(&store).timestamp);
        assert!(
            (before..=after).contains(&stored),
            "open_ts {open_ts}: stored {stored}, seen between {before} and {after}"
        );
    }
}
