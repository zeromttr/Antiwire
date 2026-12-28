use super::attribution::attributed_requesting_pid;
use super::*;
use crate::correlator::DnsAttributionStatus;
use crate::test_support::{
    NO_SUCH_PID, app_path, instant_of, seed_own_process, seed_system_resolver, timestamp_of,
};
use crate::timestamps::{from_unix_ms, unix_ms};
use crate::worker_join::WORKER_JOIN_TIMEOUT;
use antiwire_events::{AlertKind, NotificationHub};

/// Dropping the last reference must not wait for a worker stuck in a write:
/// that reference can be released on an async runtime thread.
#[test]
fn dropping_the_recorder_stops_its_worker_without_waiting() {
    let (release, blocked) = mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        let _ = blocked.recv();
    });
    let (tx, _rx) = mpsc::sync_channel(1);
    let worker_stop = Arc::new(AtomicBool::new(false));
    let recorder = DnsBlockRecorder {
        tx: Arc::new(Mutex::new(Some(tx))),
        settings: Arc::new(RuntimeSettings {
            log_daemon_connections: AtomicBool::new(false),
            notify_threat_detected: AtomicBool::new(true),
        }),
        worker_stop: Arc::clone(&worker_stop),
        worker: Mutex::new(Some(worker)),
        dropped: AtomicU64::new(0),
        pending_reconciliations: Arc::new(AtomicU64::new(0)),
        shed: Arc::new(ShedReporter::default()),
    };

    let started = Instant::now();
    drop(recorder);
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(
        worker_stop.load(Ordering::Acquire),
        "the worker is told to stop"
    );
    release.send(()).unwrap();
}

use crate::test_support;
use antiwire_platform::{SiemConfig, SiemExporter};
use antiwire_store::ConnectionLogQuery;
use netmetrics_core::test_support::moment;
use netmetrics_core::{DnsCorrelationId, DnsQueryEvent, ProcessIdentity, ProcessInfo, Timestamp};
use serde_json::Value;
use tempfile::tempdir;

#[derive(Clone, Copy)]
enum DeliveryOrder {
    QueryFirst,
    BlockFirst,
}

fn assert_reconciles_delivery_order(order: DeliveryOrder, caller_pid: u32) {
    let (_dir, store) = test_support::fixture();
    let correlator = Arc::new(DnsQueryCorrelator::default());
    let (recorder, app_resolver) = block_recorder_fixture(&store, &correlator, RECONCILE);
    seed_system_resolver(&app_resolver);
    let query = test_support::query_event(
        "race.test",
        None,
        Some(caller_pid),
        Some(NO_SUCH_PID),
        DnsCorrelationId::default(),
        Instant::now(),
    );
    app_resolver.processes().started(
        caller_pid,
        &format!(r"C:\apps\caller-{caller_pid}.exe"),
        &format!("caller-{caller_pid}.exe"),
        0,
    );

    if matches!(order, DeliveryOrder::QueryFirst) {
        correlator.record_query(&query);
    }
    block_now(&recorder, "race.test", Ownership::Resolved(NO_SUCH_PID));
    if matches!(order, DeliveryOrder::BlockFirst) {
        let deadline = Instant::now() + Duration::from_secs(1);
        while recorder.pending_reconciliation_count() == 0 {
            assert!(
                Instant::now() < deadline,
                "block never entered reconciliation"
            );
            std::thread::yield_now();
        }
        correlator.record_query(&query);
    }

    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let page = store
            .query_connection_logs(&ConnectionLogQuery::default())
            .expect("query logs");
        if let Some(log) = page.logs.first() {
            let app = store
                .list_applications()
                .expect("apps")
                .into_iter()
                .find(|app| app.id == log.app_id)
                .expect("persisted app");
            assert_eq!(app.app_name, format!("caller-{caller_pid}.exe"));
            break;
        }
        assert!(Instant::now() < deadline, "block was not persisted");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_for_persisted_app(store: &Store) -> (String, String) {
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let page = store
            .query_connection_logs(&ConnectionLogQuery::default())
            .expect("query logs");
        if let Some(log) = page.logs.first() {
            let app = store
                .list_applications()
                .expect("apps")
                .into_iter()
                .find(|app| app.id == log.app_id)
                .expect("persisted app");
            return (app.app_name, app.app_path);
        }
        assert!(Instant::now() < deadline, "block was not persisted");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// How long the fixture's recorder waits for late caller evidence when a test
/// needs its blocks reconciled.
const RECONCILE: Duration = Duration::from_millis(100);

/// How long the fixture's recorder waits when a test needs to see that a block
/// waited, in its pending count.
const WAIT: Duration = Duration::from_secs(60);

/// A recorder that waits `delay` for late caller evidence, and the resolver it
/// attributes blocks with.
fn block_recorder_fixture(
    store: &Arc<Store>,
    correlator: &Arc<DnsQueryCorrelator>,
    delay: Duration,
) -> (Arc<DnsBlockRecorder>, Arc<AppIdResolver>) {
    let alerts = AlertPublisher::unsaved(NotificationHub::with_capacity(4), None);
    let app_resolver = Arc::new(AppIdResolver::new(
        Arc::clone(store),
        alerts.clone(),
        SiemExporter::new(SiemConfig::default()),
    ));
    let recorder = DnsBlockRecorder::with_correlator_and_delay(
        Arc::clone(&app_resolver),
        Arc::clone(store),
        alerts,
        SiemExporter::new(SiemConfig::default()),
        Arc::clone(correlator),
        delay,
    );
    (recorder, app_resolver)
}

fn query_event(
    domain: &str,
    logging_pid: Option<u32>,
    requesting_pid: u32,
    asked: Instant,
) -> DnsQueryEvent {
    test_support::query_event(
        domain,
        logging_pid,
        Some(requesting_pid),
        None,
        DnsCorrelationId::default(),
        asked,
    )
}

/// Hands `recorder` a query of `domain` blocked just now.
fn block_now(recorder: &DnsBlockRecorder, domain: &str, ownership: Ownership) {
    recorder.record_blocked_query(domain, ownership, &[], Timestamp::now());
}

/// The resolved socket owner is frequently the system resolver, whose
/// identity need not appear in the recorded query. A unique recorded caller
/// must still attribute the block.
#[test]
fn resolver_owned_block_falls_back_to_the_recorded_caller() {
    let (_dir, store) = test_support::fixture();
    let correlator = Arc::new(DnsQueryCorrelator::default());
    let (recorder, app_resolver) = block_recorder_fixture(&store, &correlator, RECONCILE);
    seed_system_resolver(&app_resolver);
    let caller = 71_701;
    app_resolver
        .processes()
        .started(caller, r"C:\apps\caller.exe", "caller.exe", 0);

    correlator.record_query(&query_event("github.com", None, caller, Instant::now()));
    block_now(&recorder, "github.com", Ownership::Resolved(NO_SUCH_PID));

    assert_eq!(wait_for_persisted_app(&store).0, "caller.exe");
}

/// The time service can set the system clock just after a program started. Its
/// start was then dated after the lookup it went on to make, which was put down
/// to a program that had exited unnamed.
#[test]
fn a_program_started_before_the_system_clock_was_set_back_is_still_named() {
    let caller = 71_709;
    for set_by_ms in [0, -1_146, -2_349, -3_600_000, 1_613] {
        for sent_by_the_resolver in [false, true] {
            let (_dir, store) = test_support::fixture();
            let correlator = Arc::new(DnsQueryCorrelator::default());
            let (recorder, app_resolver) = block_recorder_fixture(&store, &correlator, RECONCILE);
            seed_system_resolver(&app_resolver);

            let asked = Timestamp::now();
            let mut started = timestamp_of(asked.unix_ms - 100);
            started.unix_ms = started.unix_ms.saturating_add_signed(-set_by_ms);
            let process = ProcessInfo {
                pid: caller,
                identity: ProcessIdentity {
                    executable: r"C:\apps\caller.exe".to_owned(),
                    name: "caller.exe".to_owned(),
                    start_ts: started.unix_ms,
                    replaced: false,
                    start_key: 0,
                },
            };
            app_resolver.processes().process_started(&process, started);

            let owner = if sent_by_the_resolver {
                correlator.record_query(&query_event("github.com", None, caller, asked.at));
                NO_SUCH_PID
            } else {
                caller
            };
            block_now(&recorder, "github.com", Ownership::Resolved(owner));

            assert_eq!(
                wait_for_persisted_app(&store).0,
                "caller.exe",
                "set by {set_by_ms} ms, sent by the resolver: {sent_by_the_resolver}"
            );
        }
    }
}

/// The time service can set the system clock between a lookup and its block,
/// or before the lookup's event is read. Their times were compared by that
/// clock, so a block then went to the resolver, or to no one.
#[test]
fn a_system_clock_set_between_a_query_and_its_block_does_not_part_them() {
    for set_by_ms in [-20_000, 20_000] {
        let (_dir, store) = test_support::fixture();
        let correlator = Arc::new(DnsQueryCorrelator::default());
        let (recorder, app_resolver) = block_recorder_fixture(&store, &correlator, RECONCILE);
        seed_system_resolver(&app_resolver);
        let caller = 71_708;
        app_resolver
            .processes()
            .started(caller, r"C:\apps\caller.exe", "caller.exe", 0);

        let asked = Timestamp::now();
        correlator.record_query(&query_event("github.com", None, caller, asked.at));
        recorder.record_blocked_query(
            "github.com",
            Ownership::Resolved(NO_SUCH_PID),
            &[],
            Timestamp {
                at: asked.at + Duration::from_millis(5),
                unix_ms: asked.unix_ms.saturating_add_signed(set_by_ms),
            },
        );

        assert_eq!(
            wait_for_persisted_app(&store).0,
            "caller.exe",
            "{set_by_ms}"
        );
    }
}

/// Multiple callers whose requests are clearly separated in time are
/// resolved to the nearest one, which is the request that caused the block.
#[test]
fn scoped_ambiguity_falls_back_to_the_nearest_caller() {
    let (_dir, store) = test_support::fixture();
    let correlator = Arc::new(DnsQueryCorrelator::default());
    let (recorder, app_resolver) = block_recorder_fixture(&store, &correlator, RECONCILE);
    seed_system_resolver(&app_resolver);
    let nearest = 71_702;
    let older = 71_703;
    app_resolver
        .processes()
        .started(nearest, r"C:\apps\nearest.exe", "nearest.exe", 0);
    app_resolver
        .processes()
        .started(older, r"C:\apps\older.exe", "older.exe", 0);

    let blocked_ms = netmetrics_core::unix_now_ms();
    correlator.record_query(&query_event(
        "github.com",
        Some(NO_SUCH_PID),
        nearest,
        instant_of(blocked_ms - 40),
    ));
    correlator.record_query(&query_event(
        "github.com",
        Some(NO_SUCH_PID),
        older,
        instant_of(blocked_ms - 3_000),
    ));
    block_now(&recorder, "github.com", Ownership::Resolved(NO_SUCH_PID));

    assert_eq!(wait_for_persisted_app(&store).0, "nearest.exe");
}

/// Near-simultaneous callers cannot be told apart, so the block falls back
/// to the process that owns the query's socket. Naming the resolver is
/// truthful: it is the process that actually sent the query.
#[test]
fn near_simultaneous_callers_fall_back_to_the_socket_owner() {
    let (_dir, store) = test_support::fixture();
    let correlator = Arc::new(DnsQueryCorrelator::default());
    let (recorder, app_resolver) = block_recorder_fixture(&store, &correlator, RECONCILE);
    let resolver = seed_system_resolver(&app_resolver);
    let first = 71_704;
    let second = 71_705;
    app_resolver
        .processes()
        .started(first, r"C:\apps\first.exe", "first.exe", 0);
    app_resolver
        .processes()
        .started(second, r"C:\apps\second.exe", "second.exe", 0);

    let blocked_ms = netmetrics_core::unix_now_ms();
    for (caller, before) in [(first, 100), (second, 200)] {
        let asked = instant_of(blocked_ms - before);
        correlator.record_query(&query_event("github.com", None, caller, asked));
    }
    block_now(&recorder, "github.com", Ownership::Resolved(NO_SUCH_PID));

    assert_eq!(wait_for_persisted_app(&store).0, resolver);
}

/// A direct query whose caller never reached ETW is still owned by the
/// process that sent it; the socket owner is the record's identity.
#[test]
fn socket_owner_attributes_a_block_without_any_caller_evidence() {
    let (_dir, store) = test_support::fixture();
    let correlator = Arc::new(DnsQueryCorrelator::default());
    let (recorder, app_resolver) = block_recorder_fixture(&store, &correlator, RECONCILE);
    let direct = 71_707;
    app_resolver
        .processes()
        .started(direct, r"C:\apps\direct.exe", "direct.exe", 0);

    block_now(&recorder, "github.com", Ownership::Resolved(direct));

    assert_eq!(wait_for_persisted_app(&store).0, "direct.exe");
}

/// A query a process sent itself, with no caller evidence, is written at
/// once: no late evidence would name anyone else (#32). The test's own
/// process is the sender.
#[test]
fn a_direct_block_by_a_process_that_is_no_resolver_is_written_at_once() {
    let (_dir, store) = test_support::fixture();
    let correlator = Arc::new(DnsQueryCorrelator::default());
    let (recorder, app_resolver) = block_recorder_fixture(&store, &correlator, WAIT);
    seed_own_process(&app_resolver);
    let sender = Ownership::Resolved(std::process::id());

    block_now(&recorder, "github.com", sender);

    let (_, path) = wait_for_persisted_app(&store);
    assert!(path.ends_with(&running_test_binary()), "{path}");
    assert_eq!(recorder.pending_reconciliation_count(), 0);
}

/// The file name of the test binary, which a block this process sent is
/// filed under.
fn running_test_binary() -> String {
    let running = std::env::current_exe().expect("test executable");
    running
        .file_name()
        .and_then(|name| name.to_str())
        .expect("name")
        .to_owned()
}

/// Another process that asked the same name through the resolver does not
/// take a block its own sender sent directly (#32).
#[test]
fn a_direct_block_is_not_given_to_another_caller_of_the_name() {
    let (_dir, store) = test_support::fixture();
    let correlator = Arc::new(DnsQueryCorrelator::default());
    let (recorder, app_resolver) = block_recorder_fixture(&store, &correlator, WAIT);
    let other = 71_722;
    app_resolver
        .processes()
        .started(other, r"C:\apps\other.exe", "other.exe", 0);
    correlator.record_query(&query_event("github.com", None, other, Instant::now()));
    seed_own_process(&app_resolver);
    let sender = Ownership::Resolved(std::process::id());

    block_now(&recorder, "github.com", sender);

    let (_, path) = wait_for_persisted_app(&store);
    assert!(path.ends_with(&running_test_binary()), "{path}");
    assert_eq!(recorder.pending_reconciliation_count(), 0);
}

/// A block can arrive before its sender's start has been heard of. It waits
/// until it has, rather than go to another process that asked the same name.
#[test]
fn a_block_whose_sender_is_heard_of_late_is_still_its_own() {
    let (_dir, store) = test_support::fixture();
    let correlator = Arc::new(DnsQueryCorrelator::default());
    let (recorder, app_resolver) =
        block_recorder_fixture(&store, &correlator, Duration::from_millis(500));
    let other = 71_723;
    app_resolver
        .processes()
        .started(other, r"C:\apps\other.exe", "other.exe", 0);
    correlator.record_query(&query_event("github.com", None, other, Instant::now()));
    let sender = Ownership::Resolved(std::process::id());

    block_now(&recorder, "github.com", sender);
    let deadline = Instant::now() + Duration::from_millis(400);
    while recorder.pending_reconciliation_count() == 0 {
        assert!(Instant::now() < deadline, "the block never waited");
        std::thread::sleep(Duration::from_millis(5));
    }
    seed_own_process(&app_resolver);

    let (_, path) = wait_for_persisted_app(&store);
    assert!(path.ends_with(&running_test_binary()), "{path}");
}

/// A block whose sender cannot be named, such as one that already exited,
/// may have come from a resolver, so it waits for its caller's evidence.
#[test]
fn a_block_from_a_sender_that_cannot_be_named_waits() {
    let (_dir, store) = test_support::fixture();
    let correlator = Arc::new(DnsQueryCorrelator::default());
    let (recorder, _app_resolver) = block_recorder_fixture(&store, &correlator, WAIT);
    let exited = Ownership::Resolved(NO_SUCH_PID);

    block_now(&recorder, "github.com", exited);

    let deadline = Instant::now() + Duration::from_secs(1);
    while recorder.pending_reconciliation_count() == 0 {
        assert!(Instant::now() < deadline, "the block never waited");
        std::thread::sleep(Duration::from_millis(5));
    }
    let logs = store.query_connection_logs(&ConnectionLogQuery::default());
    assert_eq!(logs.expect("query logs").total_count, 0);
}

/// A process that started after the query is a later holder of its sender's
/// PID, which says nothing about who sent it, so the block waits.
#[test]
fn a_block_whose_owner_started_after_the_query_waits() {
    let (_dir, store) = test_support::fixture();
    let correlator = Arc::new(DnsQueryCorrelator::default());
    let (recorder, app_resolver) = block_recorder_fixture(&store, &correlator, WAIT);
    let sent_at = Timestamp::now();
    let processes = app_resolver.processes();
    processes.started(
        NO_SUCH_PID,
        r"C:\apps\later.exe",
        "later.exe",
        sent_at.unix_ms + 5_000,
    );
    processes.process_stopped(NO_SUCH_PID, Timestamp::now());

    recorder.record_blocked_query("github.com", Ownership::Resolved(NO_SUCH_PID), &[], sent_at);

    let deadline = Instant::now() + Duration::from_secs(1);
    while recorder.pending_reconciliation_count() == 0 {
        assert!(Instant::now() < deadline, "the block never waited");
        std::thread::sleep(Duration::from_millis(5));
    }
    let logs = store.query_connection_logs(&ConnectionLogQuery::default());
    assert_eq!(logs.expect("query logs").total_count, 0);
}

/// Who sent a query, as each host can tell it when the block arrives: a
/// resolver's block waits for its callers, any other process's is its own.
#[test]
fn only_a_known_resolver_is_held_for_its_callers() {
    use super::attribution::sent_its_own_query;
    use crate::process_resolver::ResolvedIdentity;
    use crate::system_services::ResolverHost;

    let own = |host: ResolverHost, path: &str, name: &str| {
        let owner = ResolvedIdentity {
            path: path.to_owned(),
            name: name.to_owned(),
            start_ts: 0,
        };
        sent_its_own_query(host, &owner)
    };

    let windows = ResolverHost::Windows;
    assert!(own(windows, r"C:\apps\direct.exe", "direct.exe"));
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    let dns_client = format!(r"{root}\System32\svchost.exe::Dnscache,NlaSvc");
    assert!(!own(windows, &dns_client, "Dnscache,NlaSvc (svchost.exe)"));
    let unlabelled = format!(r"{root}\System32\svchost.exe");
    assert!(!own(windows, &unlabelled, "svchost.exe"));
    let impostor = r"C:\Users\me\svchost.exe::Dnscache";
    assert!(own(windows, impostor, "Dnscache (svchost.exe)"));
    let bits = format!(r"{root}\System32\svchost.exe::BITS");
    assert!(own(windows, &bits, "BITS (svchost.exe)"));
    let sharing = format!(r"{root}\System32\svchost.exe::SharedAccess");
    assert!(!own(windows, &sharing, "SharedAccess (svchost.exe)"));
    let dns_server = format!(r"{root}\System32\dns.exe");
    assert!(!own(windows, &dns_server, "dns.exe"));
    assert!(own(windows, r"C:\Users\me\dns.exe", "dns.exe"));

    let macos = ResolverHost::Macos;
    assert!(own(macos, "/Applications/direct", "direct"));
    assert!(!own(macos, "/usr/sbin/mDNSResponder", "mDNSResponder"));
    assert!(own(macos, "/tmp/mDNSResponder", "mDNSResponder"));

    #[cfg(target_os = "linux")]
    {
        let linux = ResolverHost::Linux;
        assert!(own(linux, "/usr/bin/curl", "curl"));
        assert!(!own(
            linux,
            "/usr/lib/systemd/systemd-resolved",
            "systemd-resolve"
        ));
        assert!(own(linux, "/tmp/systemd-resolved", "systemd-resolve"));
    }

    for host in [windows, macos] {
        assert!(!own(host, "Path unavailable", "direct.exe"));
    }
}

/// With neither caller nor socket-owner evidence the record must stay
/// honestly unattributed.
#[test]
fn block_without_any_owner_stays_unknown_no_owner() {
    let (_dir, store) = test_support::fixture();
    let correlator = Arc::new(DnsQueryCorrelator::default());
    let (recorder, _app_resolver) = block_recorder_fixture(&store, &correlator, RECONCILE);

    block_now(&recorder, "github.com", Ownership::NotFound);

    let (name, path) = wait_for_persisted_app(&store);
    assert_eq!(name, crate::process_resolver::UNKNOWN_APP_NAME);
    assert_eq!(path, "Unknown (No Owner)");
}

/// The regression this guards: the socket's owner was found and had exited
/// before it could be named. The unknown placeholder that said so was handed
/// back to the resolver as a file name, and the row was filed under an
/// application called "Unknown" with no path, not under the exited process.
#[test]
fn block_whose_owner_has_exited_unnamed_says_so() {
    let (_dir, store) = test_support::fixture();
    let correlator = Arc::new(DnsQueryCorrelator::default());
    let (recorder, _app_resolver) = block_recorder_fixture(&store, &correlator, RECONCILE);

    block_now(&recorder, "github.com", Ownership::Resolved(NO_SUCH_PID));

    let (name, path) = wait_for_persisted_app(&store);
    assert_eq!(name, crate::process_resolver::UNKNOWN_APP_NAME);
    assert_eq!(path, "Unknown (Exited)");
}

fn block_key(domain: &str) -> DnsBlockKey {
    DnsBlockKey {
        pid: 42,
        domain: domain.to_owned(),
    }
}

#[test]
fn repeated_dns_blocks_are_deduplicated_within_the_window() {
    let mut recent = RecentLru::new(2);
    let start = Instant::now();
    let dedup_window = Duration::from_secs(30);

    for step in 0..100_u64 {
        let now = start
            .checked_add(Duration::from_secs(step * 31))
            .expect("test instant remains representable");
        assert!(recent.should_admit(block_key("repeat.example"), now, dedup_window));
    }

    let within_window = start
        .checked_add(Duration::from_secs(99 * 31 + 1))
        .expect("test instant remains representable");
    assert!(!recent.should_admit(block_key("repeat.example"), within_window, dedup_window));
}

#[test]
fn recent_dns_block_eviction_preserves_current_entries() {
    let mut recent = RecentLru::new(2);
    let now = Instant::now();
    let dedup_window = Duration::from_secs(30);

    assert!(recent.should_admit(block_key("one.example"), now, dedup_window));
    assert!(recent.should_admit(block_key("two.example"), now, dedup_window));
    assert!(recent.should_admit(block_key("three.example"), now, dedup_window));

    let within_window = now + Duration::from_secs(1);
    assert!(!recent.should_admit(block_key("two.example"), within_window, dedup_window));
    assert!(!recent.should_admit(block_key("three.example"), within_window, dedup_window));
    assert!(recent.should_admit(block_key("one.example"), within_window, dedup_window));
}

#[test]
fn shutdown_sheds_many_unresolved_records_without_delaying_known_record() {
    let dir = tempdir().expect("tempdir");
    let (store, publisher, mut worker, shed, _siem_path) = retry_worker_fixture(dir.path());
    worker.reconciliation_delay = Duration::from_secs(60);
    let bad_pid = 5_300_020;
    let bad_path = &app_path("dns-shutdown-budget-bad");
    let bad_name = "dns-shutdown-budget-bad.exe";
    let known_pid = 5_300_021;
    let known_path = &app_path("dns-shutdown-budget-known");
    let known_name = "dns-shutdown-budget-known.exe";
    let processes = worker.app_resolver.processes();
    processes.started(bad_pid, bad_path, bad_name, 6_000);
    processes.started(known_pid, known_path, known_name, 6_001);
    processes.process_stopped(bad_pid, Timestamp::now());
    processes.process_stopped(known_pid, Timestamp::now());
    assert!(
        worker
            .app_resolver
            .get_or_create_app_id(known_path, known_name)
            > 0
    );

    let fault = rusqlite::Connection::open(store.path()).expect("fault-injection connection");
    fault
        .execute_batch(
            r"CREATE TRIGGER fail_dns_application_insert_shutdown_budget
             BEFORE INSERT ON applications
             WHEN NEW.app_name = 'dns-shutdown-budget-bad.exe'
             BEGIN SELECT RAISE(ABORT, 'injected shutdown application write failure'); END;",
        )
        .expect("install shutdown application fault");

    let (tx, rx) = mpsc::sync_channel(WRITE_QUEUE_CAPACITY);
    let start = OffsetDateTime::now_utc();
    for index in 0..200_u32 {
        let item = socket_owned_test_block(
            &format!("shutdown-budget-bad-{index}.example"),
            bad_pid,
            start + time::Duration::milliseconds(i64::from(index)),
        );
        tx.send(item).expect("queue unresolved block");
    }
    let known = socket_owned_test_block(
        "shutdown-budget-known.example",
        known_pid,
        start + time::Duration::milliseconds(200),
    );
    tx.send(known)
        .expect("queue known block after unresolved records");
    drop(tx);
    // Socket owners without caller evidence enter reconciliation. Start
    // with admission closed so shutdown must process twenty small pending
    // batches, rather than one large directly attributed batch.
    let (done_tx, done_rx) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        worker.run(&rx, &AtomicBool::new(true));
        let _ = done_tx.send(());
    });
    wait_for_shed(&shed);
    done_rx
        .recv_timeout(WORKER_JOIN_TIMEOUT)
        .expect("worker must finish bounded unresolved shutdown");
    thread.join().expect("worker shutdown");
    drop(fault);

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query logs");
    assert_eq!(page.total_count, 1, "only the known record should persist");
    assert_eq!(
        page.logs[0].dst_domain.as_str(),
        "shutdown-budget-known.example"
    );
    assert!(
        page.logs
            .iter()
            .all(|log| { !log.dst_domain.as_str().starts_with("shutdown-budget-bad-") })
    );
    assert!(shed.reported.load(Ordering::Relaxed));
    drop(publisher);
}

/// A re-admission after the dedup window must count as a fresh use, so a later
/// insertion evicts an actually-colder entry rather than the just-re-admitted one.
#[test]
fn readmitted_dns_block_refreshes_its_queue_position() {
    let mut recent = RecentLru::new(2);
    let start = Instant::now();
    let window = Duration::from_secs(30);
    let after_window = start + Duration::from_secs(31);

    assert!(recent.should_admit(block_key("one.example"), start, window));
    assert!(recent.should_admit(block_key("two.example"), start, window));
    // `one` is re-admitted after its window, so it is now fresher than `two`.
    assert!(recent.should_admit(block_key("one.example"), after_window, window));
    // A new key must evict the coldest entry (`two`), leaving the fresh `one`.
    assert!(recent.should_admit(block_key("three.example"), after_window, window));

    assert!(
        !recent.should_admit(block_key("one.example"), after_window, window),
        "the re-admitted entry must not be evicted while its window is still open"
    );
}

#[test]
fn update_settings_stores_both_flags() {
    let dir = tempdir().expect("tempdir");
    let (_store, _hub, recorder, _resolver, _correlator) = recorder_fixture(dir.path());

    recorder.update_settings(true, false);

    assert!(
        recorder
            .settings
            .log_daemon_connections
            .load(Ordering::Relaxed)
    );
    assert!(
        !recorder
            .settings
            .notify_threat_detected
            .load(Ordering::Relaxed)
    );
}

#[test]
fn shed_reporter_surfaces_and_recovers() {
    let health = Arc::new(CollectorHealth::default());
    let shed = ShedReporter::default();
    shed.set_health(Arc::clone(&health));

    shed.report();
    assert!(
        !health.snapshot().byte_accounting_available,
        "a dropped blocked-DNS record must degrade collector health"
    );
    assert!(health.snapshot().detail.contains("blocked DNS"));

    shed.recovered();
    assert!(health.snapshot().byte_accounting_available);
    assert_eq!(health.snapshot().detail, "");
}

#[test]
fn shed_reporter_serializes_recovery_with_health_updates() {
    let health = Arc::new(CollectorHealth::default());
    let shed = Arc::new(ShedReporter::default());
    shed.set_health(Arc::clone(&health));
    shed.report();

    // Hold the same gate used by `recovered` while a producer attempts to
    // clear the report. The producer cannot observe the state transition
    // between `reported.swap(false)` and `clear_records_shed()` because
    // both operations are serialized under this gate.
    let gate = shed.gate.lock();
    let (done_tx, done_rx) = mpsc::channel();
    let recovering = Arc::clone(&shed);
    let recovery = std::thread::spawn(move || {
        recovering.recovered();
        done_tx.send(()).expect("recovery completion");
    });
    assert!(
        done_rx.try_recv().is_err(),
        "recovery must wait for the state/health gate"
    );
    drop(gate);
    done_rx.recv().expect("recovery completed");
    recovery.join().expect("recovery thread");

    shed.report();
    assert!(shed.reported.load(Ordering::Relaxed));
    assert!(
        !health.snapshot().byte_accounting_available,
        "a report after recovery must remain visible in collector health"
    );
}

fn retry_worker_fixture(
    dir: &Path,
) -> (
    Arc<Store>,
    AlertPublisher,
    DnsBlockWorker,
    Arc<ShedReporter>,
    PathBuf,
) {
    let store = test_support::open_store(dir);
    let publisher = AlertPublisher::saved(NotificationHub::new(), Arc::clone(&store), None);
    let siem_path = dir.join("events.json");
    let siem = SiemExporter::new(SiemConfig {
        enabled: true,
        file_enabled: true,
        file_path: siem_path.clone(),
        ..SiemConfig::default()
    });
    let resolver = Arc::new(AppIdResolver::new(
        Arc::clone(&store),
        publisher.clone(),
        SiemExporter::new(SiemConfig::default()),
    ));
    let settings = Arc::new(RuntimeSettings {
        log_daemon_connections: AtomicBool::new(true),
        notify_threat_detected: AtomicBool::new(true),
    });
    let pending_reconciliations = Arc::new(AtomicU64::new(0));
    let shed = Arc::new(ShedReporter::default());
    let worker = DnsBlockWorker {
        app_resolver: resolver,
        store: Arc::clone(&store),
        alerts: publisher.clone(),
        siem,
        settings,
        correlator: Arc::new(DnsQueryCorrelator::default()),
        reconciliation_delay: Duration::ZERO,
        pending_reconciliations,
        daemon_path: None,
        shed: Arc::clone(&shed),
        early_reconciliations: AtomicU64::new(0),
    };
    (store, publisher, worker, shed, siem_path)
}

/// Waits until `siem` has written every event queued so far to `path`. It writes them in
/// the order they were queued, so a marker queued now is the last.
fn flush_test_siem(siem: &SiemExporter, path: &Path) {
    const MARKER: &str = "flush-marker";
    siem.queue_threat_event(MARKER, "", "", "");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::fs::read_to_string(path)
        .is_ok_and(|written| written.contains(MARKER) && written.ends_with('\n'))
    {
        assert!(
            Instant::now() < deadline,
            "the SIEM events were not written"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn siem_app_paths(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .expect("SIEM output")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("SIEM JSON event"))
        .filter_map(|event| {
            event
                .get("details")
                .and_then(|details| details.get("app_path"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect()
}

fn pending_test_block(domain: &str, timestamp: OffsetDateTime) -> PendingBlock {
    PendingBlock {
        domain: domain.to_owned(),
        ownership: Ownership::NotFound,
        blocklist_names: Vec::new(),
        blocked_at: timestamp_of(unix_ms(timestamp)),
    }
}

/// A block from a socket `pid` owned, with no record of the query: it waits
/// for reconciliation.
fn socket_owned_test_block(domain: &str, pid: u32, timestamp: OffsetDateTime) -> PendingBlock {
    PendingBlock {
        ownership: Ownership::Resolved(pid),
        ..pending_test_block(domain, timestamp)
    }
}

/// A block from `pid`, whose query the DNS Client recorded in `correlator`,
/// so it is attributed without waiting for reconciliation.
fn attributed_test_block(
    correlator: &DnsQueryCorrelator,
    domain: &str,
    pid: u32,
    timestamp: OffsetDateTime,
) -> PendingBlock {
    record_caller(correlator, domain, pid, timestamp);
    socket_owned_test_block(domain, pid, timestamp)
}

/// Records the DNS Client's event for a query of `domain` that `pid` made.
fn record_caller(
    correlator: &DnsQueryCorrelator,
    domain: &str,
    pid: u32,
    timestamp: OffsetDateTime,
) {
    let asked = instant_of(unix_ms(timestamp));
    correlator.record_query(&query_event(domain, None, pid, asked));
}

fn wait_for_shed(shed: &ShedReporter) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !shed.reported.load(Ordering::Relaxed) {
        assert!(Instant::now() < deadline, "write fault was never observed");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn wait_for_log_count(store: &Store, expected: u64) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let page = store
            .query_connection_logs(&ConnectionLogQuery::default())
            .expect("query logs");
        if page.total_count >= expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "expected DNS blocks were not persisted"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn failed_dns_batch_retries_in_order_and_fans_out_once_after_recovery() {
    let dir = tempdir().expect("tempdir");
    let (store, publisher, worker, shed, siem_path) = retry_worker_fixture(dir.path());
    let fault = rusqlite::Connection::open(store.path()).expect("fault-injection connection");
    fault
        .execute_batch(
            "CREATE TRIGGER fail_dns_connection_insert
             BEFORE INSERT ON connection_logs
             BEGIN SELECT RAISE(ABORT, 'injected DNS write failure'); END;",
        )
        .expect("install DNS write fault");

    let (tx, rx) = mpsc::sync_channel(WRITE_QUEUE_CAPACITY);
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread = std::thread::spawn(move || worker.run(&rx, &thread_stop));
    let start = OffsetDateTime::now_utc();
    tx.send(pending_test_block("retry-first.example", start))
        .expect("queue first block");
    tx.send(pending_test_block(
        "retry-second.example",
        // SQLite stores these timestamps at millisecond precision. Keep
        // the fixture's intended order observable after persistence
        // instead of relying on a sub-millisecond tie-break.
        start + time::Duration::milliseconds(1),
    ))
    .expect("queue second block");

    wait_for_shed(&shed);
    fault
        .execute_batch("DROP TRIGGER fail_dns_connection_insert")
        .expect("remove DNS write fault");
    wait_for_log_count(&store, 2);

    stop.store(true, Ordering::Release);
    drop(tx);
    thread.join().expect("worker shutdown");

    let page = store
        .query_connection_logs(&ConnectionLogQuery {
            order_by: Some("timestamp".to_owned()),
            sort_descending: false,
            ..ConnectionLogQuery::default()
        })
        .expect("query logs");
    assert_eq!(
        page.logs
            .iter()
            .map(|log| log.dst_domain.as_str())
            .collect::<Vec<_>>(),
        ["retry-first.example", "retry-second.example"]
    );
    publisher.flush();
    let alerts = store.list_alerts().expect("alerts");
    for domain in ["retry-first.example", "retry-second.example"] {
        assert_eq!(
            alerts
                .iter()
                .filter(|alert| alert.message.contains(domain))
                .count(),
            1,
            "notification fan-out must happen once for {domain}"
        );
    }
    let siem = std::fs::read_to_string(siem_path).expect("SIEM output");
    for domain in ["retry-first.example", "retry-second.example"] {
        assert_eq!(
            siem.matches(domain).count(),
            2,
            "one connection and one new-domain SIEM event expected for {domain}"
        );
    }
    assert!(!shed.reported.load(Ordering::Relaxed));
    drop(publisher);
}

#[test]
fn failed_application_write_retries_before_dedup_and_fans_out_once_after_recovery() {
    let dir = tempdir().expect("tempdir");
    let (store, publisher, worker, shed, siem_path) = retry_worker_fixture(dir.path());
    let fault = rusqlite::Connection::open(store.path()).expect("fault-injection connection");
    fault
        .execute_batch(
            "CREATE TRIGGER fail_dns_application_insert
             BEFORE INSERT ON applications
             BEGIN SELECT RAISE(ABORT, 'injected application write failure'); END;",
        )
        .expect("install application write fault");

    let pid = 5_200_001;
    let processes = worker.app_resolver.processes();
    processes.started(
        pid,
        &format!(r"C:\apps\dns-retry-{pid}.exe"),
        &format!("dns-retry-{pid}.exe"),
        1_000,
    );
    processes.process_stopped(pid, Timestamp::now());

    let (tx, rx) = mpsc::sync_channel(WRITE_QUEUE_CAPACITY);
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let correlator = Arc::clone(&worker.correlator);
    let thread = std::thread::spawn(move || worker.run(&rx, &thread_stop));
    let domain = "retry-after-application-failure.example";
    tx.send(attributed_test_block(
        &correlator,
        domain,
        pid,
        OffsetDateTime::now_utc(),
    ))
    .expect("queue block");

    wait_for_shed(&shed);
    fault
        .execute_batch("DROP TRIGGER fail_dns_application_insert")
        .expect("remove application write fault");
    wait_for_log_count(&store, 1);

    stop.store(true, Ordering::Release);
    drop(tx);
    thread.join().expect("worker shutdown");

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query logs");
    assert_eq!(
        page.logs
            .iter()
            .filter(|log| log.dst_domain.as_str() == domain)
            .count(),
        1,
        "the recovered application write must produce one DNS row"
    );
    publisher.flush();
    let alerts = store.list_alerts().expect("alerts");
    assert_eq!(
        alerts
            .iter()
            .filter(|alert| alert.message.contains(domain))
            .count(),
        1,
        "notification fan-out must happen once after application recovery"
    );
    let siem = std::fs::read_to_string(siem_path).expect("SIEM output");
    assert_eq!(
        siem.matches(domain).count(),
        2,
        "one connection and one new-domain SIEM event expected after recovery"
    );
    drop(publisher);
}

#[test]
fn failed_application_write_keeps_captured_identity_after_pid_reuse() {
    let dir = tempdir().expect("tempdir");
    let (store, publisher, worker, shed, siem_path) = retry_worker_fixture(dir.path());
    let fault = rusqlite::Connection::open(store.path()).expect("fault-injection connection");
    fault
        .execute_batch(
            "CREATE TRIGGER fail_dns_application_insert_reuse
             BEFORE INSERT ON applications
             BEGIN SELECT RAISE(ABORT, 'injected application write failure'); END;",
        )
        .expect("install application write fault");

    let pid = 5_200_002;
    let old_path = app_path(&format!("dns-old-{pid}"));
    let old_name = format!("dns-old-{pid}.exe");
    let new_path = app_path(&format!("dns-new-{pid}"));
    let new_name = format!("dns-new-{pid}.exe");
    let app_resolver = Arc::clone(&worker.app_resolver);
    app_resolver
        .processes()
        .started(pid, &old_path, &old_name, 2_000);
    app_resolver
        .processes()
        .process_stopped(pid, Timestamp::now());

    let (tx, rx) = mpsc::sync_channel(WRITE_QUEUE_CAPACITY);
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let siem_barrier = worker.siem.clone();
    let correlator = Arc::clone(&worker.correlator);
    let thread = std::thread::spawn(move || worker.run(&rx, &thread_stop));
    let domain = "retry-after-pid-reuse.example";
    tx.send(attributed_test_block(
        &correlator,
        domain,
        pid,
        OffsetDateTime::now_utc(),
    ))
    .expect("queue block");

    wait_for_shed(&shed);
    // Keep the application trigger active while replacing the lifecycle
    // evidence. The batch must already contain the old path/name before
    // this PID is reused, and must never resolve the new occupant.
    app_resolver
        .processes()
        .started(pid, &new_path, &new_name, 3_000);
    fault
        .execute_batch("DROP TRIGGER fail_dns_application_insert_reuse")
        .expect("remove application write fault");
    wait_for_log_count(&store, 1);

    stop.store(true, Ordering::Release);
    drop(tx);
    thread.join().expect("worker shutdown");
    flush_test_siem(&siem_barrier, &siem_path);

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query logs");
    let log = page
        .logs
        .iter()
        .find(|log| log.dst_domain.as_str() == domain)
        .expect("recovered DNS row");
    let app = store
        .list_applications()
        .expect("apps")
        .into_iter()
        .find(|app| app.id == log.app_id)
        .expect("persisted app");
    assert_eq!(app.app_path, old_path);
    assert_eq!(app.app_name, old_name);
    assert_ne!(app.app_path, new_path);
    assert_ne!(app.app_name, new_name);

    publisher.flush();
    let alerts = store.list_alerts().expect("alerts");
    let alert = alerts
        .iter()
        .find(|alert| alert.message.contains(domain))
        .expect("DNS notification");
    assert!(alert.message.contains(&old_name));
    assert!(!alert.message.contains(&new_name));
    let siem_paths = siem_app_paths(&siem_path);
    assert!(siem_paths.iter().any(|path| path == &old_path));
    assert!(!siem_paths.iter().any(|path| path == &new_path));
    drop(publisher);
}

fn mixed_shutdown_identities(worker: &DnsBlockWorker) -> (Vec<(u32, String, String)>, u32) {
    let processes = worker.app_resolver.processes();
    let mut known = Vec::new();
    for index in 0..10_u32 {
        let pid = 5_300_001 + index;
        let path = app_path(&format!("dns-mixed-known-{index}"));
        let name = format!("dns-mixed-known-{index}.exe");
        processes.started(pid, &path, &name, 4_000 + u64::from(index));
        processes.process_stopped(pid, Timestamp::now());
        let app_id = worker.app_resolver.get_or_create_app_id(&path, &name);
        assert!(app_id > 0, "known application must be cached");
        known.push((pid, path, name));
    }

    let unresolved_pid = 5_300_011;
    let unresolved_path = app_path("dns-mixed-unresolved");
    let unresolved_name = "dns-mixed-unresolved.exe".to_owned();
    processes.started(unresolved_pid, &unresolved_path, &unresolved_name, 5_000);
    processes.process_stopped(unresolved_pid, Timestamp::now());
    (known, unresolved_pid)
}

fn assert_mixed_shutdown_results(store: &Store, siem_path: &Path, shed: &ShedReporter) {
    let page = store
        .query_connection_logs(&ConnectionLogQuery {
            order_by: Some("timestamp".to_owned()),
            sort_descending: false,
            ..ConnectionLogQuery::default()
        })
        .expect("query logs");
    assert_eq!(
        page.total_count, 10,
        "only the unresolved app should be shed"
    );
    let expected_domains = (0..10)
        .map(|index| format!("mixed-known-{index}.example"))
        .collect::<Vec<_>>();
    assert_eq!(
        page.logs
            .iter()
            .map(|log| log.dst_domain.to_string())
            .collect::<Vec<_>>(),
        expected_domains
    );
    assert!(
        page.logs
            .iter()
            .all(|log| log.dst_domain.as_str() != "mixed-unresolved.example")
    );

    let alerts = store.list_alerts().expect("alerts");
    for index in 0..10 {
        let domain = format!("mixed-known-{index}.example");
        assert_eq!(
            alerts
                .iter()
                .filter(|alert| alert.message.contains(&domain))
                .count(),
            1,
            "notification fan-out must happen once for {domain}"
        );
    }
    assert!(
        !alerts
            .iter()
            .any(|alert| alert.message.contains("mixed-unresolved.example"))
    );
    let siem = std::fs::read_to_string(siem_path).expect("SIEM output");
    for index in 0..10 {
        let domain = format!("mixed-known-{index}.example");
        assert_eq!(
            siem.matches(&domain).count(),
            2,
            "one connection and one new-domain SIEM event expected for {domain}"
        );
    }
    assert!(!siem.contains("mixed-unresolved.example"));
    assert!(shed.reported.load(Ordering::Relaxed));
}

#[test]
fn shutdown_persists_resolved_subset_when_one_application_stays_unresolved() {
    let dir = tempdir().expect("tempdir");
    let (store, publisher, worker, shed, siem_path) = retry_worker_fixture(dir.path());
    let (known, unresolved_pid) = mixed_shutdown_identities(&worker);

    let fault = rusqlite::Connection::open(store.path()).expect("fault-injection connection");
    fault
        .execute_batch(
            r"CREATE TRIGGER fail_dns_application_insert_mixed
             BEFORE INSERT ON applications
             WHEN NEW.app_name = 'dns-mixed-unresolved.exe'
             BEGIN SELECT RAISE(ABORT, 'injected mixed application write failure'); END;",
        )
        .expect("install mixed application write fault");

    let (tx, rx) = mpsc::sync_channel(WRITE_QUEUE_CAPACITY);
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let correlator = Arc::clone(&worker.correlator);
    let thread = std::thread::spawn(move || worker.run(&rx, &thread_stop));
    let start = OffsetDateTime::now_utc();
    for (index, (pid, _, _)) in known.iter().take(9).enumerate() {
        tx.send(attributed_test_block(
            &correlator,
            &format!("mixed-known-{index}.example"),
            *pid,
            start + time::Duration::milliseconds(i64::try_from(index).unwrap_or(0)),
        ))
        .expect("queue known block");
    }
    tx.send(attributed_test_block(
        &correlator,
        "mixed-unresolved.example",
        unresolved_pid,
        start + time::Duration::milliseconds(9),
    ))
    .expect("queue unresolved block");
    let (queued_pid, _, _) = &known[9];
    tx.send(attributed_test_block(
        &correlator,
        "mixed-known-9.example",
        *queued_pid,
        start + time::Duration::milliseconds(10),
    ))
    .expect("queue known block after unresolved head");

    wait_for_shed(&shed);
    stop.store(true, Ordering::Release);
    drop(tx);
    thread.join().expect("worker shutdown");
    drop(fault);
    publisher.flush();
    assert_mixed_shutdown_results(&store, &siem_path, &shed);
    drop(publisher);
}

#[test]
fn unrecoverable_dns_write_is_explicitly_shed_on_shutdown() {
    let dir = tempdir().expect("tempdir");
    let (store, _hub, worker, shed, _siem_path) = retry_worker_fixture(dir.path());
    let fault = rusqlite::Connection::open(store.path()).expect("fault-injection connection");
    fault
        .execute_batch(
            "CREATE TRIGGER fail_dns_connection_insert_shutdown
             BEFORE INSERT ON connection_logs
             BEGIN SELECT RAISE(ABORT, 'injected DNS shutdown write failure'); END;",
        )
        .expect("install DNS write fault");

    let (tx, rx) = mpsc::sync_channel(WRITE_QUEUE_CAPACITY);
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread = std::thread::spawn(move || worker.run(&rx, &thread_stop));
    tx.send(pending_test_block(
        "shed-on-shutdown.example",
        OffsetDateTime::now_utc(),
    ))
    .expect("queue block");

    wait_for_shed(&shed);
    stop.store(true, Ordering::Release);
    drop(tx);
    thread.join().expect("worker must shed and stop");
    assert!(shed.reported.load(Ordering::Relaxed));
    assert_eq!(
        store
            .query_connection_logs(&ConnectionLogQuery::default())
            .expect("query logs")
            .total_count,
        0
    );
}

#[test]
fn saturated_queue_drains_and_sustained_load_preserves_every_admitted_event() {
    let dir = tempdir().expect("tempdir");
    let store = Arc::new(Store::open(dir.path().join("load.sqlite")).unwrap());
    let publisher = AlertPublisher::unsaved(NotificationHub::with_capacity(4), None);
    let resolver = Arc::new(AppIdResolver::new(
        Arc::clone(&store),
        publisher.clone(),
        SiemExporter::new(SiemConfig::default()),
    ));
    let pending = Arc::new(AtomicU64::new(0));
    let worker = DnsBlockWorker {
        app_resolver: resolver,
        store: Arc::clone(&store),
        alerts: publisher,
        siem: SiemExporter::new(SiemConfig::default()),
        settings: Arc::new(RuntimeSettings {
            log_daemon_connections: AtomicBool::new(false),
            notify_threat_detected: AtomicBool::new(false),
        }),
        correlator: Arc::new(DnsQueryCorrelator::default()),
        reconciliation_delay: Duration::ZERO,
        pending_reconciliations: Arc::clone(&pending),
        daemon_path: None,
        shed: Arc::new(ShedReporter::default()),
        early_reconciliations: AtomicU64::new(0),
    };
    let (tx, rx) = mpsc::sync_channel(WRITE_QUEUE_CAPACITY);
    let now = OffsetDateTime::now_utc();
    let item = pending_test_block("flood.example", now);
    for _ in 0..WRITE_QUEUE_CAPACITY {
        tx.try_send(item.clone()).unwrap();
    }
    assert!(matches!(
        tx.try_send(item.clone()),
        Err(TrySendError::Full(_))
    ));
    let thread = std::thread::spawn(move || worker.run(&rx, &AtomicBool::new(false)));
    // Keep feeding while the initially saturated queue drains.
    for _ in 0..WRITE_QUEUE_CAPACITY {
        tx.send(item.clone()).unwrap();
    }
    drop(tx);
    thread.join().unwrap();
    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .unwrap();
    assert_eq!(page.total_count, (WRITE_QUEUE_CAPACITY * 2) as u64);
    assert!(
        page.logs
            .iter()
            .all(|log| log.closed_at == Some(log.last_seen)
                && log.last_seen.unix_timestamp() == now.unix_timestamp())
    );
    let buckets = store
        .query_activity_buckets(
            now - time::Duration::hours(1),
            now + time::Duration::hours(1),
        )
        .unwrap();
    assert_eq!(
        buckets.iter().map(|bucket| bucket.event_count).sum::<u64>(),
        page.total_count
    );
    assert_eq!(
        buckets
            .iter()
            .map(|bucket| bucket.blocked_count)
            .sum::<u64>(),
        page.total_count
    );
    assert_eq!(pending.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn records_blocked_dns_query_in_connection_logs() {
    let (_dir, store) = test_support::fixture();

    let alerts = AlertPublisher::unsaved(NotificationHub::with_capacity(4), None);
    let app_resolver = Arc::new(AppIdResolver::new(
        Arc::clone(&store),
        alerts.clone(),
        SiemExporter::new(SiemConfig::default()),
    ));
    let app_id = app_resolver.get_or_create_app_id(r"C:\apps\browser.exe", "browser.exe");
    assert!(app_id > 0);

    let siem = SiemExporter::new(SiemConfig::default());
    let recorder = DnsBlockRecorder::with_correlator(
        app_resolver,
        Arc::clone(&store),
        alerts,
        siem,
        Arc::new(DnsQueryCorrelator::default()),
    );

    store
        .insert_dns_block_log(
            app_id,
            r"C:\Apps\browser.exe",
            "blocked.ads",
            OffsetDateTime::now_utc(),
            "hagezi_light",
        )
        .expect("upsert");

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query");
    assert_eq!(page.total_count, 1);
    assert_eq!(page.logs[0].protocol, "DNS");
    assert_eq!(page.logs[0].dst_domain.as_str(), "blocked.ads");
    assert_eq!(page.logs[0].action_taken, "BLOCKED");
    assert_eq!(page.logs[0].blocklist_names, "hagezi_light");

    let weak = Arc::downgrade(&recorder);
    drop(recorder);
    assert!(
        weak.upgrade().is_none(),
        "persistence worker must not retain the recorder"
    );
}

#[test]
fn correlates_blocked_dns_to_etw_caller() {
    let correlator = Arc::new(DnsQueryCorrelator::default());

    let now = Instant::now();

    // ETW event: ClientPID = 5555, Dnscache PID = 1000
    correlator.record_query(&test_support::query_event(
        "malware.test",
        None,
        Some(5555),
        Some(1000),
        DnsCorrelationId::default(),
        now,
    ));

    let correlation = correlator.correlate("malware.test", 1000, now);
    assert_eq!(correlation.requesting_pid, Some(5555));
    assert_eq!(correlation.resolver_pid, Some(1000));
    assert!(!correlation.ambiguous);
}

#[test]
fn distinct_callers_for_same_domain_dedup_separately() {
    let correlator = DnsQueryCorrelator::new(100, Duration::from_secs(1));
    let (now, later) = (moment(0).at, moment(2_500).at);

    correlator.record_query(&test_support::query_event(
        "blocked.test",
        None,
        Some(1111),
        Some(1000),
        DnsCorrelationId::default(),
        now,
    ));

    correlator.record_query(&test_support::query_event(
        "blocked.test",
        None,
        Some(2222),
        Some(1000),
        DnsCorrelationId::default(),
        later,
    ));

    let corr1 = correlator.correlate("blocked.test", 1000, now);
    let corr2 = correlator.correlate("blocked.test", 1000, later);

    let pid1 = corr1.requesting_pid.unwrap_or(1000);
    let pid2 = corr2.requesting_pid.unwrap_or(1000);
    assert_eq!(pid1, 1111);
    assert_eq!(pid2, 2222);

    let mut recent = RecentLru::new(10);
    let inst = Instant::now();
    let window = Duration::from_secs(30);

    let key1 = DnsBlockKey {
        pid: pid1,
        domain: "blocked.test".to_owned(),
    };
    let key2 = DnsBlockKey {
        pid: pid2,
        domain: "blocked.test".to_owned(),
    };

    assert!(recent.should_admit(key1.clone(), inst, window));
    assert!(
        recent.should_admit(key2.clone(), inst, window),
        "distinct callers requesting same domain must not suppress each other"
    );
    assert!(
        !recent.should_admit(key1, inst, window),
        "same caller must be deduplicated"
    );
}

fn recorded_key(pid: u32, domain: &str) -> DnsBlockKey {
    DnsBlockKey {
        pid,
        domain: domain.to_owned(),
    }
}

#[test]
fn a_block_near_a_recorded_one_repeats_it_whichever_came_first() {
    let mut recent = RecentLru::new(10);
    let earlier = Instant::now();
    let recorded = earlier + Duration::from_secs(2);
    let key = recorded_key(41, "blocked.test");

    assert!(!recent.repeats_recorded(&key, recorded));
    assert!(recent.repeats_recorded(&key, recorded + Duration::from_millis(3)));
    assert!(
        recent.repeats_recorded(&key, earlier),
        "a query sent earlier that the worker reached later is the same lookup"
    );
    assert!(
        !recent.repeats_recorded(&recorded_key(42, "blocked.test"), recorded),
        "another process's lookup has its own row"
    );
    assert!(
        !recent.repeats_recorded(&recorded_key(41, "other.test"), recorded),
        "another name has its own row"
    );
}

#[test]
fn a_block_with_no_owner_never_repeats_a_recorded_one() {
    let mut recent = RecentLru::new(10);
    let recorded = Instant::now();
    let key = recorded_key(0, "blocked.test");

    assert!(!recent.repeats_recorded(&key, recorded));
    assert!(
        !recent.repeats_recorded(&key, recorded),
        "it may be another application's lookup"
    );
}

#[test]
fn a_repeat_does_not_put_off_the_next_row() {
    let mut recent = RecentLru::new(10);
    let recorded = Instant::now();
    let window = DNS_BLOCK_COLLAPSE_WINDOW;
    let tick = Duration::from_millis(1);
    let key = recorded_key(41, "blocked.test");

    assert!(!recent.repeats_recorded(&key, recorded));
    assert!(recent.repeats_recorded(&key, recorded + window.saturating_sub(tick)));
    assert!(
        !recent.repeats_recorded(&key, recorded + window),
        "the window runs from the recorded row, not from the last repeat"
    );
    assert!(recent.repeats_recorded(&key, recorded + window + tick));
}

/// The regression this guards: one lookup arrives as a query per record type,
/// the Windows resolver sends each of those twice, and history showed a row
/// for every one of them. They are one lookup though the system clock is set
/// while they arrive.
#[test]
fn the_queries_of_one_lookup_are_recorded_once() {
    let dir = tempdir().expect("tempdir");
    let (store, _publisher, worker, _shed, siem_path) = retry_worker_fixture(dir.path());
    let (first_pid, second_pid) = (5_300_041, 5_300_042);
    let processes = worker.app_resolver.processes();
    processes.started(first_pid, r"C:\apps\first.exe", "first.exe", 0);
    processes.started(second_pid, r"C:\apps\second.exe", "second.exe", 0);
    let siem = worker.siem.clone();
    let asked_at = Timestamp::now();
    let asked = from_unix_ms(asked_at.unix_ms).expect("a date");
    let next_lookup = u64::try_from(DNS_BLOCK_COLLAPSE_WINDOW.as_millis()).expect("a few seconds");
    let block = |domain, pid, after_ms| PendingBlock {
        blocked_at: Timestamp {
            at: asked_at.at + Duration::from_millis(after_ms),
            unix_ms: asked_at.unix_ms + after_ms,
        },
        ..socket_owned_test_block(domain, pid, asked)
    };
    let (tx, rx) = mpsc::sync_channel(16);
    for (after_ms, set_by_ms) in (0..).zip([0, 0, 3_600_000, -3_600_000]) {
        let mut query = block("repeat.example", first_pid, after_ms);
        let dated = &mut query.blocked_at.unix_ms;
        *dated = dated.saturating_add_signed(set_by_ms);
        tx.send(query).expect("queue block");
    }
    for block in [
        block("repeat.example", second_pid, 0),
        block("other.example", first_pid, 0),
        block("repeat.example", first_pid, next_lookup),
        pending_test_block("repeat.example", asked),
        pending_test_block("repeat.example", asked),
    ] {
        tx.send(block).expect("queue block");
    }
    drop(tx);

    worker.run(&rx, &AtomicBool::new(false));

    let apps = store.list_applications().expect("list applications");
    let mut rows = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query logs")
        .logs
        .into_iter()
        .map(|log| {
            let app = apps
                .iter()
                .find(|app| app.id == log.app_id)
                .expect("persisted app");
            (
                app.app_name.clone(),
                log.dst_domain.to_string(),
                (log.timestamp - asked).whole_milliseconds(),
            )
        })
        .collect::<Vec<_>>();
    rows.sort();
    let row = |app: &str, domain: &str, after_ms: u64| {
        (app.to_owned(), domain.to_owned(), i128::from(after_ms))
    };
    let unknown = crate::process_resolver::UNKNOWN_APP_NAME;
    let mut expected = [
        row("first.exe", "other.example", 0),
        row("first.exe", "repeat.example", 0),
        row("first.exe", "repeat.example", next_lookup),
        row("second.exe", "repeat.example", 0),
        row(unknown, "repeat.example", 0),
        row(unknown, "repeat.example", 0),
    ];
    expected.sort();
    assert_eq!(
        rows, expected,
        "a block with no owner may be another application's, so each keeps its row"
    );
    let blocked = store
        .query_activity_buckets(
            asked - time::Duration::hours(1),
            asked + time::Duration::hours(1),
        )
        .expect("activity buckets")
        .iter()
        .map(|bucket| bucket.blocked_count)
        .sum::<u64>();
    assert_eq!(
        blocked, 6,
        "the activity totals count lookups, as history does"
    );
    flush_test_siem(&siem, &siem_path);
    assert_eq!(
        siem_app_paths(&siem_path).len(),
        6 + 2,
        "one SIEM event per row, and one for the first sighting of each of the two names"
    );
}

#[test]
fn ambiguous_or_unattributed_results_never_use_the_resolver_as_caller() {
    for status in [
        crate::correlator::DnsAttributionStatus::Ambiguous,
        crate::correlator::DnsAttributionStatus::Unattributed,
    ] {
        let correlation = DnsCorrelationResult {
            requesting_pid: None,
            resolver_pid: Some(1000),
            ambiguous: status == crate::correlator::DnsAttributionStatus::Ambiguous,
            status,
        };

        assert_eq!(attributed_requesting_pid(correlation), None);
    }
}

#[test]
fn reconciles_caller_in_both_delivery_orders() {
    for (order, pid) in [
        (DeliveryOrder::QueryFirst, 51_001),
        (DeliveryOrder::BlockFirst, 51_002),
    ] {
        assert_reconciles_delivery_order(order, pid);
    }
}

#[test]
fn daemon_identity_uses_the_install_path_not_the_file_name() {
    let daemon = std::env::current_exe().expect("current executable");
    let daemon = std::fs::canonicalize(&daemon).unwrap_or(daemon);
    let spoof = if cfg!(windows) {
        r"C:\Users\me\AppData\Local\Temp\antiwire-daemon.exe"
    } else {
        "/tmp/antiwire-daemon"
    };

    assert!(is_daemon_executable(
        Some(&daemon),
        &daemon.to_string_lossy()
    ));
    assert!(!is_daemon_executable(Some(&daemon), spoof));
    assert!(!is_daemon_executable(None, &daemon.to_string_lossy()));
}

fn recorder_fixture(
    dir: &Path,
) -> (
    Arc<Store>,
    AlertPublisher,
    Arc<DnsBlockRecorder>,
    Arc<AppIdResolver>,
    Arc<DnsQueryCorrelator>,
) {
    let store = test_support::open_store(dir);
    let alerts = AlertPublisher::unsaved(NotificationHub::with_capacity(8), None);
    let app_resolver = Arc::new(AppIdResolver::new(
        Arc::clone(&store),
        alerts.clone(),
        SiemExporter::new(SiemConfig::default()),
    ));
    let correlator = Arc::new(DnsQueryCorrelator::default());
    let recorder = DnsBlockRecorder::with_correlator(
        Arc::clone(&app_resolver),
        Arc::clone(&store),
        alerts.clone(),
        SiemExporter::new(SiemConfig::default()),
        Arc::clone(&correlator),
    );
    (store, alerts, recorder, app_resolver, correlator)
}

fn wait_for_domain_log(store: &Store, domain: &str) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let page = store
            .query_connection_logs(&ConnectionLogQuery::default())
            .expect("query logs");
        if page
            .logs
            .iter()
            .any(|log| log.dst_domain.as_str() == domain)
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "dns block for {domain} was never persisted"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Shutdown drains queued blocks before joining, and repeating it is a no-op.
#[tokio::test]
async fn shutdown_flushes_queued_blocks_and_is_idempotent() {
    let dir = tempdir().expect("tempdir");
    let (store, _alerts, recorder, _resolver, _correlator) = recorder_fixture(dir.path());

    block_now(&recorder, "shutdown-flush.example", Ownership::NotFound);
    recorder.shutdown().await;
    recorder.shutdown().await;

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query logs");
    assert!(
        page.logs
            .iter()
            .any(|log| log.dst_domain.as_str() == "shutdown-flush.example"),
        "shutdown must flush queued blocks before stopping"
    );
    assert!(
        recorder.tx.lock().is_none(),
        "shutdown must close admission before the worker exits"
    );
    let dropped = recorder.dropped.load(Ordering::Relaxed);
    block_now(&recorder, "after-shutdown.example", Ownership::NotFound);
    assert_eq!(
        recorder.dropped.load(Ordering::Relaxed),
        dropped + 1,
        "events arriving after shutdown must be explicitly shed"
    );
}

#[tokio::test]
async fn daemon_blocks_persist_without_notifying_by_default() {
    let dir = tempdir().expect("tempdir");
    let (store, alerts, recorder, resolver, correlator) = recorder_fixture(dir.path());
    let mut notifications = alerts.subscribe();

    // The worker compares the canonical executable path with its own, so the
    // sender is the real test process, and the test name is not part of
    // daemon suppression.
    seed_own_process(&resolver);
    let pid = std::process::id();

    record_caller(
        &correlator,
        "daemon-blocked.example",
        pid,
        OffsetDateTime::now_utc(),
    );
    block_now(
        &recorder,
        "daemon-blocked.example",
        Ownership::Resolved(pid),
    );

    wait_for_domain_log(&store, "daemon-blocked.example");

    let deadline = Instant::now() + Duration::from_millis(300);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, notifications.recv()).await {
            Ok(Some(event)) => assert_ne!(
                event.kind,
                AlertKind::MaliciousFlow,
                "daemon notification was not suppressed: {}",
                event.message
            ),
            Ok(None) | Err(_) => break,
        }
    }
}

#[tokio::test]
async fn a_spoofed_daemon_name_does_not_suppress_the_audit_trail() {
    let dir = tempdir().expect("tempdir");
    let (store, alerts, recorder, app_resolver, correlator) = recorder_fixture(dir.path());
    let mut notifications = alerts.subscribe();

    let pid = 52_111;
    let spoof = if cfg!(windows) {
        r"C:\Users\me\AppData\Local\Temp\spoof\antiwire-daemon.exe"
    } else {
        "/tmp/spoof/antiwire-daemon"
    };
    app_resolver
        .processes()
        .started(pid, spoof, "antiwire-daemon.exe", 0);

    record_caller(
        &correlator,
        "spoofed-blocked.example",
        pid,
        OffsetDateTime::now_utc(),
    );
    block_now(
        &recorder,
        "spoofed-blocked.example",
        Ownership::Resolved(pid),
    );

    wait_for_domain_log(&store, "spoofed-blocked.example");

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut notified = false;
    while !notified && Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, notifications.recv()).await {
            Ok(Some(event)) if event.kind == AlertKind::MaliciousFlow => notified = true,
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    assert!(
        notified,
        "a forged daemon file name must not suppress the block notification"
    );
}

#[tokio::test]
async fn blocked_dns_names_and_labels_are_sanitized() {
    let dir = tempdir().expect("tempdir");
    let (store, alerts, recorder, app_resolver, correlator) = recorder_fixture(dir.path());
    let mut notifications = alerts.subscribe();

    let pid = 52_112;
    app_resolver
        .processes()
        .started(pid, r"C:\apps\evil.exe", "evil.exe", 0);

    // The recorder correlates the name it sanitized.
    let now = OffsetDateTime::now_utc();
    record_caller(&correlator, "evilexample.com", pid, now);
    recorder.record_blocked_query(
        "evil\nexample.com",
        Ownership::Resolved(pid),
        &["list\ninjected".to_owned()],
        Timestamp::now(),
    );

    wait_for_domain_log(&store, "evilexample.com");

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query logs");
    let log = page.logs.first().expect("log");
    assert_eq!(log.dst_domain.as_str(), "evilexample.com");
    assert_eq!(log.blocklist_names, "listinjected");

    let event = loop {
        let event = notifications.recv().await.expect("notification");
        if event.kind == AlertKind::MaliciousFlow {
            break event;
        }
    };
    assert!(!event.message.contains('\n'));
}

/// The "(via X)" resolver label used to resolve the PID with no creation-time
/// check, so a resolver PID recycled after the query named the new process and
/// registered it as an application.
#[test]
fn a_resolver_started_after_the_query_is_not_named() {
    let dir = tempdir().expect("tempdir");
    let (store, _publisher, worker, _shed, _siem_path) = retry_worker_fixture(dir.path());
    let timestamp = OffsetDateTime::now_utc();
    let event_ms = unix_ms(timestamp);
    let (caller, early_resolver, late_resolver) = (5_007_101, 5_007_102, 5_007_103);
    let processes = worker.app_resolver.processes();
    processes.started(
        caller,
        r"C:\apps\caller.exe",
        "caller.exe",
        event_ms - 60_000,
    );
    processes.started(
        early_resolver,
        r"C:\apps\early-resolver.exe",
        "early-resolver.exe",
        event_ms - 60_000,
    );
    processes.started(
        late_resolver,
        r"C:\apps\late-resolver.exe",
        "late-resolver.exe",
        event_ms + 60_000,
    );
    let block = pending_test_block("resolver.example", timestamp);
    let correlation = |resolver| DnsCorrelationResult {
        requesting_pid: Some(caller),
        resolver_pid: Some(resolver),
        ambiguous: false,
        status: DnsAttributionStatus::Correlated,
    };

    let named = worker.prepare_dns_block(&block, correlation(early_resolver));
    assert_eq!(named.resolver_desc.as_deref(), Some("early-resolver.exe"));

    let recycled = worker.prepare_dns_block(&block, correlation(late_resolver));
    assert_eq!(recycled.resolver_desc, None);
    let apps = store.list_applications().expect("list applications");
    assert!(
        apps.iter().all(|app| !app.app_path.contains("resolver")),
        "a resolver label must not register the resolver as an application"
    );
}

/// A full reconciliation queue writes its oldest block before late evidence
/// can attribute it. That used to happen without a trace; it is now counted.
#[test]
fn an_early_reconciliation_is_counted() {
    let dir = tempdir().expect("tempdir");
    let (_store, _publisher, mut worker, _shed, _siem_path) = retry_worker_fixture(dir.path());
    worker.reconciliation_delay = Duration::from_secs(3_600);
    let mut pending = std::collections::VecDeque::new();
    let mut recent = RecentLru::new(WRITE_QUEUE_CAPACITY * 2);
    let mut batch = DnsWriteBatch::with_capacity(WRITE_BATCH_SIZE);
    let now = OffsetDateTime::now_utc();
    for index in 0..=WRITE_QUEUE_CAPACITY {
        worker.enqueue_pending(
            pending_test_block(&format!("early-{index}.example"), now),
            &mut pending,
            &mut recent,
            &mut batch,
        );
    }
    assert_eq!(pending.len(), WRITE_QUEUE_CAPACITY);
    assert_eq!(worker.early_reconciliations.load(Ordering::Relaxed), 1);
}
