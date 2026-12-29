use super::*;
use crate::history::FlowStore;
use crate::test_support::{
    NO_SUCH_PID, instant_of, seed_own_process, seed_system_resolver, timestamp_of,
};
use crate::timestamps::{from_unix_ms, unix_ms};
use antiwire_events::{AlertKind, NotificationHub};
use antiwire_policy::AppIdentity;

use crate::test_support;
use antiwire_platform::{SiemConfig, SiemExporter};
use antiwire_store::{ConnectionLogQuery, DaemonSetting};
use netmetrics::Timestamp;
use serde_json::Value;
use tempfile::tempdir;
use time::OffsetDateTime;

#[derive(Clone, Copy)]
enum DeliveryOrder {
    QueryFirst,
    BlockFirst,
}

fn assert_reconciles_delivery_order(order: DeliveryOrder, caller_pid: u32) {
    let (_dir, store) = test_support::fixture();
    let (recorder, app_resolver) = block_recorder_fixture(&store, RECONCILE);
    seed_system_resolver(&app_resolver);
    let asked = Instant::now();
    let report_query = || {
        let owners = app_resolver.processes().owners();
        owners.report_query("race.test", caller_pid, Some(NO_SUCH_PID), asked);
    };
    app_resolver.processes().started(
        caller_pid,
        &format!(r"C:\apps\caller-{caller_pid}.exe"),
        &format!("caller-{caller_pid}.exe"),
        0,
    );

    if matches!(order, DeliveryOrder::QueryFirst) {
        report_query();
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
        report_query();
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
    delay: Duration,
) -> (Arc<DnsBlockRecorder>, Arc<AppIdResolver>) {
    let alerts = AlertPublisher::unsaved(NotificationHub::with_capacity(4), None);
    let app_resolver = Arc::new(AppIdResolver::new(
        Arc::clone(store),
        alerts.clone(),
        SiemExporter::new(SiemConfig::default()),
    ));
    let recorder = DnsBlockRecorder::with_delay(
        Arc::clone(&app_resolver),
        Arc::clone(store),
        SettingsFeed::load(Arc::clone(store)).expect("settings"),
        test_support::history_writer(store, &app_resolver),
        alerts,
        SiemExporter::new(SiemConfig::default()),
        delay,
    );
    (recorder, app_resolver)
}

/// Records that `caller` asked for `domain` at `at`, as the collector does.
fn report_query(resolver: &AppIdResolver, domain: &str, caller: u32, at: Instant) {
    let owners = resolver.processes().owners();
    owners.report_query(domain, caller, None, at);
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
    let (recorder, app_resolver) = block_recorder_fixture(&store, RECONCILE);
    seed_system_resolver(&app_resolver);
    let caller = 71_701;
    app_resolver
        .processes()
        .started(caller, r"C:\apps\caller.exe", "caller.exe", 0);

    report_query(&app_resolver, "github.com", caller, Instant::now());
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
            let (recorder, app_resolver) = block_recorder_fixture(&store, RECONCILE);
            seed_system_resolver(&app_resolver);

            let asked = Timestamp::now();
            let mut started = timestamp_of(asked.unix_ms - 100);
            started.unix_ms = started.unix_ms.saturating_add_signed(-set_by_ms);
            let process =
                test_support::process(caller, r"C:\apps\caller.exe", "caller.exe", started.unix_ms);
            let owners = app_resolver.processes().owners();
            owners.report_start(process, started);

            let owner = if sent_by_the_resolver {
                report_query(&app_resolver, "github.com", caller, asked.at);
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
        let (recorder, app_resolver) = block_recorder_fixture(&store, RECONCILE);
        seed_system_resolver(&app_resolver);
        let caller = 71_708;
        app_resolver
            .processes()
            .started(caller, r"C:\apps\caller.exe", "caller.exe", 0);

        let asked = Timestamp::now();
        report_query(&app_resolver, "github.com", caller, asked.at);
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
    let (recorder, app_resolver) = block_recorder_fixture(&store, RECONCILE);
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
    for (caller, before) in [(nearest, 40), (older, 3_000)] {
        let owners = app_resolver.processes().owners();
        let asked = instant_of(blocked_ms - before);
        owners.report_query("github.com", caller, Some(NO_SUCH_PID), asked);
    }
    block_now(&recorder, "github.com", Ownership::Resolved(NO_SUCH_PID));

    assert_eq!(wait_for_persisted_app(&store).0, "nearest.exe");
}

/// Near-simultaneous callers cannot be told apart, so the block falls back
/// to the process that owns the query's socket. Naming the resolver is
/// truthful: it is the process that actually sent the query.
#[test]
fn near_simultaneous_callers_fall_back_to_the_socket_owner() {
    let (_dir, store) = test_support::fixture();
    let (recorder, app_resolver) = block_recorder_fixture(&store, RECONCILE);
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
        report_query(&app_resolver, "github.com", caller, asked);
    }
    block_now(&recorder, "github.com", Ownership::Resolved(NO_SUCH_PID));

    assert_eq!(wait_for_persisted_app(&store).0, resolver);
}

/// A direct query whose caller never reached ETW is still owned by the
/// process that sent it; the socket owner is the record's identity.
#[test]
fn socket_owner_attributes_a_block_without_any_caller_evidence() {
    let (_dir, store) = test_support::fixture();
    let (recorder, app_resolver) = block_recorder_fixture(&store, RECONCILE);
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
    let (recorder, app_resolver) = block_recorder_fixture(&store, WAIT);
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
    let (recorder, app_resolver) = block_recorder_fixture(&store, WAIT);
    let other = 71_722;
    app_resolver
        .processes()
        .started(other, r"C:\apps\other.exe", "other.exe", 0);
    report_query(&app_resolver, "github.com", other, Instant::now());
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
    let (recorder, app_resolver) = block_recorder_fixture(&store, Duration::from_millis(500));
    let other = 71_723;
    app_resolver
        .processes()
        .started(other, r"C:\apps\other.exe", "other.exe", 0);
    report_query(&app_resolver, "github.com", other, Instant::now());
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

/// A query can be reported before the start of the process that asked it. Its block waits
/// for that, rather than be filed under a PID.
#[test]
fn a_block_whose_asker_is_heard_of_late_is_still_the_asker_s() {
    let (_dir, store) = test_support::fixture();
    let (recorder, app_resolver) = block_recorder_fixture(&store, Duration::from_millis(500));
    seed_system_resolver(&app_resolver);
    let caller = 71_724;
    let asked = Timestamp::now();
    report_query(&app_resolver, "github.com", caller, asked.at);

    block_now(&recorder, "github.com", Ownership::Resolved(NO_SUCH_PID));
    let deadline = Instant::now() + Duration::from_millis(400);
    while recorder.pending_reconciliation_count() == 0 {
        assert!(Instant::now() < deadline, "the block never waited");
        std::thread::sleep(Duration::from_millis(5));
    }
    let started = asked.unix_ms - 100;
    let process = test_support::process(caller, r"C:\apps\late.exe", "late.exe", started);
    let owners = app_resolver.processes().owners();
    owners.report_start(process, timestamp_of(started));

    assert_eq!(wait_for_persisted_app(&store).0, "late.exe");
}

/// A block whose sender cannot be named, such as one that already exited,
/// may have come from a resolver, so it waits for its caller's evidence.
#[test]
fn a_block_from_a_sender_that_cannot_be_named_waits() {
    let (_dir, store) = test_support::fixture();
    let (recorder, _app_resolver) = block_recorder_fixture(&store, WAIT);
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
    let (recorder, app_resolver) = block_recorder_fixture(&store, WAIT);
    let sent_at = Timestamp::now();
    let processes = app_resolver.processes();
    processes.started(
        NO_SUCH_PID,
        r"C:\apps\later.exe",
        "later.exe",
        sent_at.unix_ms + 5_000,
    );
    processes
        .owners()
        .report_stop(NO_SUCH_PID, Timestamp::now());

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
    use super::worker::sent_its_own_query;
    use crate::system_services::ResolverHost;

    let own = |host: ResolverHost, path: &str, name: &str| {
        sent_its_own_query(host, &AppIdentity::program(path, name))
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
        assert!(!sent_its_own_query(
            host,
            &AppIdentity::name_only("direct.exe")
        ));
    }
}

/// With neither caller nor socket-owner evidence the record must stay
/// honestly unattributed.
#[test]
fn block_without_any_owner_stays_unknown_no_owner() {
    let (_dir, store) = test_support::fixture();
    let (recorder, _app_resolver) = block_recorder_fixture(&store, RECONCILE);

    block_now(&recorder, "github.com", Ownership::NotFound);

    let (name, path) = wait_for_persisted_app(&store);
    assert_eq!(name, antiwire_policy::UNKNOWN_APP_NAME);
    assert_eq!(path, "Unknown (No Owner)");
}

/// The regression this guards: the socket's owner was found and had exited
/// before it could be named. The label that said so was handed
/// back to the resolver as a file name, and the row was filed under an
/// application called "Unknown" with no path, not under the exited process.
#[test]
fn block_whose_owner_has_exited_unnamed_says_so() {
    let (_dir, store) = test_support::fixture();
    let (recorder, _app_resolver) = block_recorder_fixture(&store, RECONCILE);

    block_now(&recorder, "github.com", Ownership::Resolved(NO_SUCH_PID));

    let (name, path) = wait_for_persisted_app(&store);
    assert_eq!(name, antiwire_policy::UNKNOWN_APP_NAME);
    assert_eq!(path, "Unknown (Exited)");
}

fn block_key(domain: &str) -> DnsBlockKey {
    recorded_key(42, domain)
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

/// A worker for a test to run on its own thread, and the file its SIEM events go to.
fn worker_fixture(dir: &Path) -> (Arc<Store>, AlertPublisher, DnsBlockWorker, PathBuf) {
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
    let worker = DnsBlockWorker {
        history: test_support::history_writer(&store, &resolver),
        app_resolver: resolver,
        sightings: DomainSightings::new(Arc::clone(&store), siem.clone()),
        alerts: publisher.clone(),
        siem,
        settings: SettingsFeed::load(Arc::clone(&store)).expect("settings"),
        reconciliation_delay: Duration::ZERO,
        pending_reconciliations: Arc::default(),
        daemon_path: None,
        early_reconciliations: AtomicU64::new(0),
    };
    (store, publisher, worker, siem_path)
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
    let history = test_support::history_writer(&store, &resolver);
    let pending = Arc::new(AtomicU64::new(0));
    let worker = DnsBlockWorker {
        app_resolver: resolver,
        history: history.clone(),
        sightings: DomainSightings::new(
            Arc::clone(&store),
            SiemExporter::new(SiemConfig::default()),
        ),
        alerts: publisher,
        siem: SiemExporter::new(SiemConfig::default()),
        settings: SettingsFeed::load(Arc::clone(&store)).expect("settings"),
        reconciliation_delay: Duration::ZERO,
        pending_reconciliations: Arc::clone(&pending),
        daemon_path: None,
        early_reconciliations: AtomicU64::new(0),
    };
    let (tx, rx) = mpsc::sync_channel(BLOCK_QUEUE_CAPACITY);
    let now = OffsetDateTime::now_utc();
    let item = pending_test_block("flood.example", now);
    for _ in 0..BLOCK_QUEUE_CAPACITY {
        tx.try_send(item.clone()).unwrap();
    }
    assert!(tx.try_send(item.clone()).is_err());
    let thread = std::thread::spawn(move || worker.run(&rx));
    // Keep feeding while the initially saturated queue drains.
    for _ in 0..BLOCK_QUEUE_CAPACITY {
        tx.send(item.clone()).unwrap();
    }
    drop(tx);
    thread.join().unwrap();
    history.flush();
    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .unwrap();
    assert_eq!(page.total_count, (BLOCK_QUEUE_CAPACITY * 2) as u64);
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
    let dir = tempdir().expect("tempdir");
    let (store, _alerts, recorder, _resolver) = recorder_fixture(dir.path());
    recorder.record_blocked_query(
        "blocked.ads",
        Ownership::NotFound,
        &["hagezi_light".to_owned()],
        Timestamp::now(),
    );
    recorder.shutdown().await;
    recorder.history.flush();

    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("query");
    assert_eq!(page.total_count, 1);
    assert_eq!(page.logs[0].protocol, "DNS");
    assert_eq!(page.logs[0].dst_domain.as_str(), "blocked.ads");
    assert_eq!(page.logs[0].action_taken, "BLOCKED");
    assert_eq!(page.logs[0].blocklist_names, "hagezi_light");
}

/// Two processes that ask for one name are each told of, and one that repeats itself is not.
#[test]
fn distinct_callers_for_same_domain_dedup_separately() {
    let mut recent = RecentLru::new(10);
    let now = Instant::now();
    let window = Duration::from_secs(30);
    let [first, second] = [1111, 2222].map(|pid| recorded_key(pid, "blocked.test"));

    assert!(recent.should_admit(first.clone(), now, window));
    assert!(recent.should_admit(second, now, window));
    assert!(!recent.should_admit(first, now, window));
}

/// The key of a block of `domain` that `pid`, of which no more is known, asked for.
fn recorded_key(pid: u32, domain: &str) -> DnsBlockKey {
    DnsBlockKey {
        asker: test_support::owner(pid, None),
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
    let started_at = |start_ts| DnsBlockKey {
        asker: test_support::program(41, &test_support::app_path("a"), "a.exe", start_ts),
        domain: "blocked.test".to_owned(),
    };
    assert!(!recent.repeats_recorded(&started_at(1_000), recorded));
    assert!(
        !recent.repeats_recorded(&started_at(2_000), recorded),
        "so has that of a later process with the PID"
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
    let (store, _publisher, worker, siem_path) = worker_fixture(dir.path());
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

    worker.run(&rx);
    worker.history.flush();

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
    let unknown = antiwire_policy::UNKNOWN_APP_NAME;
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
) {
    let store = test_support::open_store(dir);
    let alerts = AlertPublisher::unsaved(NotificationHub::with_capacity(8), None);
    let app_resolver = Arc::new(AppIdResolver::new(
        Arc::clone(&store),
        alerts.clone(),
        SiemExporter::new(SiemConfig::default()),
    ));
    let recorder = DnsBlockRecorder::new(
        Arc::clone(&app_resolver),
        Arc::clone(&store),
        SettingsFeed::load(Arc::clone(&store)).expect("settings"),
        test_support::history_writer(&store, &app_resolver),
        alerts.clone(),
        SiemExporter::new(SiemConfig::default()),
    );
    (store, alerts, recorder, app_resolver)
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
    let (store, _alerts, recorder, _resolver) = recorder_fixture(dir.path());

    block_now(&recorder, "shutdown-flush.example", Ownership::NotFound);
    recorder.shutdown().await;
    recorder.shutdown().await;
    recorder.history.flush();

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
        recorder.blocks.lock().is_none(),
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
    let (store, alerts, recorder, resolver) = recorder_fixture(dir.path());
    let mut notifications = alerts.subscribe();

    // The worker compares the canonical executable path with its own, so the
    // sender is the real test process, and the test name is not part of
    // daemon suppression.
    seed_own_process(&resolver);
    let pid = std::process::id();

    report_query(&resolver, "daemon-blocked.example", pid, Instant::now());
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

/// The settings that decide it are read at each block, so a change needs no restart.
#[tokio::test]
async fn a_block_notifies_as_the_settings_last_saved_say() {
    let dir = tempdir().expect("tempdir");
    let (_store, publisher, mut worker, _siem_path) = worker_fixture(dir.path());
    let mut notifications = publisher.subscribe();
    let (daemon, app) = ((5_007_201, "daemon.exe"), (5_007_202, "app.exe"));
    let path = |name: &str| format!(r"C:\apps\{name}");
    for (pid, name) in [daemon, app] {
        let processes = worker.app_resolver.processes();
        processes.started(pid, &path(name), name, 0);
    }
    worker.daemon_path = Some(PathBuf::from(path(daemon.1)));
    let mut recent = RecentLru::new(8);
    let mut block = |domain: &str, pid, threats, daemon_too| {
        let saved = worker.settings.modify(|saved| {
            Ok(DaemonSetting {
                notify_threat_detected: threats,
                log_daemon_connections: daemon_too,
                ..saved.clone()
            })
        });
        saved.expect("save");
        let block = socket_owned_test_block(domain, pid, OffsetDateTime::now_utc());
        worker.record(&block, &worker.asker(&block, true), &mut recent);
    };
    block("app-off.example", app.0, false, true);
    block("daemon-off.example", daemon.0, true, false);
    block("daemon-on.example", daemon.0, true, true);
    block("app-on.example", app.0, true, false);

    for told in ["daemon-on.example", "app-on.example"] {
        let message = loop {
            let alert = notifications.recv().await.expect("notification");
            if alert.kind == AlertKind::MaliciousFlow {
                break alert.message;
            }
        };
        assert!(message.contains(told), "{message}");
    }
}

#[tokio::test]
async fn a_spoofed_daemon_name_does_not_suppress_the_audit_trail() {
    let dir = tempdir().expect("tempdir");
    let (store, alerts, recorder, app_resolver) = recorder_fixture(dir.path());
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

    report_query(
        &app_resolver,
        "spoofed-blocked.example",
        pid,
        Instant::now(),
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
    let (store, alerts, recorder, app_resolver) = recorder_fixture(dir.path());
    let mut notifications = alerts.subscribe();

    let pid = 52_112;
    app_resolver
        .processes()
        .started(pid, r"C:\apps\evil.exe", "evil.exe", 0);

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
#[tokio::test]
async fn a_resolver_started_after_the_query_is_not_named() {
    let dir = tempdir().expect("tempdir");
    let (store, publisher, worker, _siem_path) = worker_fixture(dir.path());
    let mut notifications = publisher.subscribe();
    let timestamp = OffsetDateTime::now_utc();
    let event_ms = unix_ms(timestamp);
    let (caller, early_resolver, late_resolver) = (5_007_101, 5_007_102, 5_007_103);
    let processes = worker.app_resolver.processes();
    for (pid, name, started) in [
        (caller, "caller.exe", event_ms - 60_000),
        (early_resolver, "early-resolver.exe", event_ms - 60_000),
        (late_resolver, "late-resolver.exe", event_ms + 60_000),
    ] {
        processes.started(pid, &format!(r"C:\apps\{name}"), name, started);
    }
    let mut recent = RecentLru::new(2);
    for (domain, resolver, via) in [
        ("early.example", early_resolver, " (via early-resolver.exe)"),
        ("late.example", late_resolver, ""),
    ] {
        let block = pending_test_block(domain, timestamp);
        let owners = worker.app_resolver.processes().owners();
        owners.report_query(domain, caller, Some(resolver), block.blocked_at.at);
        worker.record(&block, &worker.asker(&block, false), &mut recent);
        let message = loop {
            let alert = notifications.recv().await.expect("notification");
            if alert.kind == AlertKind::MaliciousFlow {
                break alert.message;
            }
        };
        assert_eq!(
            message,
            format!("Blocked DNS request to '{domain}' from 'caller.exe'{via}.")
        );
    }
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
    let (_store, _publisher, mut worker, _siem_path) = worker_fixture(dir.path());
    worker.reconciliation_delay = Duration::from_secs(3_600);
    let mut waiting = std::collections::VecDeque::new();
    let mut recent = RecentLru::new(1);
    let now = OffsetDateTime::now_utc();
    for index in 0..=BLOCK_QUEUE_CAPACITY {
        worker.put_off(
            pending_test_block(&format!("early-{index}.example"), now),
            &mut waiting,
            &mut recent,
        );
    }
    assert_eq!(waiting.len(), BLOCK_QUEUE_CAPACITY);
    assert_eq!(worker.early_reconciliations.load(Ordering::Relaxed), 1);
}
