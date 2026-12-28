use super::*;
use crate::test_support::{sample_key, test_log};
use antiwire_store::ConnectionLogQuery;
use std::net::Ipv4Addr;
use std::sync::atomic::AtomicI64;

/// What [`crate::FlowTracker`] hands over, for the tests that look at that rather than at
/// the rows: the closure is given the logs, which count as written at once.
impl<F: Fn(&[NewConnectionLog]) + Send + Sync> FlowStore for F {
    fn reserve_row(&self) -> i64 {
        static NEXT: AtomicI64 = AtomicI64::new(1);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }

    fn save(&self, changes: Vec<RowChange>) {
        let (logs, then): (Vec<_>, Vec<_>) = changes
            .into_iter()
            .map(|change| (change.log, change.then))
            .unzip();
        self(&logs);
        for then in then.into_iter().flatten() {
            then();
        }
    }

    fn flush(&self) {}
}

struct Fixture {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    writer: HistoryWriter,
}

impl Fixture {
    fn new() -> Self {
        let (dir, store) = crate::test_support::fixture();
        let writer = crate::test_support::history(&store);
        Self {
            _dir: dir,
            store,
            writer,
        }
    }

    /// Has the store reject a write of `table` that meets `condition`, until the returned
    /// fault is cleared.
    fn reject(&self, table: &str, condition: &str) -> Fault {
        let connection = rusqlite::Connection::open(self.store.path()).expect("connection");
        connection
            .execute_batch(&format!(
                "CREATE TRIGGER fault BEFORE INSERT ON {table} WHEN {condition}
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;"
            ))
            .expect("install the fault");
        Fault(connection)
    }

    fn save(&self, logs: impl IntoIterator<Item = NewConnectionLog>) {
        self.writer.save(logs.into_iter().map(filed).collect());
    }

    /// The rows written, by id, with the bytes each was given.
    fn rows(&self) -> Vec<(i32, i64)> {
        let mut rows: Vec<_> = self
            .logs()
            .into_iter()
            .map(|log| (log.id, log.bytes_sent))
            .collect();
        rows.sort_unstable();
        rows
    }

    fn logs(&self) -> Vec<antiwire_store::ConnectionLog> {
        let query = ConnectionLogQuery {
            limit: antiwire_tuning::MAX_LOG_PAGE_SIZE.unsigned_abs(),
            ..ConnectionLogQuery::default()
        };
        self.store.query_connection_logs(&query).expect("logs").logs
    }

    /// What the user is told is wrong.
    fn fault(&self) -> String {
        self.writer.0.shared.health.snapshot().detail
    }
}

struct Fault(rusqlite::Connection);

impl Fault {
    fn clear(self) {
        self.0
            .execute_batch("DROP TRIGGER fault")
            .expect("clear the fault");
    }
}

/// A log of `sent` bytes for the row `id`.
fn log(id: i64, sent: i64) -> NewConnectionLog {
    NewConnectionLog {
        id,
        bytes_sent: sent,
        ..test_log(&sample_key(Ipv4Addr::new(203, 0, 113, 5)))
    }
}

fn filed(log: NewConnectionLog) -> RowChange {
    RowChange::new(log, &AppIdentity::no_owner())
}

fn name(text: &str) -> RemoteName {
    RemoteName::confirmed(text)
}

#[test]
fn changes_to_a_waiting_row_become_one() {
    let first = NewConnectionLog {
        dst_domain: RemoteName::inferred("first.example"),
        country_code: "SE".to_owned(),
        blocklist_names: "list".to_owned(),
        is_close: false,
        ..log(1, 10)
    };
    let later = NewConnectionLog {
        app_id: 7,
        dst_domain: name("later.example"),
        country_code: "NO".to_owned(),
        isp: "an isp".to_owned(),
        last_seen: first.last_seen + time::Duration::seconds(5),
        updates: 2,
        ..log(1, 5)
    };
    let both = filed(first.clone()).followed_by(filed(later.clone())).log;
    assert_eq!(
        both,
        NewConnectionLog {
            timestamp: first.timestamp,
            bytes_sent: 15,
            bytes_received: 128,
            updates: 3,
            country_code: "SE".to_owned(),
            blocklist_names: "list".to_owned(),
            ..later
        }
    );
}

#[test]
fn a_row_is_given_what_is_handed_over_for_it() {
    let f = Fixture::new();
    let open = NewConnectionLog {
        is_close: false,
        ..log(1, 10)
    };
    f.save([open.clone(), log(2, 1)]);
    f.writer.flush();
    f.save([NewConnectionLog {
        bytes_sent: 5,
        ..open
    }]);
    f.save([log(1, 2)]);
    f.writer.flush();
    assert_eq!(f.rows(), [(1, 17), (2, 1)]);
    assert!(f.logs().iter().all(|row| row.closed_at.is_some()));
}

/// The regression this guards: each path to the store kept its own count of failures and
/// its own queue, and one that worked hid the outage of one that did not.
#[test]
fn an_outage_is_reported_until_everything_that_waited_is_written() {
    let f = Fixture::new();
    let fault = f.reject("connection_logs", "1");
    f.save((1..=3).map(|id| log(id, 1)));
    for _ in 0..FLOW_FLUSH_FAILURES_BEFORE_DEGRADED {
        f.writer.flush();
        f.save([log(3, 1)]);
    }
    assert!(f.fault().contains("could not be written"), "{}", f.fault());
    f.writer.record_answers(
        "works.example",
        &[Ipv4Addr::new(203, 0, 113, 9).into()],
        OffsetDateTime::now_utc(),
    );
    f.writer.flush();
    assert_ne!(f.fault(), "", "another table's write says nothing of it");

    fault.clear();
    f.writer.flush();
    let sent = 1 + i64::from(FLOW_FLUSH_FAILURES_BEFORE_DEGRADED);
    assert_eq!(f.rows(), [(1, 1), (2, 1), (3, sent)]);
    assert_eq!(f.fault(), "");
}

/// The regression this guards: one row the store always rejected kept every row queued
/// behind it from being written, and two side by side read as an outage.
#[test]
fn rows_the_store_keeps_rejecting_are_dropped() {
    let f = Fixture::new();
    let fault = f.reject("connection_logs", "NEW.id IN (2, 3, 5)");
    f.save((1..=5).map(|id| log(id, 1)));
    for _ in 0..FLOW_FLUSH_FAILURES_BEFORE_DEGRADED {
        f.writer.flush();
    }
    assert_eq!(f.rows(), [(1, 1), (4, 1)]);

    fault.clear();
    f.writer.flush();
    assert_eq!(
        f.rows(),
        [(1, 1), (4, 1), (5, 1)],
        "the row rejected with none accepted after it was not to blame"
    );
}

#[test]
fn a_rejected_chunk_does_not_hold_back_the_rows_behind_it() {
    let f = Fixture::new();
    let fault = f.reject("connection_logs", "NEW.id = 1");
    let chunk = i64::try_from(WRITE_CHUNK).expect("small");
    f.save((1..=chunk + 100).map(|id| log(id, 1)));
    f.writer.flush();
    assert_eq!(f.rows().len(), 100);

    fault.clear();
    f.writer.flush();
    let rows = f.rows();
    assert_eq!(rows.len(), WRITE_CHUNK + 100);
    assert!(rows.iter().all(|(_, sent)| *sent == 1), "each written once");
}

/// A store that takes its time to say no, as a busy database does, is not asked about every
/// row in turn: that would hold up every other write for as long.
#[test]
fn a_pass_ends_after_many_refusals_or_a_slow_one() {
    let now = Instant::now();
    assert!(!isolation_spent(now, 1));
    assert!(isolation_spent(now, FLOW_ISOLATION_MAX_REJECTIONS));
    let earlier = now.checked_sub(FLOW_ISOLATION_BUDGET).expect("uptime");
    assert!(isolation_spent(earlier, 1));
}

#[test]
fn a_write_that_panics_is_one_the_store_refused() {
    assert!(attempt(|| panic!("injected panic")).is_err());
}

/// The application of a row is part of what is written. One the store would not take as
/// the connection's owner was resolved is asked for again with the row.
#[test]
fn a_row_waits_for_its_application() {
    let f = Fixture::new();
    let fault = f.reject("applications", "NEW.app_name = 'late.exe'");
    let app = AppIdentity::program(crate::test_support::app_path("late"), "late.exe");
    let unfiled = NewConnectionLog {
        app_id: 0,
        ..log(1, 1)
    };
    f.writer.save(vec![RowChange::new(unfiled, &app)]);
    f.writer.flush();
    assert_eq!(f.rows(), []);

    fault.clear();
    f.writer.flush();
    let owner = f
        .store
        .find_application_by_name("late.exe")
        .expect("lookup")
        .expect("the application");
    assert_eq!(f.logs()[0].app_id, owner.id);
}

#[test]
fn rows_past_the_cap_are_dropped_and_the_user_told() {
    let f = Fixture::new();
    let _fault = f.reject("connection_logs", "1");
    let cap = i64::try_from(FLOW_PENDING_WRITE_HARD_CAP).expect("small");
    f.save((1..=cap + 3).map(|id| log(id, 1)));
    let shared = &f.writer.0.shared;
    assert_eq!(shared.shed.load(Ordering::Relaxed), 3);
    assert!(f.fault().contains("could not be recorded"), "{}", f.fault());

    f.save([log(1, 1)]);
    assert_eq!(
        shared.shed.load(Ordering::Relaxed),
        3,
        "a change to a row that waits joins it"
    );
}

/// A connection's name can change after its last log was handed over, whether that log has
/// been written or waits. The log carries the name it closed with, which must not come back.
#[test]
fn a_later_name_stands_whenever_the_row_is_written() {
    let f = Fixture::new();
    let named = |id: i64| f.logs().into_iter().find(|row| i64::from(row.id) == id);
    let renamed = Arc::new(Mutex::new(Vec::new()));
    let rename = |id: i64| {
        let (renamed, store) = (Arc::clone(&renamed), Arc::clone(&f.store));
        let then = Box::new(move || {
            let page = store
                .query_connection_logs(&ConnectionLogQuery::default())
                .expect("logs");
            let written = page
                .logs
                .iter()
                .any(|row| i64::from(row.id) == id && row.dst_domain == name("later.example"));
            renamed.lock().push((id, written));
        });
        f.writer.rename(id, name("later.example"), then);
    };
    f.save([log(1, 1)]);
    f.writer.flush();
    rename(1);
    f.writer.flush();

    let fault = f.reject("connection_logs", "1");
    f.save([log(2, 1)]);
    f.writer.flush();
    rename(2);
    f.writer.flush();
    assert_eq!(named(2), None);
    assert_eq!(*renamed.lock(), [(1, true)]);
    fault.clear();
    f.writer.flush();

    for id in [1, 2] {
        assert_eq!(named(id).expect("row").dst_domain, name("later.example"));
    }
    assert_eq!(*renamed.lock(), [(1, true), (2, true)]);
}

#[test]
fn a_name_that_came_while_its_row_was_refused_goes_with_the_row() {
    let mut waiting = Waiting::default();
    waiting
        .names
        .insert(1, (name("later.example"), Box::new(|| {})));
    waiting.put_back([filed(log(1, 1)), filed(log(2, 1))]);
    assert!(waiting.names.is_empty());
    assert_eq!(waiting.rows[&1].log.dst_domain, name("later.example"));
    assert_eq!(waiting.rows[&1].then.len(), 1);
    assert_eq!(waiting.rows[&2].log.dst_domain, name("example.com"));
}

#[tokio::test]
async fn shutting_down_writes_what_waits_and_takes_no_more() {
    let f = Fixture::new();
    f.save([log(1, 1)]);
    f.writer.shutdown().await;
    f.writer.shutdown().await;
    assert_eq!(f.rows(), [(1, 1)]);

    f.save([log(2, 1)]);
    assert_eq!(f.writer.0.shared.shed.load(Ordering::Relaxed), 1);
    f.writer.flush();
    assert_eq!(
        f.rows(),
        [(1, 1)],
        "and no flush waits for a thread that ended"
    );
}
