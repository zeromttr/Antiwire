use antiwire_policy::AppIdentity;
use time::Duration;
use time::macros::datetime;

use super::*;
use crate::models::{RecordedSignature, SignatureStatus};

const START: OffsetDateTime = datetime!(2026-01-01 00:00:00 UTC);

fn signed(by: &str) -> RecordedSignature {
    RecordedSignature {
        status: SignatureStatus::Verified,
        signer_key: Some(by.to_owned()),
    }
}

fn unsigned() -> RecordedSignature {
    RecordedSignature {
        status: SignatureStatus::Unsigned,
        signer_key: None,
    }
}

struct History {
    _file: NamedTempFile,
    store: Store,
    app_id: i32,
}

impl History {
    fn new() -> Self {
        let (file, store) = temp_store();
        let app_id = store
            .record_application_sighting(
                &AppIdentity::program(r"C:\app\1\app.exe", "app.exe"),
                START,
            )
            .expect("application")
            .app_id;
        Self {
            _file: file,
            store,
            app_id,
        }
    }

    /// Whether `signature`, seen `hour` hours after the start, was a change.
    fn see(&self, path: &str, signature: &RecordedSignature, hour: i64) -> bool {
        self.store
            .record_application_signature(
                self.app_id,
                path,
                signature,
                START + Duration::hours(hour),
                |recorded| recorded == signature,
            )
            .expect("record")
    }

    /// Each period on record as its path, signature, and first and last hour, latest first.
    fn periods(&self) -> Vec<(String, RecordedSignature, i64, i64)> {
        self.store
            .list_application_signatures(self.app_id)
            .expect("list")
            .into_iter()
            .map(|period| {
                (
                    period.app_path,
                    period.signature,
                    (period.first_seen - START).whole_hours(),
                    (period.last_seen - START).whole_hours(),
                )
            })
            .collect()
    }
}

#[test]
fn a_signature_that_stays_the_same_is_one_period_across_versions() {
    let history = History::new();
    assert!(history.see("v1", &signed("one"), 0));
    assert!(!history.see("v1", &signed("one"), 1));
    assert!(!history.see("v2", &signed("one"), 2));
    assert_eq!(
        history.periods(),
        [("v1".to_owned(), signed("one"), 0, 2)],
        "a new version is no change of signature"
    );
}

#[test]
fn every_change_starts_a_period_of_its_own() {
    // Another spelling of the same path, where case does not count.
    let v2_again = if cfg!(windows) { "V2" } else { "v2" };
    let history = History::new();
    history.see("v1", &signed("one"), 0);
    assert!(history.see("v2", &signed("two"), 1));
    assert!(
        history.see(v2_again, &unsigned(), 2),
        "replaced in its place"
    );
    assert!(history.see("v2", &signed("two"), 3), "and put back");
    assert_eq!(
        history.periods(),
        [
            ("v2".to_owned(), signed("two"), 3, 3),
            (v2_again.to_owned(), unsigned(), 2, 2),
            ("v2".to_owned(), signed("two"), 1, 1),
            ("v1".to_owned(), signed("one"), 0, 0),
        ]
    );
}

#[test]
fn versions_running_side_by_side_do_not_take_turns_as_changes() {
    let history = History::new();
    history.see("v1", &signed("one"), 0);
    history.see("v2", &unsigned(), 1);
    for hour in 2..6 {
        assert!(!history.see("v1", &signed("one"), hour));
        assert!(!history.see("v2", &unsigned(), hour));
    }
    assert_eq!(
        history.periods(),
        [
            ("v2".to_owned(), unsigned(), 1, 5),
            ("v1".to_owned(), signed("one"), 0, 5),
        ]
    );
}

#[test]
fn a_clock_that_was_set_back_makes_no_changes() {
    let history = History::new();
    history.see("v1", &signed("one"), 10);
    assert!(history.see("v1", &signed("two"), 1));
    assert!(!history.see("v1", &signed("two"), 2));
    assert_eq!(history.periods().len(), 2);
    assert!(!history.see("v1", &signed("two"), -5));
    let (_, _, first, last) = history.periods()[0];
    assert_eq!((first, last), (1, 1), "no period ends before it began");
}

#[test]
fn an_application_keeps_only_its_latest_periods() {
    let history = History::new();
    let limit = usize::try_from(APPLICATION_SIGNATURE_LIMIT).expect("limit fits");
    for change in 0..limit + 5 {
        history.see("v1", &signed(&change.to_string()), 0);
    }
    let periods = history.periods();
    assert_eq!(periods.len(), limit);
    assert_eq!(periods[0].1, signed(&(limit + 4).to_string()));
}

#[test]
fn every_status_reads_back_as_itself() {
    let history = History::new();
    for status in SignatureStatus::ALL {
        let signature = RecordedSignature {
            status,
            signer_key: None,
        };
        history.see("v1", &signature, 0);
        assert_eq!(history.periods()[0].1, signature);
    }
}
