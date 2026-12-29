use antiwire_policy::AppIdentity;
use time::Duration;
use time::macros::datetime;

use super::*;
use crate::models::{
    AcceptedBy, NewSignerChange, RecordedSignature, SignatureStatus, SignerChange,
    SignerChangeState,
};

const START: OffsetDateTime = datetime!(2026-01-01 00:00:00 UTC);
const V1: &str = r"C:\app\1\app.exe";
const V2: &str = r"C:\app\2\app.exe";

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

struct Changes {
    _file: NamedTempFile,
    store: Store,
    app_id: i32,
}

impl Changes {
    /// An application that is expected to be signed by A.
    fn new() -> Self {
        let (file, store) = temp_store();
        let app_id = store
            .record_application_sighting(&AppIdentity::program(V1, "app.exe"), START)
            .expect("application")
            .app_id;
        let changes = Self {
            _file: file,
            store,
            app_id,
        };
        assert!(changes.accept(0, &signed("A"), AcceptedBy::FirstSeen));
        changes
    }

    fn accept(&self, baseline: i64, signature: &RecordedSignature, by: AcceptedBy) -> bool {
        self.store
            .accept_signature(self.app_id, baseline, signature, true, by, START)
            .expect("accept")
    }

    /// Reports the program at `path` as found to be `found`, `hour` hours after the start.
    fn find(
        &self,
        path: &str,
        found: Option<&RecordedSignature>,
        baseline: i64,
        hour: i64,
    ) -> Option<SignerChange> {
        let change = NewSignerChange {
            app_id: self.app_id,
            app_path: path.to_owned(),
            baseline_revision: baseline,
            found: found.cloned(),
            sha256: None,
            certain: true,
            seen_at: START + Duration::hours(hour),
        };
        self.store
            .record_signer_change(&change, |known| known.found.as_ref() == found)
            .expect("record")
    }

    /// The path, signature and state of every change on record, the latest first.
    fn all(&self) -> Vec<(String, Option<RecordedSignature>, SignerChangeState)> {
        self.store
            .db
            .query_map(
                "SELECT id FROM application_signer_changes ORDER BY id DESC",
                [],
                |row| row.get(0),
            )
            .expect("ids")
            .into_iter()
            .map(|id| {
                let change = self.change(id);
                (change.app_path, change.found, change.state)
            })
            .collect()
    }

    fn change(&self, id: i64) -> SignerChange {
        self.store.get_signer_change(id).expect("read").expect("it")
    }
}

#[test]
fn a_signature_is_accepted_only_in_place_of_the_one_it_was_compared_with() {
    let app = Changes::new();
    let accepted = |app: &Changes| app.store.accepted_signature(app.app_id).expect("read");
    let first = accepted(&app).expect("one");
    assert_eq!(first.signature, signed("A"));
    assert_eq!(
        (first.accepted_by, first.revision),
        (AcceptedBy::FirstSeen, 1)
    );

    assert!(!app.accept(0, &signed("B"), AcceptedBy::User));
    assert_eq!(accepted(&app), Some(first));

    assert!(app.accept(1, &unsigned(), AcceptedBy::User));
    let second = accepted(&app).expect("one");
    assert_eq!(second.signature, unsigned());
    assert_eq!((second.accepted_by, second.revision), (AcceptedBy::User, 2));
}

#[test]
fn a_change_is_news_once() {
    let app = Changes::new();
    let news = app.find(V1, Some(&signed("B")), 1, 0).expect("news");
    assert_eq!(news.previous, Some(signed("A")));
    assert_eq!((news.state, news.revision), (SignerChangeState::Open, 1));
    assert_eq!(
        app.store.list_unalerted_signer_changes().expect("list"),
        std::slice::from_ref(&news)
    );
    app.store
        .mark_signer_change_alerted(news.id)
        .expect("alerted");

    assert_eq!(app.find(V1, Some(&signed("B")), 1, 5), None);
    assert_eq!(app.change(news.id).last_seen, START + Duration::hours(5));
    assert_eq!(app.all().len(), 1);
    assert_eq!(app.store.list_unalerted_signer_changes().expect("list"), []);
}

#[test]
fn a_change_of_the_same_program_takes_the_place_of_the_one_before() {
    let app = Changes::new();
    app.find(V1, Some(&signed("B")), 1, 0).expect("news");
    app.find(V1, None, 1, 1).expect("news");
    app.find(V1, Some(&signed("B")), 1, 2)
        .expect("news again, since it was something else meanwhile");
    assert_eq!(
        app.all(),
        [
            (V1.to_owned(), Some(signed("B")), SignerChangeState::Open),
            (V1.to_owned(), None, SignerChangeState::Superseded),
            (
                V1.to_owned(),
                Some(signed("B")),
                SignerChangeState::Superseded
            ),
        ]
    );
}

#[test]
fn the_next_version_by_the_same_signer_is_no_news() {
    let app = Changes::new();
    let news = app.find(V1, Some(&signed("B")), 1, 0).expect("news");
    app.store
        .mark_signer_change_alerted(news.id)
        .expect("alerted");
    assert_eq!(app.find(V2, Some(&signed("B")), 1, 1), None);
    app.find(V2, Some(&signed("C")), 1, 2).expect("news");
    assert_eq!(
        app.all(),
        [
            (V2.to_owned(), Some(signed("C")), SignerChangeState::Open),
            (
                V2.to_owned(),
                Some(signed("B")),
                SignerChangeState::Superseded
            ),
            (
                V1.to_owned(),
                Some(signed("B")),
                SignerChangeState::Superseded
            ),
        ]
    );
}

/// The program was compared with a signature that has been replaced since.
#[test]
fn a_change_from_an_outdated_expectation_is_not_recorded() {
    let app = Changes::new();
    assert!(app.accept(1, &signed("B"), AcceptedBy::User));
    assert_eq!(app.find(V1, Some(&signed("B")), 1, 0), None);
    assert_eq!(app.all(), []);
}

#[test]
fn a_program_that_can_be_checked_again_is_no_longer_reported() {
    let app = Changes::new();
    app.find(V1, None, 1, 0).expect("news");
    app.find(V2, Some(&signed("B")), 1, 0).expect("news");
    app.store
        .recover_unchecked_program(app.app_id, V1)
        .expect("recover");
    app.store
        .recover_unchecked_program(app.app_id, V2)
        .expect("recover");
    assert_eq!(
        app.all(),
        [
            (V2.to_owned(), Some(signed("B")), SignerChangeState::Open),
            (V1.to_owned(), None, SignerChangeState::Recovered),
        ]
    );
}

#[test]
fn only_so_many_past_changes_are_kept() {
    let app = Changes::new();
    for round in 0..RESOLVED_SIGNER_CHANGE_LIMIT + 5 {
        app.find(V1, Some(&signed(&format!("{round}"))), 1, round)
            .expect("news");
    }
    let kept = i64::try_from(app.all().len()).expect("count");
    assert_eq!(kept, RESOLVED_SIGNER_CHANGE_LIMIT + 1, "and the open one");
}
