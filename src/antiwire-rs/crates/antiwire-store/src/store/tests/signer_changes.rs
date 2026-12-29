use antiwire_policy::{AppIdentity, RuleDirection, RuleTargetKind, Verdict};
use time::Duration;
use time::macros::datetime;

use super::*;
use crate::models::{
    AcceptedBy, NewSignerChange, RecordedChange, RecordedSignature, SignatureStatus, SignerBlock,
    SignerChange, SignerChangeState,
};

const START: OffsetDateTime = datetime!(2026-01-01 00:00:00 UTC);
const V1: &str = r"C:\app\1\app.exe";
const V2: &str = r"C:\app\2\app.exe";
/// The signer whose programs are to be blocked without asking.
const BLOCKED: &str = "Blocked";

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

    /// Reports the program at `path` as found to be `found`, `hour` hours after the start, and
    /// returns the change when it is news.
    fn find(
        &self,
        path: &str,
        found: Option<&RecordedSignature>,
        baseline: i64,
        hour: i64,
    ) -> Option<SignerChange> {
        self.record(path, found, baseline, hour)
            .filter(|recorded| recorded.is_news)
            .map(|recorded| recorded.change)
    }

    fn record(
        &self,
        path: &str,
        found: Option<&RecordedSignature>,
        baseline: i64,
        hour: i64,
    ) -> Option<RecordedChange> {
        let change = NewSignerChange {
            app_id: self.app_id,
            app_path: path.to_owned(),
            baseline_revision: baseline,
            found: found.cloned(),
            sha256: None,
            certain: true,
            block_due: found == Some(&signed(BLOCKED)),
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

    /// Blocks the program of `change`, and returns the id of the rule.
    fn block(&self, change: &SignerChange, block: SignerBlock) -> Option<i32> {
        self.store
            .save_program_block(change.id, change.revision, &change.app_path, block, START)
            .expect("save")
    }

    /// The changes with a block, and the rules that are the blocks.
    fn blocks(&self) -> Vec<(i64, i32)> {
        let blocks = self.store.list_program_blocks().expect("blocks");
        blocks.into_iter().collect()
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

    let again = app.record(V1, Some(&signed("B")), 1, 5).expect("known");
    assert!(!again.is_news);
    assert_eq!(again.change, app.change(news.id));
    assert_eq!(again.change.last_seen, START + Duration::hours(5));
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
    let next = app.record(V2, Some(&signed("B")), 1, 1).expect("recorded");
    assert!(!next.is_news);
    assert_eq!(next.change.app_path, V2);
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
    assert_eq!(app.record(V1, Some(&signed("B")), 1, 0), None);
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

#[test]
fn the_signature_found_is_expected_once_the_user_accepts_it() {
    let app = Changes::new();
    let by_b = app.find(V1, Some(&signed("B")), 1, 0).expect("news");
    let unsigned_one = app.find(V2, Some(&unsigned()), 1, 0).expect("news");
    let accept = |revision| {
        app.store
            .accept_signer_change(by_b.id, revision, true, START, |other| {
                other.found == Some(signed("B"))
            })
            .expect("accept")
    };
    assert!(!accept(by_b.revision + 1), "the user saw another state");
    assert!(accept(by_b.revision));
    assert!(!accept(by_b.revision), "it is decided");

    let expected = app
        .store
        .accepted_signature(app.app_id)
        .expect("read")
        .expect("one");
    assert_eq!(expected.signature, signed("B"));
    assert_eq!(
        (expected.accepted_by, expected.revision),
        (AcceptedBy::User, 2)
    );
    assert_eq!(app.change(by_b.id).state, SignerChangeState::Accepted);
    let other = app.change(unsigned_one.id);
    assert_eq!(
        (other.state, other.revision),
        (SignerChangeState::Open, unsigned_one.revision + 1),
        "it is to be looked at again"
    );
}

#[test]
fn accepting_a_signature_settles_the_changes_it_explains() {
    let app = Changes::new();
    let other = app.find(V2, Some(&signed("B2")), 1, 0).expect("news");
    let by_b = app.find(V1, Some(&signed("B")), 1, 0).expect("news");
    assert!(
        app.store
            .accept_signer_change(by_b.id, by_b.revision, true, START, |_| true)
            .expect("accept")
    );
    assert_eq!(app.change(other.id).state, SignerChangeState::Accepted);
}

#[test]
fn nothing_can_be_expected_of_a_program_that_was_not_checked() {
    let app = Changes::new();
    let unchecked = app.find(V1, None, 1, 0).expect("news");
    assert!(
        !app.store
            .accept_signer_change(unchecked.id, unchecked.revision, true, START, |_| true)
            .expect("accept")
    );
    assert_eq!(app.change(unchecked.id), unchecked);
}

#[test]
fn a_program_the_user_knows_of_is_no_news_until_it_changes() {
    let app = Changes::new();
    let news = app.find(V1, Some(&unsigned()), 1, 0).expect("news");
    let acknowledge = || {
        app.store
            .acknowledge_signer_change(news.id, news.revision)
            .expect("acknowledge")
    };
    assert!(acknowledge());
    assert!(!acknowledge(), "it is decided");
    assert_eq!(app.find(V1, Some(&unsigned()), 1, 1), None);
    assert_eq!(app.change(news.id).state, SignerChangeState::Acknowledged);
    app.find(V1, Some(&signed("B")), 1, 2).expect("news");
}

#[test]
fn the_open_changes_and_the_latest_decisions_are_listed() {
    let app = Changes::new();
    let open = app.find(V2, Some(&signed("B")), 1, 0).expect("news");
    for round in 0..LISTED_DECISION_LIMIT + 5 {
        let news = app
            .find(V1, Some(&signed(&format!("{round}"))), 1, round)
            .expect("news");
        assert!(
            app.store
                .acknowledge_signer_change(news.id, news.revision)
                .expect("acknowledge")
        );
    }
    app.find(V1, None, 1, 100).expect("news");
    app.find(V1, Some(&signed("C")), 1, 101).expect("news");
    let listed = app.store.list_signer_changes().expect("list");
    assert_eq!(
        listed.first().map(|change| change.found.clone()),
        Some(Some(signed("C")))
    );
    assert_eq!(listed.last().map(|change| change.id), Some(open.id));
    assert_eq!(
        i64::try_from(listed.len()).expect("count"),
        LISTED_DECISION_LIMIT + 2,
        "what was superseded is not listed"
    );
}

#[test]
fn a_block_is_a_rule_that_belongs_to_its_change() {
    let app = Changes::new();
    assert_eq!(
        app.find(V1, Some(&signed("B")), 1, 0).expect("news").block,
        None
    );
    let due = app.find(V1, Some(&signed(BLOCKED)), 1, 1).expect("news");
    assert_eq!(due.block, Some(SignerBlock::Due));
    assert_eq!(app.blocks(), [], "it is not made yet");

    let rule = app.block(&due, SignerBlock::Automatic).expect("a block");
    assert_eq!(app.blocks(), [(due.id, rule)]);
    let saved = app.store.get_rule(rule).expect("the rule");
    assert_eq!(saved.target_type, RuleTargetKind::ProgramBlock);
    assert_eq!(saved.target_value, V1);
    assert_eq!(
        (saved.action, saved.direction),
        (Verdict::Block, RuleDirection::Both)
    );
    let blocked = app.change(due.id);
    assert_eq!(blocked.block, Some(SignerBlock::Automatic));
    assert_eq!(blocked.state, SignerChangeState::Open, "nobody decided");
    assert_eq!(
        app.store.list_blocked_changes(app.app_id).expect("list"),
        std::slice::from_ref(&blocked)
    );

    assert_eq!(
        app.block(&due, SignerBlock::Lasting),
        None,
        "the user saw another state"
    );
    assert_eq!(app.block(&blocked, SignerBlock::Lasting), Some(rule));
    let kept = app.change(due.id);
    assert_eq!(kept.block, Some(SignerBlock::Lasting));
    assert_eq!(kept.state, SignerChangeState::Acknowledged);
}

#[test]
fn a_block_is_kept_for_the_next_program_at_its_path_until_the_user_lifts_it() {
    let app = Changes::new();
    let first = app.find(V1, Some(&signed(BLOCKED)), 1, 0).expect("news");
    let rule = app.block(&first, SignerBlock::Automatic).expect("a block");
    let next = app.find(V1, Some(&signed("C")), 1, 1).expect("news");
    assert_eq!(app.blocks(), [(next.id, rule)]);
    assert_eq!(next.block, Some(SignerBlock::Lasting));
    assert_eq!(next.state, SignerChangeState::Open);

    let elsewhere = app.find(V2, Some(&signed("D")), 1, 2).expect("news");
    assert_eq!(elsewhere.block, None);

    app.store.delete_rule(rule).expect("delete");
    app.store
        .note_program_unblocked(next.id, false)
        .expect("note");
    assert_eq!(app.blocks(), []);
    let lifted = app.change(next.id);
    assert_eq!(lifted.block, Some(SignerBlock::Removed));
    assert_eq!(lifted.state, SignerChangeState::Open);
    assert_eq!(lifted.revision, next.revision + 1);

    app.store
        .note_program_unblocked(next.id, true)
        .expect("note");
    assert_eq!(app.change(next.id).state, SignerChangeState::Recovered);
}

#[test]
fn a_change_is_listed_and_kept_for_as_long_as_its_program_is_blocked() {
    let app = Changes::new();
    let blocked = app.find(V2, Some(&signed(BLOCKED)), 1, 0).expect("news");
    app.block(&blocked, SignerBlock::Automatic)
        .expect("a block");
    app.find(V1, Some(&signed(BLOCKED)), 1, 0).expect("news");
    assert_eq!(app.change(blocked.id).state, SignerChangeState::Superseded);
    for round in 0..RESOLVED_SIGNER_CHANGE_LIMIT + 5 {
        app.find(V1, Some(&signed(&format!("{round}"))), 1, round)
            .expect("news");
    }
    let listed = app.store.list_signer_changes().expect("list");
    assert_eq!(listed.last().map(|change| change.id), Some(blocked.id));
}

#[test]
fn an_application_can_be_kept_from_being_blocked() {
    let app = Changes::new();
    let never = || app.store.is_never_blocked(app.app_id).expect("read");
    assert!(!never());
    for wanted in [true, false] {
        app.store
            .set_never_blocked(app.app_id, wanted)
            .expect("set");
        assert_eq!(never(), wanted);
    }
    assert!(!app.store.is_never_blocked(app.app_id + 1).expect("read"));
}
