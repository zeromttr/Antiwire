//! What is told of programs signed by someone else, over scripted signatures.

use std::path::Path;

use antiwire_code_signing::SignatureVerifier;
use antiwire_code_signing::test_support::{
    ScriptedSignatures, doubtful_signer, in_catalog, signer,
};
use antiwire_enforce::EnforcementClient;
use antiwire_enforce::test_support::FakeFirewall;
use antiwire_events::NotificationHub;
use antiwire_policy::{AppIdentity, RuleDirection, RuleEngine, TargetType, Verdict};
use antiwire_store::Alert;
use parking_lot::RwLock;
use time::Duration;
use time::macros::datetime;

use super::*;
use crate::rule_service::NewRule;

const START: OffsetDateTime = datetime!(2026-01-01 00:00:00 UTC);
const V1: &str = r"c:\apps\app-1.0\app.exe";
const V2: &str = r"c:\apps\app-2.0\app.exe";

struct Harness {
    changes: SignerChangeService,
    signatures: Arc<ScriptedSignatures>,
    app_id: i32,
    // Last, so the store's files close before the directory is removed.
    _dir: tempfile::TempDir,
}

impl Harness {
    fn new() -> Self {
        let dir = antiwire_store::test_support::tempdir().expect("tempdir");
        let store = Arc::new(Store::open(dir.path().join("changes.libsql")).expect("store"));
        let app_id = store
            .record_application_sighting(&AppIdentity::program(V1, "app.exe"), START)
            .expect("application")
            .app_id;
        let signatures = Arc::new(ScriptedSignatures::default());
        let enforce =
            EnforcementClient::with_filter(FakeFirewall::default()).expect("enforcement worker");
        enforce.start().expect("start");
        let alerts = AlertPublisher::saved(NotificationHub::new(), Arc::clone(&store), None);
        let rules = RuleService::new(
            Arc::clone(&store),
            Arc::new(RwLock::new(RuleEngine::new())),
            enforce,
            alerts.clone(),
        )
        .with_signatures(Arc::clone(&signatures) as Arc<dyn SignatureVerifier>);
        Self {
            changes: SignerChangeService::new(store, Arc::new(rules), alerts),
            signatures,
            app_id,
            _dir: dir,
        }
    }

    /// Runs the program at `path`, `minute` minutes after the start.
    fn run_at(&self, path: &str, minute: i64) {
        let check = self.signatures.verify(Path::new(path));
        self.changes
            .observe(self.app_id, path, &check, START + Duration::minutes(minute))
            .expect("observe");
    }

    fn run(&self, path: &str) {
        self.run_at(path, 0);
    }

    /// Puts a program at `path`, and runs it.
    fn run_new(&self, path: &str, finding: Finding) {
        self.signatures.put(path, finding);
        self.run(path);
    }

    /// The alerts so far, the oldest first.
    fn alerts(&self) -> Vec<Alert> {
        let mut alerts = self.changes.store.list_alerts().expect("alerts");
        alerts.sort_by_key(|alert| alert.id);
        alerts
    }

    fn titles(&self) -> Vec<String> {
        self.alerts().into_iter().map(|alert| alert.title).collect()
    }

    fn allow(&self, path: &str) {
        self.changes
            .rules
            .add_rule(&NewRule {
                target_type: TargetType::App,
                target: path.to_owned(),
                verdict: Verdict::Allow,
                direction: RuleDirection::Both,
            })
            .expect("allow");
    }
}

fn signed_by(company: &str) -> Finding {
    Finding::Verified(signer(company).into())
}

#[test]
fn a_different_publisher_is_told_of_once_and_never_becomes_the_expected_one() {
    let app = Harness::new();
    app.run_new(V1, signed_by("Contoso"));
    app.run_new(V2, signed_by("Contoso"));
    assert_eq!(app.alerts(), []);

    app.run_new(V2, signed_by("Fabrikam"));
    app.run(V2);
    app.run_new(V2, signed_by("Fabrikam"));
    let alerts = app.alerts();
    assert_eq!(alerts.len(), 1, "the same stranger is no news");
    assert_eq!(alerts[0].alert_type, "APP_SIGNER_CHANGED");
    assert_eq!(alerts[0].severity, "HIGH");
    assert_eq!(
        alerts[0].title,
        "Application Signed by a Different Publisher"
    );
    assert_eq!(
        alerts[0].message,
        format!("'{V2}' is signed by Fabrikam. Until now this application was signed by Contoso.")
    );
    assert_eq!(alerts[0].timestamp, START);

    app.run_new(V2, signed_by("Contoso"));
    app.run_new(V2, signed_by("Fabrikam"));
    app.run_new(V2, signed_by("Stranger"));
    assert_eq!(app.alerts().len(), 2, "another stranger is");
}

#[test]
fn every_finding_has_a_title_of_its_own() {
    for (finding, title) in [
        (
            Finding::Verified(doubtful_signer("Contoso").into()),
            "Application Publisher Needs Review",
        ),
        (
            Finding::Expired(signer("Contoso")),
            "Application Publisher Needs Review",
        ),
        (
            Finding::Expired(signer("Fabrikam")),
            "Application Signed by a Different Publisher",
        ),
        (Finding::Unsigned, "Application Signature Missing"),
        (Finding::Invalid, "Application Signature Invalid"),
        (Finding::Untrusted, "Application Certificate Not Trusted"),
        (Finding::Distrusted, "Application Certificate Not Trusted"),
    ] {
        let app = Harness::new();
        app.run_new(V1, signed_by("Contoso"));
        app.run_new(V1, finding);
        assert_eq!(app.titles(), [title]);
    }
}

#[test]
fn a_publisher_of_the_same_name_that_may_be_another_is_explained() {
    let app = Harness::new();
    app.run_new(V1, signed_by("Contoso"));
    app.run_new(V1, Finding::Verified(doubtful_signer("Contoso").into()));
    let alert = &app.alerts()[0];
    assert_eq!(alert.severity, "WARNING");
    assert!(
        alert
            .message
            .ends_with("It could not be confirmed that this is the same publisher.")
    );
}

#[test]
fn two_files_nobody_vouches_for_are_two_changes() {
    let app = Harness::new();
    app.run_new(V1, signed_by("Contoso"));
    app.run_new(V1, Finding::Untrusted);
    app.run(V1);
    assert_eq!(app.alerts().len(), 1);
    app.run_new(V1, Finding::Untrusted);
    assert_eq!(app.alerts().len(), 2);
}

#[test]
fn the_first_program_seen_is_told_of_only_when_its_signature_is_bad() {
    for (finding, told) in [
        (Finding::Unsigned, false),
        (Finding::Untrusted, false),
        (Finding::Expired(signer("Contoso")), false),
        (Finding::Invalid, true),
        (Finding::Distrusted, true),
    ] {
        let app = Harness::new();
        app.run_new(V1, finding.clone());
        assert_eq!(!app.alerts().is_empty(), told, "{finding:?}");
    }
}

#[test]
fn a_program_without_a_signer_gains_one_that_is_then_expected() {
    let app = Harness::new();
    app.run_new(V1, Finding::Unsigned);
    app.run_new(V1, Finding::Unsigned);
    app.run_new(V1, signed_by("Contoso"));
    assert_eq!(app.alerts(), []);
    app.run_new(V1, Finding::Unsigned);
    assert_eq!(app.titles(), ["Application Signature Missing"]);
}

#[test]
fn a_program_that_leaves_its_catalog_may_still_be_the_same() {
    let app = Harness::new();
    app.run_new(V1, Finding::Verified(in_catalog(signer("Contoso"))));
    app.run_new(V1, Finding::Unsigned);
    assert_eq!(app.alerts()[0].severity, "WARNING");
}

#[test]
fn the_alert_says_what_becomes_of_the_allow_rules() {
    let app = Harness::new();
    app.signatures.put(V1, signed_by("Contoso"));
    app.allow(V1);
    app.run(V1);
    app.run_new(V2, signed_by("Fabrikam"));
    app.run_new(V1, signed_by("Fabrikam"));
    let messages: Vec<String> = app
        .alerts()
        .into_iter()
        .map(|alert| alert.message)
        .collect();
    assert_eq!(messages.len(), 1, "one signer, one alert");
    assert!(messages[0].ends_with("Allow rules given to another version were not moved to it."));

    app.run_new(V1, Finding::Unsigned);
    assert!(
        app.alerts()[1]
            .message
            .ends_with("An allow rule on this path stays in place.")
    );
}

#[test]
fn a_program_that_cannot_be_checked_is_told_of_after_a_while_and_recovers() {
    let app = Harness::new();
    app.run_new(V1, signed_by("Contoso"));
    app.signatures.remove(V1);
    for minute in [0, 10, 20] {
        app.run_at(V1, minute);
    }
    assert_eq!(app.alerts(), [], "it may be an update that is under way");
    app.run_at(V1, 30);
    app.run_at(V1, 40);
    assert_eq!(app.titles(), ["Application Signature Could Not Be Checked"]);
    assert_eq!(app.alerts()[0].severity, "WARNING");

    app.run_new(V1, signed_by("Contoso"));
    app.signatures.remove(V1);
    app.run_at(V1, 50);
    assert_eq!(app.alerts().len(), 1, "the count starts again");
}

#[test]
fn an_alert_that_was_not_saved_is_raised_at_the_next_start() {
    let app = Harness::new();
    app.run_new(V1, signed_by("Contoso"));
    let database = rusqlite::Connection::open(app.changes.store.path()).expect("second connection");
    database
        .execute_batch(
            "CREATE TRIGGER refuse BEFORE INSERT ON alerts
             BEGIN SELECT RAISE(ABORT, 'scripted failure'); END;",
        )
        .expect("install fault");
    app.run_new(V1, signed_by("Fabrikam"));
    assert_eq!(app.alerts(), []);

    database
        .execute_batch("DROP TRIGGER refuse;")
        .expect("repair");
    app.changes.tell_missed().expect("tell");
    app.changes.tell_missed().expect("tell again");
    assert_eq!(
        app.titles(),
        ["Application Signed by a Different Publisher"]
    );
}

#[test]
fn what_counts_as_a_change_is_what_is_told_here() {
    let app = Harness::new();
    let is_change = |finding| app.changes.is_change(app.app_id, &finding).expect("judge");
    assert!(!is_change(signed_by("Fabrikam")), "nobody is expected yet");
    app.run_new(V1, signed_by("Contoso"));
    assert!(is_change(signed_by("Fabrikam")));
    assert!(!is_change(signed_by("Contoso")));
    assert!(!is_change(Finding::Unknown(UnknownReason::Changed)));
    assert_eq!(app.alerts(), [], "asking tells nobody");
}
