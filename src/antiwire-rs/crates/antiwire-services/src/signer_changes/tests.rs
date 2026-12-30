//! What is told of programs signed by someone else, over scripted signatures.

mod blocks;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use antiwire_code_signing::SignatureVerifier;
use antiwire_code_signing::test_support::{
    ScriptedSignatures, doubtful_signer, in_catalog, signer,
};
use antiwire_enforce::EnforcementClient;
use antiwire_enforce::test_support::FakeFirewall;
use antiwire_events::NotificationHub;
use antiwire_policy::{AppIdentity, RuleDirection, RuleEngine, TargetType, Verdict};
use antiwire_store::{Alert, RuleSigner, SignerChangeState};
use parking_lot::{Mutex, RwLock};
use time::Duration;
use time::macros::datetime;

use super::*;
use crate::ProgramUseService;
use crate::application_history::ApplicationHistoryService;
use crate::program_checks::tests::checks_by;
use crate::rule_service::NewRule;

const START: OffsetDateTime = datetime!(2026-01-01 00:00:00 UTC);
const V1: &str = r"c:\apps\app-1.0\app.exe";
const V2: &str = r"c:\apps\app-2.0\app.exe";

pub(crate) struct Harness {
    changes: Arc<SignerChangeService>,
    pub(crate) signatures: Arc<ScriptedSignatures>,
    firewall: FakeFirewall,
    programs: Arc<ScriptedPrograms>,
    pub(crate) app_id: i32,
    // Last, so the store's files close before the directory is removed.
    _dir: tempfile::TempDir,
}

/// Programs that can be blocked, unless a test says otherwise.
#[derive(Default)]
struct ScriptedPrograms {
    out_of_reach: AtomicBool,
    spared: Mutex<Option<&'static str>>,
}

impl Programs for ScriptedPrograms {
    fn can_block(&self, _path: &str) -> bool {
        !self.out_of_reach.load(Ordering::Relaxed)
    }

    fn why_spared(&self, _path: &str) -> Option<&'static str> {
        *self.spared.lock()
    }
}

impl Harness {
    pub(crate) fn new() -> Self {
        let dir = antiwire_store::test_support::tempdir().expect("tempdir");
        let store = Arc::new(Store::open(dir.path().join("changes.libsql")).expect("store"));
        let app_id = store
            .record_application_sighting(&AppIdentity::program(V1, "app.exe"), START)
            .expect("application")
            .app_id;
        let signatures = Arc::new(ScriptedSignatures::default());
        let checks = checks_by(Arc::clone(&signatures) as Arc<dyn SignatureVerifier>);
        let firewall = FakeFirewall::default();
        let enforce = EnforcementClient::with_filter(firewall.clone()).expect("enforcement worker");
        let programs = Arc::new(ScriptedPrograms::default());
        enforce.start().expect("start");
        let alerts = AlertPublisher::saved(NotificationHub::new(), Arc::clone(&store), None);
        let rules = RuleService::new(
            Arc::clone(&store),
            Arc::new(RwLock::new(RuleEngine::new())),
            enforce,
            alerts.clone(),
            Arc::clone(&checks),
        );
        Self {
            changes: Arc::new(SignerChangeService::with_programs(
                store,
                Arc::new(rules),
                alerts,
                checks,
                Arc::clone(&programs) as Arc<dyn Programs>,
            )),
            signatures,
            firewall,
            programs,
            app_id,
            _dir: dir,
        }
    }

    /// The follow-up of a program that is seen, over the services here.
    pub(crate) fn program_use(&self) -> ProgramUseService {
        let SignerChangeService {
            store,
            rules,
            alerts,
            checks,
            ..
        } = &*self.changes;
        let history = ApplicationHistoryService::new(Arc::clone(store), Arc::clone(checks));
        ProgramUseService::new(
            Arc::clone(rules),
            Arc::new(history),
            Arc::clone(&self.changes),
            alerts.clone(),
        )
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
        self.changes.alerts.flush();
        let mut alerts = self.changes.store.list_alerts().expect("alerts");
        alerts.sort_by_key(|alert| alert.id);
        alerts
    }

    pub(crate) fn titles(&self) -> Vec<String> {
        self.alerts().into_iter().map(|alert| alert.title).collect()
    }

    pub(crate) fn allow(&self, path: &str) {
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

impl Harness {
    /// The only change there is to decide on.
    fn open(&self) -> SignerChangeReview {
        let mut open = self.changes.list().expect("list");
        open.retain(|review| review.change.state == SignerChangeState::Open);
        assert_eq!(open.len(), 1);
        open.remove(0)
    }

    fn decide(&self, decision: SignerDecision) -> Result<(), SignerDecisionError> {
        let change = self.open().change;
        self.changes.decide(change.id, change.revision, decision)
    }
}

const TRUST: SignerDecision = SignerDecision::TrustSigner {
    give_allow_rules: false,
};

#[test]
fn a_change_is_listed_with_what_it_takes_to_decide_on_it() {
    let app = Harness::new();
    app.signatures.put(V1, signed_by("Contoso"));
    app.allow(V1);
    app.run(V1);
    app.run_new(V2, signed_by("Fabrikam"));
    let review = app.open();
    assert_eq!(review.app_name, "app.exe");
    assert_eq!(review.change.app_path, V2);
    assert_eq!(review.previous_signer.as_deref(), Some("Contoso"));
    assert_eq!(review.found_signer.as_deref(), Some("Fabrikam"));
    assert_eq!(
        review.previous_accepted,
        Some((START, AcceptedBy::FirstSeen))
    );
    assert_eq!((review.allows_here, review.allows_of_others), (0, 1));

    app.run_new(V2, Finding::Unsigned);
    assert_eq!(app.open().found_signer, None);
}

#[test]
fn a_signer_the_user_trusts_is_the_one_expected() {
    let app = Harness::new();
    app.signatures.put(V1, signed_by("Contoso"));
    app.allow(V1);
    app.run(V1);
    app.run_new(V2, signed_by("Fabrikam"));
    app.decide(TRUST).expect("trust");

    app.run_new(V2, signed_by("Fabrikam"));
    assert_eq!(app.alerts().len(), 1, "the new version is as expected");
    let rules = app.changes.store.list_application_rules().expect("rules");
    assert_eq!(rules[0].target_value, V1, "the rule was not given to them");

    app.run_new(V2, signed_by("Contoso"));
    let review = app.open();
    assert_eq!(review.previous_signer.as_deref(), Some("Fabrikam"));
    assert_eq!(
        review.previous_accepted.map(|(_, by)| by),
        Some(AcceptedBy::User)
    );
}

#[test]
fn a_trusted_signer_is_given_the_allow_rules_when_asked() {
    let app = Harness::new();
    app.signatures.put(V1, signed_by("Contoso"));
    app.allow(V1);
    app.run(V1);
    app.run_new(V2, signed_by("Fabrikam"));
    app.decide(SignerDecision::TrustSigner {
        give_allow_rules: true,
    })
    .expect("trust");
    let rules = app.changes.store.list_application_rules().expect("rules");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].target_value, V2);
    assert_eq!(
        rules[0].signer,
        RuleSigner::Known(signer("Fabrikam").to_key())
    );
}

/// The user decided on what they were shown, not on what is there now.
#[test]
fn a_program_replaced_since_it_was_found_is_not_trusted() {
    let app = Harness::new();
    app.run_new(V1, signed_by("Contoso"));
    app.run_new(V1, signed_by("Fabrikam"));
    app.signatures.put(V1, signed_by("Stranger"));
    let refused = app.decide(TRUST).expect_err("another program");
    assert!(
        matches!(&refused, SignerDecisionError::Replaced(found) if **found == signed_by("Stranger"))
    );
    assert_eq!(app.open().found_signer.as_deref(), Some("Stranger"));

    app.signatures.remove(V1);
    let refused = app.decide(TRUST).expect_err("no program");
    assert!(matches!(refused, SignerDecisionError::Replaced(_)));
    assert_eq!(app.open().found_signer.as_deref(), Some("Stranger"));
}

#[test]
fn an_unsigned_version_is_accepted_only_as_the_very_file_that_was_found() {
    let app = Harness::new();
    app.run_new(V1, signed_by("Contoso"));
    app.run_new(V1, Finding::Unsigned);
    app.signatures.put(V1, Finding::Unsigned);
    app.decide(SignerDecision::AcceptUnsigned)
        .expect_err("another file");
    app.decide(SignerDecision::AcceptUnsigned).expect("accept");

    app.run_new(V1, Finding::Unsigned);
    assert_eq!(app.alerts().len(), 2, "no signer is expected any more");
}

#[test]
fn a_decision_has_to_fit_what_was_found() {
    for (finding, misfits) in [
        (signed_by("Fabrikam"), vec![SignerDecision::AcceptUnsigned]),
        (Finding::Unsigned, vec![TRUST]),
        (
            Finding::Invalid,
            vec![TRUST, SignerDecision::AcceptUnsigned],
        ),
        (
            Finding::Expired(signer("Fabrikam")),
            vec![TRUST, SignerDecision::AcceptUnsigned],
        ),
    ] {
        let app = Harness::new();
        app.run_new(V1, signed_by("Contoso"));
        app.run_new(V1, finding);
        for misfit in misfits {
            assert!(matches!(
                app.decide(misfit),
                Err(SignerDecisionError::DoesNotFit)
            ));
        }
        app.decide(SignerDecision::Acknowledge)
            .expect("acknowledge");
    }
}

#[test]
fn a_known_program_changes_nothing_about_who_is_expected() {
    let app = Harness::new();
    app.run_new(V1, signed_by("Contoso"));
    app.run_new(V1, Finding::Invalid);
    let change = app.open().change;
    app.decide(SignerDecision::Acknowledge)
        .expect("acknowledge");
    app.run(V1);
    assert_eq!(app.alerts().len(), 1);
    assert!(matches!(
        app.changes
            .decide(change.id, change.revision, SignerDecision::Acknowledge),
        Err(SignerDecisionError::Stale)
    ));

    app.run_new(V1, signed_by("Contoso"));
    app.run_new(V1, Finding::Invalid);
    assert_eq!(app.alerts().len(), 2, "another damaged file is news");
}
