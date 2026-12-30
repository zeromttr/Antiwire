//! Recording whom an allow rule was given to.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use antiwire_code_signing::test_support::{ScriptedSignatures, signer};
use antiwire_code_signing::{Finding, SignatureVerifier, Verification};
use antiwire_enforce::test_support::FakeFirewall;
use antiwire_policy::{RuleDirection, RuleTargetKind, TargetType, Verdict};
use antiwire_store::{FirewallRule, RuleSigner};
use time::OffsetDateTime;

use super::{Harness, app, harness, rule};
use crate::program_checks::tests::checks_by;

const APP: &str = r"c:\users\me\app-1.0\app.exe";
const OTHER: &str = r"c:\users\me\other.exe";

fn never() -> bool {
    false
}

fn known(company: &str) -> RuleSigner {
    RuleSigner::Known(signer(company).to_key())
}

/// Saves a rule as a daemon did that recorded no signers.
fn insert_older_rule(h: &Harness, target: &str, action: Verdict) -> i32 {
    h.store
        .insert_rule(&FirewallRule {
            id: 0,
            target_type: RuleTargetKind::Application,
            target_value: target.to_owned(),
            action,
            direction: RuleDirection::Both,
            created_at: OffsetDateTime::now_utc(),
            signer: RuleSigner::Unchecked,
        })
        .expect("insert")
}

fn recorded(h: &Harness, id: i32) -> RuleSigner {
    h.store.get_rule(id).expect("rule").signer
}

#[test]
fn a_new_allow_records_who_signed_its_program() {
    for (found, expected) in [
        (
            Finding::Verified(signer("Contoso").into()),
            known("Contoso"),
        ),
        (Finding::Unsigned, RuleSigner::Nobody),
        (Finding::Untrusted, RuleSigner::Nobody),
        (Finding::Expired(signer("Contoso")), RuleSigner::Nobody),
        (Finding::Unsupported, RuleSigner::Unchecked),
    ] {
        let h = harness();
        h.signatures.put(APP, found.clone());
        let saved = h.service.add_rule(&app(APP, Verdict::Allow)).expect("add");
        assert_eq!(saved.signer, expected, "{found}");
        assert_eq!(recorded(&h, saved.id), expected, "{found}");
    }
}

/// Expects a rule to be in the firewall whenever a program is read.
struct ReadsAfter {
    firewall: FakeFirewall,
    signatures: Arc<ScriptedSignatures>,
}

impl SignatureVerifier for ReadsAfter {
    fn sha256(&self, path: &Path, verification: &Verification) -> Option<String> {
        self.signatures.sha256(path, verification)
    }

    fn verify(&self, path: &Path) -> Verification {
        assert_eq!(self.firewall.rules().len(), 1);
        self.signatures.verify(path)
    }

    fn is_current(&self, path: &Path, verification: &Verification) -> bool {
        self.signatures.is_current(path, verification)
    }
}

/// Reading a game of a gigabyte takes far longer than its user would wait to go online.
#[test]
fn an_allow_is_in_effect_before_its_program_is_read() {
    let mut h = harness();
    h.signatures.put_signed(APP, "Contoso");
    h.service.checks = checks_by(Arc::new(ReadsAfter {
        firewall: h.firewall.clone(),
        signatures: Arc::clone(&h.signatures),
    }));

    let saved = h.service.add_rule(&app(APP, Verdict::Allow)).expect("add");

    assert_eq!(saved.signer, known("Contoso"));
    assert_eq!(h.signatures.take_checked(), [PathBuf::from(APP)]);
}

#[test]
fn an_allow_whose_signer_cannot_be_saved_is_still_made() {
    let h = harness();
    h.signatures.put_signed(APP, "Contoso");
    h.refuse("UPDATE", "1");

    let saved = h.service.add_rule(&app(APP, Verdict::Allow)).expect("add");

    assert_eq!(saved.signer, RuleSigner::Unchecked);
    assert_eq!(recorded(&h, saved.id), RuleSigner::Unchecked);
    assert_eq!(h.enforced(), [APP]);
}

#[test]
fn no_program_is_read_for_a_rule_that_grants_it_nothing() {
    let h = harness();
    for rule in [
        app(APP, Verdict::Block),
        rule(TargetType::Dns, "allowed.test", Verdict::Allow),
        rule(TargetType::Ip, "203.0.113.7", Verdict::Allow),
    ] {
        let saved = h.service.add_rule(&rule).expect("add");
        assert_eq!(saved.signer, RuleSigner::Unchecked);
    }
    h.service.record_missing_signers(never).expect("record");
    assert_eq!(h.signatures.take_checked(), [] as [PathBuf; 0]);
}

#[test]
fn older_rules_are_given_the_signer_of_their_own_program() {
    let h = harness();
    let allow = insert_older_rule(&h, APP, Verdict::Allow);
    let unsigned = insert_older_rule(&h, OTHER, Verdict::Allow);
    h.signatures.put_signed(APP, "Contoso");
    h.signatures.put(OTHER, Finding::Unsigned);

    h.service.record_missing_signers(never).expect("record");

    assert_eq!(recorded(&h, allow), known("Contoso"));
    assert_eq!(recorded(&h, unsigned), RuleSigner::Nobody);

    // What replaces the programs later does not get the rules by it.
    h.signatures.put_signed(APP, "Stranger");
    h.signatures.put_signed(OTHER, "Stranger");
    let _ = h.signatures.take_checked();
    h.service.record_missing_signers(never).expect("again");
    assert_eq!(recorded(&h, allow), known("Contoso"));
    assert_eq!(recorded(&h, unsigned), RuleSigner::Nobody);
    assert_eq!(h.signatures.take_checked(), [] as [PathBuf; 0]);
}

#[test]
fn a_program_that_could_not_be_read_is_tried_again() {
    let h = harness();
    let id = insert_older_rule(&h, APP, Verdict::Allow);
    h.service.record_missing_signers(never).expect("no file");
    assert_eq!(recorded(&h, id), RuleSigner::Unchecked);

    // Swapped while it was read, so what was found is not of the file there now.
    h.signatures.put_signed(APP, "Contoso");
    h.signatures.replace_after_check(APP, Finding::Unsigned);
    h.service.record_missing_signers(never).expect("swapped");
    assert_eq!(recorded(&h, id), RuleSigner::Unchecked);

    h.service.record_missing_signers(never).expect("settled");
    assert_eq!(recorded(&h, id), RuleSigner::Nobody);
}

#[test]
fn recording_stops_when_asked() {
    let h = harness();
    insert_older_rule(&h, APP, Verdict::Allow);
    h.service.record_missing_signers(|| true).expect("record");
    assert_eq!(h.signatures.take_checked(), [] as [PathBuf; 0]);
}
