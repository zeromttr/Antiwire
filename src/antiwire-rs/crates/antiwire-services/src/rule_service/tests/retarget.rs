//! Moving an application's rules to a new executable path.

use antiwire_code_signing::test_support::{doubtful_signer, signer};
use antiwire_code_signing::{Finding, UnknownReason};
use antiwire_policy::{RuleEngine, Verdict};
use antiwire_store::RuleSigner;

use super::{app, harness, saved_targets};
use crate::rule_service::{HeldAllow, RetargetOutcome};

const V1: &str = r"c:\users\me\app-1.0\app.exe";
const V2: &str = r"c:\users\me\app-2.0\app.exe";
const V3: &str = r"c:\users\me\app-3.0\app.exe";

#[test]
fn a_rule_and_its_enforcement_move_to_the_new_path() {
    let h = harness();
    let saved = h.service.add_rule(&app(V1, Verdict::Block)).expect("add");
    h.firewall.forget_events();

    let outcome = h.service.retarget_app_rules(V1, V2).expect("retarget");

    assert_eq!(outcome.moved, 1);
    let rules = h.store.list_rules().expect("rules");
    assert_eq!(rules[0].id, saved.id, "the rule keeps its identity");
    assert_eq!(rules[0].target_value, r"c:\users\me\app-2.0\app.exe");
    assert_eq!(h.engine.read().evaluate(V2, "", ""), Some(Verdict::Block));
    assert_eq!(
        h.engine.read().evaluate(V1, "", ""),
        Some(Verdict::Block),
        "an older version directory is still the same application family"
    );
    assert_eq!(h.enforced(), [V2]);
    assert_eq!(
        h.rule_calls(),
        [format!("set rule {}", saved.id)],
        "the rule is never out of the firewall"
    );
    assert!(
        h.signatures.take_checked().is_empty(),
        "a block needs no signature, so no program is read for one"
    );
}

#[test]
fn rules_left_on_older_versions_are_caught() {
    let h = harness();
    // The rule predates a skipped update: the app already moved to 2.0
    // while the rule still targets 1.0.
    h.service
        .add_rule(&app(V1, Verdict::Block))
        .expect("old block");
    h.service
        .add_rule(&app(r"c:\users\me\desktop\app.exe", Verdict::Block))
        .expect("unrelated block");

    let outcome = h.service.retarget_app_rules(V2, V3).expect("retarget");

    assert_eq!(outcome.moved, 1, "only the family rule moves");
    let targets = saved_targets(&h);
    assert!(targets.contains(&r"c:\users\me\app-3.0\app.exe".to_owned()));
    assert!(
        targets.contains(&r"c:\users\me\desktop\app.exe".to_owned()),
        "a different install root is untouched"
    );
    assert_eq!(h.engine.read().evaluate(V3, "", ""), Some(Verdict::Block));
}

#[test]
fn precedence_matches_a_restart_after_the_move() {
    let h = harness();
    h.signatures.put_signed(V2, "Contoso");
    h.signatures.put_signed(V3, "Contoso");
    h.service
        .add_rule(&app(V1, Verdict::Block))
        .expect("older block");
    h.service
        .add_rule(&app(V2, Verdict::Allow))
        .expect("newer allow");
    assert_eq!(h.engine.read().evaluate(V3, "", ""), None);

    let outcome = h.service.retarget_app_rules(V2, V3).expect("retarget");
    assert_eq!(
        outcome.moved, 2,
        "both family rules follow the current path"
    );

    let mut restarted = RuleEngine::new();
    restarted.replace_user_rules(h.service.saved_rules().expect("rules").rules);
    for path in [V1, V2, V3, r"c:\users\me\app-4.0\app.exe"] {
        assert_eq!(
            h.engine.read().evaluate(path, "", ""),
            restarted.evaluate(path, "", ""),
            "runtime precedence diverges from a restart for {path}"
        );
    }
    assert_eq!(
        h.engine.read().evaluate(V3, "", ""),
        Some(Verdict::Allow),
        "the newer allow still wins after the move"
    );
}

#[test]
fn an_allow_follows_the_signer_it_was_given_to() {
    let h = harness();
    h.signatures.put_signed(V1, "Contoso");
    let saved = h.service.add_rule(&app(V1, Verdict::Allow)).expect("allow");
    // An updater may delete the old version before the new one is first seen.
    h.signatures.remove(V1);
    h.signatures.put_signed(V2, "Contoso");

    let outcome = h.service.retarget_app_rules(V1, V2).expect("retarget");

    assert_eq!(
        outcome,
        RetargetOutcome {
            moved: 1,
            held_allows: Vec::new(),
            found: Some(Finding::Verified(signer("Contoso").into())),
        }
    );
    assert_eq!(h.enforced(), [V2]);
    let rules = h.store.list_rules().expect("rules");
    assert_eq!(rules[0].target_value, V2);
    assert_eq!(rules[0].signer, saved.signer, "it is still theirs alone");
}

/// The version that was refused the rule used to vouch for the next one: both were signed by
/// the same stranger, so the rule went to them after all.
#[test]
fn a_refused_version_does_not_vouch_for_the_next() {
    let h = harness();
    h.signatures.put_signed(V1, "Contoso");
    h.signatures.put_signed(V2, "Stranger");
    h.signatures.put_signed(V3, "Stranger");
    h.service.add_rule(&app(V1, Verdict::Allow)).expect("allow");
    h.firewall.forget_events();

    for (previous, new) in [(V1, V2), (V2, V3)] {
        let outcome = h
            .service
            .retarget_app_rules(previous, new)
            .expect("retarget");
        assert_eq!(
            outcome,
            RetargetOutcome {
                moved: 0,
                held_allows: vec![HeldAllow::DifferentSigner(signer("Stranger"))],
                found: Some(Finding::Verified(signer("Stranger").into())),
            },
            "{new}"
        );
        assert_eq!(
            h.engine.read().evaluate(new, "", ""),
            None,
            "it inherits nothing"
        );
    }
    assert_eq!(saved_targets(&h), [V1]);
    assert_eq!(h.rule_calls(), [] as [&str; 0]);

    // Back with its own publisher, the application has its rule back.
    let v4 = r"c:\users\me\app-4.0\app.exe";
    h.signatures.put_signed(v4, "Contoso");
    let outcome = h.service.retarget_app_rules(V3, v4).expect("retarget");
    assert_eq!(outcome.moved, 1);
    assert_eq!(saved_targets(&h), [v4]);
}

#[test]
fn an_allow_is_held_unless_its_signer_is_proven() {
    // An executable dropped into a new version folder of a user-writable
    // install must not have the application's allow rules moved onto it.
    for (found, expected) in [
        (
            Finding::Verified(doubtful_signer("Contoso").into()),
            HeldAllow::DoubtfulSigner(doubtful_signer("Contoso")),
        ),
        (Finding::Unsigned, HeldAllow::NotVerified(Finding::Unsigned)),
        (Finding::Invalid, HeldAllow::NotVerified(Finding::Invalid)),
        (
            Finding::Expired(signer("Contoso")),
            HeldAllow::NotVerified(Finding::Expired(signer("Contoso"))),
        ),
        (
            Finding::Unknown(UnknownReason::NotLocal),
            HeldAllow::NotVerified(Finding::Unknown(UnknownReason::NotLocal)),
        ),
    ] {
        let h = harness();
        h.signatures.put_signed(V1, "Contoso");
        h.service.add_rule(&app(V1, Verdict::Allow)).expect("allow");
        h.signatures.put(V2, found);

        let outcome = h.service.retarget_app_rules(V1, V2).expect("retarget");

        assert_eq!(outcome.moved, 0, "{expected}");
        assert_eq!(outcome.held_allows, [expected]);
        assert_eq!(saved_targets(&h), [V1]);
    }
}

#[test]
fn a_file_swapped_in_after_the_check_gets_nothing() {
    let h = harness();
    h.signatures.put_signed(V1, "Contoso");
    h.signatures.put_signed(V2, "Contoso");
    h.service.add_rule(&app(V1, Verdict::Allow)).expect("allow");
    h.signatures.replace_after_check(V2, Finding::Unsigned);

    let outcome = h.service.retarget_app_rules(V1, V2).expect("retarget");

    assert_eq!(
        outcome.held_allows,
        [HeldAllow::NotVerified(Finding::Unknown(
            UnknownReason::Changed
        ))]
    );
    assert_eq!(saved_targets(&h), [V1]);
}

/// Two allows in one family can have been given to two publishers, when the user trusted the
/// new one on its own path. Each goes with its own.
#[test]
fn each_allow_answers_to_its_own_signer() {
    let h = harness();
    h.signatures.put_signed(V1, "Contoso");
    h.signatures.put_signed(V2, "Fabrikam");
    h.signatures.put_signed(V3, "Fabrikam");
    h.service.add_rule(&app(V1, Verdict::Allow)).expect("older");
    h.service.add_rule(&app(V2, Verdict::Allow)).expect("newer");

    let outcome = h.service.retarget_app_rules(V2, V3).expect("retarget");

    assert_eq!(
        outcome,
        RetargetOutcome {
            moved: 1,
            held_allows: vec![HeldAllow::DifferentSigner(signer("Fabrikam"))],
            found: Some(Finding::Verified(signer("Fabrikam").into())),
        }
    );
    assert_eq!(saved_targets(&h), [V1, V3]);
}

#[test]
fn a_held_allow_does_not_hold_back_a_later_block() {
    // Carrying a block forward only restricts the new executable, so it
    // needs no publisher check, but it must not take an allow with it.
    let h = harness();
    h.signatures.put_signed(V1, "Contoso");
    h.service
        .add_rule(&app(V1, Verdict::Allow))
        .expect("older allow");
    h.service
        .add_rule(&app(V2, Verdict::Block))
        .expect("newer block");

    let outcome = h.service.retarget_app_rules(V2, V3).expect("retarget");

    assert_eq!(outcome.moved, 1);
    assert_eq!(outcome.held_allows.len(), 1);
    assert_eq!(h.engine.read().evaluate(V3, "", ""), Some(Verdict::Block));
    assert!(saved_targets(&h).contains(&V1.to_owned()));
}

#[test]
fn a_block_stays_behind_with_the_later_allow_that_is_held() {
    // Moved alone, it would block what the user last allowed.
    let h = harness();
    h.signatures.put_signed(V2, "Contoso");
    h.service
        .add_rule(&app(V1, Verdict::Block))
        .expect("older block");
    h.service
        .add_rule(&app(V2, Verdict::Allow))
        .expect("newer allow");
    h.signatures.put(V3, Finding::Unsigned);

    let outcome = h.service.retarget_app_rules(V2, V3).expect("retarget");

    assert_eq!(outcome.moved, 0);
    assert_eq!(outcome.held_allows.len(), 1);
    assert_eq!(saved_targets(&h), [V1, V2]);
}

#[test]
fn a_rule_with_no_signer_on_record_stays_on_its_path() {
    let h = harness();
    h.signatures.put(V1, Finding::Unsigned);
    let saved = h.service.add_rule(&app(V1, Verdict::Allow)).expect("allow");
    assert_eq!(saved.signer, RuleSigner::Nobody);
    h.signatures.put_signed(V2, "Contoso");

    let outcome = h.service.retarget_app_rules(V1, V2).expect("retarget");

    assert_eq!(outcome.held_allows, [HeldAllow::NoSignerOnRecord]);
    assert_eq!(saved_targets(&h), [V1]);
}

#[test]
fn a_move_the_firewall_refuses_keeps_the_old_path() {
    let h = harness();
    h.service.add_rule(&app(V1, Verdict::Block)).expect("add");
    h.firewall.fail(1, "set rule");

    let outcome = h
        .service
        .retarget_app_rules(V1, V2)
        .expect("a fully undone move is not an error");

    assert_eq!(outcome.moved, 0);
    assert_eq!(saved_targets(&h), [V1]);
    assert_eq!(h.enforced(), [V1]);
    assert_eq!(h.engine.read().evaluate(V1, "", ""), Some(Verdict::Block));
}

#[test]
fn a_move_that_cannot_be_undone_is_reported() {
    let h = harness();
    let saved = h.service.add_rule(&app(V1, Verdict::Block)).expect("add");
    // The row moves, the firewall refuses the move, and the row cannot be put back.
    h.refuse("UPDATE", &format!("NEW.target_value = '{V1}'"));
    h.firewall.fail(1, "set rule");

    let error = h
        .service
        .retarget_app_rules(V1, V2)
        .expect_err("an unrestorable move must be surfaced");

    assert!(error.is_inconsistent(), "{error}");
    assert!(
        error
            .to_string()
            .contains(&format!("rule {} was not saved back", saved.id)),
        "{error}"
    );
    assert_eq!(saved_targets(&h), [V2]);
    assert_eq!(h.enforced(), [V1]);
    assert_eq!(h.engine.read().evaluate(V1, "", ""), Some(Verdict::Block));
    assert!(
        h.service
            .list()
            .expect("list")
            .enforcement_warning
            .contains("Restart")
    );
}

#[test]
fn moving_a_rejected_app_restores_only_the_rule_that_was_installed() {
    let h = harness();
    let moved = h.service.add_rule(&app(V1, Verdict::Block)).unwrap();
    let other = h
        .service
        .add_rule(&app(r"c:\other.exe", Verdict::Block))
        .unwrap();
    h.firewall.fail(2, "set rule");
    h.service.install_saved_rules().unwrap();
    h.service.retarget_app_rules(V1, V2).unwrap();
    assert!(h.engine.read().rule(moved.id).is_some());
    assert!(h.engine.read().rule(other.id).is_none());
    h.firewall.forget_events();
    h.service.check_enforcement();
    assert_eq!(h.rule_calls(), [format!("set rule {}", other.id)]);
}
