//! Blocking a program that is not by the signer expected.

use antiwire_store::{DaemonSetting, SignerBlock};

use super::*;
use crate::rule_service::ProgramBlockState;

const INSTALLED: Option<ProgramBlockState> = Some(ProgramBlockState::Installed);

impl Harness {
    /// Changed programs are blocked, and Contoso signed the one that is there.
    fn blocking() -> Self {
        let app = Self::new();
        app.set(|settings| settings.block_signer_change = true);
        app.run_new(V1, signed_by("Contoso"));
        app
    }

    fn set(&self, change: impl FnOnce(&mut DaemonSetting)) {
        let mut settings = self.changes.store.get_settings().expect("settings");
        change(&mut settings);
        self.changes.store.update_settings(&settings).expect("save");
    }

    /// The programs the firewall blocks.
    fn blocked(&self) -> Vec<String> {
        let rules = self.firewall.rules().into_iter();
        rules
            .filter_map(|rule| match rule {
                antiwire_policy::UserRule::Program(block) => Some(block.path),
                _ => None,
            })
            .collect()
    }

    fn last_message(&self) -> String {
        self.alerts().pop().expect("an alert").message
    }

    /// The latest change there is.
    fn latest(&self) -> SignerChangeReview {
        self.changes.list().expect("list").remove(0)
    }

    fn decide_latest(&self, decision: SignerDecision) -> Result<(), SignerDecisionError> {
        let change = self.latest().change;
        self.changes.decide(change.id, change.revision, decision)
    }
}

#[test]
fn nothing_is_blocked_unless_the_user_asked_for_it_before() {
    let app = Harness::new();
    app.run_new(V1, signed_by("Contoso"));
    app.run_new(V1, signed_by("Fabrikam"));
    assert_eq!(app.blocked(), [] as [&str; 0]);
    let review = app.latest();
    assert_eq!((review.block, review.can_block), (None, true));

    app.set(|settings| settings.block_signer_change = true);
    app.run(V1);
    assert_eq!(app.blocked(), [] as [&str; 0], "it was found before that");
    assert_eq!(app.alerts().len(), 1);
}

#[test]
fn a_program_that_is_certainly_by_someone_else_is_blocked() {
    let app = Harness::blocking();
    app.run_new(V1, Finding::Verified(doubtful_signer("Contoso").into()));
    assert_eq!(app.blocked(), [] as [&str; 0], "it may be the same");

    app.run_new(V1, signed_by("Fabrikam"));
    assert_eq!(app.blocked(), [V1]);
    assert!(
        app.last_message()
            .ends_with("It is blocked until you lift that.")
    );
    let review = app.latest();
    assert_eq!(review.block, INSTALLED);
    assert_eq!(review.change.block, Some(SignerBlock::Automatic));

    app.run(V1);
    assert_eq!(app.alerts().len(), 2, "which is told once");
}

#[test]
fn the_next_version_by_the_same_stranger_is_blocked_and_told_of_as_well() {
    let app = Harness::blocking();
    app.run_new(V1, signed_by("Fabrikam"));
    app.run_new(V2, signed_by("Fabrikam"));
    assert_eq!(app.blocked(), [V1, V2]);
    assert_eq!(app.alerts().len(), 2);
    let states: Vec<_> = app
        .changes
        .list()
        .expect("list")
        .into_iter()
        .map(|review| (review.change.state, review.block))
        .collect();
    assert_eq!(
        states,
        [
            (SignerChangeState::Open, INSTALLED),
            (SignerChangeState::Superseded, INSTALLED),
        ]
    );
}

#[test]
fn a_program_that_others_may_need_is_only_told_of() {
    let app = Harness::blocking();
    *app.programs.spared.lock() = Some("it is a test");
    app.run_new(V1, signed_by("Fabrikam"));
    assert_eq!(app.blocked(), [] as [&str; 0]);
    assert!(
        app.last_message()
            .ends_with("It was not blocked, because it is a test.")
    );
    app.run(V1);
    assert_eq!(app.alerts().len(), 1);

    app.decide_latest(SignerDecision::Block).expect("block");
    assert_eq!(app.blocked(), [V1], "the user may");
}

#[test]
fn what_the_firewall_cannot_tell_apart_is_never_blocked() {
    let app = Harness::blocking();
    app.programs.out_of_reach.store(true, Ordering::Relaxed);
    app.run_new(V1, signed_by("Fabrikam"));
    assert!(!app.latest().can_block);
    assert!(!app.last_message().contains("blocked"));
    assert!(matches!(
        app.decide_latest(SignerDecision::Block),
        Err(SignerDecisionError::DoesNotFit)
    ));
}

#[test]
fn an_application_the_user_vouches_for_is_not_blocked_without_asking() {
    let app = Harness::blocking();
    app.run_new(V1, signed_by("Fabrikam"));
    app.decide_latest(SignerDecision::NeverBlock(true))
        .expect("mark");
    assert!(app.latest().never_block);
    assert_eq!(app.blocked(), [V1], "that block stays");

    app.run_new(V2, signed_by("Stranger"));
    assert_eq!(app.blocked(), [V1]);
    assert!(
        app.last_message()
            .ends_with("because you chose never to block this application.")
    );

    app.decide_latest(SignerDecision::NeverBlock(false))
        .expect("unmark");
    app.run(V2);
    assert_eq!(app.blocked(), [V1, V2]);
}

/// The check was made of a file that is not there any more, so it says nothing about this one.
#[test]
fn a_program_replaced_while_it_was_checked_is_blocked_once_it_was_checked_itself() {
    let app = Harness::blocking();
    app.signatures.put(V1, signed_by("Fabrikam"));
    app.signatures
        .replace_after_check(V1, signed_by("Fabrikam"));
    app.run(V1);
    assert_eq!(app.blocked(), [] as [&str; 0]);
    assert_eq!(app.alerts().len(), 1);

    app.run(V1);
    assert_eq!(app.blocked(), [V1]);
    assert_eq!(app.alerts().len(), 2, "nobody was told of the block yet");
}

#[test]
fn a_block_that_the_firewall_does_not_take_is_told_of_as_such() {
    let app = Harness::blocking();
    app.firewall.fail(1, "set rule");
    app.run_new(V1, signed_by("Fabrikam"));
    let message = app.last_message();
    assert!(message.ends_with("It could not be blocked. Antiwire will try again."));
    assert_eq!(app.latest().block, Some(ProgramBlockState::Failed));
}

#[test]
fn a_block_waits_until_packet_rules_are_on() {
    let app = Harness::blocking();
    app.set(|settings| settings.private_relay_compatibility = true);
    app.run_new(V1, signed_by("Fabrikam"));
    assert!(!app.latest().can_block);
    assert!(matches!(
        app.decide_latest(SignerDecision::Block),
        Err(SignerDecisionError::NotBlocked(_))
    ));

    app.set(|settings| settings.private_relay_compatibility = false);
    app.run(V1);
    assert_eq!(app.blocked(), [V1]);
}

#[test]
fn a_file_that_can_be_vouched_for_after_all_is_not_blocked_any_more() {
    let app = Harness::blocking();
    app.run_new(V1, Finding::Untrusted);
    assert_eq!(app.blocked(), [V1]);
    let id = app.latest().change.id;
    app.signatures.judge_anew(V1, signed_by("Contoso"));
    app.run(V1);
    assert_eq!(app.blocked(), [] as [&str; 0]);
    let change = app.changes.store.get_signer_change(id).expect("read");
    assert_eq!(
        change.map(|change| change.state),
        Some(SignerChangeState::Recovered)
    );
    let alert = app.alerts().pop().expect("an alert");
    assert_eq!(alert.severity, "INFO");
    assert_eq!(
        alert.message,
        format!("'{V1}' is signed by Contoso after all, so it is not blocked any more.")
    );
}

#[test]
fn nothing_else_lifts_a_block_without_the_user() {
    // The original came back in place of the program that was blocked.
    let app = Harness::blocking();
    app.run_new(V1, Finding::Untrusted);
    app.run_new(V1, signed_by("Contoso"));
    assert_eq!(app.blocked(), [V1]);

    // More was wrong with the program than that nobody vouched for it.
    let app = Harness::blocking();
    app.run_new(V1, Finding::Invalid);
    app.signatures.judge_anew(V1, signed_by("Contoso"));
    app.run(V1);
    assert_eq!(app.blocked(), [V1]);

    // The user wants it blocked.
    let app = Harness::blocking();
    app.run_new(V1, Finding::Untrusted);
    app.decide_latest(SignerDecision::Block).expect("keep");
    app.signatures.judge_anew(V1, signed_by("Contoso"));
    app.run(V1);
    assert_eq!(app.blocked(), [V1]);

    // It was made for the program that was there before.
    let app = Harness::blocking();
    app.run_new(V1, Finding::Invalid);
    app.run_new(V1, Finding::Untrusted);
    app.signatures.judge_anew(V1, signed_by("Contoso"));
    app.run(V1);
    assert_eq!(app.blocked(), [V1]);
}

#[test]
fn a_block_can_be_made_kept_and_lifted_by_the_user() {
    let app = Harness::new();
    app.run_new(V1, signed_by("Contoso"));
    app.run_new(V1, signed_by("Fabrikam"));
    let before = app.latest().change;
    app.decide_latest(SignerDecision::Block).expect("block");
    let kept = app.latest();
    assert_eq!(kept.block, INSTALLED);
    assert_eq!(kept.change.state, SignerChangeState::Acknowledged);
    assert_eq!(app.blocked(), [V1]);
    assert!(matches!(
        app.changes
            .decide(before.id, before.revision, SignerDecision::RemoveBlock),
        Err(SignerDecisionError::Stale)
    ));

    app.decide_latest(SignerDecision::RemoveBlock)
        .expect("lift");
    assert_eq!(app.latest().block, None);
    assert_eq!(app.blocked(), [] as [&str; 0]);
    app.set(|settings| settings.block_signer_change = true);
    app.run(V1);
    assert_eq!(app.blocked(), [] as [&str; 0], "it is not made again");
}

#[test]
fn the_block_on_an_earlier_version_can_still_be_lifted() {
    let app = Harness::blocking();
    app.run_new(V1, signed_by("Fabrikam"));
    app.run_new(V2, signed_by("Fabrikam"));
    let earlier = app.changes.list().expect("list").remove(1).change;
    assert_eq!(earlier.state, SignerChangeState::Superseded);
    for (decision, fits) in [
        (SignerDecision::Block, false),
        (SignerDecision::Acknowledge, false),
        (SignerDecision::RemoveBlock, true),
    ] {
        let decided = app.changes.decide(earlier.id, earlier.revision, decision);
        assert_eq!(decided.is_ok(), fits, "{decision:?}");
    }
    assert_eq!(app.blocked(), [V2]);
}

#[test]
fn trusting_a_signer_lifts_every_block_on_their_programs_and_no_other() {
    let app = Harness::blocking();
    app.run_new(V1, signed_by("Fabrikam"));
    app.run_new(V2, signed_by("Fabrikam"));
    app.decide_latest(TRUST).expect("trust");
    assert_eq!(app.blocked(), [] as [&str; 0]);

    app.run_new(V1, signed_by("Stranger"));
    app.run_new(V2, Finding::Unsigned);
    app.decide_latest(SignerDecision::AcceptUnsigned)
        .expect("accept");
    assert_eq!(app.blocked(), [V1]);
}

#[test]
fn a_program_the_user_knows_is_not_blocked_any_more() {
    let app = Harness::blocking();
    app.run_new(V1, Finding::Invalid);
    app.decide_latest(SignerDecision::Acknowledge)
        .expect("acknowledge");
    assert_eq!(app.blocked(), [] as [&str; 0]);
    app.run(V1);
    assert_eq!(app.blocked(), [] as [&str; 0]);

    app.run_new(V1, Finding::Invalid);
    assert_eq!(app.blocked(), [V1], "another damaged file is");
}

#[test]
fn a_block_that_cannot_be_lifted_is_told_apart_from_a_failed_decision() {
    let app = Harness::blocking();
    app.run_new(V1, signed_by("Fabrikam"));
    app.firewall.fail(1, "clear rule");
    assert!(matches!(
        app.decide_latest(TRUST),
        Err(SignerDecisionError::StillBlocked(_))
    ));
    let review = app.latest();
    assert_eq!(review.change.state, SignerChangeState::Accepted);
    assert_eq!(review.block, INSTALLED);
    app.decide_latest(SignerDecision::RemoveBlock)
        .expect("try again");
    assert_eq!(app.blocked(), [] as [&str; 0]);
}
