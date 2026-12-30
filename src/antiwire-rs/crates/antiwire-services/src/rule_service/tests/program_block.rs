//! Blocks on programs that are not signed as expected.

use antiwire_policy::{AppIdentity, Verdict};
use antiwire_store::{
    AcceptedBy, NewSignerChange, RecordedSignature, SignatureStatus, SignerBlock, SignerChange,
};
use time::OffsetDateTime;

use super::{Harness, app, harness};
use crate::rule_service::{ProgramBlockState, RuleSelector, RuleServiceError};

const PATH: &str = r"c:\apps\app\app.exe";

impl Harness {
    /// Records that the program at [`PATH`] is not signed as expected.
    fn changed_program(&self) -> SignerChange {
        let now = OffsetDateTime::UNIX_EPOCH;
        let app_id = self
            .store
            .record_application_sighting(&AppIdentity::program(PATH, "app.exe"), now)
            .expect("application")
            .app_id;
        let signature = |status| RecordedSignature {
            status,
            signer_key: None,
        };
        let expected = signature(SignatureStatus::Verified);
        self.store
            .accept_signature(app_id, 0, &expected, true, AcceptedBy::FirstSeen, now)
            .expect("accept");
        let change = NewSignerChange {
            app_id,
            app_path: PATH.to_owned(),
            baseline_revision: 1,
            found: Some(signature(SignatureStatus::Unsigned)),
            sha256: None,
            certain: true,
            block_due: true,
            seen_at: now,
        };
        self.store
            .record_signer_change(&change, |_| false)
            .expect("record")
            .expect("a change")
            .change
    }

    fn block(&self, change: &SignerChange) -> bool {
        self.service
            .block_program(change, SignerBlock::Automatic)
            .expect("block")
    }

    /// The state of the only block there is, if there is one.
    fn block_state(&self) -> Option<ProgramBlockState> {
        let blocks = self.service.program_blocks().expect("blocks");
        assert!(blocks.len() <= 1);
        blocks.into_values().next()
    }

    fn verdict(&self) -> Option<Verdict> {
        self.engine.read().evaluate(PATH, "203.0.113.1", "")
    }
}

#[test]
fn a_blocked_program_is_blocked_whatever_is_allowed_until_the_block_is_lifted() {
    let h = harness();
    h.service
        .add_rule(&app(PATH, Verdict::Allow))
        .expect("allow");
    let change = h.changed_program();
    assert!(h.block(&change));
    assert_eq!(h.verdict(), Some(Verdict::Block));
    assert_eq!(h.enforced(), [PATH, PATH]);
    assert_eq!(h.block_state(), Some(ProgramBlockState::Installed));
    assert!(!h.block(&change), "it is another revision now");

    let listed = h.service.list().expect("list").rules;
    assert_eq!(listed.len(), 1, "it is not one of the user's rules");
    assert_eq!(listed[0].action, Verdict::Allow);

    assert!(h.service.unblock_program(change.id, false).expect("lift"));
    assert!(!h.service.unblock_program(change.id, false).expect("lift"));
    assert_eq!(h.verdict(), Some(Verdict::Allow));
    assert_eq!(h.enforced(), [PATH]);
    assert_eq!(h.block_state(), None);
}

#[test]
fn the_block_of_a_program_is_not_removed_like_a_rule() {
    let h = harness();
    h.block(&h.changed_program());
    let id = h.store.list_rules().expect("rules")[0].id;
    let refused = h.service.remove_rule(&RuleSelector::Id(id));
    assert!(matches!(refused, Err(RuleServiceError::Invalid(_))));
    assert_eq!(h.block_state(), Some(ProgramBlockState::Installed));
}

#[test]
fn a_block_the_firewall_refuses_is_tried_again() {
    let h = harness();
    let change = h.changed_program();
    h.firewall.fail(1, "set rule");
    assert!(h.block(&change), "it is saved");
    assert_eq!(h.block_state(), Some(ProgramBlockState::Failed));
    assert_eq!(h.verdict(), None, "nothing says that it is blocked");

    h.service.check_enforcement();
    assert_eq!(h.block_state(), Some(ProgramBlockState::Installed));
    assert_eq!(h.verdict(), Some(Verdict::Block));

    h.service.enforce.stop().expect("stop");
    h.service.check_enforcement();
    assert_eq!(h.block_state(), Some(ProgramBlockState::Failed));

    h.service.install_saved_rules().expect("start again");
    assert_eq!(h.block_state(), Some(ProgramBlockState::Installed));
}

#[test]
fn a_refused_block_can_be_lifted() {
    let h = harness();
    let change = h.changed_program();
    h.firewall.fail(1, "set rule");
    h.block(&change);
    assert!(h.service.unblock_program(change.id, false).expect("lift"));
    h.service.check_enforcement();
    assert_eq!(h.block_state(), None);
    assert_eq!(h.enforced(), [] as [&str; 0]);
}

#[test]
fn a_block_that_cannot_be_lifted_stays() {
    let h = harness();
    let change = h.changed_program();
    h.block(&change);
    h.firewall.fail(1, "clear rule");
    h.service
        .unblock_program(change.id, false)
        .expect_err("the firewall keeps it");
    assert_eq!(h.block_state(), Some(ProgramBlockState::Installed));
    assert_eq!(h.verdict(), Some(Verdict::Block));
}

#[test]
fn a_block_is_in_effect_again_after_a_restart_and_not_while_packet_rules_are_off() {
    let h = harness();
    let change = h.changed_program();
    h.block(&change);
    h.set_private_relay_compatibility(true);
    assert_eq!(h.block_state(), Some(ProgramBlockState::Inactive));
    let change = h
        .store
        .get_signer_change(change.id)
        .expect("read")
        .expect("it");
    let refused = h.service.block_program(&change, SignerBlock::Lasting);
    assert!(matches!(refused, Err(RuleServiceError::Invalid(_))));

    h.set_private_relay_compatibility(false);
    assert_eq!(h.block_state(), Some(ProgramBlockState::Installed));
    assert_eq!(h.verdict(), Some(Verdict::Block));

    h.set_private_relay_compatibility(true);
    assert!(h.service.unblock_program(change.id, false).expect("lift"));
    h.set_private_relay_compatibility(false);
    assert_eq!(h.enforced(), [] as [&str; 0]);
}
