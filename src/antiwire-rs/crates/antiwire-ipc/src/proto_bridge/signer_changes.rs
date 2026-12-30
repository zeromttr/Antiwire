//! Changes of signer to their wire form, and the user's decisions from theirs.

use super::application_history::signature_status_to_proto;
use super::timestamps::datetime_to_unix_secs;
use antiwire_proto::{
    ProgramBlockState as ProtoBlock, SignatureStatus as ProtoStatus, SignerChange as ProtoChange,
    SignerChangeState as ProtoState, SignerDecision as ProtoDecision, SignerDecisionRequest,
};
use antiwire_services::{ProgramBlockState, SignerChangeReview, SignerDecision};
use antiwire_store::{AcceptedBy, RecordedSignature, SignerChangeState};

pub(crate) fn signer_change_to_proto(review: SignerChangeReview) -> ProtoChange {
    let change = review.change;
    ProtoChange {
        id: change.id,
        revision: change.revision,
        state: state_to_proto(change.state).into(),
        app_name: review.app_name,
        app_path: change.app_path,
        previous_status: status_to_proto(change.previous.as_ref()).into(),
        previous_signer: review.previous_signer.unwrap_or_default(),
        previous_accepted_at: review
            .previous_accepted
            .map_or(0, |(accepted_at, _)| datetime_to_unix_secs(accepted_at)),
        previous_accepted_by_user: review
            .previous_accepted
            .is_some_and(|(_, by)| by == AcceptedBy::User),
        found_status: status_to_proto(change.found.as_ref()).into(),
        found_signer: review.found_signer.unwrap_or_default(),
        sha256: change.sha256.unwrap_or_default(),
        certain: change.certain,
        first_seen: datetime_to_unix_secs(change.first_seen),
        last_seen: datetime_to_unix_secs(change.last_seen),
        allow_rules_here: count(review.allows_here),
        allow_rules_of_others: count(review.allows_of_others),
        block: block_to_proto(review.block).into(),
        can_block: review.can_block,
        never_block: review.never_block,
    }
}

/// What the user decided, or `None` when the request does not say.
pub(crate) fn signer_decision_from_proto(
    request: &SignerDecisionRequest,
) -> Option<SignerDecision> {
    match request.decision() {
        ProtoDecision::Unspecified => None,
        ProtoDecision::TrustSigner => Some(SignerDecision::TrustSigner {
            give_allow_rules: request.give_allow_rules,
        }),
        ProtoDecision::AcceptUnsigned => Some(SignerDecision::AcceptUnsigned),
        ProtoDecision::Acknowledge => Some(SignerDecision::Acknowledge),
        ProtoDecision::Block => Some(SignerDecision::Block),
        ProtoDecision::RemoveBlock => Some(SignerDecision::RemoveBlock),
        ProtoDecision::NeverBlock => Some(SignerDecision::NeverBlock(true)),
        ProtoDecision::MayBlock => Some(SignerDecision::NeverBlock(false)),
    }
}

pub(super) fn status_to_proto(signature: Option<&RecordedSignature>) -> ProtoStatus {
    signature.map_or(ProtoStatus::Unspecified, |signature| {
        signature_status_to_proto(signature.status)
    })
}

fn state_to_proto(state: SignerChangeState) -> ProtoState {
    match state {
        SignerChangeState::Open => ProtoState::Open,
        SignerChangeState::Accepted => ProtoState::Accepted,
        SignerChangeState::Acknowledged => ProtoState::Acknowledged,
        SignerChangeState::Recovered | SignerChangeState::Superseded => ProtoState::Past,
    }
}

fn block_to_proto(block: Option<ProgramBlockState>) -> ProtoBlock {
    match block {
        None => ProtoBlock::Unspecified,
        Some(ProgramBlockState::Installed) => ProtoBlock::Installed,
        Some(ProgramBlockState::Failed) => ProtoBlock::Failed,
        Some(ProgramBlockState::Inactive) => ProtoBlock::Inactive,
    }
}

fn count(rules: usize) -> u32 {
    u32::try_from(rules).unwrap_or(u32::MAX)
}
