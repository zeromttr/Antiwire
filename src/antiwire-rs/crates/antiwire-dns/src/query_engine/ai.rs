//! How queries meet the AI classifier: the proactive gate before a miss goes
//! upstream (run with the other gates, see [`super::gates`]), and the
//! post-response work that lets answers be classified.

use std::sync::Arc;

use antiwire_policy::{PolicyEngine, AI_BLOCK_LABEL};
use hickory_proto::op::{Message, ResponseCode};
use tracing::debug;

use super::request::PreparedQuery;
use super::QueryEngine;
use crate::ai::coordinator::ResidentOutcome;
use crate::ai::decision::AiEvaluation;
use crate::ai::{AiCoordinator, PostResponseWork};
use crate::port_mapper::QueryClient;
use crate::response_cache::CachedAnswer;

/// What the AI gate decides on the synchronous path.
pub(super) enum AiLocal {
    /// A cached reply needs learning only for an eligible name without a saved decision.
    Pass { learn: bool },
    /// A saved decision blocks the name.
    Block(AiEvaluation),
    /// Deciding needs the store or the classifier: the miss path runs the
    /// gate.
    Pending,
}

impl<P> QueryEngine<P>
where
    P: PolicyEngine + Send + Sync,
{
    /// The coordinator, when AI applies to the query: one is attached, AI is
    /// enabled, the classifier accepts the name, and it is not the AI
    /// endpoint's own host, whose resolution must never wait on AI.
    pub(super) fn ai_for(&self, prepared: &PreparedQuery) -> Option<Arc<AiCoordinator>> {
        let ai = self.ai.read().clone()?;
        (ai.policy_snapshot().enabled
            && prepared.ai_domain_valid()
            && !ai.is_bootstrap_domain(prepared.cache_key.domain.as_str()))
        .then_some(ai)
    }

    /// The AI gate's decision from memory alone, for the sync fast path.
    ///
    /// A saved decision that is in memory is applied here, so a cached answer
    /// for a name AI has already judged never leaves the receive loop. Only a
    /// decision that needs the store or the classifier defers to the async
    /// gate: proactive mode may classify before answering, and retroactive
    /// mode must look for a saved score it does not have in memory.
    /// Explicitly allowed names skip AI enforcement, and special-use names never reach
    /// here.
    pub(super) fn ai_local(&self, prepared: &PreparedQuery) -> AiLocal {
        let Some(ai) = self.ai_for(prepared) else {
            return AiLocal::Pass { learn: false };
        };
        // An explicit allow skips enforcement but still permits background learning.
        if prepared.explicit_allow {
            return AiLocal::Pass { learn: true };
        }
        match ai.resident_gate(prepared.cache_key.domain.as_str()) {
            ResidentOutcome::Proceed { saved } => AiLocal::Pass { learn: !saved },
            ResidentOutcome::Block(evaluation) => AiLocal::Block(evaluation),
            ResidentOutcome::Deferred => AiLocal::Pending,
        }
    }

    /// Answers a block the AI gate decided on.
    pub(super) fn ai_block_response(
        &self,
        request: &Message,
        prepared: &PreparedQuery,
        client: Option<QueryClient<'_>>,
        evaluation: &AiEvaluation,
    ) -> Option<Message> {
        let domain = prepared.cache_key.domain.as_str();
        debug!(
            domain = %domain,
            category = %evaluation.top_category,
            score = evaluation.top_score,
            "ai proactive block"
        );
        self.block_response(request, domain, prepared.qtype, Some("ai"), client, || {
            vec![AI_BLOCK_LABEL.to_owned()]
        })
    }
}

impl PreparedQuery {
    pub(super) fn post_work(&self) -> PostResponseWork {
        PostResponseWork {
            domain: self.cache_key.domain.as_str().to_owned(),
        }
    }

    /// Only copy the name once both the gate and the DNS result permit learning.
    pub(super) fn post_work_for_answer(
        &self,
        answer: &CachedAnswer,
        learn: bool,
    ) -> Option<PostResponseWork> {
        (learn
            && matches!(
                answer.message().metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            ))
        .then(|| self.post_work())
    }
}
