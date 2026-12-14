//! Reports answered addresses to the flow tracker so connections can be named.

use std::sync::Arc;

use antiwire_policy::PolicyEngine;
use hickory_proto::op::Message;

use super::QueryEngine;
use crate::answers::{answered_addresses, AnswerHint};
use crate::port_mapper::{
    deferred_query_owner, recorded_owners_available, reply_path_query_owner, Purpose, QueryClient,
    ReplyPathOwner,
};
use crate::response_cache::ServedAnswer;

impl<P> QueryEngine<P>
where
    P: PolicyEngine + Send + Sync,
{
    /// Records a block answer's sinkhole addresses under `domain`.
    ///
    /// Served answers reach the flow tracker as hints; block answers do not,
    /// because their sinkhole addresses must not name a process's traffic.
    pub(super) fn record_block_resolution(&self, domain: &str, message: &Message) {
        let sink = self.hint_sink.load();
        let Some(sink) = sink.as_deref() else {
            return;
        };
        if let Some(hint) = answered_addresses(message, &message.answers, &message.additionals) {
            sink.record_resolution(domain, &hint.addresses);
        }
    }

    /// Attributes a served answer to the client socket so flow logs can name it.
    pub(super) fn note_client_hint(
        &self,
        client: Option<QueryClient<'_>>,
        domain: &str,
        answer: &ServedAnswer,
    ) {
        let sink = self.hint_sink.load();
        let Some(sink) = sink.as_deref() else {
            return;
        };
        let Some(client) = client else {
            return;
        };
        let context = client.context;
        if self.provider_filter().is_block(answer.cached.message()) {
            return;
        }
        let Some(AnswerHint { addresses, ttl_ms }) = answer.hint() else {
            return;
        };
        // The client has the address from this moment and can connect at
        // once. Finding its owner, below, can take longer than that.
        let answered_at_ms = unix_now_ms();
        let found = (!recorded_owners_available())
            .then(|| reply_path_query_owner(client, Purpose::ServedAnswer));
        // The rest is finished on the attribution worker rather than holding
        // up the answer. The recorded owner can lag the query, a socket-table
        // scan the reply path may not run now would stall it, a scan handed
        // off the receive loop is still running, and a hint recorded under an
        // owner has that process looked up by the sink.
        let deferred_sink = Arc::clone(sink);
        let deferred_domain = domain.to_owned();
        let deferred_answers = Arc::clone(&addresses);
        let submitted = self.owner_worker.submit(Box::new(move || {
            let owner = match found {
                Some(ReplyPathOwner::Known(owner)) => owner,
                Some(ReplyPathOwner::Promised(promised)) => promised
                    .wait(&context)
                    .unwrap_or_else(|| deferred_query_owner(&context, Purpose::ServedAnswer)),
                Some(ReplyPathOwner::Busy) | None => {
                    deferred_query_owner(&context, Purpose::ServedAnswer)
                }
            };
            deferred_sink.record_hint(
                owner.resolved_pid().unwrap_or(0),
                &deferred_domain,
                &deferred_answers,
                ttl_ms,
                answered_at_ms,
            );
        }));
        if submitted.is_ok() {
            return;
        }
        // The worker's queue is full. The hint is kept without an owner,
        // which the sink records without looking a process up.
        sink.record_hint(0, domain, &addresses, ttl_ms, answered_at_ms);
    }
}

/// The wall-clock time in Unix epoch milliseconds, zero for a clock set
/// before the epoch.
fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
