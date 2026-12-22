//! Reports answered addresses to the flow tracker so connections can be named.

use std::net::IpAddr;
use std::sync::Arc;

use antiwire_policy::PolicyEngine;
use hickory_proto::op::Message;

use super::QueryEngine;
use crate::DnsHintSink;
use crate::answers::{AnswerHint, answered_addresses};
use crate::bounded_worker::BoundedWorker;
use crate::port_mapper::{PendingOwner, Purpose, QueryClient};
use crate::response_cache::{SentSection, ServedAnswer};

/// Hints waiting for their client's owner. Each waits for the event source
/// until `port_mapper::RECORDED_OWNER_TIMEOUT` after its query arrived, so a
/// stalled source holds up the queue once, not once per hint, and then may
/// take a socket-table scan. A full queue is a backlog worth shedding, not one
/// worth waiting out; hints that still run late skip the scan (see
/// `port_mapper::deferred_query_owner`).
pub(crate) const HINT_QUEUE_CAPACITY: usize = 1_024;

/// A served answer, recorded under its client's owner once that is found.
pub(super) struct HintJob {
    owner: PendingOwner,
    hint: Hint,
}

struct Hint {
    sink: Arc<dyn DnsHintSink>,
    domain: String,
    addresses: Arc<[IpAddr]>,
    ttl_ms: u64,
    answered_at_ms: u64,
}

impl HintJob {
    /// The worker that finds owners off the reply path.
    pub(super) fn worker() -> BoundedWorker<Self> {
        BoundedWorker::new("antiwire-dns-owner", HINT_QUEUE_CAPACITY, Self::record)
    }

    fn record(self) {
        let owner = self.owner.resolve(Purpose::ServedAnswer);
        self.hint.record(owner.resolved_pid().unwrap_or(0));
    }
}

impl Hint {
    fn record(&self, pid: u32) {
        self.sink.record_hint(
            pid,
            &self.domain,
            &self.addresses,
            self.ttl_ms,
            self.answered_at_ms,
        );
    }
}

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
        if let Some(hint) = answered_addresses(
            message,
            SentSection::unaged(&message.answers),
            SentSection::unaged(&message.additionals),
        ) {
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
        if self.provider_filter().is_block(answer.cached.message()) {
            return;
        }
        let Some(AnswerHint { addresses, ttl_ms }) = answer.hint() else {
            return;
        };
        // The client has the address from this moment and can connect at
        // once.
        let answered_at_ms = unix_now_ms();
        // Finding its owner can take longer than that, so it is finished on
        // the attribution worker rather than holding up the answer. The
        // recorded owner can lag the query, a socket-table scan the reply
        // path may not run now would stall it, a scan handed off the receive
        // loop is still running, and a hint recorded under an owner has that
        // process looked up by the sink.
        let job = HintJob {
            owner: PendingOwner::of(client, Purpose::ServedAnswer),
            hint: Hint {
                sink: Arc::clone(sink),
                domain: domain.to_owned(),
                addresses,
                ttl_ms,
                answered_at_ms,
            },
        };
        // A full queue hands the hint back. It is kept without an owner,
        // which the sink records without looking a process up.
        if let Err(job) = self.owner_worker.submit(job) {
            job.hint.record(0);
        }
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
