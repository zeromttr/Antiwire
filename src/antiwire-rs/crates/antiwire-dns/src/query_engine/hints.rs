//! Reports answered addresses to the flow tracker so connections can be named.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use antiwire_policy::PolicyEngine;
use hickory_proto::op::Message;
use netmetrics::{OwnerLookup, TableUse};

use super::QueryEngine;
use crate::DnsHintSink;
use crate::answers::{AnswerHint, answered_addresses};
use crate::bounded_worker::BoundedWorker;
use crate::port_mapper::QueryClient;
use crate::response_cache::{SentSection, ServedAnswer};

/// Hints waiting for their client's owner, which takes a second or so to find
/// at the worst, counted from the query, so a stalled source holds the queue
/// up once, not once per hint. A full queue is a backlog worth shedding, not
/// one worth waiting out.
const HINT_QUEUE_CAPACITY: usize = 1_024;

/// A served answer, recorded under its client's owner once that is found.
pub(super) struct HintJob {
    owner: OwnerLookup,
    hint: Hint,
}

struct Hint {
    sink: Arc<dyn DnsHintSink>,
    domain: String,
    addresses: Arc<[IpAddr]>,
    ttl_ms: u64,
    answered_at: Instant,
}

impl HintJob {
    /// The worker that finds owners off the reply path.
    pub(super) fn worker() -> BoundedWorker<Self> {
        BoundedWorker::new("antiwire-dns-owner", HINT_QUEUE_CAPACITY, Self::record)
    }

    fn record(self) {
        let owner = self.owner.finish();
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
            self.answered_at,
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
        let Some(AnswerHint { addresses, ttl_ms }) = answer.hint() else {
            return;
        };
        // The client has the address from this moment and can connect at
        // once.
        let answered_at = Instant::now();
        // Finding its owner can take longer than that, so it is finished on
        // the attribution worker rather than holding up the answer. A hint is
        // not worth a read of the socket tables where that is slow: every
        // client waiting on this receive loop would pay for it.
        let job = HintJob {
            owner: client.owner(TableUse::WhereCheap),
            hint: Hint {
                sink: Arc::clone(sink),
                domain: domain.to_owned(),
                addresses,
                ttl_ms,
                answered_at,
            },
        };
        // A full queue hands the hint back. It is kept without an owner,
        // which the sink records without looking a process up.
        if let Err(job) = self.owner_worker.submit(job) {
            job.hint.record(0);
        }
    }
}
