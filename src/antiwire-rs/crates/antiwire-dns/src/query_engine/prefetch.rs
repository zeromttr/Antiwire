//! Background refresh of cache entries nearing expiry.

use std::sync::Arc;

use antiwire_policy::PolicyEngine;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};

use super::QueryEngine;
use crate::response_cache::{
    CacheKey, FETCH_GENERATION_ATTEMPTS, Fetched, PrefetchReservation, QueryFlags, SharedOutcome,
    Withheld,
};
use crate::upstream::{AdmissionClass, LookupFailure};
use crate::{DnsError, Result};

impl<P> QueryEngine<P>
where
    P: PolicyEngine + Send + Sync,
{
    pub(super) fn spawn_prefetch(&self, cache_key: CacheKey, reservation: PrefetchReservation) {
        let cache = Arc::clone(&self.response_cache);
        let upstream_holder = Arc::clone(&self.upstream);
        let filter = self.answer_filter();
        let cancellation = self.prefetch_cancel.clone();

        self.prefetch_tasks.spawn(async move {
            let prefetch = async move {
                let Ok(request) = build_query_from_key(&cache_key).map(Arc::new) else {
                    return false;
                };

                // Like the foreground path, every attempt pairs a freshly
                // acquired pool with its generation: a reset between spawn and
                // refresh must not serve the retired network under the new
                // generation. Reads generation before pool for the same
                // reason documented on `current_generation_and_upstream`.
                let mut attempts_remaining = FETCH_GENERATION_ATTEMPTS;
                while attempts_remaining > 0 {
                    attempts_remaining -= 1;
                    let attempt_generation = cache.current_generation();
                    let upstream = Arc::clone(&upstream_holder.read());
                    let outcome = cache
                        .resolve_once(&cache_key, attempt_generation, &|| {
                            let upstream = Arc::clone(&upstream);
                            let request = Arc::clone(&request);
                            let cache = &cache;
                            let cache_key = &cache_key;
                            async move {
                                // A query that misses while this refresh runs
                                // joins it. Failing for want of background
                                // admission, or of a tier slot within a
                                // refresh's short wait, says nothing about the
                                // name, and the query has admission and a wait
                                // of its own: withdraw rather than fail it.
                                let Some(permits) =
                                    upstream.acquire(AdmissionClass::Background, None).await
                                else {
                                    return Fetched::Withdrawn;
                                };
                                let answer = match upstream
                                    .exchange_admitted(request.as_ref(), permits)
                                    .await
                                {
                                    Ok(answer) => answer,
                                    Err(error) if error.never_sent() => {
                                        return Fetched::Withdrawn;
                                    }
                                    Err(error) => {
                                        cache.record_failure(cache_key, attempt_generation);
                                        return Fetched::Done(Err(LookupFailure::from(error)));
                                    }
                                };
                                match filter.entry(request.as_ref(), answer) {
                                    // A refresh that sees a private address
                                    // must not replace the still-fresh public
                                    // entry with NODATA. That entry stays until
                                    // it expires, and a query waiting on the
                                    // refresh resolves the name itself. The
                                    // provider's own block is what the miss
                                    // path caches for the name too, so the
                                    // refresh takes it.
                                    Ok(entry) if entry.withheld == Some(Withheld::Rebinding) => {
                                        Fetched::Withdrawn
                                    }
                                    entry => entry.into(),
                                }
                            }
                        })
                        .await;
                    match outcome {
                        SharedOutcome::Ready(result) => return result.is_ok(),
                        // Discarded against a retired generation; retry with a
                        // freshly acquired pair.
                        SharedOutcome::GenerationRetired => {}
                        SharedOutcome::Withdrawn => return false,
                    }
                }
                false
            };

            let succeeded = tokio::select! {
                () = cancellation.cancelled() => false,
                succeeded = prefetch => succeeded,
            };
            reservation.complete(succeeded);
        });
    }
}

pub(super) fn build_query_from_key(key: &CacheKey) -> Result<Message> {
    use hickory_proto::rr::Name;
    let fqdn = Name::from_ascii(format!("{}.", key.domain))
        .map_err(|error| DnsError::InvalidQuery(error.to_string()))?;
    let mut query = Message::new(0, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = key.flags.contains(QueryFlags::RECURSION_DESIRED);
    query.metadata.checking_disabled = key.flags.contains(QueryFlags::CHECKING_DISABLED);
    if key.flags.contains(QueryFlags::DNSSEC_OK) {
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        query.set_edns(edns);
    }
    query.add_query(Query::query(fqdn, key.qtype));
    Ok(query)
}
