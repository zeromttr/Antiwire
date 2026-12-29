//! The synchronous path: everything answered without upstream I/O — request
//! validation, policy blocks, special-use names, cache hits, and fail-fast
//! SERVFAILs while every upstream is down.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use antiwire_policy::{DomainBlockSource, PolicyEngine, Verdict};
use antiwire_tuning::{DNS_FAIL_FAST_REPLY_BUDGET, DNS_FAIL_FAST_REPLY_WINDOW};
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use tracing::warn;

use super::QueryEngine;
use super::gates::GatesLocal;
use super::request::{PreparedQuery, parse_query, validate_request};
use super::response::{PreparedResponse, prepare_cached_message, prepare_uncached_message};
use crate::ai::PostResponseWork;
use crate::block::{BlockResponseMode, build_block_response};
use crate::messages::{
    build_any_response, build_empty_response, build_lookup_failure_response,
    build_servfail_response,
};
use crate::port_mapper::QueryClient;
use crate::provider_block::DNS_PROVIDER_BLOCK_LABEL;
use crate::query_context::{DnsQueryContext, Transport};
use crate::response_cache::{
    CacheKey, CacheProbe, CachedAnswer, QueryFlags, ServedAnswer, Withheld,
};
use crate::upstream::LookupFailure;

pub(super) enum CoreSyncOutcome {
    Response(Message, Option<PostResponseWork>),
    /// A cache hit carries only optional background work. With AI disabled,
    /// this stays a compact `None` and does not copy the inline domain key.
    Cached(ServedAnswer, Option<PostResponseWork>),
    Miss(PreparedQuery),
    /// Owed no reply: a UDP miss past the fail-fast reply budget.
    Dropped,
}

/// Caps the SERVFAILs answered for UDP misses while every upstream is down.
///
/// Each reply costs a send on the listener's receive loop. Under a flood of
/// uncached names, answering every one slows the loop until the socket
/// overflows and cached answers are dropped with the flood; dropping the
/// excess keeps the loop draining, as a full worker pool does when the
/// upstream is merely slow. Ordinary traffic stays far below the cap and still
/// fails fast.
pub(super) struct FailFastBudget {
    epoch: Instant,
    window: AtomicU64,
    used: AtomicU32,
    /// Queries dropped past the cap over the engine's lifetime.
    dropped: AtomicU64,
}

impl FailFastBudget {
    pub(super) fn new() -> Self {
        Self {
            epoch: Instant::now(),
            window: AtomicU64::new(0),
            used: AtomicU32::new(0),
            dropped: AtomicU64::new(0),
        }
    }

    /// Counts a query dropped past the cap and returns the running total.
    ///
    /// Logged at the first drop and then at every power of two, like the
    /// listener's other drop paths, so a sustained flood stays visible without
    /// a line per query.
    pub(super) fn note_drop(&self) -> u64 {
        let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
        if dropped.is_power_of_two() {
            warn!(
                dropped,
                budget = DNS_FAIL_FAST_REPLY_BUDGET,
                window_ms =
                    u64::try_from(DNS_FAIL_FAST_REPLY_WINDOW.as_millis()).unwrap_or(u64::MAX),
                "every dns upstream is down; dropping udp queries past the servfail budget"
            );
        }
        dropped
    }

    fn try_take(&self) -> bool {
        self.try_take_at(self.epoch.elapsed())
    }

    /// Fixed windows: a reset racing another taker can admit a few extra
    /// replies at a boundary, which is harmless for a flood guard.
    pub(super) fn try_take_at(&self, elapsed: Duration) -> bool {
        let window =
            u64::try_from(elapsed.as_millis() / DNS_FAIL_FAST_REPLY_WINDOW.as_millis().max(1))
                .unwrap_or(u64::MAX);
        let current = self.window.load(Ordering::Acquire);
        if current != window
            && self
                .window
                .compare_exchange(current, window, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            self.used.store(0, Ordering::Release);
        }
        self.used.fetch_add(1, Ordering::AcqRel) < DNS_FAIL_FAST_REPLY_BUDGET
    }
}

/// A block answered by an asynchronous gate on the miss path, with the
/// post-response work it carries.
pub(super) type GateBlock = (Message, Option<PostResponseWork>);

impl<P> QueryEngine<P>
where
    P: PolicyEngine + Send + Sync,
{
    pub(super) fn process_core(
        &self,
        request: &Message,
        client: Option<QueryClient<'_>>,
    ) -> CoreSyncOutcome {
        if let Some(rcode) = validate_request(request) {
            return CoreSyncOutcome::Response(build_empty_response(request, rcode), None);
        }

        let Ok(mut prepared) = parse_query(request) else {
            return CoreSyncOutcome::Response(build_servfail_response(request), None);
        };

        if let Some(decision) = self
            .policy
            .evaluate_normalized_domain_with_source(&prepared.cache_key.domain)
        {
            if decision.verdict == Verdict::Block {
                let response = self
                    .policy_block_response(request, &prepared, decision.source, client)
                    .unwrap_or_else(|| build_servfail_response(request));
                let post_ai = self.policy_block_post_work(&prepared, decision.source);
                return CoreSyncOutcome::Response(response, post_ai);
            }
            if decision.verdict == Verdict::Allow {
                // Explicit user allow rules override automatic AI blocking.
                prepared.explicit_allow = true;
            }
        }

        // After the rules, so a blocked name is still answered as blocked. Special-use
        // and classifier-unsupported names continue through existing handling without AI.
        if let Some(response) = self.synthesized_response(request, &prepared) {
            return CoreSyncOutcome::Response(response, None);
        }

        // The gates precede cache/prefetch/upstream access, or an answer
        // cached before a domain's date was known, or before proactive mode
        // was enabled, could bypass their block. The sync fast path stays free
        // of DB/network I/O: what memory decides is applied here, and only a
        // query a gate has to wait for moves to the async path.
        let learn = match self.gates_local(&prepared) {
            GatesLocal::Pass { learn } => learn,
            GatesLocal::Block(blocked) => {
                // The gate has just decided about the domain, so its block
                // carries no post-response work.
                let response = self
                    .gate_block_response(request, &prepared, client, &blocked)
                    .unwrap_or_else(|| build_servfail_response(request));
                return CoreSyncOutcome::Response(response, None);
            }
            GatesLocal::Pending => return CoreSyncOutcome::Miss(prepared),
        };

        // One probe answers every question the miss path asks of the cache:
        // a fresh answer, or the stale one a failure would serve. Probing
        // again for the stale entry cost the receive loop a second lookup on
        // every miss while the upstreams are down.
        let probe = if prepared.cache_eligible {
            self.probe_cache(&prepared.cache_key)
        } else {
            CacheProbe::Miss
        };
        let answer = match probe {
            CacheProbe::Fresh(answer) => answer,
            CacheProbe::Stale(stale) => {
                return self.miss_outcome(request, prepared, Some(stale), client);
            }
            CacheProbe::Miss => return self.miss_outcome(request, prepared, None, client),
        };
        let post_ai = prepared.post_work_for_answer(&answer, learn);
        CoreSyncOutcome::Cached(self.serve(client, &prepared, answer), post_ai)
    }

    /// What becomes of a query the cache has no fresh answer for. `stale` is
    /// the stale entry the probe found, which a failure may still serve.
    fn miss_outcome(
        &self,
        request: &Message,
        prepared: PreparedQuery,
        stale: Option<CachedAnswer>,
        client: Option<QueryClient<'_>>,
    ) -> CoreSyncOutcome {
        if prepared.cache_eligible && self.response_cache.failure_held(&prepared.cache_key) {
            return self.held_failure_outcome(request, &prepared, stale, client);
        }
        if self.miss_would_fail_fast(&prepared, stale.is_some()) {
            // Answered or dropped here instead of on a task per query;
            // see `FailFastBudget`.
            let udp = client.is_some_and(|client| client.context.transport == Transport::Udp);
            if udp && !self.fail_fast_replies.try_take() {
                self.fail_fast_replies.note_drop();
                return CoreSyncOutcome::Dropped;
            }
            return CoreSyncOutcome::Response(
                build_lookup_failure_response(request, LookupFailure::Unreachable),
                None,
            );
        }
        CoreSyncOutcome::Miss(prepared)
    }

    /// The answer to a query this resolver makes up itself, whatever an upstream would say:
    /// one for a special-use name, or an `ANY` query. `None` for any other query.
    ///
    /// Special-use names are classified from the already-normalized question.
    fn synthesized_response(&self, request: &Message, prepared: &PreparedQuery) -> Option<Message> {
        let domain = &prepared.cache_key.domain;
        let dnssec_ok = prepared.cache_key.flags.contains(QueryFlags::DNSSEC_OK);
        if crate::special_use::asks_for_delegation_proof(domain, prepared.qtype, dnssec_ok) {
            return None;
        }
        let special_use =
            crate::special_use::classify_special_use_with(domain, self.answer_local_names);
        if special_use.is_none() && prepared.qtype != RecordType::ANY {
            return None;
        }
        let Some(question) = request.queries.first() else {
            return Some(build_servfail_response(request));
        };
        Some(match special_use {
            Some(kind) => crate::special_use::synthesize_special_use(
                &request.metadata,
                question,
                request.edns.as_ref(),
                kind,
                prepared.qtype,
            ),
            None => build_any_response(&request.metadata, question.clone()),
        })
    }

    /// Answers a name whose recent failure is still held, without asking
    /// upstream: `stale` at once (the RFC 8767 §5 failure recheck timer), or
    /// SERVFAIL from the cached failure (RFC 9520 §3.2).
    fn held_failure_outcome(
        &self,
        request: &Message,
        prepared: &PreparedQuery,
        stale: Option<CachedAnswer>,
        client: Option<QueryClient<'_>>,
    ) -> CoreSyncOutcome {
        match stale {
            Some(stale) => {
                let post_ai =
                    prepared.post_work_for_answer(&stale, self.ai_for(prepared).is_some());
                CoreSyncOutcome::Cached(self.serve(client, prepared, stale), post_ai)
            }
            None => CoreSyncOutcome::Response(
                build_lookup_failure_response(request, LookupFailure::Held),
                None,
            ),
        }
    }

    /// True when the miss path would answer SERVFAIL without trying upstream:
    /// every tier is down with no recovery attempt available, no stale answer
    /// would be served instead (`stale_available`), and there is no in-flight
    /// fetch to join — the recovery attempt itself may be resolving this very
    /// name.
    fn miss_would_fail_fast(&self, prepared: &PreparedQuery, stale_available: bool) -> bool {
        self.upstream.read().fails_fast()
            && !(prepared.cache_eligible
                && (stale_available || self.response_cache.fetch_in_flight(&prepared.cache_key)))
    }

    /// Takes the one reading of the clock that serving `answer` uses, and
    /// attributes the answer to `client` as that serve sends it.
    ///
    /// A name that was withheld is reported on every serve, as a policy block
    /// is, so each application that asks for it is named and not only the one
    /// whose query went upstream.
    pub(super) fn serve(
        &self,
        client: Option<QueryClient<'_>>,
        prepared: &PreparedQuery,
        answer: CachedAnswer,
    ) -> ServedAnswer {
        let served = answer.serve_at(Instant::now());
        let domain = &prepared.cache_key.domain;
        let Some(withheld) = served.cached.withheld else {
            self.note_client_hint(client, domain, &served);
            return served;
        };
        let (source, label) = match withheld {
            Withheld::Rebinding => ("dns_rebinding", None),
            Withheld::ByProvider => ("dns_provider", Some(DNS_PROVIDER_BLOCK_LABEL)),
        };
        self.block_signals.signal_block(
            domain,
            prepared.qtype,
            Some(source),
            self.block_mode,
            client,
            || label.map(str::to_owned).into_iter().collect(),
        );
        self.record_block_resolution(domain, served.cached.message());
        served
    }

    /// Probes the cache, reserving a fresh answer's near-expiry prefetch,
    /// without policy work.
    pub(super) fn probe_cache(&self, cache_key: &CacheKey) -> CacheProbe {
        // Stale entries must attempt a foreground refresh before being served.
        // Do not let a background prefetch take ownership of that miss: it has
        // separate admission limits and could delay the foreground request.
        let probe = self.response_cache.probe(cache_key);
        if let CacheProbe::Fresh(answer) = &probe
            && answer.should_prefetch()
            && let Some(reservation) = self.response_cache.try_reserve_prefetch(cache_key)
        {
            self.spawn_prefetch(cache_key.clone(), reservation);
        }
        probe
    }

    /// Returns a policy, special-use, or cached response without upstream I/O.
    ///
    /// A miss hands back the parsed query so [`Self::handle_parsed_miss`] can
    /// finish it without parsing or evaluating policy a second time. `None`
    /// means the query is owed no reply (see `FailFastBudget`).
    pub(crate) fn try_handle_parsed_sync(
        &self,
        request: &Message,
        client: Option<QueryClient<'_>>,
    ) -> std::result::Result<Option<PreparedResponse>, PreparedQuery> {
        match self.process_core(request, client) {
            CoreSyncOutcome::Response(message, post_ai) => {
                Ok(Some(prepare_uncached_message(message, post_ai)))
            }
            CoreSyncOutcome::Cached(answer, post_ai) => {
                Ok(Some(prepare_cached_message(answer, request, post_ai)))
            }
            CoreSyncOutcome::Miss(prepared) => Err(prepared),
            CoreSyncOutcome::Dropped => Ok(None),
        }
    }

    /// Answers a policy block, reporting the rule or blocklists that matched.
    pub(super) fn policy_block_response(
        &self,
        request: &Message,
        prepared: &PreparedQuery,
        source: Option<DomainBlockSource>,
        client: Option<QueryClient<'_>>,
    ) -> Option<Message> {
        let domain = &prepared.cache_key.domain;
        self.block_response(
            request,
            domain,
            prepared.qtype,
            source.map(DomainBlockSource::as_str),
            client,
            || {
                let matching = if source == Some(DomainBlockSource::Blocklist) {
                    self.policy.matching_normalized_blocklists(domain)
                } else {
                    Vec::new()
                };
                source
                    .map(|source| source.reported_blocklist_names(matching))
                    .unwrap_or_default()
            },
        )
    }

    /// Post-response classification for a policy block. Only blocklist
    /// matches are classified: the blocked response is sent first, and the
    /// domain is classified in the background only if no decision exists. A
    /// user's own rule needs no classification.
    fn policy_block_post_work(
        &self,
        prepared: &PreparedQuery,
        source: Option<DomainBlockSource>,
    ) -> Option<PostResponseWork> {
        (source == Some(DomainBlockSource::Blocklist) && self.ai_for(prepared).is_some())
            .then(|| prepared.post_work())
    }

    /// Settles an asynchronous gate's decision against policy as it stands
    /// once the gate is done waiting.
    ///
    /// Policy may change while a gate awaits a lookup, and a rule added
    /// meanwhile wins: a new allow resolves normally (`None`), and a new block
    /// keeps its own attribution and post-response work, as it would have
    /// without the gate. Without a matching rule, `gate_block` decides; a
    /// gate's own block carries no post-response work, because the gate has
    /// just decided about the domain.
    pub(super) fn recheck_policy_after_gate(
        &self,
        request: &Message,
        prepared: &PreparedQuery,
        context: Option<&DnsQueryContext>,
        gate_block: impl FnOnce() -> Option<Message>,
    ) -> Option<GateBlock> {
        let Some(decision) = self
            .policy
            .evaluate_normalized_domain_with_source(&prepared.cache_key.domain)
        else {
            return gate_block().map(|block| (block, None));
        };
        match decision.verdict {
            Verdict::Allow => None,
            // A block that cannot be built still blocks: `None` here would
            // mean "resolve upstream".
            Verdict::Block => Some((
                self.policy_block_response(
                    request,
                    prepared,
                    decision.source,
                    context.map(QueryClient::scanned_here),
                )
                .unwrap_or_else(|| build_servfail_response(request)),
                self.policy_block_post_work(prepared, decision.source),
            )),
        }
    }

    pub(super) fn block_response<F>(
        &self,
        request: &Message,
        normalized: &str,
        qtype: RecordType,
        source: Option<&'static str>,
        client: Option<QueryClient<'_>>,
        resolve_blocklist_names: F,
    ) -> Option<Message>
    where
        F: FnOnce() -> Vec<String>,
    {
        self.block_signals.signal_block(
            normalized,
            qtype,
            source,
            self.block_mode,
            client,
            resolve_blocklist_names,
        );
        let question = request.queries.first().cloned()?;
        let response = build_block_response(
            &request.metadata,
            question,
            request.edns.as_ref(),
            self.block_mode,
            self.custom_block_ip,
        )
        .ok()?;
        if matches!(
            self.block_mode,
            BlockResponseMode::Sinkhole | BlockResponseMode::Custom
        ) {
            self.record_block_resolution(normalized, &response);
        }
        Some(response)
    }
}
