//! Tests for the response cache module tree.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use antiwire_tuning::{
    DNS_MAX_UPSTREAM_TTL_SECONDS, DNS_MIN_UPSTREAM_TTL_SECONDS, DNS_NEGATIVE_ANSWER_TTL_SECONDS,
    DNS_PREFETCH_FRACTION, DNS_RESPONSE_CACHE_BYTE_CAP, DNS_RESPONSE_CACHE_HARD_CAP,
    DNS_RESPONSE_CACHE_MAX_ENTRY_BYTES, DNS_STALE_ANSWER_TTL_SECONDS,
};

use hickory_proto::op::Message;
use hickory_proto::rr::{RData, RecordType};

use crate::answers::AnswerHint;
use crate::upstream::LookupFailure;
use crate::{DnsError, Result};

use super::coalesce::InflightState;
use super::entry::{AnswerExpiry, cache_entry_weight};
use super::prefetch::PrefetchBackoff;
use super::*;
use hickory_proto::op::{MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, Record, rdata};
use tokio::sync::Semaphore;

fn sample_response() -> Message {
    let mut response = Message::new(0, MessageType::Response, OpCode::Query);
    response.metadata.response_code = ResponseCode::NoError;
    response.add_query(Query::query(
        Name::from_ascii("example.test.").expect("name"),
        RecordType::A,
    ));
    response.add_answer(Record::from_rdata(
        Name::from_ascii("example.test.").expect("name"),
        30,
        RData::A(rdata::A(std::net::Ipv4Addr::new(1, 2, 3, 4))),
    ));
    response
}

/// An entry for [`sample_response`], its answer good for `ttl` seconds.
fn entry_with_ttl(ttl: u32) -> CachedAnswer {
    let mut response = sample_response();
    response.answers[0].ttl = ttl;
    ResponseCache::entry_from_message(&response, false).expect("entry")
}

/// Test-local mirror of the query engine's generation-retry loop, built on
/// [`ResponseCache::resolve_once`]. Production owns this loop (and its
/// per-attempt upstream re-acquisition) in the query engine.
async fn resolve_with_retry<F, Fut>(
    cache: &ResponseCache,
    key: &CacheKey,
    generation_at_start: u64,
    init: F,
) -> Result<CachedAnswer>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<CachedAnswer>>,
{
    let mut generation = generation_at_start;
    let mut attempts_remaining = FETCH_GENERATION_ATTEMPTS;
    while attempts_remaining > 0 {
        attempts_remaining -= 1;
        match cache.resolve_once(key, generation, &init).await {
            SharedOutcome::Ready(Ok(entry)) => return Ok(entry),
            SharedOutcome::Ready(Err(error)) => {
                return Err(DnsError::Upstream(format!("{error:?}")));
            }
            SharedOutcome::GenerationRetired => generation = cache.current_generation(),
            SharedOutcome::Withdrawn => unreachable!("these fetches never withdraw"),
        }
    }
    Err(DnsError::Config("cache generation changed".to_owned()))
}

/// The regression this guards: an error was shared with every waiter whatever
/// the generation, though only answers were checked against it. A fetch that
/// failed because a network change took its sockets away was answered
/// SERVFAIL instead of retried over the new network.
#[tokio::test]
async fn an_error_from_a_retired_generation_is_retried_not_shared() {
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("reset-mid-fetch.test", RecordType::A);
    let outcome = cache
        .resolve_once(&key, cache.current_generation(), &|| async {
            cache.bump_generation();
            Err::<CachedAnswer, _>(DnsError::Upstream("network unreachable".to_owned()))
        })
        .await;
    assert!(matches!(outcome, SharedOutcome::GenerationRetired));
}

/// The regression this guards: a bump emptied the in-flight map but left every
/// caller already waiting on a fetch of the retired generation, the one running
/// it and those coalesced onto it, waiting until the old network answered or
/// the query deadline ran out. A fetch here never ends, as one to a blackholed
/// upstream does not, so only the bump can end the wait. Every waiter must
/// leave on it, the fetch must be dropped, and no waiter may start it again.
#[tokio::test]
async fn retiring_a_generation_wakes_every_waiter_on_its_fetch() {
    struct OnDrop(Arc<AtomicBool>);
    impl Drop for OnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let cache = ResponseCache::new();
    let key = CacheKey::from_query("blackholed.test", RecordType::A);
    let generation = cache.current_generation();
    let fetches = AtomicUsize::new(0);
    let abandoned = Arc::new(AtomicBool::new(false));
    let stalled = || {
        fetches.fetch_add(1, Ordering::SeqCst);
        let on_drop = OnDrop(Arc::clone(&abandoned));
        async move {
            let _on_drop = on_drop;
            std::future::pending::<Result<CachedAnswer>>().await
        }
    };

    let leader = cache.resolve_once(&key, generation, &stalled);
    let follower = cache.resolve_once(&key, generation, &stalled);
    tokio::pin!(leader, follower);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut leader)
            .await
            .is_err(),
        "the fetch is in flight"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut follower)
            .await
            .is_err(),
        "the follower joins the fetch"
    );

    cache.bump_generation();
    let (leader, follower) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(leader, follower)
    })
    .await
    .expect("the bump wakes every waiter");

    assert!(matches!(leader, SharedOutcome::GenerationRetired));
    assert!(matches!(follower, SharedOutcome::GenerationRetired));
    assert!(
        abandoned.load(Ordering::SeqCst),
        "the fetch on the retired network is dropped"
    );
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        1,
        "no waiter takes the retired fetch over"
    );
    assert!(cache.inflight.is_empty());
}

#[tokio::test]
async fn a_completed_fetch_cannot_be_joined_while_an_earlier_waiter_is_asleep() {
    for withdrawn in [true, false] {
        check_completed_fetch(withdrawn).await;
    }
}

async fn check_completed_fetch(withdrawn: bool) {
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("withdrawn.test", RecordType::A);
    let generation = cache.current_generation();
    let release = Arc::new(tokio::sync::Notify::new());
    let background = {
        let release = Arc::clone(&release);
        move || {
            let release = Arc::clone(&release);
            async move {
                release.notified().await;
                if withdrawn {
                    Fetched::Withdrawn
                } else {
                    Fetched::Done(Err(LookupFailure::NoAnswer))
                }
            }
        }
    };
    let foreground = || async { ResponseCache::entry_from_message(&sample_response(), false) };

    let refresh = cache.resolve_once(&key, generation, &background);
    tokio::pin!(refresh);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut refresh)
            .await
            .is_err(),
        "the refresh is in flight"
    );
    let joined = cache.resolve_once(&key, generation, &foreground);
    tokio::pin!(joined);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut joined)
            .await
            .is_err(),
        "a miss joins the refresh rather than fetching"
    );
    release.notify_one();
    let expected = |result| {
        matches!(
            (withdrawn, result),
            (true, SharedOutcome::Withdrawn) | (false, SharedOutcome::Ready(Err(_)))
        )
    };
    assert!(expected(refresh.await));

    let refetched = cache.resolve_once(&key, generation, &foreground).await;
    assert!(
        matches!(refetched, SharedOutcome::Ready(Ok(_))),
        "the next caller's own fetch runs"
    );
    assert!(expected(joined.await));
    assert!(cache.inflight.is_empty());
}

#[tokio::test]
async fn oversized_answers_are_served_but_not_retained() {
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("huge.test", RecordType::A);
    let generation = cache.current_generation();
    // 70 TXT records of 250 bytes encode to more than the 16 KiB limit.
    let mut oversized = sample_response();
    for _ in 0..70 {
        oversized.add_answer(Record::from_rdata(
            Name::from_ascii("example.test.").expect("name"),
            300,
            RData::TXT(
                rdata::TXT::try_new(["x".repeat(250).into_bytes()].into_iter()).expect("txt rdata"),
            ),
        ));
    }
    let encoded_len = oversized.to_vec().expect("encode").len();
    assert!(encoded_len > DNS_RESPONSE_CACHE_MAX_ENTRY_BYTES as usize);

    let entry = resolve_with_retry(&cache, &key, generation, || async {
        ResponseCache::entry_from_message(&oversized, false)
    })
    .await
    .expect("oversized answer is still returned to the client");

    assert!(!entry.cacheable);
    assert_eq!(entry.encoded_len, encoded_len);
    assert!(
        matches!(cache.probe(&key), CacheProbe::Miss),
        "oversized answer must not be retained"
    );
}

/// RFC 1035 §3.2.1: a TTL of zero allows an answer to be used only for the
/// transaction in progress.
#[tokio::test]
async fn an_answer_with_no_lifetime_is_served_but_not_retained() {
    let mut chain = sample_response();
    chain.add_answer(crate::test_support::a_record(
        "example.test.",
        0,
        std::net::Ipv4Addr::new(192, 0, 2, 1),
    ));
    for response in [chain, negative_response(0, 600), negative_response(600, 0)] {
        let cache = ResponseCache::new();
        let key = CacheKey::from_query("example.test", RecordType::A);
        let entry = resolve_with_retry(&cache, &key, cache.current_generation(), || async {
            ResponseCache::entry_from_message(&response, false)
        })
        .await
        .expect("the answer is still returned to the client");
        assert_eq!(entry.message().answers, response.answers);
        assert!(matches!(cache.probe(&key), CacheProbe::Miss));
        let later = entry.cached_at + Duration::from_secs(2);
        assert!(!entry.serve_at(later).stale, "it never was in the cache");
    }
}

#[test]
fn answers_within_the_entry_limit_stay_cacheable() {
    let entry = ResponseCache::entry_from_message(&sample_response(), false).expect("entry");
    assert!(entry.cacheable);
}

#[test]
fn cache_weight_enforces_byte_and_entry_bounds() {
    let entry = ResponseCache::entry_from_message(&sample_response(), false).expect("entry");
    let key = CacheKey::from_query("example.test", RecordType::A);
    let byte_cap = usize::try_from(DNS_RESPONSE_CACHE_BYTE_CAP).expect("positive byte cap");
    let hard_cap = usize::try_from(DNS_RESPONSE_CACHE_HARD_CAP).expect("positive hard cap");
    let minimum_weight = byte_cap.div_ceil(hard_cap);

    assert!(usize::try_from(cache_entry_weight(&key, &entry)).unwrap() >= minimum_weight);
    assert!(minimum_weight.saturating_mul(hard_cap) <= byte_cap);
    assert!(minimum_weight.saturating_mul(hard_cap + 1) > byte_cap);

    let long_key = CacheKey::from_query(&"x".repeat(4_096), RecordType::A);
    assert!(cache_entry_weight(&long_key, &entry) > cache_entry_weight(&key, &entry));
}

/// A record takes the same memory however few bytes it has in the packet, so
/// an answer of many short ones must not weigh as little as its packet.
#[test]
fn cache_weight_covers_every_parsed_record() {
    let key = CacheKey::from_query("example.test", RecordType::A);
    let mut response = sample_response();
    for host in 0..20 {
        response.add_answer(crate::test_support::a_record(
            "example.test.",
            30,
            std::net::Ipv4Addr::new(10, 0, 0, host),
        ));
    }
    let entry = ResponseCache::entry_from_message(&response, false).expect("entry");
    let weight = usize::try_from(cache_entry_weight(&key, &entry)).expect("weight fits");
    assert!(weight > entry.message().answers.len() * size_of::<Record>());
}

/// The parser sizes a section by its record count, which includes the OPT
/// record it then moves out of it.
#[test]
fn a_stored_answer_keeps_no_spare_record_slots() {
    let mut response = sample_response();
    response.edns = Some(crate::test_support::edns_with(false, 1232));
    let wire = response.to_vec().expect("encode");
    let message = Message::from_vec(&wire).expect("parse");
    assert!(message.additionals.capacity() > message.additionals.len());

    let entry = ResponseCache::entry_from_upstream(crate::upstream::UpstreamAnswer {
        message,
        encoded_len: Some(wire.len()),
    })
    .expect("entry");
    let stored = entry.message();
    for section in [&stored.answers, &stored.authorities, &stored.additionals] {
        assert_eq!(section.capacity(), section.len());
    }
}

#[tokio::test]
async fn coalesces_concurrent_misses() {
    let cache = Arc::new(ResponseCache::new());
    let key = CacheKey::from_query("example.test", RecordType::A);
    let generation = cache.current_generation();
    let calls = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::new();
    for _ in 0..10 {
        let cache = Arc::clone(&cache);
        let key = key.clone();
        let calls = Arc::clone(&calls);
        handles.push(tokio::spawn(async move {
            resolve_with_retry(&cache, &key, generation, || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    let message = sample_response();
                    ResponseCache::entry_from_message(&message, false)
                }
            })
            .await
        }));
    }

    for handle in handles {
        handle.await.expect("join").expect("resolve");
    }

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(cache.inflight.is_empty());
}

#[tokio::test]
async fn completed_failure_is_not_reused() {
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("retry.test", RecordType::A);
    let generation = cache.current_generation();

    let first = resolve_with_retry(&cache, &key, generation, || async {
        Err(DnsError::Upstream("transient failure".to_owned()))
    })
    .await;
    assert!(first.is_err());
    assert!(cache.inflight.is_empty());

    let second = resolve_with_retry(&cache, &key, generation, || async {
        ResponseCache::entry_from_message(&sample_response(), false)
    })
    .await;
    assert!(second.is_ok());
    assert!(cache.inflight.is_empty());
}

#[tokio::test]
async fn bump_during_fetch_refetches_under_new_generation() {
    let cache = Arc::new(ResponseCache::new());
    let key = CacheKey::from_query("generation.test", RecordType::A);
    let generation = cache.current_generation();
    let started = Arc::new(Semaphore::new(0));
    let release = Arc::new(Semaphore::new(0));
    let calls = Arc::new(AtomicU64::new(0));
    let task_cache = Arc::clone(&cache);
    let task_key = key.clone();
    let task_started = Arc::clone(&started);
    let task_release = Arc::clone(&release);
    let task_calls = Arc::clone(&calls);

    let task = tokio::spawn(async move {
        resolve_with_retry(&task_cache, &task_key, generation, move || {
            let started = Arc::clone(&task_started);
            let release = Arc::clone(&task_release);
            let calls = Arc::clone(&task_calls);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                started.add_permits(1);
                let _permit = release.acquire().await.expect("gate remains open");
                ResponseCache::entry_from_message(&sample_response(), false)
            }
        })
        .await
    });

    // Hold the first fetch open while the generation is retired beneath it.
    started.acquire().await.expect("fetch starts").forget();
    cache.bump_generation();
    // Both the discarded first attempt and the retry must pass the gate.
    release.add_permits(2);

    let entry = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("recovery completes")
        .expect("join")
        .expect("refetch under the new generation succeeds");

    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the retired attempt must be rerun exactly once"
    );
    assert_eq!(
        entry.encoded_len,
        sample_response().to_vec().expect("encode sample").len(),
        "served answer comes from the post-bump fetch"
    );
    assert!(
        matches!(cache.probe(&key), CacheProbe::Fresh(_)),
        "the recovered answer must be cached under the new generation"
    );
    assert!(cache.inflight.is_empty());
}

#[tokio::test]
async fn concurrent_waiters_recover_after_generation_bump() {
    let cache = Arc::new(ResponseCache::new());
    let key = CacheKey::from_query("waiters.test", RecordType::A);
    let generation = cache.current_generation();
    let started = Arc::new(Semaphore::new(0));
    let release = Arc::new(Semaphore::new(0));
    let calls = Arc::new(AtomicU64::new(0));

    let mut tasks = Vec::new();
    for _ in 0..3 {
        let cache = Arc::clone(&cache);
        let key = key.clone();
        let started = Arc::clone(&started);
        let release = Arc::clone(&release);
        let calls = Arc::clone(&calls);
        tasks.push(tokio::spawn(async move {
            resolve_with_retry(&cache, &key, generation, move || {
                let started = Arc::clone(&started);
                let release = Arc::clone(&release);
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    started.add_permits(1);
                    let _permit = release.acquire().await.expect("gate remains open");
                    ResponseCache::entry_from_message(&sample_response(), false)
                }
            })
            .await
        }));
    }

    // One permit per coalesced fetch: only each cell's initiator runs init.
    started
        .acquire()
        .await
        .expect("first fetch starts")
        .forget();
    cache.bump_generation();
    release.add_permits(4);
    started.acquire().await.expect("retry starts").forget();

    let callers = tasks.len();
    for task in tasks {
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("waiters recover")
            .expect("join")
            .expect("every waiter resolves under the new generation");
    }

    // Exactly how many fetches run depends on scheduler timing: a caller
    // polled only after the bump never sees the retired cell and spends
    // its first attempt on the stale-generation check. What matters is
    // that every caller recovers, the retired answer was rerun rather
    // than adopted, and no caller exceeds its retry budget.
    let attempts = usize::try_from(calls.load(Ordering::SeqCst)).expect("call count fits");
    assert!(
        attempts >= 2,
        "the retired fetch must be rerun under the new generation"
    );
    assert!(
        attempts <= callers * FETCH_GENERATION_ATTEMPTS,
        "each caller must respect the bounded retry budget"
    );
    assert!(matches!(cache.probe(&key), CacheProbe::Fresh(_)));
    assert!(cache.inflight.is_empty());
}

#[tokio::test]
async fn generation_flapping_exhausts_retry_budget() {
    let cache = Arc::new(ResponseCache::new());
    let key = CacheKey::from_query("flap.test", RecordType::A);
    let generation = cache.current_generation();
    let calls = Arc::new(AtomicU64::new(0));
    let bump_cache = Arc::clone(&cache);
    let task_calls = Arc::clone(&calls);

    // Every attempt retires itself by bumping the generation mid-fetch,
    // simulating a pathologically flapping network.
    let result = resolve_with_retry(&cache, &key, generation, move || {
        let bump_cache = Arc::clone(&bump_cache);
        let calls = Arc::clone(&task_calls);
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            bump_cache.bump_generation();
            ResponseCache::entry_from_message(&sample_response(), false)
        }
    })
    .await;

    assert!(
        matches!(result, Err(DnsError::Config(_))),
        "the exhausted budget must surface the historical sentinel error"
    );
    assert_eq!(
        usize::try_from(calls.load(Ordering::SeqCst)).expect("call count fits"),
        FETCH_GENERATION_ATTEMPTS,
        "the retry budget must bound refetches"
    );
    assert!(cache.inflight.is_empty(), "no cell may leak");
    assert!(
        matches!(cache.probe(&key), CacheProbe::Miss),
        "discarded attempts must never be cached"
    );
}

#[tokio::test]
async fn a_new_generation_never_adopts_a_stale_inflight_answer() {
    // Reproduces the window inside `bump_generation`: the counter has moved
    // but the in-flight map still holds the retired generation's cell, whose
    // fetch already completed. A caller arriving on the new generation must
    // re-fetch, not inherit the answer resolved over the old network.
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("stale-cell.test", RecordType::A);
    let stale = ResponseCache::entry_from_message(&sample_response(), false).expect("entry");
    let mut answer = sample_response();
    answer.answers[0].data = RData::A(rdata::A(std::net::Ipv4Addr::new(5, 6, 7, 8)));

    let retired = Arc::new(InflightState::first_waiter(cache.current_generation()));
    assert!(retired.result.set(SharedOutcome::Ready(Ok(stale))).is_ok());
    cache.generation.fetch_add(1, Ordering::AcqRel);
    cache.inflight.insert(key.clone(), retired);

    let fetched = Arc::new(AtomicU64::new(0));
    let entry = resolve_with_retry(&cache, &key, cache.current_generation(), || {
        let fetched = Arc::clone(&fetched);
        let answer = &answer;
        async move {
            fetched.fetch_add(1, Ordering::SeqCst);
            ResponseCache::entry_from_message(answer, false)
        }
    })
    .await
    .expect("new generation resolves");

    assert_eq!(fetched.load(Ordering::SeqCst), 1, "stale cell was adopted");
    assert_eq!(entry.message().answers[0].data, answer.answers[0].data);
    assert!(cache.inflight.is_empty());
}

#[tokio::test]
async fn cancelled_fetch_releases_inflight_cell() {
    let cache = Arc::new(ResponseCache::new());
    let key = CacheKey::from_query("cancel.test", RecordType::A);
    let generation = cache.current_generation();
    let started = Arc::new(Semaphore::new(0));
    let task_cache = Arc::clone(&cache);
    let task_started = Arc::clone(&started);

    let task = tokio::spawn(async move {
        resolve_with_retry(&task_cache, &key, generation, move || {
            let started = Arc::clone(&task_started);
            async move {
                started.add_permits(1);
                std::future::pending::<Result<CachedAnswer>>().await
            }
        })
        .await
    });

    started.acquire().await.expect("fetch starts").forget();
    task.abort();
    let _ = task.await;
    tokio::task::yield_now().await;
    assert!(cache.inflight.is_empty());
}

#[test]
fn bump_generation_invalidates_probe() {
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("example.test", RecordType::A);
    let message = sample_response();
    let entry = ResponseCache::entry_from_message(&message, false).expect("entry");
    cache.insert(key.clone(), entry);
    assert!(matches!(cache.probe(&key), CacheProbe::Fresh(_)));
    cache.bump_generation();
    assert!(matches!(cache.probe(&key), CacheProbe::Miss));
}

#[test]
fn probe_reports_stale_after_fresh_window() {
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("stale.test", RecordType::A);
    let message = sample_response();
    let mut entry = ResponseCache::entry_from_message(&message, false).expect("entry");
    entry.fresh_until = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("instant supports one second subtraction");
    entry.stale_until = Instant::now() + Duration::from_secs(60);
    cache.insert(key.clone(), entry);
    assert!(matches!(cache.probe(&key), CacheProbe::Stale(_)));
}

#[test]
fn negative_answers_do_not_serve_stale_after_failure() {
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("nx.test", RecordType::A);
    let mut response = sample_response();
    response.metadata.response_code = ResponseCode::NXDomain;
    let entry = ResponseCache::entry_from_message(&response, true).expect("entry");
    cache.insert(key.clone(), entry);
    assert!(cache.stale_after_failure(&key).is_none());
}

#[test]
fn stale_after_failure_returns_entry_within_grace() {
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("grace.test", RecordType::A);
    let message = sample_response();
    let mut entry = ResponseCache::entry_from_message(&message, false).expect("entry");
    entry.fresh_until = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("instant supports one second subtraction");
    entry.stale_until = Instant::now() + Duration::from_secs(60);
    cache.insert(key.clone(), entry);
    assert!(cache.stale_after_failure(&key).is_some());
}

#[test]
fn failed_prefetch_is_backed_off_and_success_clears_state() {
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("prefetch.test", RecordType::A);

    cache
        .try_reserve_prefetch(&key)
        .expect("first reservation")
        .complete(false);
    assert!(
        cache.try_reserve_prefetch(&key).is_none(),
        "failure must suppress an immediate retry"
    );
    {
        let state = cache.prefetch_backoff.get(&key).expect("backoff state");
        assert_eq!(state.failures, 1);
        cache.prefetch_backoff.insert(
            key.clone(),
            PrefetchBackoff {
                failures: state.failures,
                retry_after: Instant::now()
                    .checked_sub(Duration::from_millis(1))
                    .expect("instant supports subtraction"),
            },
        );
    }

    cache
        .try_reserve_prefetch(&key)
        .expect("retry after backoff")
        .complete(true);
    assert!(cache.prefetching.get(&key).is_none());
    assert!(cache.prefetch_backoff.get(&key).is_none());
}

/// RFC 2308 ┬º5: the negative TTL is `min(SOA.ttl, SOA.MINIMUM)`.
fn negative_response(soa_ttl: u32, minimum: u32) -> Message {
    let name = Name::from_ascii("example.test.").expect("name");
    let mut response = Message::new(0, MessageType::Response, OpCode::Query);
    response.metadata.response_code = ResponseCode::NXDomain;
    response.add_query(Query::query(name.clone(), RecordType::A));
    response.add_authority(Record::from_rdata(
        name.clone(),
        soa_ttl,
        RData::SOA(rdata::SOA::new(
            name.clone(),
            name,
            1,
            7200,
            3600,
            1_209_600,
            minimum,
        )),
    ));
    response
}

#[test]
fn negative_answers_use_the_soa_derived_ttl() {
    // Use the smaller SOA value, bounded at both ends.
    for (ttl, minimum, expected) in [
        (3600, 12, 12),
        (9, 3600, 9),
        (1, 1, DNS_MIN_UPSTREAM_TTL_SECONDS as u32),
        (86_400, 86_400, DNS_NEGATIVE_ANSWER_TTL_SECONDS),
    ] {
        assert_eq!(
            ResponseCache::message_ttl_seconds(&negative_response(ttl, minimum)),
            Some(expected),
            "{ttl}/{minimum}"
        );
    }
}

/// A zone that lets "does not exist" be remembered for half an hour kept a name unreachable
/// for that long after its record was created. Clients are handed the same limit, or they
/// would keep the answer for the zone's time themselves.
#[test]
fn a_negative_answer_is_held_and_handed_out_for_no_longer_than_the_negative_limit() {
    let upstream = negative_response(1800, 1800);
    assert_eq!(
        ResponseCache::message_ttl_seconds(&upstream),
        Some(DNS_NEGATIVE_ANSWER_TTL_SECONDS)
    );

    let entry = ResponseCache::entry_from_message(&upstream, true).expect("entry");
    let handed_out = entry.message();
    assert!(
        handed_out
            .authorities
            .iter()
            .all(|record| record.ttl == DNS_NEGATIVE_ANSWER_TTL_SECONDS)
    );
    let fresh_for = entry.fresh_until.saturating_duration_since(entry.cached_at);
    assert_eq!(
        fresh_for,
        Duration::from_secs(u64::from(DNS_NEGATIVE_ANSWER_TTL_SECONDS))
    );
}

#[test]
fn cname_chains_ending_in_nxdomain_or_nodata_use_negative_cache_rules() {
    let mut response = negative_response(300, 10);
    response.add_answer(Record::from_rdata(
        response.queries[0].name().clone(),
        300,
        RData::CNAME(rdata::CNAME(
            Name::from_ascii("missing.example.test.").expect("target"),
        )),
    ));

    for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
        response.metadata.response_code = code;
        let entry = ResponseCache::entry_from_upstream(crate::upstream::UpstreamAnswer {
            message: response.clone(),
            encoded_len: None,
        })
        .expect("negative entry");
        assert_eq!(entry.fresh_until - entry.cached_at, Duration::from_secs(10));
        assert_eq!(entry.fresh_until, entry.stale_until);
        assert!(!entry.serve_stale);
        assert_eq!(
            entry.message().answers[0].ttl,
            DNS_NEGATIVE_ANSWER_TTL_SECONDS
        );
        assert_eq!(
            entry.message().authorities[0].ttl,
            DNS_NEGATIVE_ANSWER_TTL_SECONDS
        );
    }

    // The cache floor can outlast the authority records.
    response.authorities[0].ttl = 1;
    let entry = ResponseCache::entry_from_message(&response, false).expect("entry");
    assert!(!entry.serve_stale);
    let now = entry.cached_at + Duration::from_secs(2);
    assert_eq!(ttls(entry.serve_at(now).authorities()), [1]);

    for qtype in [RecordType::CNAME, RecordType::ANY] {
        response.queries[0].set_query_type(qtype);
        assert_eq!(ResponseCache::message_ttl_seconds(&response), Some(300));
    }
}

#[test]
fn fresh_response_drops_expired_auxiliary_records() {
    let mut response = sample_response();
    response.add_additional(Record::from_rdata(
        Name::from_ascii("glue.example.test.").expect("name"),
        5,
        RData::A(rdata::A(std::net::Ipv4Addr::new(10, 0, 0, 1))),
    ));
    let mut entry = ResponseCache::entry_from_message(&response, false).expect("entry");
    entry.cached_at = Instant::now()
        .checked_sub(Duration::from_secs(10))
        .expect("instant supports subtraction");

    let served = serve(&entry);
    assert_eq!(ttls(served.answers()), [20]);
    assert_eq!(ttls(served.additionals()), [] as [u32; 0]);
}

fn serve(entry: &CachedAnswer) -> ServedAnswer {
    entry.clone().serve_at(Instant::now())
}

/// The TTL of each record `section` sends.
fn ttls(section: SentSection<'_>) -> Vec<u32> {
    section.iter().map(|sent| sent.ttl).collect()
}

fn hint(entry: &CachedAnswer) -> Option<AnswerHint> {
    serve(entry).hint()
}

/// A CNAME answer's hint is worked out once per elapsed second and shared by
/// the hits in it, and it is read from the sections those hits are sent.
#[test]
fn an_answer_hint_is_kept_for_the_second_it_was_read_in() {
    let mut response = sample_response();
    response.answers.clear();
    response.add_answer(Record::from_rdata(
        Name::from_ascii("example.test.").expect("name"),
        300,
        RData::CNAME(rdata::CNAME(
            Name::from_ascii("edge.example.test.").expect("target"),
        )),
    ));
    response.add_answer(Record::from_rdata(
        Name::from_ascii("edge.example.test.").expect("name"),
        300,
        RData::A(rdata::A(std::net::Ipv4Addr::new(10, 0, 0, 1))),
    ));
    // An address for the chain's target parked in the additional section,
    // with a TTL that runs out before the answer's does.
    response.add_additional(Record::from_rdata(
        Name::from_ascii("edge.example.test.").expect("name"),
        5,
        RData::A(rdata::A(std::net::Ipv4Addr::new(10, 0, 0, 2))),
    ));
    let message = Arc::new(response);
    let mut entry = ResponseCache::entry_from_message(&message, false).expect("entry");
    let first = hint(&entry).expect("hint");
    assert_eq!(
        first.addresses.len(),
        2,
        "unaged, both addresses: {first:?}"
    );
    assert_eq!(first.ttl_ms, 5_000);
    let again = hint(&entry).expect("hint");
    assert!(
        Arc::ptr_eq(&first.addresses, &again.addresses),
        "worked out once"
    );

    entry.cached_at = Instant::now()
        .checked_sub(Duration::from_secs(10))
        .expect("instant supports subtraction");
    let aged = hint(&entry).expect("hint");
    assert_eq!(
        *aged.addresses,
        [std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1))],
        "the expired additional is no longer sent, so it is no longer hinted"
    );
    assert_eq!(aged.ttl_ms, 290_000);
    let again = hint(&entry).expect("hint");
    assert!(
        Arc::ptr_eq(&aged.addresses, &again.addresses),
        "worked out once"
    );
}

#[test]
fn record_ttls_are_capped_at_the_cache_lifetime() {
    let max = DNS_MAX_UPSTREAM_TTL_SECONDS as u32;
    let mut response = sample_response();
    response.answers[0].ttl = 86_400;
    response.add_additional(Record::from_rdata(
        Name::from_ascii("glue.example.test.").expect("name"),
        86_400,
        RData::A(rdata::A(std::net::Ipv4Addr::new(10, 0, 0, 1))),
    ));

    for entry in [
        ResponseCache::entry_from_message(&response, false).expect("entry"),
        ResponseCache::entry_from_upstream(crate::upstream::UpstreamAnswer {
            message: response.clone(),
            encoded_len: None,
        })
        .expect("entry"),
    ] {
        let stored = entry.message();
        assert_eq!(stored.answers[0].ttl, max, "served within the first second");
        assert_eq!(stored.additionals[0].ttl, max);

        let mut aged_entry = entry.clone();
        aged_entry.cached_at = Instant::now()
            .checked_sub(Duration::from_secs(10))
            .expect("instant supports subtraction");
        assert_eq!(ttls(serve(&aged_entry).answers()), [max - 10]);
    }
}

#[test]
fn records_are_served_as_stored_within_the_first_second() {
    let mut response = sample_response();
    // Sent for this query only, so an aged serve would leave it out.
    response.add_additional(crate::test_support::a_record(
        "glue.example.test.",
        0,
        std::net::Ipv4Addr::new(10, 0, 0, 1),
    ));
    let entry = ResponseCache::entry_from_message(&response, false).expect("entry");
    let served = entry
        .clone()
        .serve_at(entry.cached_at + Duration::from_millis(999));
    assert_eq!(ttls(served.answers()), [30]);
    assert_eq!(ttls(served.additionals()), [0]);
}

#[test]
fn ttls_and_the_hint_count_down_with_each_elapsed_second() {
    let entry = ResponseCache::entry_from_message(&sample_response(), false).expect("entry");
    for (elapsed, ttl) in [(2, 28), (3, 27)] {
        let served = entry
            .clone()
            .serve_at(entry.cached_at + Duration::from_secs(elapsed));
        assert_eq!(ttls(served.answers()), [ttl]);
        assert_eq!(
            served.hint().expect("hint").ttl_ms,
            u64::from(ttl) * 1_000,
            "a later second must not reuse the hint of the one before"
        );
    }
}

#[test]
fn fresh_and_stale_serves_in_one_second_do_not_share_a_hint() {
    let mut entry = ResponseCache::entry_from_message(&sample_response(), false).expect("entry");
    // Older than its TTL, so a stale serve sends a different one.
    entry.cached_at = Instant::now()
        .checked_sub(Duration::from_secs(40))
        .expect("instant supports subtraction");
    entry.fresh_until = Instant::now() + Duration::from_secs(20);
    let fresh = hint(&entry).expect("fresh hint");
    entry.fresh_until = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("instant supports subtraction");
    let stale = hint(&entry).expect("stale hint");
    assert_eq!(fresh.ttl_ms, 1_000);
    assert_eq!(
        stale.ttl_ms,
        u64::from(DNS_STALE_ANSWER_TTL_SECONDS) * 1_000
    );
}

#[test]
fn minimum_cache_ttl_does_not_turn_a_positive_answer_into_nodata() {
    let mut response = sample_response();
    response.answers[0].ttl = 1;
    let mut entry = ResponseCache::entry_from_message(&response, false).expect("entry");
    entry.cached_at = Instant::now()
        .checked_sub(Duration::from_secs(2))
        .expect("instant supports subtraction");

    assert_eq!(ttls(serve(&entry).answers()), [1]);
}

/// RFC 8767 §4: each expired record of a stale answer goes out at the
/// recommended 30 s, not 1 s, so the client does not re-ask every second.
/// Records still within their TTL keep what is left of it.
#[test]
fn stale_response_serves_expired_records_at_the_stale_ttl() {
    let mut response = sample_response();
    response.add_additional(Record::from_rdata(
        Name::from_ascii("glue.example.test.").expect("name"),
        5,
        RData::A(rdata::A(std::net::Ipv4Addr::new(10, 0, 0, 1))),
    ));
    // Zero is not a TTL a stale record may have.
    response.add_additional(crate::test_support::a_record(
        "zero.example.test.",
        0,
        std::net::Ipv4Addr::new(10, 0, 0, 3),
    ));
    response.add_additional(Record::from_rdata(
        Name::from_ascii("long.example.test.").expect("name"),
        100,
        RData::A(rdata::A(std::net::Ipv4Addr::new(10, 0, 0, 2))),
    ));
    let mut entry = ResponseCache::entry_from_message(&response, false).expect("entry");
    entry.cached_at = Instant::now()
        .checked_sub(Duration::from_secs(40))
        .expect("instant supports subtraction");
    entry.fresh_until = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("instant supports subtraction");

    let served = serve(&entry);
    assert_eq!(ttls(served.answers()), [DNS_STALE_ANSWER_TTL_SECONDS]);
    assert_eq!(
        ttls(served.additionals()),
        [
            DNS_STALE_ANSWER_TTL_SECONDS,
            DNS_STALE_ANSWER_TTL_SECONDS,
            60
        ]
    );
}

#[test]
fn answerless_response_without_soa_is_held_for_the_negative_limit() {
    let mut response = negative_response(600, 600);
    response.authorities.clear();
    assert_eq!(
        ResponseCache::message_ttl_seconds(&response),
        Some(DNS_NEGATIVE_ANSWER_TTL_SECONDS)
    );
}

#[test]
fn answer_ttl_still_wins_over_any_authority_soa() {
    let mut response = sample_response();
    let name = Name::from_ascii("example.test.").expect("name");
    response.add_authority(Record::from_rdata(
        name.clone(),
        900,
        RData::SOA(rdata::SOA::new(
            name.clone(),
            name,
            1,
            7200,
            3600,
            1_209_600,
            900,
        )),
    ));
    // The 30s answer TTL, not the 900s SOA.
    assert_eq!(ResponseCache::message_ttl_seconds(&response), Some(30));
}

#[test]
fn short_ttl_entries_never_schedule_a_prefetch_while_fresh() {
    // A TTL under the prefetch floor must not collapse `prefetch_at` onto the
    // insertion instant ΓÇö that made every fresh hit spawn a background
    // refresh, so a popular low-TTL domain re-queried upstream continuously.
    let ttl = u32::try_from(DNS_MIN_UPSTREAM_TTL_SECONDS).expect("positive floor");
    let entry = entry_with_ttl(ttl);

    assert!(
        entry.prefetch_at >= entry.fresh_until,
        "short-TTL entry must expire rather than prefetch"
    );
    assert!(!entry.should_prefetch());
}

#[test]
fn long_ttl_entries_still_prefetch_shortly_before_expiry() {
    let entry = entry_with_ttl(600);

    assert!(entry.prefetch_at < entry.fresh_until, "lead time exists");
    assert!(!entry.should_prefetch(), "not yet due at insertion");

    let lead = entry.fresh_until - entry.prefetch_at;
    let expected = Duration::from_secs_f64(600.0 * DNS_PREFETCH_FRACTION);
    assert!(
        lead.abs_diff(expected) < Duration::from_millis(50),
        "lead {lead:?} tracks the configured fraction ({expected:?})"
    );
}

#[test]
fn should_prefetch_entries_near_expiry() {
    let message = sample_response();
    let mut entry = ResponseCache::entry_from_message(&message, false).expect("entry");
    entry.prefetch_at = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("instant supports one second subtraction");
    assert!(entry.should_prefetch());

    let fresh = ResponseCache::entry_from_message(&message, false).expect("entry");
    assert!(!fresh.should_prefetch());
}

#[test]
fn prefetch_reservation_coalesces_until_released() {
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("prefetch.test", RecordType::A);

    let reservation = cache.try_reserve_prefetch(&key).expect("first reservation");
    assert!(cache.try_reserve_prefetch(&key).is_none());

    reservation.complete(true);
    assert!(cache.try_reserve_prefetch(&key).is_some());
}

#[test]
fn old_prefetch_reservation_cannot_release_a_new_generation() {
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("prefetch-generation.test", RecordType::A);
    let old_reservation = cache.try_reserve_prefetch(&key).expect("old reservation");

    cache.bump_generation();
    let new_reservation = cache.try_reserve_prefetch(&key).expect("new reservation");
    drop(old_reservation);

    assert!(cache.try_reserve_prefetch(&key).is_none());
    new_reservation.complete(true);
    assert!(cache.try_reserve_prefetch(&key).is_some());
}

#[test]
fn failure_hold_stays_within_rfc_9520() {
    use antiwire_tuning::DNS_RESOLUTION_FAILURE_HOLD;
    assert!(
        DNS_RESOLUTION_FAILURE_HOLD.base >= Duration::from_secs(1),
        "RFC 9520 floor"
    );
    assert!(
        DNS_RESOLUTION_FAILURE_HOLD.cap <= Duration::from_secs(300),
        "RFC 9520 ceiling"
    );
}

#[tokio::test]
async fn a_held_failure_blocks_prefetch_and_clears_on_success() {
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("held.test", RecordType::A);
    assert!(!cache.failure_held(&key));

    cache.record_failure(&key, cache.current_generation());
    assert!(cache.failure_held(&key));
    assert!(
        cache.try_reserve_prefetch(&key).is_none(),
        "no outgoing query while a failure is held"
    );

    let outcome = cache
        .resolve_once(&key, cache.current_generation(), &|| async {
            ResponseCache::entry_from_message(&sample_response(), false)
        })
        .await;
    assert!(matches!(outcome, SharedOutcome::Ready(Ok(_))));
    assert!(
        !cache.failure_held(&key),
        "a successful fetch clears the hold"
    );
}

#[test]
fn failures_are_forgotten_with_their_network() {
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("moved.test", RecordType::A);
    let old = cache.current_generation();
    cache.record_failure(&key, old);
    cache.bump_generation();
    assert!(!cache.failure_held(&key), "a network change clears holds");

    cache.record_failure(&key, old);
    assert!(
        !cache.failure_held(&key),
        "a fetch over the retired network records nothing"
    );
}

#[test]
fn a_failure_with_a_stale_answer_holds_for_the_recheck_timer() {
    let cache = ResponseCache::new();
    let key = CacheKey::from_query("recheck.test", RecordType::A);
    let mut entry = ResponseCache::entry_from_message(&sample_response(), false).expect("entry");
    entry.fresh_until = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("instant supports subtraction");
    entry.stale_until = Instant::now() + Duration::from_secs(600);
    cache.insert(key.clone(), entry);

    cache.record_failure(&key, cache.current_generation());
    let hold = cache
        .failures
        .get(&key)
        .expect("failure recorded")
        .held_until
        .saturating_duration_since(Instant::now());
    assert!(
        hold > antiwire_tuning::DNS_RESOLUTION_FAILURE_HOLD.base
            && hold <= antiwire_tuning::DNS_STALE_FAILURE_RECHECK,
        "expected the RFC 8767 recheck timer, got {hold:?}"
    );
}

/// Moka reads `None` from an expiry callback as "never expire", so a past-due
/// entry must get zero, not `None`.
#[test]
fn a_past_due_entry_expires_at_once() {
    use moka::Expiry;

    let mut entry = ResponseCache::entry_from_message(&sample_response(), false).expect("entry");
    let now = Instant::now();
    entry.stale_until = now
        .checked_sub(Duration::from_secs(1))
        .expect("instant supports subtraction");
    let key = CacheKey::from_query("example.test", RecordType::A);

    assert_eq!(
        AnswerExpiry.expire_after_create(&key, &entry, now),
        Some(Duration::ZERO)
    );
    assert_eq!(
        AnswerExpiry.expire_after_update(&key, &entry, now, None),
        Some(Duration::ZERO)
    );
}

/// Any other value makes moka set the entry's timer again on every hit.
#[test]
fn a_read_leaves_the_expiry_as_it_is() {
    use moka::Expiry;

    let entry = entry_with_ttl(300);
    let key = CacheKey::from_query("example.test", RecordType::A);
    let now = entry.cached_at + Duration::from_secs(1);
    let remaining = Some(Duration::from_secs(7));
    assert_eq!(
        AnswerExpiry.expire_after_read(&key, &entry, now, remaining, entry.cached_at),
        remaining
    );
}
