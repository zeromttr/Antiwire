//! Bench-only entry points.
//!
//! Compiled behind the `bench-internals` feature so the `dns_hot_path` bench
//! can drive the real request handler and the Windows socket-table capture
//! without widening the crate's normal API.

mod attribution;
mod listener;
mod upstream;
mod verdicts;

use std::sync::Arc;
use std::time::{Duration, Instant};

use antiwire_policy::RuleEngine;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{rdata, Name, RData, Record, RecordType};

use crate::block::DnsQueryContext;
use crate::listener::Transport;
use crate::messages::encode_message;
use crate::port_mapper::Scans;
use crate::query_engine::{EngineServices, QueryEngine};
use crate::response_cache::{CacheKey, QueryFlags, ResponseCache};
use crate::service::{answer_locally, parse, Reply};
use crate::settings::DnsConfig;

/// Runs the benchmark groups named on the command line, or every default group.
///
/// Groups: `hot` (handler cache hit, first read of an answer's addresses, and
/// socket snapshot), `attribution`
/// (owner lookups on the reply path), `listener`
/// (loopback socket loops), `upstream` (mock-upstream failover), `failover`
/// (a blocked primary tier with a healthy fallback), `verdicts` (saved AI
/// verdicts rewritten by a settings change), and the opt-in `upstream-live`
/// (real providers; needs network access).
pub fn run() {
    let groups: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| !arg.starts_with("--"))
        .collect();
    let wanted = |group: &str| {
        if groups.is_empty() {
            group != "upstream-live"
        } else {
            groups.iter().any(|name| name == group)
        }
    };
    if wanted("hot") {
        measure_production_cache_hit();
        measure_cold_hint_extraction();
        #[cfg(windows)]
        crate::port_mapper::run_snapshot_benchmark();
    }
    if wanted("attribution") {
        attribution::run();
    }
    if wanted("listener") {
        listener::run();
    }
    if wanted("upstream") {
        upstream::run();
    }
    if wanted("failover") {
        upstream::run_failover();
    }
    if wanted("verdicts") {
        verdicts::run();
    }
    if wanted("upstream-live") {
        upstream::run_live();
    }
}

/// The sample `permille` thousandths of the way through `sorted` (500 is the
/// median, 1000 the maximum), or `None` when there are no samples.
fn percentile(sorted: &[Duration], permille: usize) -> Option<Duration> {
    sorted
        .get(sorted.len().saturating_sub(1) * permille / 1_000)
        .copied()
}

fn edns_with(dnssec_ok: bool, max_payload: u16) -> Edns {
    let mut edns = Edns::new();
    edns.set_dnssec_ok(dnssec_ok);
    edns.set_max_payload(max_payload);
    edns
}

/// Measures the production cache-hit path the listeners take after parsing,
/// including response encoding, for one-answer and many-answer entries, and
/// then with a hint sink installed, as the daemon always has one. Entries are
/// ten seconds old, so every hit counts its TTLs down; the `first_second` rows
/// time an entry served before its first second is up, which sends the stored
/// records as they are.
fn measure_production_cache_hit() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("bench runtime");
    // A socket that stays bound, so the hint's owner lookup is answered from
    // the socket-table snapshot and what is timed is the hint itself.
    let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("client socket");
    let client = client.local_addr().expect("client address");
    runtime.block_on(async {
        for answer_count in [1u8, 100] {
            let answers = (0..answer_count)
                .map(|index| a_record(HIT_NAME, index))
                .collect();
            time_cache_hits(
                &format!("answers={answer_count}"),
                answers,
                None,
                "127.0.0.1:53000".parse().expect("client address"),
                AGED,
            );
        }
        let cname_answers = cname_chain_answers();
        let sink = || Some(Arc::new(attribution::NoopSink) as Arc<dyn crate::DnsHintSink>);
        let one_answer = || vec![a_record(HIT_NAME, 0)];
        for (label, answers, hint_sink, age) in [
            (
                "cname_hops=3 addresses=4",
                cname_answers.clone(),
                None,
                AGED,
            ),
            ("hint_sink answers=1", one_answer(), sink(), AGED),
            (
                "hint_sink cname_hops=3 addresses=4",
                cname_answers.clone(),
                sink(),
                AGED,
            ),
            (
                "hint_sink first_second answers=1",
                one_answer(),
                sink(),
                Duration::ZERO,
            ),
            (
                "hint_sink first_second cname_hops=3 addresses=4",
                cname_answers,
                sink(),
                Duration::ZERO,
            ),
        ] {
            time_cache_hits(label, answers, hint_sink, client, age);
        }
    });
}

/// Three CNAME hops to four addresses, as a CDN answers: the hint has to
/// follow the chain to know which addresses belong to the name.
fn cname_chain_answers() -> Vec<Record> {
    let chain = [
        "a.cdn.perf.example.",
        "b.cdn.perf.example.",
        "edge.cdn.perf.example.",
    ];
    let mut answers = Vec::new();
    let mut owner = HIT_NAME;
    for target in chain {
        answers.push(Record::from_rdata(
            Name::from_ascii(owner).expect("cname owner"),
            300,
            RData::CNAME(rdata::CNAME(
                Name::from_ascii(target).expect("cname target"),
            )),
        ));
        owner = target;
    }
    answers.extend((0..4).map(|index| a_record(owner, index)));
    answers
}

/// Measures reading an answer's addresses for the first time, which a cache
/// hit does once per entry and second and then reuses: an answer that reaches
/// its addresses through a CNAME chain, and one that holds them directly.
/// Both carry records that are not the name's own, as a real answer's
/// additional section does: TXT records and other hosts' glue.
fn measure_cold_hint_extraction() {
    const BATCH_SIZE: u32 = 20_000;
    const UNRELATED: u8 = 12;
    let unrelated: Vec<Record> = (0..UNRELATED)
        .flat_map(|index| {
            let host = format!("ns{index}.provider.example.");
            [
                Record::from_rdata(
                    Name::from_ascii(&host).expect("txt owner"),
                    300,
                    RData::TXT(
                        rdata::TXT::try_new([b"v=spf1 -all".as_slice()].into_iter())
                            .expect("txt rdata"),
                    ),
                ),
                a_record(&host, index),
            ]
        })
        .collect();
    let direct = (0..4).map(|index| a_record(HIT_NAME, index)).collect();
    for (label, answers) in [
        ("cname_hops=3 addresses=4", cname_chain_answers()),
        ("address_only addresses=4", direct),
    ] {
        let mut message = Message::response(0, OpCode::Query);
        message.add_query(Query::query(
            Name::from_ascii(HIT_NAME).expect("query name"),
            RecordType::A,
        ));
        message.answers = answers;
        message.additionals.clone_from(&unrelated);
        let extract =
            || crate::answers::answered_addresses(&message, &message.answers, &message.additionals);
        assert_eq!(
            extract().expect("addresses").addresses.len(),
            4,
            "only the name's own addresses"
        );
        let mut samples = Vec::with_capacity(9);
        for _ in 0..9 {
            let start = Instant::now();
            for _ in 0..BATCH_SIZE {
                std::hint::black_box(extract());
            }
            samples.push(start.elapsed().as_nanos() / u128::from(BATCH_SIZE));
        }
        samples.sort_unstable();
        println!(
            "cold_hint_extraction {label} unrelated={} batches=9 queries_per_batch={BATCH_SIZE} ns/query median={} min={} max={}",
            unrelated.len(),
            samples[4],
            samples[0],
            samples[8]
        );
    }
}

const HIT_NAME: &str = "cache.perf.example.";

/// How old the entry of an aged row is when it is seeded.
const AGED: Duration = Duration::from_secs(10);

fn a_record(name: &str, index: u8) -> Record {
    Record::from_rdata(
        Name::from_ascii(name).expect("answer name"),
        300,
        RData::A(rdata::A(std::net::Ipv4Addr::new(192, 0, 2, index))),
    )
}

/// Times cache hits for an entry holding `answers`, seeded `age` old, asked
/// from `client` with `hint_sink` installed. With no age the entry is seeded
/// again before every batch, so each batch is served in its first second.
fn time_cache_hits(
    label: &str,
    answers: Vec<Record>,
    hint_sink: Option<Arc<dyn crate::DnsHintSink>>,
    client: std::net::SocketAddr,
    age: Duration,
) {
    const BATCH_SIZE: u32 = 20_000;
    let stub = Arc::new(
        QueryEngine::try_new(
            RuleEngine::new(),
            &DnsConfig {
                upstreams: vec!["127.0.0.1:1".to_owned()],
                ..DnsConfig::default()
            },
            EngineServices::default(),
        )
        .expect("dns stub"),
    );
    if let Some(sink) = hint_sink {
        stub.set_hint_sink(sink);
    }
    let mut query = Message::new(0xCAFE, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("CaChE.PeRf.example.").expect("query name"),
        RecordType::A,
    ));
    query.edns = Some(edns_with(false, 4096));
    // Parsed from the wire, as the listener would.
    let wire = encode_message(&query).expect("encode query");
    let (request, questions) = parse(&wire).expect("parse request");
    let mut response = Message::response(0, OpCode::Query);
    response.metadata.recursion_available = true;
    response.queries.clone_from(&query.queries);
    response.edns.clone_from(&query.edns);
    let answer_count = answers.len();
    response.answers = answers;
    let key = CacheKey::from_query("cache.perf.example", RecordType::A, 1)
        .with_flags(QueryFlags::from_request(&query));
    let seed = || -> Instant {
        let mut cached = ResponseCache::entry_from_message(&response, false).expect("cache entry");
        cached.cached_at = Instant::now().checked_sub(age).expect("cache age");
        let cached_at = cached.cached_at;
        stub.response_cache().insert(key.clone(), cached);
        cached_at
    };
    let mut cached_at = seed();
    let hit = || -> Reply {
        let context = DnsQueryContext {
            client_addr: client.ip(),
            client_port: client.port(),
            transport: Transport::Udp,
            received_at: Instant::now(),
        };
        answer_locally(&stub, &request, questions, context, Scans::Here)
            .ok()
            .flatten()
            .expect("seeded name is a cache hit")
    };
    for _ in 0..100 {
        std::hint::black_box(hit());
    }
    let mut samples = Vec::with_capacity(9);
    for _ in 0..9 {
        if age.is_zero() {
            cached_at = seed();
        }
        let oldest_ttl =
            300u32.saturating_sub(u32::try_from(cached_at.elapsed().as_secs()).unwrap_or(u32::MAX));
        let start = Instant::now();
        let mut last = None;
        for _ in 0..BATCH_SIZE {
            last = Some(std::hint::black_box(hit()));
        }
        samples.push(start.elapsed().as_nanos() / u128::from(BATCH_SIZE));
        // Decode outside the measured region; validate each batch's
        // final response still preserves the production cache contract.
        let reply = last.expect("reply");
        let decoded = Message::from_vec(reply.bytes()).expect("valid response");
        assert_eq!(decoded.metadata.id, query.metadata.id);
        assert_eq!(decoded.queries, query.queries);
        assert_eq!(decoded.metadata.response_code, ResponseCode::NoError);
        assert_eq!(decoded.answers.len(), answer_count);
        let newest_ttl =
            300u32.saturating_sub(u32::try_from(cached_at.elapsed().as_secs()).unwrap_or(u32::MAX));
        assert!(decoded
            .answers
            .iter()
            .all(|record| (newest_ttl..=oldest_ttl).contains(&record.ttl)));
    }
    samples.sort_unstable();
    println!(
        "production_cache_hit {label} batches=9 queries_per_batch={BATCH_SIZE} ns/query median={} min={} max={}",
        samples[4], samples[0], samples[8]
    );
}
