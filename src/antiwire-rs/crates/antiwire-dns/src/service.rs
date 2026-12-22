//! The services that answer DNS queries for the loopback listeners.
//!
//! A query is answered in two steps. [`Resolve`] parses the raw wire and tries
//! to answer without upstream I/O — policy blocks and cache hits — returning
//! either an encoded reply or the state a [`Forward`] needs to finish the miss.
//! The listeners send local replies from the receive task and spawn a task only
//! for a miss, so this split is what keeps cache hits free of task creation.
//! Both services catch a panic in one query and answer it SERVFAIL; see
//! [`crate::query_guard`].
//!
//! Replies are encoded here rather than in the transports, so UDP and TCP share
//! one size limit and truncation rule.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use antiwire_policy::PolicyEngine;
use antiwire_tuning::{DNS_DEFAULT_UDP_PAYLOAD_SIZE, DNS_MAX_UDP_DATAGRAM_SIZE};
use hickory_proto::ProtoError;
use hickory_proto::op::{
    Edns, EmitAndCount, Header, HeaderCounts, Message, MessageType, Metadata, OpCode, ResponseCode,
    emit_message_parts,
};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder, EncodedSize};
use tracing::warn;

use crate::ai::{AiCoordinator, PostResponseWork};
use crate::block::DnsQueryContext;
use crate::listener::Transport;
use crate::port_mapper::{HandedOffLookups, QueryClient, Scans};
use crate::query_engine::QueryEngine;
#[cfg(test)]
use crate::query_engine::prepare_uncached_message;
use crate::query_engine::{PreparedQuery, PreparedResponse};
use crate::query_guard::{catch_query_panic, catch_sync_query_panic};
use crate::response_cache::SentSection;

/// One query as read off the wire, before parsing. The wire stays in the
/// listener's buffer: parsing copies out what the answer needs.
#[derive(Clone, Copy)]
pub(crate) struct Query<'a> {
    pub(crate) tcp: Option<&'a Arc<netmetrics::endpoint_owner::TcpConnection>>,
    pub(crate) wire: &'a [u8],
    pub(crate) src: SocketAddr,
    pub(crate) transport: Transport,
    /// Taken when the bytes arrived, so parsing counts against the client's
    /// query deadline.
    pub(crate) received_at: Instant,
}

/// What [`Resolve`] made of a query.
pub(crate) enum Answer<M> {
    /// Answered without upstream I/O; send it now.
    Local(Reply),
    /// Needs upstream; hand it to a [`Forward`] on its own task.
    Miss(M),
    /// Shorter than a DNS header, or a response rather than a query: no
    /// reply is owed.
    Ignored,
}

/// A query [`Resolve`] could not answer locally, carrying the parse and policy
/// work already done so [`Forward`] never repeats it.
pub(crate) struct Miss {
    request: Message,
    /// The question section as it arrived. The listener reuses its buffer
    /// before the reply is encoded, so the miss keeps a copy.
    questions: Box<[u8]>,
    context: DnsQueryContext,
    query: PreparedQuery,
}

/// A request's question section exactly as it arrived.
///
/// Replies echo it byte for byte, which keeps the client's casing for one
/// copy. Encoding the questions again would cost the encoder's compression
/// bookkeeping for every label.
#[derive(Clone, Copy)]
pub(crate) struct Questions<'a> {
    section: &'a [u8],
    count: usize,
}

impl EmitAndCount for Questions<'_> {
    fn emit(&mut self, encoder: &mut BinEncoder<'_>) -> Result<usize, ProtoError> {
        encoder.emit_vec(self.section)?;
        Ok(self.count)
    }
}

const QR: u8 = 0x80;

fn query_header(wire: &[u8]) -> Option<&[u8; Header::LEN]> {
    let header = wire.first_chunk::<{ Header::LEN }>()?;
    (header[2] & QR == 0).then_some(header)
}

/// Parses a query, and finds its question section in `wire`.
pub(crate) fn parse(wire: &[u8]) -> Option<(Message, Questions<'_>)> {
    query_header(wire)?;
    let request = Message::from_vec(wire).ok()?;
    let count = request.queries.len();
    let section = question_section(wire, count)?;
    Some((request, Questions { section, count }))
}

/// The `count` questions after the header of a message Hickory parsed: each
/// a name, ended by a zero-length label or a compression pointer, then its
/// type and class.
fn question_section(wire: &[u8], count: usize) -> Option<&[u8]> {
    const POINTER: u8 = 0xC0;
    const TYPE_AND_CLASS: usize = 4;
    let mut end = Header::LEN;
    for _ in 0..count {
        loop {
            let length = *wire.get(end)?;
            if length & POINTER == POINTER {
                // The reply copies these bytes but rewrites the header.
                let target = u16::from_be_bytes([length & !POINTER, *wire.get(end + 1)?]);
                if usize::from(target) < Header::LEN {
                    return None;
                }
                end += 2;
                break;
            }
            end += 1 + usize::from(length);
            if length == 0 {
                break;
            }
        }
        end += TYPE_AND_CLASS;
    }
    wire.get(Header::LEN..end)
}

/// An encoded reply and the work owed once a transport accepts it.
pub(crate) struct Reply {
    bytes: Vec<u8>,
    receipt: Receipt,
    /// Owner lookups handed off the receive loop that answered it, to run
    /// before it is sent: they may scan the socket tables, and must see the
    /// client's socket while the client still waits. Only UDP hands them off.
    lookups: Option<HandedOffLookups>,
}

impl Reply {
    #[cfg(test)]
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            receipt: Receipt(None),
            lookups: None,
        }
    }

    /// The lookups to run before this reply is sent, if it has any.
    pub(crate) fn take_lookups(&mut self) -> Option<HandedOffLookups> {
        self.lookups.take()
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn into_parts(self) -> (Vec<u8>, Receipt) {
        (self.bytes, self.receipt)
    }

    /// Call once the transport accepted the reply.
    pub(crate) fn delivered(self) {
        self.receipt.delivered();
    }
}

/// Post-response AI work, submitted only once the reply was accepted for
/// sending.
///
/// For UDP, acceptance cannot prove the client received it; it only rules out
/// a send that failed locally. Dropping a receipt without calling
/// [`Self::delivered`] discards the work, and DNS admission is never held for it.
pub(crate) struct Receipt(Option<(Arc<AiCoordinator>, PostResponseWork)>);

impl Receipt {
    pub(crate) fn delivered(self) {
        if let Some((ai, work)) = self.0 {
            ai.submit_post_response(&work);
        }
    }
}

/// Parses a query and answers it from policy or cache when no upstream I/O is
/// needed.
pub(crate) struct Resolve<P> {
    engine: Arc<QueryEngine<P>>,
}

impl<P> Resolve<P> {
    pub(crate) fn new(engine: Arc<QueryEngine<P>>) -> Self {
        Self { engine }
    }
}

impl<P> Resolve<P>
where
    P: PolicyEngine + Send + Sync + Unpin + 'static,
{
    /// Synchronous: nothing here waits on I/O, so the listeners call it on
    /// their receive task.
    pub(crate) fn resolve(&self, query: Query<'_>) -> Answer<Miss> {
        resolve_query(&self.engine, query)
    }
}

impl<P> Clone for Resolve<P> {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.engine))
    }
}

/// Parses `query` and answers it locally, or returns what its miss needs.
fn resolve_query<P>(engine: &QueryEngine<P>, query: Query<'_>) -> Answer<Miss>
where
    P: PolicyEngine + Send + Sync + Unpin + 'static,
{
    let Some((request, questions)) = parse(query.wire) else {
        return formerr(query.wire).map_or(Answer::Ignored, |bytes| {
            Answer::Local(Reply {
                bytes,
                receipt: Receipt(None),
                lookups: None,
            })
        });
    };
    let context = DnsQueryContext {
        tcp: query.tcp.cloned(),
        client_addr: query.src.ip(),
        client_port: query.src.port(),
        transport: query.transport,
        received_at: query.received_at,
    };
    // A UDP listener answers every datagram from one receive loop, so an owner
    // lookup that would scan the socket tables is handed to its reply instead.
    // A TCP connection has a task of its own and looks owners up where it is.
    let lookups = HandedOffLookups::default();
    let scans = match query.transport {
        Transport::Udp => Scans::HandedOff(&lookups),
        Transport::Tcp => Scans::Here,
    };
    let local = catch_sync_query_panic(query.transport, || {
        answer_locally(engine, &request, questions, &context, scans)
    });
    match local {
        Some(Ok(Some(mut reply))) => {
            reply.lookups = lookups.any();
            Answer::Local(reply)
        }
        Some(Ok(None)) => Answer::Ignored,
        Some(Err(query)) => Answer::Miss(Miss {
            request,
            questions: questions.section.into(),
            context,
            query,
        }),
        None => Answer::Local(servfail(&request, questions, query.transport)),
    }
}

/// Answers `request` from policy or cache, or returns the state its miss needs.
/// `None` means the query is owed no reply. An owner lookup that has to scan
/// the socket tables goes where `scans` says.
///
/// `try_handle_parsed_sync` evaluates policy *before* probing the cache, which is what
/// makes a newly added block rule take effect immediately without any cache
/// invalidation. That ordering must stay inside the engine.
pub(crate) fn answer_locally<P>(
    engine: &QueryEngine<P>,
    request: &Message,
    questions: Questions<'_>,
    context: &DnsQueryContext,
    scans: Scans<'_>,
) -> Result<Option<Reply>, PreparedQuery>
where
    P: PolicyEngine + Send + Sync + Unpin + 'static,
{
    let client = QueryClient { context, scans };
    let prepared = engine.try_handle_parsed_sync(request, Some(client))?;
    Ok(prepared.map(|prepared| {
        encode_prepared(request, questions, context.transport, prepared, || {
            engine.ai_coordinator()
        })
    }))
}

/// Finishes a [`Miss`] over upstream.
pub(crate) struct Forward<P> {
    engine: Arc<QueryEngine<P>>,
}

impl<P> Forward<P> {
    pub(crate) fn new(engine: Arc<QueryEngine<P>>) -> Self {
        Self { engine }
    }
}

impl<P> Clone for Forward<P> {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.engine))
    }
}

impl<P> Forward<P>
where
    P: PolicyEngine + Send + Sync + Unpin + 'static,
{
    /// Finishes `miss` over upstream. The future owns what it needs, so a
    /// listener can run it on a task of its own.
    pub(crate) fn answer(&self, miss: Miss) -> impl Future<Output = Reply> + Send + use<P> {
        let engine = Arc::clone(&self.engine);
        async move { answer_miss(&engine, miss).await }
    }
}

/// Finishes `miss` over upstream, answering SERVFAIL if that panics.
async fn answer_miss<P>(engine: &QueryEngine<P>, miss: Miss) -> Reply
where
    P: PolicyEngine + Send + Sync + Unpin + 'static,
{
    let Miss {
        request,
        questions,
        context,
        query,
    } = miss;
    let questions = Questions {
        section: &questions,
        count: request.queries.len(),
    };
    let answered = catch_query_panic(context.transport, async {
        let prepared = engine
            .handle_parsed_miss(&request, Some(&context), query, context.received_at)
            .await;
        encode_prepared(&request, questions, context.transport, prepared, || {
            engine.ai_coordinator()
        })
    })
    .await;
    answered.unwrap_or_else(|| servfail(&request, questions, context.transport))
}

/// FORMERR for a query whose header can be read but whose body cannot.
///
/// RFC 1035 §4.1.1 defines FORMERR for this, and RFC 6891 §6.1.1 requires it
/// for a query with more than one OPT record. Dropping the query instead
/// leaves the client waiting out its timeout. The reply is a bare header with
/// the transaction ID, opcode and RD bit copied and no sections, since the
/// question could not be read. A message marked as a response gets nothing,
/// and so does one shorter than a header.
fn formerr(wire: &[u8]) -> Option<Vec<u8>> {
    const OPCODE_AND_RD: u8 = 0x79;
    const RA: u8 = 0x80;
    let header = query_header(wire)?;
    let mut reply = vec![0; Header::LEN];
    reply[..2].copy_from_slice(&header[..2]);
    reply[2] = QR | (header[2] & OPCODE_AND_RD);
    reply[3] = RA | ResponseCode::FormErr.low();
    Some(reply)
}

/// SERVFAIL for a query whose handling panicked.
pub(crate) fn servfail(request: &Message, questions: Questions<'_>, transport: Transport) -> Reply {
    let mut metadata = Metadata::response_from_request(&request.metadata);
    metadata.response_code = ResponseCode::ServFail;
    Reply {
        bytes: encode(
            questions,
            transport,
            metadata,
            SentSection::EMPTY,
            SentSection::EMPTY,
            SentSection::EMPTY,
            response_edns(request.edns.as_ref(), None),
        ),
        receipt: Receipt(None),
        lookups: None,
    }
}

fn encode_prepared(
    request: &Message,
    questions: Questions<'_>,
    transport: Transport,
    mut prepared: PreparedResponse,
    ai: impl FnOnce() -> Option<Arc<AiCoordinator>>,
) -> Reply {
    let receipt = Receipt(
        prepared
            .take_post_ai()
            .and_then(|work| ai().map(|ai| (ai, work))),
    );

    // The OPT record is the one small copy left on a cache hit: the advertised
    // payload size must become the client's, and an OPT with no options clones
    // without touching the heap.
    let mut edns = response_edns(request.edns.as_ref(), prepared.edns());
    if prepared.stale() {
        // RFC 8914 §4.4: say the answer is stale. The cached OPT is shared,
        // so the option goes on this serve's copy.
        if let Some(edns) = edns.as_mut() {
            edns.options_mut().insert(crate::ede::build_ede_option(
                crate::ede::EDE_STALE_ANSWER,
                None,
            ));
        }
    }
    // A cache hit's records are borrowed from the cached parse tree.
    Reply {
        bytes: encode(
            questions,
            transport,
            prepared.metadata,
            prepared.answers(),
            prepared.authorities(),
            prepared.additionals(),
            edns,
        ),
        receipt,
        lookups: None,
    }
}

/// Encodes a reply with `metadata` as its header, capped at what the client
/// can receive.
///
/// The question section is the request's own, so the client's original casing
/// is echoed back without the byte-level fixup the cache path does.
///
/// A UDP response is capped at the client's advertised payload size, or at
/// the 512 bytes RFC 1035 §4.2.1 allows a client that sent no OPT record.
/// Hickory's encoder writes the records that fit and sets TC, so the client
/// retries over TCP. A response that cannot be encoded at all becomes a bare
/// SERVFAIL header.
fn encode(
    mut questions: Questions<'_>,
    transport: Transport,
    mut metadata: Metadata,
    mut answers: SentSection<'_>,
    mut authorities: SentSection<'_>,
    mut additionals: SentSection<'_>,
    mut edns: Option<Edns>,
) -> Vec<u8> {
    let max_size = match transport {
        Transport::Udp => edns
            .as_ref()
            .map_or_else(min_udp_payload_size, Edns::max_payload),
        Transport::Tcp => u16::MAX,
    };
    if let (Transport::Udp, Some(opt)) = (transport, edns.as_mut()) {
        // RFC 6891 §7: even a truncated reply needs the OPT. Its root
        // name and fixed fields take 11 bytes, each option adds code and length.
        let bare_opt_limit = max_size.saturating_sub(11);
        let with_options = opt
            .options()
            .options
            .iter()
            .fold(bare_opt_limit, |limit, (_, option)| {
                limit.saturating_sub(4).saturating_sub(option.len())
            });
        let required = Header::LEN + questions.section.len();
        if required > usize::from(with_options) {
            // Keep the extended RCODE and flags even if the options alone
            // would crowd out the question.
            opt.options_mut().options.clear();
            metadata.truncation = true;
            if required > usize::from(bare_opt_limit) {
                questions = Questions {
                    section: &[],
                    count: 0,
                };
            }
        }
    }

    let mut bytes = Vec::with_capacity(512);
    let emitted = {
        let mut encoder = BinEncoder::new(&mut bytes);
        // Hickory reserves the encoded OPT size after emitting the questions.
        // Pass the entire budget so the reservation is made exactly once.
        encoder.set_max_size(max_size);
        let result = emit_message_parts(
            &metadata,
            &mut questions,
            &mut answers,
            &mut authorities,
            &mut additionals,
            edns.as_ref(),
            None,
            &mut encoder,
        );
        // A partial record rolls back the encoder offset, not the Vec length.
        if encoder.len() > encoder.offset() {
            encoder.trim();
        }
        result
    };
    let Err(error) = emitted else {
        return bytes;
    };

    warn!(%error, "error encoding dns response; answering SERVFAIL");
    bytes.clear();
    let mut metadata = Metadata::new(metadata.id, MessageType::Response, OpCode::Query);
    metadata.response_code = ResponseCode::ServFail;
    let header = Header {
        metadata,
        counts: HeaderCounts::default(),
    };
    let mut encoder = BinEncoder::new(&mut bytes);
    if header.emit(&mut encoder).is_err() {
        bytes.clear();
    }
    bytes
}

/// Response OPT record, or `None` when the client sent none.
///
/// RFC 6891 forbids returning an OPT record to a client that did not send one —
/// which is also why [`crate::response_cache::QueryFlags`] keys the cache on it.
/// The advertised payload size is the client's, so the encoder truncates at
/// exactly what the client said it can receive.
///
/// When the prepared response carries an OPT of its own — an upstream answer, a
/// cache hit, or a policy block with its EDE option — that record is reused. An
/// error response built without one is given a synthesized OPT whose DO bit is
/// copied from the request, so the client's request for DNSSEC records is not
/// silently dropped.
pub(crate) fn response_edns(
    request_edns: Option<&Edns>,
    response_edns: Option<&Edns>,
) -> Option<Edns> {
    let request_edns = request_edns?;
    let mut edns = response_edns
        .cloned()
        .unwrap_or_else(|| crate::messages::synthetic_edns(Some(request_edns)));
    edns.set_max_payload(
        request_edns
            .max_payload()
            .clamp(min_udp_payload_size(), max_udp_payload_size()),
    );
    Some(edns)
}

fn min_udp_payload_size() -> u16 {
    u16::try_from(DNS_DEFAULT_UDP_PAYLOAD_SIZE).unwrap_or(512)
}

fn max_udp_payload_size() -> u16 {
    u16::try_from(DNS_MAX_UDP_DATAGRAM_SIZE).unwrap_or(4096)
}

/// Test helpers: stand-in services for the listener loops, and the listener's
/// own query path for tests that drive an engine directly.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures_util::future::{BoxFuture, FutureExt};
    use hickory_proto::op::{OpCode, Query as Question};
    use hickory_proto::rr::{Name, RecordType};
    use tokio::sync::Semaphore;

    use super::*;

    pub(crate) fn query_wire(id: u16, name: &str) -> Vec<u8> {
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.add_query(Question::query(
            Name::from_ascii(name).expect("query name"),
            RecordType::A,
        ));
        query.to_vec().expect("encode query")
    }

    pub(crate) fn reply_to(query: &Message) -> Reply {
        let mut response = Message::response(query.metadata.id, OpCode::Query);
        response.queries.clone_from(&query.queries);
        Reply::new(response.to_vec().expect("encode reply"))
    }

    /// Answers `cached.test.` locally and sends every other name upstream.
    pub(crate) fn resolve() -> impl Fn(Query<'_>) -> Answer<Message> + Clone + Send + 'static {
        |query: Query<'_>| {
            let message = Message::from_vec(query.wire).expect("test query parses");
            let name = message.queries[0].name().to_utf8();
            if name == "cached.test." {
                Answer::Local(reply_to(&message))
            } else {
                Answer::Miss(message)
            }
        }
    }

    /// Upstream stand-in. Each call counts itself in `started`, then waits for
    /// a `release` permit.
    pub(crate) fn forward(
        started: &Arc<AtomicUsize>,
        release: &Arc<Semaphore>,
    ) -> impl Fn(Message) -> BoxFuture<'static, Reply> + Clone + Send + use<> {
        let started = Arc::clone(started);
        let release = Arc::clone(release);
        move |message: Message| {
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            async move {
                started.fetch_add(1, Ordering::Relaxed);
                release
                    .acquire()
                    .await
                    .expect("test gate remains open")
                    .forget();
                reply_to(&message)
            }
            .boxed()
        }
    }

    const CLIENT: &str = "127.0.0.1:53000";

    /// `wire` as a UDP query from one loopback client.
    pub(crate) fn client_query(wire: &[u8], received_at: Instant) -> Query<'_> {
        Query {
            tcp: None,
            wire,
            src: CLIENT.parse().expect("client address"),
            transport: Transport::Udp,
            received_at,
        }
    }

    /// The reply's bytes, with its post-response work submitted as a
    /// transport would once the send succeeded.
    fn sent(reply: Reply) -> Vec<u8> {
        let (bytes, receipt) = reply.into_parts();
        receipt.delivered();
        bytes
    }

    /// Answers `request` the way the UDP listener does: the local path, then
    /// upstream on a miss. Empty when no reply is owed.
    pub(crate) async fn respond<P>(
        engine: &QueryEngine<P>,
        request: &Message,
        received_at: Instant,
    ) -> Vec<u8>
    where
        P: PolicyEngine + Send + Sync + Unpin + 'static,
    {
        let wire = request.to_vec().expect("encode query");
        match resolve_query(engine, client_query(&wire, received_at)) {
            Answer::Local(reply) => sent(reply),
            Answer::Miss(miss) => sent(answer_miss(engine, miss).await),
            Answer::Ignored => Vec::new(),
        }
    }

    /// The local path alone: `None` when the query needs upstream or owes no
    /// reply.
    pub(crate) fn respond_locally<P>(engine: &QueryEngine<P>, request: &Message) -> Option<Vec<u8>>
    where
        P: PolicyEngine + Send + Sync + Unpin + 'static,
    {
        let wire = request.to_vec().expect("encode query");
        match resolve_query(engine, client_query(&wire, Instant::now())) {
            Answer::Local(reply) => Some(sent(reply)),
            Answer::Miss(_) | Answer::Ignored => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use antiwire_policy::{DomainDecision, RuleEngine};
    use hickory_proto::op::{Message, Query as Question};
    use hickory_proto::rr::{Name, RData, Record, RecordType, rdata};

    use super::*;
    use crate::response_cache::{CacheKey, QueryFlags, ResponseCache};
    use crate::settings::DnsConfig;

    struct CallFlagClassifier {
        called: Arc<AtomicBool>,
    }

    impl crate::ai::Classifier for CallFlagClassifier {
        fn classify<'a>(&'a self, domain: &'a str) -> crate::ai::classifier::ClassifyFuture<'a> {
            Box::pin(async move {
                self.called.store(true, Ordering::Release);
                Ok(crate::ai::classifier::test_helpers::assessment_for(
                    domain, 0.95,
                ))
            })
        }
    }

    fn retroactive_policy() -> crate::ai::AiPolicySnapshot {
        let settings = antiwire_store::DaemonSetting {
            ai_enabled: true,
            ai_decision_mode: "retroactive".to_owned(),
            ..Default::default()
        };
        crate::ai::AiPolicySnapshot::from_settings(&settings, 1)
    }

    use crate::test_support::leaked_store as test_store;

    fn classifying_ai() -> (Arc<AiCoordinator>, Arc<AtomicBool>) {
        let called = Arc::new(AtomicBool::new(false));
        let ai = AiCoordinator::new(
            test_store(),
            Some(Arc::new(CallFlagClassifier {
                called: Arc::clone(&called),
            })),
            &retroactive_policy(),
            None,
        );
        (ai, called)
    }

    use super::testing::client_query;
    use crate::test_support::a_query as query_message;

    /// A UDP reply to an A query for `name`, carrying `prepared`.
    fn reply_for(name: &str, prepared: PreparedResponse, ai: &Arc<AiCoordinator>) -> Reply {
        let wire = query_message(0x1234, name).to_vec().expect("encode query");
        let (request, questions) = parse(&wire).expect("parse query");
        encode_prepared(&request, questions, Transport::Udp, prepared, || {
            Some(Arc::clone(ai))
        })
    }

    #[test]
    fn reply_without_learning_skips_coordinator_lookup() {
        let wire = query_message(7, "plain.example.")
            .to_vec()
            .expect("encode query");
        let (request, questions) = parse(&wire).expect("parse query");
        let prepared =
            prepare_uncached_message(crate::messages::build_servfail_response(&request), None);
        let reply = encode_prepared(&request, questions, Transport::Udp, prepared, || {
            panic!("no AI work to submit")
        });
        let decoded = Message::from_vec(reply.bytes()).expect("decode reply");
        assert_eq!(decoded.metadata.response_code, ResponseCode::ServFail);
    }

    fn response_with_work(name: &str, answer_count: usize) -> PreparedResponse {
        let mut response = Message::response(0, OpCode::Query);
        response.add_query(Question::query(
            Name::from_ascii(name).expect("response name"),
            RecordType::A,
        ));
        for index in 0..answer_count {
            response.add_answer(Record::from_rdata(
                Name::from_ascii(name).expect("answer name"),
                300,
                RData::A(rdata::A(std::net::Ipv4Addr::new(
                    192,
                    0,
                    2,
                    u8::try_from(index % 250 + 1).expect("bounded address"),
                ))),
            ));
        }
        prepare_uncached_message(
            response,
            Some(PostResponseWork {
                domain: name.trim_end_matches('.').to_owned(),
            }),
        )
    }

    use crate::test_support::edns_with;

    async fn wait_for(flag: &AtomicBool) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while !flag.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("post-response classifier should run");
    }

    #[test]
    fn no_opt_is_returned_to_a_client_that_sent_none() {
        // RFC 6891: never hand an OPT record to a non-EDNS client.
        assert!(response_edns(None, None).is_none());
        assert!(response_edns(None, Some(&edns_with(true, 4096))).is_none());
    }

    /// Synthetic errors can carry no OPT of their own, so the DO
    /// bit has to come from the request or it is silently dropped.
    #[test]
    fn synthetic_responses_echo_the_requested_do_bit() {
        let echoed = response_edns(Some(&edns_with(true, 1232)), None).expect("opt");
        assert!(echoed.flags().dnssec_ok);

        let cleared = response_edns(Some(&edns_with(false, 1232)), None).expect("opt");
        assert!(!cleared.flags().dnssec_ok);
    }

    #[test]
    fn upstream_opt_flags_survive_when_the_response_has_one() {
        let response =
            response_edns(Some(&edns_with(true, 1232)), Some(&edns_with(true, 4096))).expect("opt");
        assert!(response.flags().dnssec_ok);
        // The advertised size is always the client's, so the encoder truncates
        // at exactly what the client said it can receive.
        assert_eq!(response.max_payload(), 1232);
    }

    #[test]
    fn udp_reserves_opt_space_only_once() {
        for (name, count, option_bytes) in
            [("testing.example.", 28, 0), ("truncated.example.", 1, 230)]
        {
            let wire = query_message(7, name).to_vec().expect("query");
            let (request, questions) = parse(&wire).expect("parse");
            let records = response_with_work(name, count);
            let mut opt = edns_with(true, 512);
            if option_bytes > 0 {
                opt.options_mut()
                    .insert(hickory_proto::rr::rdata::opt::EdnsOption::Unknown(
                        65_001,
                        vec![0; option_bytes],
                    ));
            }
            let bytes = encode(
                questions,
                Transport::Udp,
                Metadata::response_from_request(&request.metadata),
                records.answers(),
                SentSection::EMPTY,
                SentSection::EMPTY,
                Some(opt.clone()),
            );
            assert!(bytes.len() <= 512);
            let reply = Message::from_vec(&bytes).expect("decode");
            assert!(!reply.metadata.truncation);
            assert_eq!(reply.answers.len(), count);
            assert_eq!(reply.edns.expect("OPT").options(), opt.options());
        }
    }

    /// Counting a TTL down must change nothing else on the wire, whatever the
    /// record holds.
    #[test]
    fn an_aged_section_is_encoded_as_hickory_encodes_records_with_those_ttls() {
        use hickory_proto::rr::rdata::svcb::{Alpn, IpHint, SvcParamKey, SvcParamValue};

        let name = |name: &str| Name::from_ascii(name).expect("name");
        let owner = "records.example.";
        let svcb = rdata::SVCB::new(
            1,
            Name::root(),
            vec![
                (
                    SvcParamKey::Alpn,
                    SvcParamValue::Alpn(Alpn(vec!["h3".to_owned()])),
                ),
                (
                    SvcParamKey::Ipv4Hint,
                    SvcParamValue::Ipv4Hint(IpHint(vec![rdata::A::new(192, 0, 2, 1)])),
                ),
            ],
        );
        let mut message = Message::response(0, OpCode::Query);
        message.add_query(Question::query(name(owner), RecordType::A));
        for data in [
            RData::CNAME(rdata::CNAME(name("edge.records.example."))),
            RData::A(rdata::A::new(192, 0, 2, 1)),
            RData::AAAA(rdata::AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            RData::MX(rdata::MX::new(10, name("mail.example."))),
            RData::SRV(rdata::SRV::new(1, 2, 443, name("srv.records.example."))),
            RData::TXT(rdata::TXT::try_new([b"v=spf1 -all".as_slice()].into_iter()).expect("txt")),
            RData::HTTPS(rdata::HTTPS(svcb)),
        ] {
            message.add_answer(Record::from_rdata(name(owner), 300, data));
        }
        message.add_authority(Record::from_rdata(
            name("example."),
            300,
            RData::NS(rdata::NS(name("ns1.records.example."))),
        ));
        message.add_additional(crate::test_support::a_record(
            "ns1.records.example.",
            300,
            std::net::Ipv4Addr::new(192, 0, 2, 53),
        ));

        let wire = query_message(7, owner).to_vec().expect("query");
        let (request, questions) = parse(&wire).expect("parse");
        let entry = ResponseCache::entry_from_message(&message, false).expect("entry");
        let served = entry
            .clone()
            .serve_at(entry.cached_at + Duration::from_secs(10));
        let encode = |answers, authorities, additionals| {
            encode(
                questions,
                Transport::Tcp,
                Metadata::response_from_request(&request.metadata),
                answers,
                authorities,
                additionals,
                None,
            )
        };
        let aged = encode(served.answers(), served.authorities(), served.additionals());

        for record in message
            .answers
            .iter_mut()
            .chain(&mut message.authorities)
            .chain(&mut message.additionals)
        {
            record.ttl = 290;
        }
        let mut expected = Vec::new();
        emit_message_parts(
            &Metadata::response_from_request(&request.metadata),
            &mut { questions },
            &mut message.answers.iter(),
            &mut message.authorities.iter(),
            &mut message.additionals.iter(),
            None,
            None,
            &mut BinEncoder::new(&mut expected),
        )
        .expect("encode");
        assert_eq!(aged, expected);
    }

    #[test]
    fn udp_badvers_keeps_opt_when_questions_nearly_fill_the_packet() {
        let mut request = Message::new(7, MessageType::Query, OpCode::Query);
        for last in [45, 44] {
            let name = format!(
                "{}.{}.{}.{}.",
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(last)
            );
            request.add_query(Question::query(
                Name::from_ascii(name).expect("name"),
                RecordType::A,
            ));
        }
        let wire = request.to_vec().expect("query");
        let (_, questions) = parse(&wire).expect("parse");
        assert_eq!(questions.section.len(), 485);
        let mut metadata = Metadata::response_from_request(&request.metadata);
        metadata.response_code = ResponseCode::BADVERS;
        let bytes = encode(
            questions,
            Transport::Udp,
            metadata,
            SentSection::EMPTY,
            SentSection::EMPTY,
            SentSection::EMPTY,
            Some(edns_with(true, 512)),
        );
        let reply = Message::from_vec(&bytes).expect("decode");
        assert!(!reply.metadata.truncation);
        assert_eq!(reply.queries, request.queries);
        assert!(reply.edns.is_some());
        assert_eq!(u16::from(reply.metadata.response_code), 16);
    }

    #[test]
    fn truncated_udp_keeps_opt_flags_options_and_extended_rcode() {
        let name = "truncated.example.";
        let wire = query_message(7, name).to_vec().expect("query");
        let (request, questions) = parse(&wire).expect("parse");
        let mut metadata = Metadata::response_from_request(&request.metadata);
        metadata.response_code = ResponseCode::BADVERS;
        let records = response_with_work(name, 40);
        let mut edns = edns_with(true, 512);
        edns.options_mut()
            .insert(crate::ede::blocked_by_policy_option());
        for (answers, additionals) in [
            (records.answers(), SentSection::EMPTY),
            (SentSection::EMPTY, records.answers()),
        ] {
            let bytes = encode(
                questions,
                Transport::Udp,
                metadata,
                answers,
                SentSection::EMPTY,
                additionals,
                Some(edns.clone()),
            );
            assert!(bytes.len() <= 512);
            let reply = Message::from_vec(&bytes).expect("truncated reply");
            assert!(reply.metadata.truncation);
            assert_eq!(u16::from(reply.metadata.response_code), 16);
            assert_eq!(reply.queries, request.queries);
            assert!(!reply.answers.is_empty() || !reply.additionals.is_empty());
            let opt = reply.edns.expect("OPT");
            assert!(opt.flags().dnssec_ok);
            assert_eq!(opt.options(), edns.options());
        }

        edns.options_mut()
            .insert(hickory_proto::rr::rdata::opt::EdnsOption::Unknown(
                65_001,
                vec![0; 512],
            ));
        let bytes = encode(
            questions,
            Transport::Udp,
            metadata,
            SentSection::EMPTY,
            SentSection::EMPTY,
            SentSection::EMPTY,
            Some(edns),
        );
        assert!(bytes.len() <= 512);
        let reply = Message::from_vec(&bytes).expect("minimal reply");
        assert!(reply.metadata.truncation);
        assert_eq!(u16::from(reply.metadata.response_code), 16);
        assert_eq!(reply.queries, request.queries);
        assert!(reply.edns.expect("OPT").flags().dnssec_ok);
    }

    #[test]
    fn advertised_payload_size_is_clamped_to_the_supported_range() {
        let tiny = response_edns(Some(&edns_with(false, 12)), None).expect("opt");
        assert_eq!(tiny.max_payload(), min_udp_payload_size());

        let huge = response_edns(Some(&edns_with(false, u16::MAX)), None).expect("opt");
        assert_eq!(huge.max_payload(), max_udp_payload_size());
    }

    #[tokio::test]
    async fn cache_hit_uses_hickory_parse_trees_without_wire_round_trips() {
        let stub = Arc::new(QueryEngine::new(
            RuleEngine::new(),
            DnsConfig {
                upstreams: vec!["127.0.0.1:1".to_owned()],
                ..DnsConfig::default()
            },
        ));

        let mut query = query_message(0xCAFE, "ExAmPlE.example.");
        query.metadata.recursion_desired = true;

        let mut response = Message::response(0, OpCode::Query);
        response.metadata.recursion_available = true;
        response.add_query(Question::query(
            Name::from_ascii("example.example.").expect("response name"),
            RecordType::A,
        ));
        response.add_answer(Record::from_rdata(
            Name::from_ascii("example.example.").expect("answer name"),
            300,
            RData::A(rdata::A(std::net::Ipv4Addr::new(192, 0, 2, 1))),
        ));

        let mut cached = ResponseCache::entry_from_message(&response, false).expect("cache entry");
        cached.cached_at = Instant::now()
            .checked_sub(Duration::from_secs(10))
            .expect("instant supports subtraction");
        // A wire-based hit would copy and then fail to parse these bytes. The
        // service must instead use the parsed response retained at insertion.
        stub.response_cache().insert(
            CacheKey::from_query("example.example", RecordType::A, 1)
                .with_flags(QueryFlags::from_request(&query)),
            cached,
        );

        let wire = query.to_vec().expect("encode query");
        let answer = Resolve::new(stub).resolve(client_query(&wire, Instant::now()));
        let Answer::Local(reply) = answer else {
            panic!("cached response completes on the local fast path");
        };

        let decoded = Message::from_vec(reply.bytes()).expect("decode response");
        assert_eq!(decoded.metadata.id, 0xCAFE);
        assert_eq!(decoded.metadata.response_code, ResponseCode::NoError);
        assert_eq!(decoded.queries[0].name().to_utf8(), "ExAmPlE.example.");
        assert_eq!(decoded.answers.len(), 1);
        assert!(
            (289..=290).contains(&decoded.answers[0].ttl),
            "cached TTL is aged on the parsed response path"
        );
    }

    #[tokio::test]
    async fn forward_uses_the_ingress_deadline() {
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("blackhole bind");
        let stub = Arc::new(QueryEngine::new(
            RuleEngine::new(),
            DnsConfig {
                upstreams: vec![blackhole.local_addr().expect("address").to_string()],
                ..DnsConfig::default()
            },
        ));

        let received_at = Instant::now()
            .checked_sub(antiwire_tuning::DNS_QUERY_DEADLINE)
            .expect("instant supports subtraction");
        let wire = query_message(0xD1E, "deadline.example.")
            .to_vec()
            .expect("encode");
        let answer = Resolve::new(Arc::clone(&stub)).resolve(client_query(&wire, received_at));
        let Answer::Miss(miss) = answer else {
            panic!("an uncached name needs upstream");
        };

        let started = Instant::now();
        let reply = Forward::new(stub).answer(miss).await;
        let decoded = Message::from_vec(reply.bytes()).expect("decode response");
        assert_eq!(decoded.metadata.response_code, ResponseCode::ServFail);
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "an already-expired ingress deadline must not enter upstream I/O"
        );
    }

    #[tokio::test]
    async fn a_panicking_local_path_answers_servfail() {
        struct PanickingPolicy;

        impl PolicyEngine for PanickingPolicy {
            fn evaluate_domain_with_source(&self, _domain: &str) -> Option<DomainDecision> {
                panic!("policy evaluation panicked");
            }
        }

        let stub = Arc::new(QueryEngine::new(
            PanickingPolicy,
            DnsConfig {
                upstreams: vec!["127.0.0.1:1".to_owned()],
                ..DnsConfig::default()
            },
        ));
        let wire = query_message(0xBAD, "panic.example.")
            .to_vec()
            .expect("encode");
        let answer = Resolve::new(stub).resolve(client_query(&wire, Instant::now()));
        let Answer::Local(reply) = answer else {
            panic!("a panic is answered locally");
        };
        let decoded = Message::from_vec(reply.bytes()).expect("decode response");
        assert_eq!(decoded.metadata.id, 0xBAD);
        assert_eq!(decoded.metadata.response_code, ResponseCode::ServFail);
    }

    #[tokio::test]
    async fn responses_and_garbage_owe_no_reply() {
        let stub = Arc::new(QueryEngine::new(
            RuleEngine::new(),
            DnsConfig {
                upstreams: vec!["127.0.0.1:1".to_owned()],
                ..DnsConfig::default()
            },
        ));
        let resolve = Resolve::new(stub);

        let mut response = query_message(1, "response.example.");
        response.metadata.message_type = MessageType::Response;
        let wire = response.to_vec().expect("encode");
        for wire in [&wire[..], &wire[..5]] {
            assert!(parse(wire).is_none());
            let answer = resolve.resolve(client_query(wire, Instant::now()));
            assert!(matches!(answer, Answer::Ignored));
        }
    }

    #[test]
    fn a_question_cannot_point_into_the_header() {
        let mut wire = query_message(0, "example.").to_vec().expect("encode");
        wire.truncate(Header::LEN);
        wire.extend_from_slice(&[0xc0, 0, 0, 1, 0, 1]);
        assert!(question_section(&wire, 1).is_none());
        assert!(parse(&wire).is_none());
    }

    /// The question section ends after each question's type and class,
    /// whether its name ends in a zero-length label or a pointer, and a reply
    /// carries it back byte for byte.
    #[test]
    fn replies_echo_the_question_section_as_it_arrived() {
        const HEADER: usize = 12;
        // 7 "ExAmPlE", 7 "example", the root label, then type and class.
        const QUESTION: usize = 8 + 8 + 1 + 4;
        let mut query = query_message(1, "ExAmPlE.example.");
        query.set_edns(Edns::new());
        let wire = query.to_vec().expect("encode");
        let (_, questions) = parse(&wire).expect("parse");
        assert_eq!(questions.section, &wire[HEADER..HEADER + QUESTION]);
        assert_eq!(questions.count, 1);

        // The OPT record goes, and a second question points back at the
        // first one's name.
        let mut two = wire[..HEADER + QUESTION].to_vec();
        two[5] = 2;
        two[11] = 0;
        two.extend_from_slice(&[0xC0, 12, 0, 28, 0, 1]);
        let (request, questions) = parse(&two).expect("parse");
        assert_eq!(request.queries.len(), 2);
        assert_eq!(questions.section, &two[HEADER..]);

        let reply = servfail(&request, questions, Transport::Udp);
        assert_eq!(&reply.bytes()[HEADER..], &two[HEADER..]);
        let decoded = Message::from_vec(reply.bytes()).expect("decode reply");
        assert_eq!(decoded.queries, request.queries);
        assert_eq!(decoded.metadata.response_code, ResponseCode::ServFail);
    }

    fn local_reply(resolve: &Resolve<RuleEngine>, wire: &[u8]) -> Message {
        let answer = resolve.resolve(client_query(wire, Instant::now()));
        let Answer::Local(reply) = answer else {
            panic!("answered locally");
        };
        Message::from_vec(reply.bytes()).expect("decode reply")
    }

    fn offline_resolve() -> Resolve<RuleEngine> {
        Resolve::new(Arc::new(QueryEngine::new(
            RuleEngine::new(),
            DnsConfig {
                upstreams: vec!["127.0.0.1:1".to_owned()],
                ..DnsConfig::default()
            },
        )))
    }

    /// RFC 1035 §4.1.1 and RFC 6891 §6.1.1: a query with a readable header
    /// but a body that does not parse gets FORMERR, not silence.
    #[tokio::test]
    async fn unparseable_queries_get_formerr() {
        let resolve = offline_resolve();
        let mut query = query_message(0x5151, "formerr.example.");
        query.metadata.recursion_desired = true;
        query.set_edns(Edns::new());
        let wire = query.to_vec().expect("encode query");

        // The question is cut off mid-name.
        let reply = local_reply(&resolve, &wire[..16]);
        assert_eq!(reply.metadata.id, 0x5151);
        assert_eq!(reply.metadata.message_type, MessageType::Response);
        assert_eq!(reply.metadata.response_code, ResponseCode::FormErr);
        assert!(reply.metadata.recursion_desired, "RD is copied");
        assert_eq!(reply.queries, []);

        // A second OPT record: root name, type 41, class 4096, TTL 0, no data.
        let mut two_opts = wire;
        two_opts.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
        let additionals = u16::from_be_bytes([two_opts[10], two_opts[11]]) + 1;
        two_opts[10..12].copy_from_slice(&additionals.to_be_bytes());
        let reply = local_reply(&resolve, &two_opts);
        assert_eq!(reply.metadata.response_code, ResponseCode::FormErr);
    }

    /// RFC 6891 §6.1.3: an EDNS version this resolver does not speak gets
    /// BADVERS, with a version 0 OPT.
    #[tokio::test]
    async fn an_unsupported_edns_version_gets_badvers() {
        let resolve = offline_resolve();
        let mut query = query_message(7, "badvers.example.");
        let mut edns = Edns::new();
        edns.set_version(1);
        query.set_edns(edns);
        let reply = local_reply(&resolve, &query.to_vec().expect("encode"));
        // RCODE 16 is BADVERS with an OPT and BADSIG with a TSIG, and hickory
        // decodes it as the latter, so compare the number.
        assert_eq!(u16::from(reply.metadata.response_code), 16);
        assert_eq!(reply.edns.as_ref().expect("reply OPT").version(), 0);
    }

    #[tokio::test]
    async fn post_ai_work_waits_for_the_transport_to_accept_the_reply() {
        let (ai, called) = classifying_ai();
        let reply = reply_for(
            "ordered.example.",
            response_with_work("ordered.example.", 1),
            &ai,
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !called.load(Ordering::Acquire),
            "nothing is submitted before the transport accepts the reply"
        );

        reply.delivered();
        wait_for(&called).await;
        ai.shutdown().await;
    }

    #[tokio::test]
    async fn an_undelivered_reply_drops_its_post_ai_work() {
        let (ai, called) = classifying_ai();
        let reply = reply_for(
            "send-error.example.",
            response_with_work("send-error.example.", 1),
            &ai,
        );
        drop(reply);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!called.load(Ordering::Acquire));
        ai.shutdown().await;
    }

    #[tokio::test]
    async fn truncated_udp_reply_still_submits_ai_once_delivered() {
        let (ai, called) = classifying_ai();
        let reply = reply_for(
            "truncated.example.",
            response_with_work("truncated.example.", 40),
            &ai,
        );
        assert!(
            reply.bytes().len() <= 512,
            "a non-EDNS client gets at most 512 bytes"
        );
        let response = Message::from_vec(reply.bytes()).expect("decode truncated response");
        assert!(response.metadata.truncation);
        assert!(
            response.answers.len() < 40,
            "only the records that fit are sent"
        );

        reply.delivered();
        wait_for(&called).await;
        ai.shutdown().await;
    }
}
