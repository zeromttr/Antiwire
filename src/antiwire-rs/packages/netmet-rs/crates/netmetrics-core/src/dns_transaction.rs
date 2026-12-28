#![allow(missing_docs)]

use crate::expiring_map::ExpiringMap;
use crate::{
    DnsCallerIdentity, DnsCorrelationId, DnsQueryObservation, Protocol, Timestamp, canonicalize_ip,
};
use hickory_proto::op::{Header, MessageType, Query};
use hickory_proto::rr::{DNSClass, Name, RData, Record};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// The port plain DNS uses.
pub const DNS_PORT: u16 = 53;
const QUERY_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest answer section read.
const MAX_ANSWERS: u16 = 1_024;
/// How many times the answer section is read through, front to back, for CNAME records
/// whose owner an earlier record led to.
const MAX_CHASE_PASSES: usize = 128;

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct TransactionKey {
    protocol: Protocol,
    id: u16,
    client_addr: IpAddr,
    client_port: u16,
    server_addr: IpAddr,
    question: String,
    qtype: u16,
    qclass: u16,
}

/// One DNS message and the endpoints it travelled between.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsPacket {
    /// The transport that carried the message.
    pub protocol: Protocol,
    pub source_addr: IpAddr,
    pub source_port: u16,
    pub destination_addr: IpAddr,
    pub destination_port: u16,
    pub id: u16,
    pub is_response: bool,
    pub opcode: u8,
    pub rcode: u8,
    pub question: String,
    pub qtype: u16,
    pub qclass: u16,
    pub answers: Vec<IpAddr>,
    pub ttl_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CorrelatedDnsResponse {
    pub pid: u32,
    pub query: String,
    pub answers: Vec<IpAddr>,
    pub ttl_ms: u64,
}

/// What one captured DNS message showed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsMessageObservation {
    /// The lookup as a process-level event: the query when it is sent, and again when it
    /// is answered, with whatever response code. Both carry the sender of the query and
    /// share one `query_blob`.
    pub query: DnsQueryObservation,
    /// The addresses a successful response resolved the name to.
    pub resolution: Option<CorrelatedDnsResponse>,
}

#[derive(Clone, Copy, Debug)]
struct PendingQuery {
    caller: DnsCallerIdentity,
    generation: u64,
}

/// When a query stops waiting for its answer, then its generation: of queries that
/// expire together, the one seen first goes first.
type QueryDeadline = (Instant, u64);

#[derive(Debug)]
pub struct DnsTransactionTracker {
    /// The queries not yet answered. A full tracker forgets the one closest to expiry,
    /// which is the one seen, or seen again, longest ago.
    pending: ExpiringMap<TransactionKey, PendingQuery, QueryDeadline>,
    generation: u64,
}

impl DnsTransactionTracker {
    pub fn new(max_flows: usize) -> Self {
        Self {
            pending: ExpiringMap::new(max_flows.clamp(1, 8_192)),
            generation: 0,
        }
    }

    /// Records a query, or matches a response to the query it answers.
    ///
    /// `caller` names who sent a query. It is ignored for a response, which is credited to
    /// the caller of its query, and for a query already outstanding: a capture can show
    /// one packet twice (leaving and arriving on loopback) or a retransmission, and only
    /// the first sighting is evidence of the sender. A response with no outstanding query
    /// is not reported, since nothing says who asked.
    pub fn observe(
        &mut self,
        packet: DnsPacket,
        caller: DnsCallerIdentity,
        now: Timestamp,
    ) -> Option<DnsMessageObservation> {
        self.pending.expire((now.at, u64::MAX));
        if packet.opcode != 0 || packet.qclass == 0 || packet.question.is_empty() {
            return None;
        }
        let key = packet.transaction_key()?;
        if !packet.is_response {
            if packet.rcode != 0 {
                return None;
            }
            let expires_at = now.at + QUERY_TIMEOUT;
            if let Some(outstanding) = self.pending.get_mut(&key) {
                if outstanding.caller.requesting_pid.is_none() {
                    outstanding.caller = caller;
                }
                let deadline = (expires_at, outstanding.generation);
                self.pending.set_deadline(&key, deadline);
                return None;
            }
            self.generation = self.generation.wrapping_add(1);
            let query = PendingQuery {
                caller,
                generation: self.generation,
            };
            self.pending
                .insert(key, query, (expires_at, query.generation));
            return Some(DnsMessageObservation {
                query: query_event(&packet, &query, now),
                resolution: None,
            });
        }
        let query = self.pending.remove(&key)?;
        let event = query_event(&packet, &query, now);
        let resolution =
            (packet.rcode == 0 && !packet.answers.is_empty()).then(|| CorrelatedDnsResponse {
                pid: query.caller.requesting_pid.unwrap_or(0),
                query: packet.question,
                answers: packet.answers,
                ttl_ms: packet.ttl_ms,
            });
        Some(DnsMessageObservation {
            query: event,
            resolution,
        })
    }
}

/// The process-level event for `packet`, a query or the response to `query`.
fn query_event(packet: &DnsPacket, query: &PendingQuery, now: Timestamp) -> DnsQueryObservation {
    DnsQueryObservation {
        name: packet.question.clone(),
        caller: query.caller,
        correlation: DnsCorrelationId {
            activity_id: None,
            query_blob: Some(query.generation),
        },
        timestamp: now,
    }
}

impl DnsPacket {
    fn transaction_key(&self) -> Option<TransactionKey> {
        let (client_addr, client_port, server_addr) = if self.is_response {
            if self.source_port != DNS_PORT {
                return None;
            }
            (
                self.destination_addr,
                self.destination_port,
                self.source_addr,
            )
        } else {
            if self.destination_port != DNS_PORT {
                return None;
            }
            (self.source_addr, self.source_port, self.destination_addr)
        };
        Some(TransactionKey {
            protocol: self.protocol,
            id: self.id,
            client_addr,
            client_port,
            server_addr,
            question: self.question.clone(),
            qtype: self.qtype,
            qclass: self.qclass,
        })
    }
}

#[derive(Debug)]
struct AnswerRecord {
    owner: String,
    ttl_ms: u64,
    value: AnswerValue,
}

#[derive(Debug)]
enum AnswerValue {
    Address(IpAddr),
    Cname(String),
}

/// The endpoints a DNS message travelled between, and its transport.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct DnsEndpoints {
    pub(crate) protocol: Protocol,
    pub(crate) source_addr: IpAddr,
    pub(crate) source_port: u16,
    pub(crate) destination_addr: IpAddr,
    pub(crate) destination_port: u16,
}

impl DnsEndpoints {
    /// The same connection, seen from the other end.
    #[must_use]
    pub(crate) fn reversed(self) -> Self {
        Self {
            protocol: self.protocol,
            source_addr: self.destination_addr,
            source_port: self.destination_port,
            destination_addr: self.source_addr,
            destination_port: self.source_port,
        }
    }
}

/// Decodes one DNS message that travelled between `endpoints`.
pub(crate) fn parse_dns_message(payload: &[u8], endpoints: DnsEndpoints) -> Option<DnsPacket> {
    let mut decoder = BinDecoder::new(payload);
    let Header { metadata, counts } = Header::read(&mut decoder).ok()?;
    if counts.queries != 1 || counts.answers > MAX_ANSWERS {
        return None;
    }
    let query = Query::read(&mut decoder).ok()?;
    let question = name_text(&query.name)?;
    let records = read_answer_records(&mut decoder, counts.answers, query.query_class)?;
    let (answers, ttl_ms) = chased_answers(&question, &records);
    Some(DnsPacket {
        protocol: endpoints.protocol,
        source_addr: endpoints.source_addr,
        source_port: endpoints.source_port,
        destination_addr: endpoints.destination_addr,
        destination_port: endpoints.destination_port,
        id: metadata.id,
        is_response: metadata.message_type == MessageType::Response,
        opcode: u8::from(metadata.op_code),
        rcode: metadata.response_code.low(),
        question,
        qtype: u16::from(query.query_type),
        qclass: u16::from(query.query_class),
        answers,
        ttl_ms: ttl_ms.unwrap_or(0),
    })
}

/// The address and CNAME records of the answer section, which `decoder` is at.
///
/// The authority and additional sections are not read: they name no address
/// the question resolves to. `None` when any answer fails to decode, including
/// one whose RDATA length disagrees with its contents.
fn read_answer_records(
    decoder: &mut BinDecoder<'_>,
    count: u16,
    qclass: DNSClass,
) -> Option<Vec<AnswerRecord>> {
    let mut records = Vec::new();
    for _ in 0..count {
        let record = Record::read(decoder).ok()?;
        if record.dns_class != qclass {
            continue;
        }
        let value = match &record.data {
            RData::A(address) => AnswerValue::Address(IpAddr::V4(address.0)),
            RData::AAAA(address) => AnswerValue::Address(IpAddr::V6(address.0)),
            RData::CNAME(target) => AnswerValue::Cname(name_text(&target.0)?),
            _ => continue,
        };
        records.push(AnswerRecord {
            owner: name_text(&record.name)?,
            ttl_ms: u64::from(record.ttl).saturating_mul(1_000),
            value,
        });
    }
    Some(records)
}

/// The addresses `question` resolves to through `records`' CNAME chain, and
/// the lowest TTL along the way.
///
/// The chain is followed as reading the answer section front to back, up to
/// [`MAX_CHASE_PASSES`] times, would follow it: a CNAME record leads to its target when
/// its owner is the question or a name an earlier record led to, and a record that comes
/// before the one that led to its owner waits for the next reading. The TTL counts the
/// first record that led to each name, and every address record of those names.
///
/// Each record is handled once, whatever the order and however the names repeat: the
/// records are untrusted, and reading all of them on every pass let one message cost
/// many million name comparisons.
fn chased_answers(question: &str, records: &[AnswerRecord]) -> (Vec<IpAddr>, Option<u64>) {
    // Each name's CNAME records, in answer order: position, target and TTL.
    let mut aliases: HashMap<&str, Vec<(usize, &str, u64)>> = HashMap::new();
    for (position, record) in records.iter().enumerate() {
        count_step();
        if let AnswerValue::Cname(target) = &record.value {
            aliases
                .entry(&record.owner)
                .or_default()
                .push((position, target, record.ttl_ms));
        }
    }
    let aliases_of = |name: &str| aliases.get(name).into_iter().flatten().copied();
    let mut reached = HashSet::from([question]);
    let mut ttl_ms = None::<u64>;
    let lower = |ttl_ms: &mut Option<u64>, ttl: u64| {
        *ttl_ms = Some(ttl_ms.map_or(ttl, |lowest| lowest.min(ttl)));
    };
    // The CNAME records of reached names this pass has yet to come to, nearest first, and
    // those it is already past.
    let mut ahead: BinaryHeap<_> = aliases_of(question).map(Reverse).collect();
    let mut behind = Vec::new();
    for _ in 0..MAX_CHASE_PASSES {
        while let Some(Reverse((position, target, ttl))) = ahead.pop() {
            count_step();
            if !reached.insert(target) {
                continue;
            }
            lower(&mut ttl_ms, ttl);
            for alias in aliases_of(target) {
                if alias.0 > position {
                    ahead.push(Reverse(alias));
                } else {
                    behind.push(Reverse(alias));
                }
            }
        }
        if behind.is_empty() {
            break;
        }
        ahead.extend(behind.drain(..));
    }
    let mut answers = Vec::new();
    let mut seen = HashSet::new();
    for record in records {
        count_step();
        if reached.contains(record.owner.as_str())
            && let AnswerValue::Address(address) = record.value
        {
            let address = canonicalize_ip(address);
            if seen.insert(address) {
                answers.push(address);
            }
            lower(&mut ttl_ms, record.ttl_ms);
        }
    }
    (answers, ttl_ms)
}

/// Counts one record handled by [`chased_answers`], in tests, which bound that work.
fn count_step() {
    #[cfg(test)]
    tests::CHASE_STEPS.with(|steps| steps.set(steps.get() + 1));
}

/// `name` as lowercase dotted text without the root's trailing dot, the form
/// names are matched in. `None` for a label that is not ASCII.
fn name_text(name: &Name) -> Option<String> {
    let mut text = String::with_capacity(name.len());
    for label in name {
        if !label.is_ascii() {
            return None;
        }
        if !text.is_empty() {
            text.push('.');
        }
        text.push_str(std::str::from_utf8(label).ok()?);
    }
    text.make_ascii_lowercase();
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        QUESTION_NAME, dns_message, dns_name as encode_name, ipv4_udp, moment, mutate,
        push_a_record as push_a_for_question, push_record,
    };
    use proptest::prelude::*;
    use std::cell::Cell;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn caller(pid: u32) -> DnsCallerIdentity {
        DnsCallerIdentity {
            requesting_pid: Some(pid),
            ..DnsCallerIdentity::default()
        }
    }

    fn dns_packet(response: bool, id: u16, client_port: u16, answer: [u8; 4]) -> DnsPacket {
        DnsPacket {
            protocol: Protocol::Udp,
            source_addr: if response { "8.8.8.8" } else { "10.0.0.2" }
                .parse()
                .unwrap(),
            source_port: if response { 53 } else { client_port },
            destination_addr: if response { "10.0.0.2" } else { "8.8.8.8" }
                .parse()
                .unwrap(),
            destination_port: if response { client_port } else { 53 },
            id,
            is_response: response,
            opcode: 0,
            rcode: 0,
            question: "example.test".to_owned(),
            qtype: 1,
            qclass: 1,
            answers: response
                .then_some(IpAddr::from(answer))
                .into_iter()
                .collect(),
            ttl_ms: 30_000,
        }
    }

    /// The message a captured datagram carries, read as a capture reads it.
    fn parse_dns_packet(packet: &[u8]) -> Option<DnsPacket> {
        crate::DnsStreamReassembler::default()
            .observe(packet, moment(0).at)
            .pop()
    }

    /// `payload` as a datagram from the resolver to the client.
    fn wrap_ipv4_dns(payload: &[u8]) -> Vec<u8> {
        ipv4_udp(
            SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53),
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 50_000),
            payload,
        )
    }

    #[test]
    fn response_requires_exact_outstanding_query_and_is_consumed() {
        let mut tracker = DnsTransactionTracker::new(8);
        let sent = tracker
            .observe(dns_packet(false, 7, 50_000, [0; 4]), caller(42), moment(0))
            .expect("the query is reported when it is sent");
        assert_eq!(sent.query.name, "example.test");
        assert_eq!(sent.query.caller.requesting_pid, Some(42));
        assert!(sent.resolution.is_none());
        let none = DnsCallerIdentity::default();
        assert!(
            tracker
                .observe(dns_packet(true, 8, 50_000, [1, 2, 3, 4]), none, moment(1))
                .is_none()
        );
        assert!(
            tracker
                .observe(dns_packet(true, 7, 50_001, [1, 2, 3, 4]), none, moment(1))
                .is_none()
        );
        let matched = tracker
            .observe(dns_packet(true, 7, 50_000, [1, 2, 3, 4]), none, moment(1))
            .expect("matched response");
        assert_eq!(matched.query.caller.requesting_pid, Some(42));
        assert_eq!(
            matched.query.correlation, sent.query.correlation,
            "the query and its answer are one transaction"
        );
        assert_eq!(matched.resolution.expect("answer").pid, 42);
        assert!(
            tracker
                .observe(dns_packet(true, 7, 50_000, [1, 2, 3, 4]), none, moment(2))
                .is_none()
        );
    }

    #[test]
    fn timeout_and_capacity_are_bounded() {
        let mut tracker = DnsTransactionTracker::new(1);
        let none = DnsCallerIdentity::default();
        tracker.observe(dns_packet(false, 1, 40_001, [0; 4]), caller(1), moment(0));
        tracker.observe(dns_packet(false, 2, 40_002, [0; 4]), caller(2), moment(1));
        assert_eq!(tracker.pending.len(), 1);
        assert!(
            tracker
                .observe(dns_packet(true, 1, 40_001, [1, 1, 1, 1]), none, moment(2))
                .is_none()
        );
        assert!(
            tracker
                .observe(
                    dns_packet(true, 2, 40_002, [1, 1, 1, 1]),
                    none,
                    moment(10_001)
                )
                .is_none()
        );
        assert!(tracker.pending.is_empty());
    }

    #[test]
    fn a_response_finds_its_query_however_the_clock_was_set_in_between() {
        for step in [-3_600_000, 0, 3_600_000] {
            let mut tracker = DnsTransactionTracker::new(8);
            tracker.observe(
                dns_packet(false, 1, 40_000, [0; 4]),
                caller(42),
                moment(4_000_000),
            );
            let mut answered = moment(4_000_020);
            answered.unix_ms = answered.unix_ms.checked_add_signed(step).unwrap();
            let response = tracker.observe(
                dns_packet(true, 1, 40_000, [1, 2, 3, 4]),
                DnsCallerIdentity::default(),
                answered,
            );
            let resolution = response.and_then(|seen| seen.resolution);
            assert_eq!(
                resolution.map(|resolution| resolution.pid),
                Some(42),
                "clock set by {step} ms"
            );
        }
    }

    /// A query seen again is not reported again, so a second event with the query's
    /// `query_blob` can only be its response.
    #[test]
    fn a_failed_lookup_is_matched_to_its_query_and_resolves_nothing() {
        let mut tracker = DnsTransactionTracker::new(8);
        let sent = tracker
            .observe(dns_packet(false, 1, 40_000, [0; 4]), caller(9), moment(0))
            .expect("the query is reported when it is sent");
        let mut response = dns_packet(true, 1, 40_000, [0; 4]);
        response.rcode = 3;
        response.answers.clear();
        let failed = tracker
            .observe(response, DnsCallerIdentity::default(), moment(1))
            .expect("a failed lookup is still a lookup");
        assert!(sent.query.correlation.query_blob.is_some());
        assert_eq!(
            failed.query.correlation, sent.query.correlation,
            "the refusal is matched to the query it answers"
        );
        assert_eq!(failed.query.caller.requesting_pid, Some(9));
        assert!(failed.resolution.is_none());
    }

    #[test]
    fn rejects_wrong_question_and_wrong_transport_responses() {
        let mut tracker = DnsTransactionTracker::new(8);
        let none = DnsCallerIdentity::default();
        tracker.observe(dns_packet(false, 1, 40_000, [0; 4]), caller(1), moment(0));
        let mut response = dns_packet(true, 1, 40_000, [1, 1, 1, 1]);
        response.question = "forged.test".to_owned();
        assert!(tracker.observe(response, none, moment(1)).is_none());
        let mut response = dns_packet(true, 1, 40_000, [1, 1, 1, 1]);
        response.protocol = Protocol::Tcp;
        assert!(tracker.observe(response, none, moment(1)).is_none());
    }

    /// A capture shows a loopback query leaving and arriving. The second sighting carries
    /// the receiving process, which did not ask.
    #[test]
    fn a_query_seen_again_keeps_its_first_caller_and_is_reported_once() {
        let mut tracker = DnsTransactionTracker::new(8);
        assert!(
            tracker
                .observe(dns_packet(false, 5, 40_000, [0; 4]), caller(7), moment(0))
                .is_some()
        );
        assert!(
            tracker
                .observe(
                    dns_packet(false, 5, 40_000, [0; 4]),
                    caller(99),
                    moment(6_000)
                )
                .is_none(),
            "the same query again is not a second lookup"
        );
        let answered = tracker
            .observe(
                dns_packet(true, 5, 40_000, [1, 1, 1, 1]),
                DnsCallerIdentity::default(),
                moment(12_000),
            )
            .expect("the retransmission moved the deadline");
        assert_eq!(answered.query.caller.requesting_pid, Some(7));
    }

    #[test]
    fn a_query_is_answered_until_the_moment_it_expires() {
        for (answered_at, answered) in [(10_004, true), (10_005, false)] {
            let mut tracker = DnsTransactionTracker::new(8);
            tracker.observe(dns_packet(false, 1, 40_000, [0; 4]), caller(1), moment(5));
            let response = tracker.observe(
                dns_packet(true, 1, 40_000, [1, 1, 1, 1]),
                DnsCallerIdentity::default(),
                moment(answered_at),
            );
            assert_eq!(response.is_some(), answered, "answered at {answered_at}");
        }
    }

    /// The four queries are sent at one moment and in falling order of their IDs, so only
    /// the order they were seen in can say which one goes.
    #[test]
    fn a_full_tracker_forgets_the_query_seen_first_and_keeps_the_rest() {
        let mut tracker = DnsTransactionTracker::new(3);
        for id in [4, 3, 2, 1] {
            tracker.observe(
                dns_packet(false, id, 40_000 + id, [0; 4]),
                caller(1),
                moment(0),
            );
        }
        let answered: Vec<u16> = [4, 3, 2, 1]
            .into_iter()
            .filter(|id| {
                let response = dns_packet(true, *id, 40_000 + id, [1, 1, 1, 1]);
                tracker
                    .observe(response, DnsCallerIdentity::default(), moment(1))
                    .is_some()
            })
            .collect();
        assert_eq!(answered, [3, 2, 1]);
    }

    /// Each sighting of a query used to add a deadline that stayed until it passed, so
    /// one query repeated fast enough grew the tracker without limit.
    #[test]
    fn a_query_repeated_ten_thousand_times_keeps_one_deadline() {
        let mut tracker = DnsTransactionTracker::new(8);
        for _ in 0..10_000 {
            tracker.observe(dns_packet(false, 5, 40_000, [0; 4]), caller(7), moment(0));
        }
        assert_eq!(tracker.pending.len(), 1);
    }

    #[test]
    fn a_full_tracker_keeps_a_query_seen_again_over_one_not_seen_since() {
        let mut tracker = DnsTransactionTracker::new(2);
        tracker.observe(dns_packet(false, 1, 40_001, [0; 4]), caller(1), moment(0));
        tracker.observe(dns_packet(false, 2, 40_002, [0; 4]), caller(1), moment(1));
        tracker.observe(dns_packet(false, 1, 40_001, [0; 4]), caller(1), moment(2));
        tracker.observe(dns_packet(false, 3, 40_003, [0; 4]), caller(1), moment(3));
        let answered: Vec<u16> = [1, 2, 3]
            .into_iter()
            .filter(|id| {
                let response = dns_packet(true, *id, 40_000 + id, [1, 1, 1, 1]);
                tracker
                    .observe(response, DnsCallerIdentity::default(), moment(4))
                    .is_some()
            })
            .collect();
        assert_eq!(answered, [1, 3]);
    }

    #[test]
    fn a_query_seen_again_takes_the_caller_its_first_sighting_lacked() {
        let mut tracker = DnsTransactionTracker::new(8);
        let sent = tracker
            .observe(
                dns_packet(false, 5, 40_000, [0; 4]),
                DnsCallerIdentity::default(),
                moment(0),
            )
            .expect("the query is reported when it is sent");
        assert_eq!(sent.query.caller.requesting_pid, None);
        assert!(
            tracker
                .observe(dns_packet(false, 5, 40_000, [0; 4]), caller(7), moment(1))
                .is_none()
        );
        let answered = tracker
            .observe(
                dns_packet(true, 5, 40_000, [1, 1, 1, 1]),
                DnsCallerIdentity::default(),
                moment(2),
            )
            .expect("matched response");
        assert_eq!(answered.query.caller.requesting_pid, Some(7));
    }

    /// A response to an A query for `example.test` carrying one answer.
    fn a_response(id: u16, answer: [u8; 4], ttl_seconds: u32) -> Vec<u8> {
        let mut payload = dns_message(id, "example.test", Some(0), 1);
        push_a_for_question(&mut payload, answer, ttl_seconds);
        wrap_ipv4_dns(&payload)
    }

    /// A successful response header for one question and `answers` answers, then the
    /// question.
    fn response_payload(question: &str, answers: u16) -> Vec<u8> {
        dns_message(0, question, Some(0), answers)
    }

    /// Appends a CNAME record from `owner`, in wire form, to `target`.
    fn push_cname(payload: &mut Vec<u8>, owner: &[u8], target: &str, ttl_seconds: u32) {
        push_record(payload, owner, 5, ttl_seconds, &encode_name(target));
    }

    proptest! {
        #[test]
        fn mutated_responses_never_panic(
            edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 0..8),
            keep in 0_usize..96,
        ) {
            let _ = parse_dns_packet(&mutate(a_response(7, [192, 0, 2, 1], 30), &edits, keep));
        }

        #[test]
        fn well_formed_responses_round_trip(
            id in any::<u16>(),
            answer in any::<[u8; 4]>(),
            ttl_seconds in 0_u32..=86_400,
        ) {
            let parsed = parse_dns_packet(&a_response(id, answer, ttl_seconds))
                .expect("well-formed response");
            prop_assert_eq!(parsed.id, id);
            prop_assert!(parsed.is_response);
            prop_assert_eq!(parsed.question, "example.test");
            prop_assert_eq!(parsed.answers, vec![IpAddr::from(answer)]);
            prop_assert_eq!(parsed.ttl_ms, u64::from(ttl_seconds) * 1_000);
        }
    }

    #[test]
    fn parser_keeps_only_answers_reachable_through_cname_records() {
        let mut payload = response_payload("alias.test", 3);
        push_cname(&mut payload, &QUESTION_NAME, "target.test", 20);
        for (owner, address) in [
            ("target.test", [192, 0, 2, 1]),
            ("unrelated.test", [203, 0, 113, 9]),
        ] {
            push_record(&mut payload, &encode_name(owner), 1, 30, &address);
        }
        let parsed = parse_dns_packet(&wrap_ipv4_dns(&payload)).expect("DNS packet");
        assert!(parsed.is_response);
        assert_eq!(parsed.answers, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(parsed.ttl_ms, 20_000);
    }

    #[test]
    fn a_cname_chain_that_returns_to_the_question_still_resolves() {
        let mut payload = response_payload("alias.test", 3);
        push_cname(&mut payload, &QUESTION_NAME, "target.test", 20);
        push_cname(&mut payload, &encode_name("target.test"), "alias.test", 10);
        push_record(
            &mut payload,
            &encode_name("target.test"),
            1,
            30,
            &[192, 0, 2, 1],
        );

        let parsed = parse_dns_packet(&wrap_ipv4_dns(&payload)).expect("DNS packet");
        assert_eq!(parsed.answers, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
        // The record that leads back to the question leads nowhere new, so its TTL is
        // not counted.
        assert_eq!(parsed.ttl_ms, 20_000);
    }

    fn cname(owner: &str, target: &str, ttl_ms: u64) -> AnswerRecord {
        AnswerRecord {
            owner: owner.to_owned(),
            ttl_ms,
            value: AnswerValue::Cname(target.to_owned()),
        }
    }

    fn address(owner: &str, address: &str, ttl_ms: u64) -> AnswerRecord {
        AnswerRecord {
            owner: owner.to_owned(),
            ttl_ms,
            value: AnswerValue::Address(address.parse().unwrap()),
        }
    }

    thread_local! {
        /// Records [`chased_answers`] has handled on this thread.
        pub(super) static CHASE_STEPS: Cell<usize> = const { Cell::new(0) };
    }

    /// The chase as it was first written: every record read on every pass, and every name
    /// looked for in a list. `comparisons` counts the names it compares.
    fn chase_by_rereading(
        question: &str,
        records: &[AnswerRecord],
        comparisons: &mut usize,
    ) -> (Vec<IpAddr>, Option<u64>) {
        let mut contains = |relevant: &[String], name: &String| {
            let found = relevant.iter().position(|known| known == name);
            *comparisons += found.map_or(relevant.len(), |position| position + 1);
            found.is_some()
        };
        let mut relevant = vec![question.to_owned()];
        let mut ttl_ms = None::<u64>;
        for _ in 0..128 {
            let mut changed = false;
            for record in records {
                if !contains(&relevant, &record.owner) {
                    continue;
                }
                if let AnswerValue::Cname(target) = &record.value
                    && !contains(&relevant, target)
                {
                    relevant.push(target.clone());
                    ttl_ms = Some(ttl_ms.map_or(record.ttl_ms, |ttl| ttl.min(record.ttl_ms)));
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut answers = Vec::new();
        for record in records {
            if contains(&relevant, &record.owner)
                && let AnswerValue::Address(address) = record.value
            {
                let address = canonicalize_ip(address);
                if !answers.contains(&address) {
                    answers.push(address);
                }
                ttl_ms = Some(ttl_ms.map_or(record.ttl_ms, |ttl| ttl.min(record.ttl_ms)));
            }
        }
        (answers, ttl_ms)
    }

    fn any_record() -> impl Strategy<Value = AnswerRecord> {
        let name = || (0_u8..10).prop_map(|name| format!("n{name}"));
        prop_oneof![
            (name(), name(), 0_u64..50)
                .prop_map(|(owner, target, ttl)| cname(&owner, &target, ttl)),
            (name(), 0_u8..4, any::<bool>(), 0_u64..50).prop_map(|(owner, host, mapped, ttl)| {
                let prefix = if mapped { "::ffff:" } else { "" };
                address(&owner, &format!("{prefix}192.0.2.{host}"), ttl)
            }),
        ]
    }

    proptest! {
        #[test]
        fn the_chase_answers_as_rereading_every_record_did(
            records in proptest::collection::vec(any_record(), 0..48),
        ) {
            prop_assert_eq!(
                chased_answers("n0", &records),
                chase_by_rereading("n0", &records, &mut 0)
            );
        }
    }

    #[test]
    fn a_hostile_answer_section_costs_a_few_steps_for_each_record() {
        // The question has 400 aliases, and a chain of 624 more runs against answer order.
        let mut records: Vec<AnswerRecord> = (0..400)
            .map(|alias| cname("n0", &format!("alias{alias}"), 1))
            .collect();
        records.extend(chain(624).into_iter().rev());
        assert_eq!(records.len(), usize::from(MAX_ANSWERS));

        let mut comparisons = 0;
        let expected = chase_by_rereading("n0", &records, &mut comparisons);
        CHASE_STEPS.set(0);
        assert_eq!(chased_answers("n0", &records), expected);

        assert!(comparisons > 50_000_000, "{comparisons}");
        assert!(
            CHASE_STEPS.get() <= 3 * records.len(),
            "{}",
            CHASE_STEPS.get()
        );
    }

    /// CNAME records from `n0` to `n1` and on to `n{links}`, each with a TTL one
    /// millisecond lower than the one before it.
    fn chain(links: u64) -> Vec<AnswerRecord> {
        (0..links)
            .map(|link| {
                cname(
                    &format!("n{link}"),
                    &format!("n{}", link + 1),
                    10_000 - link,
                )
            })
            .collect()
    }

    const END: &str = "192.0.2.1";

    #[test]
    fn a_cname_chain_in_answer_order_is_followed_to_any_length() {
        let mut records = chain(300);
        records.push(address("n300", END, 60_000));
        assert_eq!(
            chased_answers("n0", &records),
            (vec![END.parse().unwrap()], Some(10_000 - 299))
        );
    }

    #[test]
    fn a_cname_chain_against_answer_order_is_followed_for_128_links() {
        let mut records = chain(128);
        records.push(address("n128", END, 60_000));
        records.reverse();
        assert_eq!(
            chased_answers("n0", &records),
            (vec![END.parse().unwrap()], Some(10_000 - 127))
        );

        let mut records = chain(129);
        records.push(address("n129", END, 60_000));
        records.reverse();
        // The last link is never followed, so neither it nor the address counts.
        assert_eq!(chased_answers("n0", &records), (vec![], Some(10_000 - 127)));
    }

    #[test]
    fn the_ttl_counts_the_first_record_to_each_name_and_every_address_record() {
        let records = vec![
            address("other", "203.0.113.9", 1),
            cname("other", "elsewhere", 2),
            cname("q", "t", 50),
            cname("q", "t", 5),
            address("t", END, 100),
            address("t", "::ffff:192.0.2.1", 40),
            address("t", "2001:db8::1", 70),
        ];
        assert_eq!(
            chased_answers("q", &records),
            (
                vec![END.parse().unwrap(), "2001:db8::1".parse().unwrap()],
                Some(40)
            )
        );
    }

    #[test]
    fn parser_rejects_a_response_whose_cname_has_trailing_rdata() {
        let mut payload = response_payload("alias.test", 2);
        // CNAME back to the question name, with one byte left over in its RDATA.
        push_record(&mut payload, &QUESTION_NAME, 5, 20, &[0xc0, 0x0c, 0xff]);
        push_a_for_question(&mut payload, [192, 0, 2, 1], 30);

        assert!(parse_dns_packet(&wrap_ipv4_dns(&payload)).is_none());
    }

    #[test]
    fn sections_after_the_answers_are_not_read() {
        let mut payload = response_payload("example.test", 1);
        push_a_for_question(&mut payload, [192, 0, 2, 1], 30);
        // Claims an additional record that is cut short.
        payload[11] = 1;
        payload.extend_from_slice(&[0, 0, 41]);

        let parsed = parse_dns_packet(&wrap_ipv4_dns(&payload)).expect("DNS packet");
        assert_eq!(parsed.answers, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn names_are_lowercase_without_the_root_dot() {
        let mut payload = response_payload("WWW.Example.TEST", 1);
        push_a_for_question(&mut payload, [192, 0, 2, 1], 30);

        let parsed = parse_dns_packet(&wrap_ipv4_dns(&payload)).expect("DNS packet");
        assert_eq!(parsed.question, "www.example.test");
        assert_eq!(parsed.answers.len(), 1);
    }
}
