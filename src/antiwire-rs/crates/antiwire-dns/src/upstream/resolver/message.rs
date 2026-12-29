//! What this resolver sends an upstream for a client's query, and what it keeps
//! of the answer.
//!
//! An OPT record is about one exchange between two hosts and is never passed on
//! (RFC 6891 §6.1.1): a client's says what the client can receive and wants of
//! this resolver, and an upstream's says the same of the upstream. So the query
//! sent upstream is built here from the few things that decide the answer, and
//! only the errors in the upstream's OPT record go on to clients.

use hickory_proto::op::{DEFAULT_MAX_PAYLOAD_LEN, DnsResponse, Edns, Message, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};

use super::exchange::UpstreamAnswer;
use crate::ede;
use crate::messages::synthetic_edns;
use crate::upstream::ServerFailure;

/// The block size RFC 8467 §4.1 recommends padding queries to.
const PADDED_QUERY_BLOCK: usize = 128;
/// An EDNS option's code and length, before its data.
const OPTION_HEADER_BYTES: usize = 4;

/// The query to send upstream for `request`.
///
/// It carries the question and the bits that change the answer: RD, CD and DO.
/// Everything else, the ID and the OPT record included, is this resolver's own,
/// so nothing about the client's connection, address or software goes along.
/// Queries that share a cache entry therefore ask the upstream the same thing.
///
/// Over an `encrypted` transport the query is padded.
pub(super) fn upstream_query(request: &Message, encrypted: bool) -> Message {
    let Some(mut query) = query_without_edns(request) else {
        // RFC 8945 §5.5: a query signed with a key unknown here is forwarded
        // unchanged. The signature does not cover the ID in the header.
        let mut query = request.clone();
        query.metadata.id = Message::query().metadata.id;
        return query;
    };
    // RFC 6840 §5.7: AD asks the upstream to report validation. Whether a
    // client sees it is decided per client when the answer is served, so
    // the cached answer keeps it for every client that asks.
    query.metadata.authentic_data = true;

    let mut edns = synthetic_edns(request.edns.as_ref());
    // The most that fits one unfragmented packet (RFC 9715 §3.2).
    edns.set_max_payload(DEFAULT_MAX_PAYLOAD_LEN);
    // RFC 6975 §4.2.2: the algorithms a validating client understands are
    // copied by a resolver that does not validate itself. They never change
    // the answer (§6), so the cache need not tell such queries apart.
    if let Some(client) = &request.edns {
        for (code, option) in client.options().as_ref() {
            if matches!(code, EdnsCode::DAU | EdnsCode::DHU | EdnsCode::N3U) {
                edns.options_mut().insert(option.clone());
            }
        }
    }
    query.set_edns(edns);
    if encrypted {
        pad(&mut query);
    }
    query
}

/// The query to send for `request` to a server that does not know EDNS: the
/// question, RD and CD. AD is left out because such a server cannot validate, and
/// may be old enough to take it for a reserved bit (RFC 1035 §4.1.1). Without an
/// OPT record there is nowhere to put padding.
///
/// `None` for a signed query, which must go as it came: see [`upstream_query`].
pub(super) fn query_without_edns(request: &Message) -> Option<Message> {
    if request.signature.is_some() {
        return None;
    }
    let mut query = Message::query();
    query.queries.clone_from(&request.queries);
    query.metadata.recursion_desired = request.metadata.recursion_desired;
    query.metadata.checking_disabled = request.metadata.checking_disabled;
    Some(query)
}

/// Pads `query` to a multiple of [`PADDED_QUERY_BLOCK`], so the size of the
/// encrypted message does not tell which name it asks for (RFC 8467 §4.1).
/// Over QUIC this is required (RFC 9250 §5.4).
fn pad(query: &mut Message) {
    // A query that cannot be encoded fails when it is sent.
    let Ok(wire) = query.to_vec() else { return };
    let unpadded = wire.len() + OPTION_HEADER_BYTES;
    let padding = unpadded.next_multiple_of(PADDED_QUERY_BLOCK) - unpadded;
    if let Some(edns) = query.edns.as_mut() {
        edns.options_mut().insert(EdnsOption::Unknown(
            EdnsCode::Padding.into(),
            vec![0; padding],
        ));
    }
}

/// An upstream's `response` as the answer to `request`.
pub(super) fn upstream_answer(
    request: &Message,
    response: DnsResponse,
    encrypted: bool,
) -> UpstreamAnswer {
    let (mut message, wire) = response.into_parts();
    let mut encoded_len = wire.len();
    message.metadata.id = request.metadata.id;
    // Over plain UDP or TCP anyone on the path can set AD.
    message.metadata.authentic_data &= encrypted;
    if let Some(received) = message.edns.take() {
        let mut kept = synthetic_edns(request.edns.as_ref());
        for error in extended_errors(&received) {
            kept.options_mut().insert(error);
        }
        // Padding alone can be most of an encrypted answer.
        encoded_len = encoded_len.saturating_sub(options_len(&received)) + options_len(&kept);
        message.edns = Some(kept);
    }
    UpstreamAnswer {
        message,
        encoded_len: Some(encoded_len),
    }
}

/// The failure an upstream answered with `code`. Its reasons are in
/// `response`, which is missing when another task received it.
pub(super) fn server_failure(code: ResponseCode, response: Option<&DnsResponse>) -> ServerFailure {
    let edns = response.and_then(|response| response.edns.as_ref());
    ServerFailure {
        code,
        extended_errors: edns.into_iter().flat_map(extended_errors).collect(),
    }
}

/// The extended errors in an upstream's `edns`, as this resolver passes them on.
fn extended_errors(edns: &Edns) -> impl Iterator<Item = EdnsOption> {
    let options = edns.options().as_ref().iter();
    options.filter_map(|(_, option)| ede::from_upstream(option))
}

/// The encoded size of `edns`'s options.
fn options_len(edns: &Edns) -> usize {
    edns.options()
        .as_ref()
        .iter()
        .map(|(_, option)| OPTION_HEADER_BYTES + usize::from(option.len()))
        .sum()
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::MessageType;
    use hickory_proto::rr::rdata::tsig::{TSIG, TsigAlgorithm};
    use hickory_proto::rr::{Name, Record};

    use super::*;
    use crate::ede::{EDE_BLOCKED, build_ede_option};
    use crate::test_support::{a_query, a_record};

    fn option_codes(message: &Message) -> Vec<EdnsCode> {
        let options = message.edns.as_ref().expect("an OPT record").options();
        options.as_ref().iter().map(|(code, _)| *code).collect()
    }

    #[test]
    fn only_what_decides_the_answer_goes_upstream() {
        let mut request = a_query(7, "example.test.");
        request.metadata.recursion_desired = true;
        request.metadata.checking_disabled = true;
        let record = a_record("extra.test.", 60, std::net::Ipv4Addr::LOCALHOST);
        request.additionals.push(record);
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true).set_max_payload(4096);
        edns.flags_mut().z = 1;
        for code in [3, 5, 6, 7, 10, 11, 12, 65_001] {
            let option = EdnsOption::Unknown(code, vec![8]);
            edns.options_mut().insert(option);
        }
        let subnet = "192.168.1.0/24".parse().expect("subnet");
        edns.options_mut().insert(EdnsOption::Subnet(subnet));
        request.set_edns(edns);

        let query = upstream_query(&request, false);
        assert_eq!(query.metadata.message_type, MessageType::Query);
        assert_eq!(query.queries, request.queries);
        assert!(query.metadata.recursion_desired);
        assert!(query.metadata.checking_disabled);
        assert!(query.metadata.authentic_data);
        assert_eq!(query.additionals, []);
        let edns = query.edns.as_ref().expect("an OPT record");
        assert!(edns.flags().dnssec_ok);
        assert_eq!(edns.flags().z, 0);
        assert_eq!(edns.max_payload(), 1232);
        assert_eq!(
            option_codes(&query),
            [EdnsCode::DAU, EdnsCode::DHU, EdnsCode::N3U]
        );

        let without = query_without_edns(&request).expect("an unsigned query");
        assert_eq!(without.queries, request.queries);
        assert!(without.metadata.recursion_desired);
        assert!(without.metadata.checking_disabled);
        assert!(!without.metadata.authentic_data);
        assert_eq!(without.additionals, []);
        assert_eq!(without.edns, None);

        let bare = upstream_query(&a_query(7, "example.test."), false);
        assert!(!bare.metadata.checking_disabled);
        assert!(!bare.edns.as_ref().expect("an OPT record").flags().dnssec_ok);
        assert_eq!(option_codes(&bare), []);
    }

    #[test]
    fn encrypted_queries_are_padded_to_whole_blocks() {
        let mut sizes = std::collections::HashSet::new();
        for label in 1..=60 {
            let request = a_query(1, &format!("{}.example.test.", "a".repeat(label)));
            let query = upstream_query(&request, true);
            assert_eq!(option_codes(&query), [EdnsCode::Padding]);
            let len = query.to_vec().expect("encode").len();
            assert_eq!(len % PADDED_QUERY_BLOCK, 0, "a {label}-byte label");
            sizes.insert(len);
        }
        assert_eq!(sizes.len(), 1, "names this short are not told apart");
    }

    #[test]
    fn a_signed_query_goes_upstream_as_it_came() {
        let mut request = a_query(7, "example.test.");
        let tsig = TSIG::new(TsigAlgorithm::HmacSha256, 0, 300, vec![], 7, None, vec![]);
        request.signature = Some(Box::new(Record::from_rdata(Name::root(), 0, tsig)));
        let mut query = upstream_query(&request, true);
        query.metadata.id = request.metadata.id;
        assert_eq!(query, request);
        assert_eq!(query_without_edns(&request), None);
    }

    #[test]
    fn an_answer_keeps_only_the_errors_of_the_upstreams_opt_record() {
        let mut request = a_query(7, "example.test.");
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        request.set_edns(edns);
        let mut sent = request.clone();
        sent.metadata.id = 9;
        let mut response = sent.into_response();
        response.metadata.authentic_data = true;
        let mut edns = Edns::new();
        edns.set_max_payload(4096);
        for code in [3, 10, 11, 12] {
            let option = EdnsOption::Unknown(code, vec![0; 40]);
            edns.options_mut().insert(option);
        }
        let ede = build_ede_option(EDE_BLOCKED, Some("on a list"));
        edns.options_mut().insert(ede);
        response.set_edns(edns);
        let response = DnsResponse::from_message(response).expect("a response");

        let plain = upstream_answer(&request, response.clone(), false);
        assert!(!plain.message.metadata.authentic_data);
        let answer = upstream_answer(&request, response, true);
        assert!(answer.message.metadata.authentic_data);
        assert_eq!(answer.message.metadata.id, 7);
        let edns = answer.message.edns.as_ref().expect("an OPT record");
        assert!(edns.flags().dnssec_ok);
        assert_eq!(
            edns.options().as_ref(),
            [(
                EdnsCode::Unknown(15),
                build_ede_option(EDE_BLOCKED, Some("DNS provider: on a list"))
            )]
        );
        let wire = answer.message.to_vec().expect("encode");
        assert_eq!(answer.encoded_len, Some(wire.len()));
    }
}
