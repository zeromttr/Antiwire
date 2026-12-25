//! The engine's view of an incoming query: validation, and the parsed state a
//! miss carries so it never re-parses or re-evaluates policy.

use std::sync::OnceLock;

use hickory_proto::op::{Edns, Message, OpCode, ResponseCode};
use hickory_proto::rr::{DNSClass, RecordType};

use crate::dns_name::is_at_or_below;
use crate::domain_key;
use crate::response_cache::{CacheKey, QueryFlags};
use crate::{DnsError, Result};

/// Parsed query state carried from the synchronous fast path into the miss path,
/// so the miss path never re-parses or re-evaluates policy.
#[derive(Debug)]
pub(crate) struct PreparedQuery {
    pub(super) qtype: RecordType,
    pub(super) cache_key: CacheKey,
    /// Options whose response semantics are not represented by the cache key
    /// bypass caching. Options never forwarded upstream (see
    /// `upstream::forwards_edns_option`) do not make an otherwise standard
    /// query miss.
    pub(super) cache_eligible: bool,
    /// Explicit user allow rule matched: automatic AI blocking must not
    /// override it. Retained so AI integration never discards an allow.
    pub(super) explicit_allow: bool,
    // Only the name's syntax is immutable across gate and upstream waits.
    ai_domain_valid: OnceLock<bool>,
}

impl PreparedQuery {
    /// Whether the name is one AI can judge. Names under `arpa` are not: they are
    /// addresses written as names, and zones reserved by IANA.
    pub(super) fn ai_domain_valid(&self) -> bool {
        *self.ai_domain_valid.get_or_init(|| {
            let domain = self.cache_key.domain.as_str();
            antiwire_ai::is_valid_classifier_domain(domain) && !is_at_or_below(domain, "arpa")
        })
    }
}

/// Rejects queries that are not single-question standard queries: FORMERR for
/// multi-question messages, NOTIMP for unsupported opcodes. Without this,
/// questions beyond the first would be forwarded upstream unevaluated by
/// policy and cached under the first question's key. Responses never get
/// here: the listeners drop them before parsing.
///
/// Zone transfers, and any class but IN, are REFUSED. A transfer is between a
/// zone's own servers (RFC 5936), and the other class in use, CH, asks a server
/// about itself, so an upstream would describe itself and not this resolver.
///
/// An EDNS version above 0, the only one this resolver speaks, gets BADVERS
/// (RFC 6891 §6.1.3). The reply's OPT is version 0, which tells the client
/// what to retry with.
pub(super) fn validate_request(request: &Message) -> Option<ResponseCode> {
    if request.metadata.op_code != OpCode::Query {
        return Some(ResponseCode::NotImp);
    }
    if request.edns.as_ref().is_some_and(|edns| edns.version() > 0) {
        return Some(ResponseCode::BADVERS);
    }
    let [question] = request.queries.as_slice() else {
        return Some(ResponseCode::FormErr);
    };
    if question.query_class() != DNSClass::IN
        || matches!(question.query_type(), RecordType::AXFR | RecordType::IXFR)
    {
        return Some(ResponseCode::Refused);
    }
    None
}

pub(super) fn parse_query(request: &Message) -> Result<PreparedQuery> {
    let question = request
        .queries
        .first()
        .ok_or_else(|| DnsError::InvalidQuery("missing query".to_owned()))?;
    let qtype = question.query_type();
    let cache_key = CacheKey::from_normalized_query(domain_key::from_name(question.name()), qtype)
        .with_flags(QueryFlags::from_request(request));
    Ok(PreparedQuery {
        qtype,
        cache_key,
        cache_eligible: request.signature.is_none()
            && request.answers.is_empty()
            && request.authorities.is_empty()
            && request.additionals.is_empty()
            && request.edns.as_ref().is_none_or(cache_safe_edns),
        explicit_allow: false,
        ai_domain_valid: OnceLock::new(),
    })
}

/// Returns whether an EDNS request can be reconstructed exactly from the
/// compact cache key. Payload size is deliberately excluded: it affects
/// transport truncation, not the upstream answer semantics.
fn cache_safe_edns(edns: &Edns) -> bool {
    edns.version() == 0
        && edns.rcode_high() == 0
        && edns.flags().z == 0
        && edns
            .options()
            .as_ref()
            .iter()
            .all(|(code, _)| !crate::upstream::forwards_edns_option(*code))
}
