//! RFC 6761 & RFC 8375 Special-Use Domain Name (SUDN) local resolution.
//!
//! Synthesizes local authoritative responses for reserved and local domain names
//! (e.g. `localhost.`, `*.localhost.`, reverse loopback PTR, `*.invalid.`,
//! `*.home.arpa.`), preventing unnecessary network latency and leaks to
//! public upstream resolvers.
//!
//! Also answers the RFC 6303 / RFC 7793 locally-served reverse zones (private,
//! link-local, shared-address, documentation and ULA PTR space), the
//! `service.arpa` (RFC 9665) registration zone, and the `onion` (RFC 7686),
//! `alt` (RFC 9476) and `local` (RFC 6762) top-level names, and the RFC 9462
//! `resolver.arpa` discovery zone. A public upstream cannot answer any of
//! these; forwarding them only leaks LAN addressing, host names, or Tor service
//! names to the provider.
//!
//! Classification uses only the already-normalized question name so the cache
//! hit path never clones the client message. Synthesis runs only on a match.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use hickory_proto::op::{Edns, Message, Metadata, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata};

use crate::dns_name::{is_at_or_below, labels_below};

const SUDN_TTL: u32 = 3600;

/// Negative-cache TTL advertised on locally synthesized NXDOMAIN/NODATA. Kept
/// short because a name reserved today may become resolvable after a network
/// transition or an mDNS announcement.
const SUDN_NEGATIVE_TTL: u32 = 60;

/// Reserved zones that must never reach a public upstream. Those in
/// [`LOCAL_ARPA_ZONES`] are real zones, so their apex takes the empty-zone path
/// and only names below it are NXDOMAIN.
const RESERVED_NXDOMAIN_ZONES: [&str; 7] = [
    "invalid",
    "test",
    "home.arpa",
    "service.arpa",
    "onion",
    "alt",
    "local",
];

/// Zones each site serves for itself, which `arpa` delegates unsigned.
const LOCAL_ARPA_ZONES: [&str; 2] = ["home.arpa", "service.arpa"];

/// Locally-served zones where every name, apex included, is NODATA.
///
/// RFC 9462 §6.1 and §8.2: `resolver.arpa` names the resolver being asked, so
/// a forwarder must not pass it upstream, where `_dns.resolver.arpa` would
/// describe the upstream provider instead. Without Designated Resolvers to
/// advertise, §4 asks for NODATA throughout the zone.
const NODATA_ZONES: [&str; 1] = ["resolver.arpa"];

/// The top-level labels every special-use name ends in. A name under none of
/// them, almost every name asked about, is turned away by one look at its
/// last label instead of a walk over each zone.
const SPECIAL_USE_TLDS: [&str; 7] = [
    "localhost",
    "arpa",
    "invalid",
    "test",
    "onion",
    "alt",
    "local",
];

/// The nibbles of `2001:db8::/32`, root first.
const DOCUMENTATION_PREFIX: [Option<u8>; 8] = [
    Some(b'2'),
    Some(b'0'),
    Some(b'0'),
    Some(b'1'),
    Some(b'0'),
    Some(b'd'),
    Some(b'b'),
    Some(b'8'),
];

const IPV6_LOOPBACK_PTR: &str =
    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa";

/// Reverse names of the two addresses the resolver listens on, `127.0.0.1`
/// and `::1` (see `listener::dns_listen_addr`).
const RESOLVER_ADDRESS_PTRS: [&str; 2] = ["1.0.0.127.in-addr.arpa", IPV6_LOOPBACK_PTR];

/// The name the resolver gives for its own addresses, where any other
/// loopback address is `localhost`. A tool that names the server it asked from
/// that server's reverse record, as `nslookup` does, then shows this instead
/// of `localhost`. One label, so nothing can mistake it for a name to look up
/// under a search domain.
static RESOLVER_NAME: LazyLock<Name> = LazyLock::new(|| {
    let mut name = Name::from_labels([b"Antiwire Resolver".as_slice()]).expect("one valid label");
    name.set_fqdn(true);
    name
});

/// The zone names a synthesized answer carries, built once.
static LOCALHOST: LazyLock<Name> = LazyLock::new(|| fqdn("localhost"));
static IPV4_LOOPBACK_ZONE: LazyLock<Name> = LazyLock::new(|| fqdn("127.in-addr.arpa"));
static RESERVED_NXDOMAIN_ZONE_NAMES: LazyLock<[Name; 7]> =
    LazyLock::new(|| RESERVED_NXDOMAIN_ZONES.map(fqdn));
static NODATA_ZONE_NAMES: LazyLock<[Name; 1]> = LazyLock::new(|| NODATA_ZONES.map(fqdn));

/// One of the constant zones above as a fully qualified name.
fn fqdn(zone: &str) -> Name {
    let mut name = Name::from_ascii(zone).expect("a valid constant zone");
    name.set_fqdn(true);
    name
}

/// How a special-use name should be answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpecialUseKind {
    Localhost,
    /// The reverse name of an address the resolver listens on.
    ResolverAddress,
    ReverseLoopback,
    NxDomain,
    /// Apex of a locally-served empty zone: NOERROR with no answer, so a
    /// SOA/NS probe of the zone itself does not look like a missing name.
    EmptyZoneApex,
    /// Any name in a zone of [`NODATA_ZONES`]: NOERROR with no answer.
    NoData,
}

/// A reverse lookup already built the zone name needed for the authority SOA.
pub(crate) struct SpecialUse {
    kind: SpecialUseKind,
    reverse_zone: Option<Name>,
}

impl SpecialUse {
    fn new(kind: SpecialUseKind) -> Self {
        Self {
            kind,
            reverse_zone: None,
        }
    }
}

/// Classifies `normalized_domain` without touching the client message.
///
/// `normalized_domain` is the cache-key form: lowercase, no trailing dot.
/// Trailing dots and ASCII case are still tolerated so a mismatched caller
/// cannot leak a special-use name upstream.
///
/// With `answer_local_names` false, `.local` names are not special-use and
/// go upstream like any other name (for Active Directory domains ending in
/// `.local`). Every other reserved zone is unaffected.
#[must_use]
pub(crate) fn classify_special_use_with(
    normalized_domain: &str,
    answer_local_names: bool,
) -> Option<SpecialUse> {
    let domain = normalized_domain
        .strip_suffix('.')
        .unwrap_or(normalized_domain);
    if domain.is_empty() {
        return None;
    }
    let tld = domain.rsplit('.').next().unwrap_or(domain);
    if !SPECIAL_USE_TLDS
        .iter()
        .any(|special| tld.eq_ignore_ascii_case(special))
    {
        return None;
    }
    if is_localhost(domain) {
        return Some(SpecialUse::new(SpecialUseKind::Localhost));
    }
    if RESOLVER_ADDRESS_PTRS
        .iter()
        .any(|ptr| domain.eq_ignore_ascii_case(ptr))
    {
        return Some(SpecialUse::new(SpecialUseKind::ResolverAddress));
    }
    if is_reverse_loopback(domain) {
        return Some(SpecialUse::new(SpecialUseKind::ReverseLoopback));
    }
    if zone_index(domain, &NODATA_ZONES).is_some() {
        return Some(SpecialUse::new(SpecialUseKind::NoData));
    }
    if is_reserved_nxdomain(domain, answer_local_names) {
        // A locally-served zone is not a guaranteed-missing name: its apex is
        // NODATA, and only names below it are NXDOMAIN.
        return Some(SpecialUse::new(if is_local_arpa_zone(domain) {
            SpecialUseKind::EmptyZoneApex
        } else {
            SpecialUseKind::NxDomain
        }));
    }
    locally_served_reverse_zone(domain)
}

/// Whether a query for a special-use name still goes upstream.
///
/// RFC 8375 §4 and RFC 9665 §8.4: DS with DO set asks `arpa` whether it signs
/// the delegation. Its answer proves that it does not, without which a
/// validating client rejects whatever the site serves there. Only the zone's
/// own name is let through, so no name below it leaves this host.
#[must_use]
pub(crate) fn asks_for_delegation_proof(
    normalized_domain: &str,
    qtype: RecordType,
    dnssec_ok: bool,
) -> bool {
    qtype == RecordType::DS && dnssec_ok && is_local_arpa_zone(normalized_domain)
}

fn is_local_arpa_zone(domain: &str) -> bool {
    LOCAL_ARPA_ZONES
        .iter()
        .any(|zone| domain.eq_ignore_ascii_case(zone))
}

/// Builds the local authoritative response for a classified special-use query.
#[must_use]
pub(crate) fn synthesize_special_use(
    metadata: &Metadata,
    question: &Query,
    edns: Option<&Edns>,
    special: SpecialUse,
    qtype: RecordType,
) -> Message {
    let SpecialUse { kind, reverse_zone } = special;
    let mut response = match kind {
        SpecialUseKind::Localhost => synthesize_localhost_response(metadata, question, edns, qtype),
        SpecialUseKind::ResolverAddress => {
            synthesize_ptr_response(metadata, question, edns, qtype, RESOLVER_NAME.clone())
        }
        SpecialUseKind::ReverseLoopback => {
            synthesize_ptr_response(metadata, question, edns, qtype, LOCALHOST.clone())
        }
        SpecialUseKind::NxDomain => synthesize_nxdomain_response(metadata, question, edns),
        SpecialUseKind::EmptyZoneApex | SpecialUseKind::NoData => {
            create_base_response(metadata, question, edns, ResponseCode::NoError)
        }
    };
    // A synthesized negative must carry an SOA so the client can negative-cache
    // it (RFC 2308 §5) instead of retrying the name on every query.
    if response.answers.is_empty() {
        let zone = reverse_zone.unwrap_or_else(|| negative_soa_zone(question.name(), kind));
        response.add_authority(crate::messages::synthetic_soa(zone, SUDN_NEGATIVE_TTL));
    }
    response
}

fn negative_soa_zone(name: &Name, kind: SpecialUseKind) -> Name {
    let in_zone = |zones: &[&str], names: &[Name]| {
        zone_index(name.to_utf8().trim_end_matches('.'), zones)
            .and_then(|index| names.get(index))
            .cloned()
    };
    let zone = match kind {
        SpecialUseKind::Localhost => Some(LOCALHOST.clone()),
        SpecialUseKind::ResolverAddress | SpecialUseKind::ReverseLoopback => {
            if is_at_or_below(name.to_utf8().trim_end_matches('.'), "ip6.arpa") {
                Some(name.clone())
            } else {
                Some(IPV4_LOOPBACK_ZONE.clone())
            }
        }
        SpecialUseKind::EmptyZoneApex => Some(name.clone()),
        SpecialUseKind::NoData => in_zone(&NODATA_ZONES, &*NODATA_ZONE_NAMES),
        SpecialUseKind::NxDomain => {
            in_zone(&RESERVED_NXDOMAIN_ZONES, &*RESERVED_NXDOMAIN_ZONE_NAMES)
        }
    };
    zone.unwrap_or_else(Name::root)
}

/// [`classify_special_use_with`] with `.local` answered locally, the default.
#[cfg(test)]
#[must_use]
fn classify_special_use(normalized_domain: &str) -> Option<SpecialUseKind> {
    classify_special_use_with(normalized_domain, true).map(|special| special.kind)
}

/// Matches and locally synthesizes responses for RFC 6761 / RFC 8375 special-use names.
///
/// Prefer [`classify_special_use_with`] on the hot path so a non-match does not
/// require an owned [`Message`].
#[cfg(test)]
#[must_use]
pub(crate) fn match_special_use_domain(
    query: &Message,
    normalized_domain: &str,
    qtype: RecordType,
) -> Option<Message> {
    let kind = classify_special_use_with(normalized_domain, true)?;
    let question = query.queries.first()?;
    Some(synthesize_special_use(
        &query.metadata,
        question,
        query.edns.as_ref(),
        kind,
        qtype,
    ))
}

fn is_localhost(domain: &str) -> bool {
    is_at_or_below(domain, "localhost")
}

/// Whether this resolver answers `name` itself, with a loopback address,
/// whatever an upstream says. Of the special-use names, only `localhost` and
/// the names below it get addresses.
#[must_use]
pub(crate) fn answers_with_loopback(name: &Name) -> bool {
    name.iter()
        .next_back()
        .is_some_and(|label| label.eq_ignore_ascii_case(b"localhost"))
}

/// True only for an actual loopback PTR name, never the zone apex or a
/// non-numeric label below it.
///
/// The IPv4 loopback space is 127.0.0.0/8, so a PTR name always has exactly
/// three numeric octets below `127.in-addr.arpa` (`1.0.0.127.in-addr.arpa` for
/// 127.0.0.1). The apex and malformed names fall through to
/// [`locally_served_reverse_zone`], which serves the empty zone.
fn is_reverse_loopback(domain: &str) -> bool {
    if domain.eq_ignore_ascii_case(IPV6_LOOPBACK_PTR) {
        return true;
    }
    let Some(prefix) = labels_below(domain, "127.in-addr.arpa") else {
        return false;
    };
    let labels: Vec<&str> = prefix.split('.').collect();
    labels.len() == 3 && labels.iter().all(|label| label.parse::<u8>().is_ok())
}

/// RFC 6761 `invalid` and `test`, RFC 8375 `home.arpa`, RFC 9665 `service.arpa`
/// and RFC 7686 `onion` (MUST NOT be forwarded), RFC 9476 `alt`, RFC 6762
/// `local` (mDNS only; a unicast resolver can never answer it).
fn is_reserved_nxdomain(domain: &str, answer_local_names: bool) -> bool {
    zone_index(domain, &RESERVED_NXDOMAIN_ZONES)
        .and_then(|index| RESERVED_NXDOMAIN_ZONES.get(index))
        .is_some_and(|zone| answer_local_names || *zone != "local")
}

/// Which of `zones` `domain` is at or below.
fn zone_index(domain: &str, zones: &[&str]) -> Option<usize> {
    zones.iter().position(|zone| is_at_or_below(domain, zone))
}

/// RFC 6303 §4 and RFC 7793 reverse zones a recursive resolver serves itself.
///
/// The loopback zones are handled separately by [`is_reverse_loopback`] because
/// a real PTR name gets a PTR answer. Everything here is an empty zone.
fn locally_served_reverse_zone(domain: &str) -> Option<SpecialUse> {
    if let Some(prefix) = labels_below(domain, "in-addr.arpa") {
        // Labels closest to the root first: `1.0.168.192.in-addr.arpa` →
        // [192, 168, 0, 1]. Non-numeric labels never match a served zone.
        let labels: Vec<Option<u8>> = prefix
            .rsplit('.')
            .map(|label| label.parse::<u8>().ok())
            .collect();
        let octet = |index: usize| labels.get(index).copied().flatten();
        let (zone_labels, served) = match (octet(0), octet(1), octet(2), octet(3)) {
            // "This network" (0/8), private 10/8, and loopback 127/8. Valid
            // loopback PTRs are answered by `is_reverse_loopback`; the apex and
            // malformed names below 127 are empty-zone territory.
            (Some(0 | 10 | 127), _, _, _) => (1, true),
            // 172.16/12, 192.168/16, 169.254/16 link-local, and RFC 7793's
            // 100.64/10 shared address space.
            (Some(172), Some(16..=31), _, _)
            | (Some(192), Some(168), _, _)
            | (Some(169), Some(254), _, _)
            | (Some(100), Some(64..=127), _, _) => (2, true),
            // TEST-NET-1/2/3 (RFC 5737) documentation networks.
            (Some(192), Some(0), Some(2), _)
            | (Some(198), Some(51), Some(100), _)
            | (Some(203), Some(0), Some(113), _) => (3, true),
            // 255.255.255.255 limited broadcast.
            (Some(255), Some(255), Some(255), Some(255)) => (4, true),
            _ => (0, false),
        };
        if !served {
            return None;
        }
        return reverse_zone_response(&labels, zone_labels, "in-addr.arpa", ReverseLabel::Octet);
    }

    if let Some(prefix) = labels_below(domain, "ip6.arpa") {
        let labels: Vec<Option<u8>> = prefix.rsplit('.').map(nibble).collect();
        let nib = |index: usize| labels.get(index).copied().flatten();
        let (zone_labels, served) = match (nib(0), nib(1), nib(2)) {
            // fd00::/8 unique local addresses.
            (Some(b'f'), Some(b'd'), _) => (2, true),
            // fe80::/10 link-local.
            (Some(b'f'), Some(b'e'), Some(b'8'..=b'b')) => (3, true),
            // 2001:db8::/32 documentation prefix.
            _ if labels.starts_with(&DOCUMENTATION_PREFIX) => (DOCUMENTATION_PREFIX.len(), true),
            // The unspecified address `::` (RFC 6303), symmetric with the
            // IPv4 0/8 arm. Its whole 32-nibble reverse name is the zone.
            (Some(b'0'), Some(b'0'), Some(b'0'))
                if labels.len() == 32 && labels.iter().all(|nibble| *nibble == Some(b'0')) =>
            {
                (32, true)
            }
            _ => (0, false),
        };
        if !served {
            return None;
        }
        return reverse_zone_response(&labels, zone_labels, "ip6.arpa", ReverseLabel::Nibble);
    }

    None
}

/// How a reverse-zone label byte is written back into a name.
#[derive(Clone, Copy)]
enum ReverseLabel {
    /// An `in-addr.arpa` octet, written in decimal.
    Octet,
    /// An `ip6.arpa` nibble, stored as its ASCII hex digit.
    Nibble,
}

/// Rebuilds a zone apex from root-first labels below `suffix`.
///
/// The labels are reversed back into DNS order, so octets `[192, 168, 0, 1]`
/// with two zone labels yields `168.192.in-addr.arpa.`.
fn reverse_zone_response(
    labels: &[Option<u8>],
    zone_labels: usize,
    suffix: &str,
    form: ReverseLabel,
) -> Option<SpecialUse> {
    if labels.len() == zone_labels {
        // The question itself owns the SOA, including its original spelling.
        return Some(SpecialUse::new(SpecialUseKind::EmptyZoneApex));
    }
    let mut name = String::new();
    for label in labels.get(..zone_labels)?.iter().rev() {
        let label = (*label)?;
        match form {
            ReverseLabel::Octet => name.push_str(&label.to_string()),
            ReverseLabel::Nibble => name.push(char::from(label)),
        }
        name.push('.');
    }
    name.push_str(suffix);
    name.push('.');
    Some(SpecialUse {
        kind: SpecialUseKind::NxDomain,
        reverse_zone: Some(Name::from_ascii(name).ok()?),
    })
}

/// One lowercase hex digit label of an `ip6.arpa` name, or `None`.
fn nibble(label: &str) -> Option<u8> {
    match label.as_bytes() {
        [byte] if byte.is_ascii_hexdigit() => Some(byte.to_ascii_lowercase()),
        _ => None,
    }
}

fn create_base_response(
    metadata: &Metadata,
    question: &Query,
    edns: Option<&Edns>,
    rcode: ResponseCode,
) -> Message {
    let mut response = Message::response(metadata.id, OpCode::Query);
    response.metadata.authoritative = true;
    response.metadata.recursion_available = true;
    response.metadata.recursion_desired = metadata.recursion_desired;
    response.metadata.response_code = rcode;
    response.add_query(question.clone());
    // Echo the client's OPT (DO bit, clamped payload) rather than dropping it,
    // matching the block/error response path.
    response.edns = crate::service::response_edns(edns, None);
    response
}

fn synthesize_localhost_response(
    metadata: &Metadata,
    question: &Query,
    edns: Option<&Edns>,
    qtype: RecordType,
) -> Message {
    let mut response = create_base_response(metadata, question, edns, ResponseCode::NoError);
    let name = question.name().clone();

    match qtype {
        RecordType::A => {
            response.add_answer(Record::from_rdata(
                name,
                SUDN_TTL,
                RData::A(rdata::A(Ipv4Addr::LOCALHOST)),
            ));
        }
        RecordType::AAAA => {
            response.add_answer(Record::from_rdata(
                name,
                SUDN_TTL,
                RData::AAAA(rdata::AAAA(Ipv6Addr::LOCALHOST)),
            ));
        }
        _ => {
            // NODATA response for non-address records
        }
    }
    response
}

/// Answers a PTR query for a loopback address with `target`, and any other
/// type with NODATA.
fn synthesize_ptr_response(
    metadata: &Metadata,
    question: &Query,
    edns: Option<&Edns>,
    qtype: RecordType,
    target: Name,
) -> Message {
    let mut response = create_base_response(metadata, question, edns, ResponseCode::NoError);
    if qtype == RecordType::PTR {
        response.add_answer(Record::from_rdata(
            question.name().clone(),
            SUDN_TTL,
            RData::PTR(rdata::PTR(target)),
        ));
    }
    response
}

fn synthesize_nxdomain_response(
    metadata: &Metadata,
    question: &Query,
    edns: Option<&Edns>,
) -> Message {
    create_base_response(metadata, question, edns, ResponseCode::NXDomain)
}

#[cfg(test)]
mod tests {

    use super::*;

    /// The fast path turns away anything outside these TLDs, so a zone added
    /// under a new one would never be matched.
    #[test]
    fn every_special_use_zone_is_under_a_listed_tld() {
        let zones = RESERVED_NXDOMAIN_ZONES
            .iter()
            .chain(&NODATA_ZONES)
            .chain(&RESOLVER_ADDRESS_PTRS)
            .chain(&["localhost", "in-addr.arpa", "ip6.arpa", IPV6_LOOPBACK_PTR]);
        for zone in zones {
            let tld = zone.rsplit('.').next().unwrap();
            assert!(SPECIAL_USE_TLDS.contains(&tld), "{zone}");
        }
    }

    #[test]
    fn only_localhost_names_are_answered_with_loopback() {
        for name in ["localhost.", "LOCALHOST", "api.localhost."] {
            assert!(
                answers_with_loopback(&Name::from_ascii(name).unwrap()),
                "{name}"
            );
        }
        for name in ["localhost.example.", "example.", "."] {
            assert!(
                !answers_with_loopback(&Name::from_ascii(name).unwrap()),
                "{name}"
            );
        }
    }

    fn make_query(domain: &str, qtype: RecordType) -> Message {
        let mut msg = crate::test_support::query(0x1234, domain, qtype);
        msg.metadata.recursion_desired = true;
        msg
    }

    #[test]
    fn classify_does_not_need_a_message() {
        assert_eq!(
            classify_special_use("localhost"),
            Some(SpecialUseKind::Localhost)
        );
        assert_eq!(
            classify_special_use("APP.LOCALHOST."),
            Some(SpecialUseKind::Localhost)
        );
        assert_eq!(
            classify_special_use("1.0.0.127.in-addr.arpa"),
            Some(SpecialUseKind::ResolverAddress)
        );
        assert_eq!(
            classify_special_use("2.0.0.127.in-addr.arpa"),
            Some(SpecialUseKind::ReverseLoopback)
        );
        assert_eq!(
            classify_special_use("test.invalid"),
            Some(SpecialUseKind::NxDomain)
        );
        // RFC 6761 §6.2 `test` is reserved and must not leak upstream.
        assert_eq!(
            classify_special_use("some.test"),
            Some(SpecialUseKind::NxDomain)
        );
        assert_eq!(classify_special_use("test"), Some(SpecialUseKind::NxDomain));
        // `home.arpa` is a real locally-served zone: apex NODATA, below NXDOMAIN.
        assert_eq!(
            classify_special_use("home.arpa"),
            Some(SpecialUseKind::EmptyZoneApex)
        );
        assert_eq!(
            classify_special_use("printer.home.arpa"),
            Some(SpecialUseKind::NxDomain)
        );
        // 127/8 apex is an empty zone; only real PTR names are ReverseLoopback.
        assert_eq!(
            classify_special_use("127.in-addr.arpa"),
            Some(SpecialUseKind::EmptyZoneApex)
        );
        assert_eq!(
            classify_special_use("foo.127.in-addr.arpa"),
            Some(SpecialUseKind::NxDomain)
        );
        assert_eq!(
            classify_special_use("1.0.127.in-addr.arpa"),
            Some(SpecialUseKind::NxDomain)
        );
        // RFC 5737 TEST-NET-1/2/3.
        assert_eq!(
            classify_special_use("2.0.192.in-addr.arpa"),
            Some(SpecialUseKind::EmptyZoneApex)
        );
        assert_eq!(
            classify_special_use("1.2.0.192.in-addr.arpa"),
            Some(SpecialUseKind::NxDomain)
        );
        assert_eq!(
            classify_special_use("5.113.0.203.in-addr.arpa"),
            Some(SpecialUseKind::NxDomain)
        );
        assert!(classify_special_use("google.com").is_none());
        assert!(classify_special_use("notlocalhost").is_none());
        assert!(classify_special_use("localhost.com").is_none());
        assert!(classify_special_use("foo.localhost.com").is_none());
        assert!(classify_special_use("invalid.com").is_none());
        assert!(classify_special_use("home.arpa.com").is_none());
        assert!(classify_special_use("127.in-addr.arpa.example").is_none());
        assert!(classify_special_use("1127.in-addr.arpa").is_none());
        assert!(classify_special_use("3.0.192.in-addr.arpa").is_none());
        assert!(classify_special_use("").is_none());
        assert!(classify_special_use(".").is_none());
        assert_eq!(
            classify_special_use(
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.IP6.ARPA."
            ),
            Some(SpecialUseKind::ResolverAddress)
        );
        // The unspecified address `::`, symmetric with the IPv4 0/8 arm.
        assert_eq!(
            classify_special_use(
                "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"
            ),
            Some(SpecialUseKind::EmptyZoneApex)
        );
    }

    #[test]
    fn non_ascii_names_never_split_a_zone_suffix() {
        // A multibyte character must never be split when the suffix is compared;
        // non-ASCII names neither match nor panic.
        assert!(!is_at_or_below("testé", "test"));
        assert!(!is_at_or_below("invalidé", "invalid"));
        for name in ["é", "héllo", "testé", "invalidé", "✈.example"] {
            assert!(classify_special_use(name).is_none(), "{name}");
        }
    }

    #[test]
    fn locally_served_reverse_zones_never_leave_the_host() {
        let below = [
            "1.0.0.10.in-addr.arpa",
            "5.4.16.172.in-addr.arpa",
            "5.4.31.172.in-addr.arpa",
            "1.1.168.192.in-addr.arpa",
            "9.9.254.169.in-addr.arpa",
            "1.0.64.100.in-addr.arpa",
            "1.0.127.100.in-addr.arpa",
            "7.0.0.0.in-addr.arpa",
            "1.2.0.192.in-addr.arpa",
            "9.100.51.198.in-addr.arpa",
            "5.113.0.203.in-addr.arpa",
            "foo.127.in-addr.arpa",
            "x.255.255.255.255.in-addr.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.B.E.F.IP6.ARPA.",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
        ];
        for name in below {
            assert_eq!(
                classify_special_use(name),
                Some(SpecialUseKind::NxDomain),
                "{name}"
            );
        }

        let apex = [
            "10.in-addr.arpa",
            "16.172.in-addr.arpa",
            "168.192.in-addr.arpa",
            "254.169.in-addr.arpa",
            "64.100.in-addr.arpa",
            "127.in-addr.arpa",
            "2.0.192.in-addr.arpa",
            "100.51.198.in-addr.arpa",
            "113.0.203.in-addr.arpa",
            "255.255.255.255.in-addr.arpa",
            "d.f.ip6.arpa",
            "a.e.f.ip6.arpa",
            "8.B.D.0.1.0.0.2.IP6.ARPA",
            "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
        ];
        for name in apex {
            assert_eq!(
                classify_special_use(name),
                Some(SpecialUseKind::EmptyZoneApex),
                "{name}"
            );
        }

        // Public reverse space, near misses, and the parent zones still forward.
        let forwarded = [
            "1.1.1.1.in-addr.arpa",
            "5.4.15.172.in-addr.arpa",
            "5.4.32.172.in-addr.arpa",
            "1.0.63.100.in-addr.arpa",
            "1.0.128.100.in-addr.arpa",
            "3.0.192.in-addr.arpa",
            "101.51.198.in-addr.arpa",
            "114.0.203.in-addr.arpa",
            "1.255.255.255.in-addr.arpa",
            "in-addr.arpa",
            "ip6.arpa",
            "x10.in-addr.arpa",
            "10.in-addr.arpa.example",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.f.ip6.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.e.f.ip6.arpa",
            "ff.f.ip6.arpa",
            "9.b.d.0.1.0.0.2.ip6.arpa",
            "b.d.0.1.0.0.2.ip6.arpa",
        ];
        for name in forwarded {
            assert!(classify_special_use(name).is_none(), "{name}");
        }
    }

    #[test]
    fn onion_alt_and_local_are_answered_locally() {
        for name in [
            "onion",
            "abcdefghijklmnop.onion",
            "svc.alt",
            "printer.local",
            "LOCAL.",
        ] {
            assert_eq!(
                classify_special_use(name),
                Some(SpecialUseKind::NxDomain),
                "{name}"
            );
        }
        for name in [
            "onion.example",
            "localhost.local.example",
            "notlocal",
            "alt.example",
        ] {
            assert!(classify_special_use(name).is_none(), "{name}");
        }
    }

    #[test]
    fn corp_local_is_special_use_only_while_local_names_are_answered() {
        assert_eq!(
            classify_special_use("foo.corp.local"),
            Some(SpecialUseKind::NxDomain)
        );
        assert!(classify_special_use_with("foo.corp.local", false).is_none());
        assert!(classify_special_use_with("local", false).is_none());
        assert_eq!(
            classify_special_use_with("x.invalid", false).map(|special| special.kind),
            Some(SpecialUseKind::NxDomain),
            "other reserved zones ignore the local-names setting"
        );
        assert_eq!(
            classify_special_use("x.invalid"),
            Some(SpecialUseKind::NxDomain)
        );
    }

    #[test]
    fn reverse_apex_soa_preserves_the_question_name() {
        let name = "D.F.IP6.ARPA.";
        let query = make_query(name, RecordType::SOA);
        let resp =
            match_special_use_domain(&query, "d.f.ip6.arpa", RecordType::SOA).expect("match");
        assert_eq!(resp.authorities[0].name.to_utf8(), name);
    }

    #[test]
    fn empty_zone_apex_is_nodata_and_below_is_nxdomain() {
        for (zone, below) in [
            ("168.192.in-addr.arpa.", "1.1.168.192.in-addr.arpa."),
            ("d.f.ip6.arpa.", "1.0.D.F.IP6.ARPA."),
        ] {
            for (name, qtype, code) in [
                (zone, RecordType::SOA, ResponseCode::NoError),
                (below, RecordType::PTR, ResponseCode::NXDomain),
            ] {
                let query = make_query(name, qtype);
                let resp = match_special_use_domain(&query, name, qtype).expect("match");
                assert_eq!(resp.metadata.response_code, code, "{name}");
                assert_eq!(resp.answers, []);
                assert!(resp.metadata.authoritative);
                assert_eq!(resp.authorities.len(), 1);
                let soa = &resp.authorities[0];
                assert_eq!(soa.record_type(), RecordType::SOA);
                assert_eq!(soa.name.to_utf8(), zone);
                assert_eq!(soa.ttl, SUDN_NEGATIVE_TTL);
            }
        }
    }

    #[test]
    fn localhost_resolves_ipv4_and_ipv6() {
        for (kind, expected) in [
            (RecordType::A, RData::A(rdata::A(Ipv4Addr::LOCALHOST))),
            (
                RecordType::AAAA,
                RData::AAAA(rdata::AAAA(Ipv6Addr::LOCALHOST)),
            ),
        ] {
            let query = make_query("localhost.", kind);
            let response = match_special_use_domain(&query, "localhost", kind).expect("match");
            assert_eq!(response.metadata.response_code, ResponseCode::NoError);
            assert!(response.metadata.recursion_desired);
            assert_eq!(response.answers.len(), 1);
            assert_eq!(response.answers[0].data, expected);
        }
    }

    #[test]
    fn sub_localhost_resolves() {
        let q = make_query("app.localhost.", RecordType::A);
        let resp = match_special_use_domain(&q, "app.localhost", RecordType::A).expect("match");
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            resp.answers[0].data,
            RData::A(rdata::A(Ipv4Addr::LOCALHOST))
        );
    }

    #[test]
    fn localhost_non_address_returns_nodata() {
        let q = make_query("localhost.", RecordType::TXT);
        let resp = match_special_use_domain(&q, "localhost", RecordType::TXT).expect("match");
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers, []);
    }

    #[test]
    fn reverse_loopback_ptr_resolves() {
        let q = make_query("2.0.0.127.in-addr.arpa.", RecordType::PTR);
        let resp =
            match_special_use_domain(&q, "2.0.0.127.in-addr.arpa", RecordType::PTR).expect("match");
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(
            resp.answers[0].data,
            RData::PTR(rdata::PTR(Name::from_ascii("localhost.").unwrap()))
        );
    }

    /// The reverse names in [`RESOLVER_ADDRESS_PTRS`] are written out, so
    /// they have to follow the addresses the listener binds.
    #[test]
    fn the_resolver_addresses_are_the_ones_the_listener_binds() {
        for addr in [
            crate::listener::dns_listen_addr(),
            crate::listener::dns_listen_addr_v6(),
        ] {
            assert_eq!(
                classify_special_use(&crate::domain_key::from_name(&Name::from(addr.ip()))),
                Some(SpecialUseKind::ResolverAddress),
                "{addr}"
            );
        }
    }

    /// The name a client reads back, after the trip over the wire: one label,
    /// with its capitals and its space as written.
    #[test]
    fn the_resolvers_own_addresses_are_named_for_it() {
        for ptr in RESOLVER_ADDRESS_PTRS {
            let q = make_query(&format!("{ptr}."), RecordType::PTR);
            let resp = match_special_use_domain(&q, ptr, RecordType::PTR).expect("match");
            assert_eq!(resp.metadata.response_code, ResponseCode::NoError);

            let wire = resp.to_vec().expect("encode");
            let decoded = Message::from_vec(&wire).expect("decode");
            let [answer] = decoded.answers.as_slice() else {
                panic!("{ptr}: one answer");
            };
            let RData::PTR(target) = &answer.data else {
                panic!("{ptr}: a PTR answer");
            };
            let labels: Vec<&[u8]> = target.0.iter().collect();
            assert_eq!(labels, [b"Antiwire Resolver".as_slice()], "{ptr}");
            assert!(target.0.is_fqdn());
        }
    }

    #[test]
    fn a_resolver_address_has_no_other_records() {
        let ptr = RESOLVER_ADDRESS_PTRS[0];
        let q = make_query(&format!("{ptr}."), RecordType::TXT);
        let resp = match_special_use_domain(&q, ptr, RecordType::TXT).expect("match");
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers, []);
        assert_eq!(
            resp.authorities.len(),
            1,
            "NODATA carries the zone's SOA so it can be cached"
        );
        assert_eq!(resp.authorities[0].name.to_ascii(), "127.in-addr.arpa.");
    }

    #[test]
    fn reserved_domains_return_nxdomain() {
        let q1 = make_query("test.invalid.", RecordType::A);
        let resp1 = match_special_use_domain(&q1, "test.invalid", RecordType::A).expect("match");
        assert_eq!(resp1.metadata.response_code, ResponseCode::NXDomain);

        let q2 = make_query("mydevice.home.arpa.", RecordType::A);
        let resp2 =
            match_special_use_domain(&q2, "mydevice.home.arpa", RecordType::A).expect("match");
        assert_eq!(resp2.metadata.response_code, ResponseCode::NXDomain);
    }

    #[test]
    fn public_domain_returns_none() {
        let q = make_query("google.com.", RecordType::A);
        assert!(match_special_use_domain(&q, "google.com", RecordType::A).is_none());
    }

    #[test]
    fn service_arpa_is_served_like_home_arpa() {
        assert_eq!(
            classify_special_use("service.arpa"),
            Some(SpecialUseKind::EmptyZoneApex)
        );
        for name in ["default.service.arpa", "_srp._tcp.default.SERVICE.ARPA."] {
            assert_eq!(
                classify_special_use(name),
                Some(SpecialUseKind::NxDomain),
                "{name}"
            );
        }
        let query = make_query("lamp.default.service.arpa.", RecordType::A);
        let resp = match_special_use_domain(&query, "lamp.default.service.arpa", RecordType::A)
            .expect("match");
        assert_eq!(resp.authorities[0].name.to_utf8(), "service.arpa.");
        assert!(classify_special_use("myservice.arpa").is_none());
    }

    #[test]
    fn home_arpa_apex_is_nodata_and_below_is_nxdomain() {
        let apex = make_query("home.arpa.", RecordType::A);
        let resp = match_special_use_domain(&apex, "home.arpa", RecordType::A).expect("match");
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.answers.is_empty(), "apex is NODATA, not NXDOMAIN");

        let below = make_query("printer.home.arpa.", RecordType::A);
        let resp =
            match_special_use_domain(&below, "printer.home.arpa", RecordType::A).expect("match");
        assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);
    }

    #[test]
    fn resolver_arpa_is_nodata_throughout_and_never_forwarded() {
        for (name, qtype) in [
            ("_dns.resolver.arpa", RecordType::SVCB),
            ("_dns.resolver.arpa", RecordType::A),
            ("resolver.arpa", RecordType::SOA),
            ("deep.below.resolver.arpa", RecordType::AAAA),
        ] {
            assert_eq!(
                classify_special_use_with(name, false).map(|special| special.kind),
                Some(SpecialUseKind::NoData),
                "{name}"
            );
            let query = make_query(&format!("{name}."), qtype);
            let resp = match_special_use_domain(&query, name, qtype).expect("match");
            assert_eq!(resp.metadata.response_code, ResponseCode::NoError, "{name}");
            assert!(resp.answers.is_empty(), "{name}");
            let soa = resp
                .authorities
                .iter()
                .find(|record| record.record_type() == RecordType::SOA)
                .expect("NODATA authority SOA");
            assert_eq!(soa.name.to_utf8().to_lowercase(), "resolver.arpa.");
        }
        assert!(classify_special_use("resolver.arpa.example.com").is_none());
        assert!(classify_special_use("myresolver.arpa").is_none());
    }

    #[test]
    fn negatives_carry_an_soa_for_negative_caching() {
        let nxdomain = make_query("missing.test.", RecordType::A);
        let resp =
            match_special_use_domain(&nxdomain, "missing.test", RecordType::A).expect("match");
        assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);
        let soa = resp
            .authorities
            .iter()
            .find(|record| record.record_type() == RecordType::SOA)
            .expect("NXDOMAIN authority SOA");
        assert_eq!(soa.name.to_utf8().to_lowercase(), "test.");

        // NODATA inside a locally-served zone carries its zone's SOA too.
        let nodata = make_query("localhost.", RecordType::TXT);
        let resp = match_special_use_domain(&nodata, "localhost", RecordType::TXT).expect("match");
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers, []);
        assert!(
            resp.authorities
                .iter()
                .any(|record| record.record_type() == RecordType::SOA)
        );

        // A positive answer must not pretend to be a negative.
        let positive = make_query("localhost.", RecordType::A);
        let resp = match_special_use_domain(&positive, "localhost", RecordType::A).expect("match");
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.authorities, []);
    }

    #[test]
    fn synthesized_responses_echo_client_edns() {
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        edns.set_max_payload(1232);

        let mut q = make_query("localhost.", RecordType::A);
        q.edns = Some(edns);
        let resp = match_special_use_domain(&q, "localhost", RecordType::A).expect("match");
        let echoed = resp.edns.as_ref().expect("client OPT is echoed");
        assert!(echoed.flags().dnssec_ok);
        assert_eq!(echoed.max_payload(), 1232);

        // RFC 6891: never hand an OPT to a client that sent none.
        let plain = make_query("localhost.", RecordType::A);
        let resp = match_special_use_domain(&plain, "localhost", RecordType::A).expect("match");
        assert!(resp.edns.is_none());
    }

    #[test]
    fn synthesize_echoes_the_original_question() {
        let q = make_query("Foo.Localhost.", RecordType::A);
        let resp = match_special_use_domain(&q, "foo.localhost", RecordType::A).expect("match");
        assert_eq!(resp.metadata.id, 0x1234);
        assert_eq!(resp.queries[0].name(), q.queries[0].name());
    }
}
