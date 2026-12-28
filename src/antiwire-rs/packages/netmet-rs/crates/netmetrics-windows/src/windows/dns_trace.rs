//! DNS-Client tracing, caller recovery, and DNS answer decoding.

use super::flush::{DNS_EVENTS, FlushedTrace};
use super::orphan_sweep::start_sweeping_orphans;
use super::session::{SIDE_TRACE_BUFFER_MB, report_decode_error_once, start_trace};
use super::session_clock::SessionClock;
use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::UserTrace;
use netmetrics_core::{
    DnsCallerIdentity, DnsCallerObservation, DnsCallerRecovery, DnsCorrelationId, DnsEventKind,
    DnsQueryObservation, Timestamp, parse_dns_result_addresses_with_ttl,
};
use netmetrics_sys::{BackendError, BackendEvent, EventSink};
use std::net::IpAddr;
use std::sync::Arc;

const DNS_CLIENT_GUID: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";

/// DNS-Client event ids worth decoding.
///
/// `3006`/`3008`/`3018`/`3020` are the request/completion pair used for
/// resolution recovery. The outcome, error, NETBIOS, and resolver-operation
/// events additionally carry `ClientPID` (and often `QueryBlob`), so they feed
/// caller correlation even when the query's request/completion pair was missed
/// or its schema carried no caller. Names come from `QueryName` or `Name`.
pub(super) const DNS_CLIENT_EVENT_IDS: [u16; 25] = [
    1013, // name resolution timed out (no servers)
    1014, // name resolution timed out (no servers, System channel)
    1015, // name resolution timed out (single server)
    1016, // name not found (NXDOMAIN)
    1017, // authoritative NODATA
    1018, // link-local answer
    1022, // no LLMNR/NetBIOS fallback
    1024, // response transaction id mismatch
    1025, // response from an unconfigured server
    1026, // response question mismatch
    1027, // resolution failed: no server reachable
    1028, // effective policy matched
    3006, // query called (request)
    3008, // query completed (completion)
    3009, // network query initiated
    3010, // query sent to server
    3011, // response received
    3012, // NETBIOS query initiated
    3013, // NETBIOS query completed
    3014, // NETBIOS query pending
    3016, // cache lookup called
    3018, // cache lookup returned (completion)
    3019, // query wire called
    3020, // query response returned (completion)
    3023, // initiating resolver operation
];

/// Starts the DNS-Client trace. When no more sessions can enable the provider, it stops the
/// sessions dead collectors left behind and tries once more.
pub(super) fn start_dns_trace(name: &str, sink: &EventSink) -> Result<FlushedTrace, BackendError> {
    let trace = start_sweeping_orphans("DNS-Client ETW", || {
        start_trace(
            |clock| UserTrace::new().enable(dns_provider(sink, clock)),
            name,
            SIDE_TRACE_BUFFER_MB,
            "netmetrics-etw-dns",
        )
    })?;
    Ok(FlushedTrace::new(trace, name, &DNS_EVENTS))
}

/// The DNS-Client provider, with a callback that decodes its events into `sink`, timed by
/// `clock`.
fn dns_provider(sink: &EventSink, clock: &Arc<SessionClock>) -> Provider {
    let mut reported = false;
    let sink = sink.clone();
    let clock = Arc::clone(clock);
    let mut recovery = DnsCallerRecovery::default();
    Provider::by_guid(DNS_CLIENT_GUID)
        .add_filter(EventFilter::ByEventIds(DNS_CLIENT_EVENT_IDS.to_vec()))
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            if decode_dns_events(record, locator, &clock, &mut recovery, &sink).is_err() {
                report_decode_error_once(&sink, &mut reported, "windows-dns-client", || {
                    format!("event {} version {}", record.event_id(), record.version())
                });
            }
        })
        .build()
}

/// Decodes one DNS-Client event, emits it as caller evidence, and offers request and completion
/// events to the caller-recovery cache, emitting every resolution it recovers.
///
/// Schema roles (see [`DnsCallerRecovery`] for the matching rules):
/// * 3006 is the query request; 3008/3018/3020 are completions that carry
///   answers. `ClientPID` is read whenever the schema exposes it, and only the
///   3008 version 0 header-PID fallback that [`classify_dns_caller`] already
///   treats as the caller is header-derived.
/// * The outcome, error, NETBIOS, and resolver-operation ids in
///   [`DNS_CLIENT_EVENT_IDS`] carry `ClientPID` (and often `QueryBlob`) without
///   answers. They are emitted as caller evidence only, so a blocked query can
///   still be attributed from the event that reported its failure.
/// * Every event may carry `ActivityId` and `QueryBlob`.
fn decode_dns_events(
    record: &EventRecord,
    locator: &SchemaLocator,
    clock: &SessionClock,
    recovery: &mut DnsCallerRecovery,
    sink: &EventSink,
) -> Result<(), ()> {
    let event_id = record.event_id();
    if !DNS_CLIENT_EVENT_IDS.contains(&event_id) {
        return Ok(());
    }
    let schema = locator.event_schema(record).map_err(|_| ())?;
    let parser = Parser::create(record, &schema);
    let name = parser
        .try_parse::<String>("QueryName")
        .or_else(|_| parser.try_parse::<String>("Name"))
        .map_err(|_| ())?;

    if name.trim().is_empty() {
        return Ok(());
    }

    let client_pid = parser
        .try_parse::<u32>("ClientPID")
        .ok()
        .filter(|pid| *pid > 0);

    let caller = classify_dns_caller(event_id, record.version(), record.process_id(), client_pid);

    let activity_id = match record.activity_id().to_u128() {
        0 => None,
        id => Some(id.to_le_bytes()),
    };

    let query_blob = parser
        .try_parse::<u64>("QueryBlob")
        .or_else(|_| parser.try_parse::<u32>("QueryBlob").map(u64::from))
        .ok();

    let timestamp = clock.event_time(record.raw_timestamp()).timestamp();

    let correlation = DnsCorrelationId {
        activity_id,
        query_blob,
    };
    let Some(kind) = dns_event_kind(event_id) else {
        sink.emit(BackendEvent::DnsQuery(DnsQueryObservation {
            name,
            caller,
            correlation,
            timestamp,
        }));
        return Ok(());
    };
    sink.emit(BackendEvent::DnsQuery(DnsQueryObservation {
        name: name.clone(),
        caller,
        correlation,
        timestamp,
    }));

    let (answers, ttl_ms) = match kind {
        DnsEventKind::Request => (Vec::new(), None),
        DnsEventKind::Completion => match completion_answers(&parser) {
            Some(answers) => answers,
            None => return Ok(()),
        },
    };
    let query_type = parser
        .try_parse::<u32>("QueryType")
        .ok()
        .and_then(|t| u16::try_from(t).ok())
        .unwrap_or(1);
    let status = parser
        .try_parse::<u32>("QueryStatus")
        .or_else(|_| parser.try_parse::<u32>("Status"))
        .or_else(|_| parser.try_parse::<u32>("ResponseStatus"))
        .unwrap_or(0);
    let observation = DnsCallerObservation {
        kind,
        name,
        query_type,
        status,
        caller,
        correlation,
        answers,
        ttl_ms,
        timestamp: timestamp.unix_ms,
    };
    if let Some(resolution) = recovery.observe(&observation) {
        sink.emit(BackendEvent::DnsResolved {
            pid: resolution.pid,
            query: resolution.query,
            answers: resolution.answers,
            ttl_ms: resolution.ttl_ms,
            timestamp: Timestamp {
                at: timestamp
                    .back_to(resolution.observed_at)
                    .unwrap_or(timestamp.at),
                unix_ms: resolution.observed_at,
            },
        });
    }
    Ok(())
}

/// Reads a completion's answers and their TTL. `None` when it has no answers or a zero TTL,
/// which leave nothing to recover. Only the completion schemas carry answers.
fn completion_answers(parser: &Parser) -> Option<(Vec<IpAddr>, Option<u64>)> {
    let results = parser
        .try_parse::<String>("QueryResults")
        .or_else(|_| parser.try_parse::<String>("Address"))
        .unwrap_or_default();
    let (answers, parsed_ttl_ms) = parse_dns_result_addresses_with_ttl(&results);
    if answers.is_empty() {
        return None;
    }
    let ttl_ms = parser
        .try_parse::<u32>("QueryTtl")
        .or_else(|_| parser.try_parse::<u32>("TTL"))
        .ok()
        .map(|seconds| u64::from(seconds).saturating_mul(1_000))
        .or(parsed_ttl_ms);
    (ttl_ms != Some(0)).then_some((answers, ttl_ms))
}

/// Returns the recovery role for a DNS-Client event identifier.
fn dns_event_kind(event_id: u16) -> Option<DnsEventKind> {
    match event_id {
        3006 => Some(DnsEventKind::Request),
        3008 | 3018 | 3020 => Some(DnsEventKind::Completion),
        _ => None,
    }
}

pub(super) fn classify_dns_caller(
    event_id: u16,
    event_version: u8,
    header_pid: u32,
    client_pid: Option<u32>,
) -> DnsCallerIdentity {
    let logging_pid = (header_pid > 0).then_some(header_pid);
    let requesting_pid = client_pid.or_else(|| {
        // EVENT_HEADER::ProcessId identifies the process that generated the event; it does not
        // define that process's DNS role. Event 3008 v0 is the one header-only schema currently
        // validated as caller-owned (and is interpreted that way by osquery). Keep every other
        // header-only event unattributed until its ID/version semantics are verified.
        // Sources:
        // https://learn.microsoft.com/windows/win32/api/evntcons/ns-evntcons-event_header
        // https://github.com/osquery/osquery/blob/master/osquery/events/windows/etw/etw_publisher_dns.cpp#L62
        (event_id == 3008 && event_version == 0).then_some(header_pid)
    });
    DnsCallerIdentity {
        logging_pid,
        requesting_pid: requesting_pid.filter(|pid| *pid > 0),
        resolver_pid: None,
    }
}
