//! Recovers DNS answer callers from a matching query request.
//!
//! Windows DNS-Client ETW splits one lookup across several events. The
//! `Microsoft-Windows-DNS-Client` schemas observed by this backend are:
//!
//! | Event | Role | Caller evidence | Correlation |
//! |-------|------|-----------------|-------------|
//! | 3006 | request: "DNS query is called" | `ClientPID` payload | `ActivityId`, `QueryBlob` |
//! | 3008 | completion: "DNS query is completed" | `ClientPID` when present, otherwise the header PID on version 0 | `ActivityId`, `QueryBlob` |
//! | 3018 | completion: cache lookup returned | `ClientPID` when present | `ActivityId`, `QueryBlob` |
//! | 3020 | completion: wire response returned | `ClientPID` when present | `ActivityId`, `QueryBlob` |
//!
//! A completion often carries the answer but no caller, while the request that
//! preceded it named the requesting process. This module owns a bounded
//! transaction cache that folds those events together so a missing completion
//! caller can be recovered from an unambiguous request. Evidence is matched by
//! `ActivityId` first and by query identifier second, never by domain and time
//! proximity alone, and contradictory authoritative callers stay shared.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::time::time_between;
use crate::{DnsCallerIdentity, DnsCorrelationId, Timestamp, normalize_dns_name};

/// How long an unmatched transaction stays eligible for delayed recovery.
const RETENTION: Duration = Duration::from_secs(10);
/// Time window allowed for a query-identifier (not activity) match.
const MATCH_WINDOW: Duration = Duration::from_secs(2);
/// Hard upper bound on retained transactions.
const MAX_CAPACITY: usize = 8_192;

/// Which side of a DNS transaction an event represents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsEventKind {
    /// Query initiated; normally carries the requesting caller.
    Request,
    /// Query completed; normally carries the answers.
    Completion,
}

/// One decoded DNS-Client event offered to [`DnsCallerRecovery`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsCallerObservation {
    /// Request or completion.
    pub kind: DnsEventKind,
    /// Query name, normalized by the recovery cache.
    pub name: String,
    /// DNS query record type.
    pub query_type: u16,
    /// Native status code; non-zero marks a failed response.
    pub status: u32,
    /// Requesting and resolver identity reported by the event.
    pub caller: DnsCallerIdentity,
    /// Activity and query identifiers reported by the event.
    pub correlation: DnsCorrelationId,
    /// Answer addresses, for a completion.
    pub answers: Vec<IpAddr>,
    /// Answer lifetime in milliseconds. `None` leaves the collector default.
    pub ttl_ms: Option<u64>,
    /// When the event happened.
    pub timestamp: Timestamp,
}

/// A resolution the DNS path should publish.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsCallerResolution {
    /// Requesting process, or zero for a shared mapping.
    pub pid: u32,
    /// Normalized query name.
    pub query: String,
    /// Answer addresses.
    pub answers: Vec<IpAddr>,
    /// Answer lifetime in milliseconds; zero asks for the configured default.
    pub ttl_ms: u64,
    /// When the answer was given.
    pub observed_at: Timestamp,
}

/// Bounded request/completion transaction cache.
#[derive(Debug)]
pub struct DnsCallerRecovery {
    records: VecDeque<TxnRecord>,
    capacity: usize,
    retention: Duration,
    match_window: Duration,
}

#[derive(Debug)]
struct TxnRecord {
    activity: Option<[u8; 16]>,
    blob: Option<u64>,
    name: String,
    qtype: u16,
    request: Option<CallerEvidence>,
    request_conflict: bool,
    completion: Option<CompletionEvidence>,
    first_seen: Instant,
    expires_at: Instant,
}

impl TxnRecord {
    /// Takes the identifiers a later event of the transaction adds, and keeps the record
    /// for the retention after that event.
    fn extend(&mut self, observation: &DnsCallerObservation, retention: Duration) {
        self.activity = self.activity.or(observation.correlation.activity_id);
        self.blob = self.blob.or(observation.correlation.query_blob);
        self.expires_at = self.expires_at.max(observation.timestamp.at + retention);
    }
}

#[derive(Clone, Copy, Debug)]
struct CallerEvidence {
    pid: u32,
    strength: CallerStrength,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CallerStrength {
    /// The schema only exposes a header PID that merely repeats the logger.
    Weak,
    /// An explicit `ClientPID` (or a caller distinct from the logger).
    Strong,
}

#[derive(Debug)]
struct CompletionEvidence {
    answers: Vec<IpAddr>,
    ttl_ms: Option<u64>,
    timestamp: Timestamp,
    caller: Option<CallerEvidence>,
    emitted_shared: bool,
    emitted_process: Option<u32>,
}

impl CompletionEvidence {
    fn new(observation: &DnsCallerObservation, caller: Option<CallerEvidence>) -> Self {
        Self {
            answers: observation.answers.clone(),
            ttl_ms: observation.ttl_ms,
            timestamp: observation.timestamp,
            caller,
            emitted_shared: false,
            emitted_process: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Match {
    None,
    One(usize),
    Ambiguous,
}

impl Default for DnsCallerRecovery {
    fn default() -> Self {
        Self::new(2_048)
    }
}

impl DnsCallerRecovery {
    /// Creates a cache holding at most `capacity` transactions.
    fn new(capacity: usize) -> Self {
        Self::with_timings(capacity, RETENTION, MATCH_WINDOW)
    }

    /// Creates a cache with explicit retention and identifier-match windows.
    fn with_timings(capacity: usize, retention: Duration, match_window: Duration) -> Self {
        Self {
            records: VecDeque::new(),
            capacity: capacity.clamp(1, MAX_CAPACITY),
            retention,
            match_window,
        }
    }

    /// Folds one decoded event in and returns the resolution to publish, if any.
    ///
    /// An immediate shared resolution may come before a later process-scoped upgrade
    /// for the same answers.
    pub fn observe(&mut self, observation: &DnsCallerObservation) -> Option<DnsCallerResolution> {
        // Drops transactions whose retention window has passed.
        self.records
            .retain(|record| record.expires_at > observation.timestamp.at);
        let name = normalize_dns_name(&observation.name);
        if name.is_empty() {
            return None;
        }
        let caller = observation
            .caller
            .requesting_pid
            .filter(|pid| *pid > 0)
            .map(|pid| CallerEvidence {
                pid,
                strength: if observation.caller.logging_pid == Some(pid) {
                    CallerStrength::Weak
                } else {
                    CallerStrength::Strong
                },
            });
        match observation.kind {
            DnsEventKind::Request => self.observe_request(observation, &name, caller),
            DnsEventKind::Completion => self.observe_completion(observation, &name, caller),
        }
    }

    fn observe_request(
        &mut self,
        observation: &DnsCallerObservation,
        name: &str,
        caller: Option<CallerEvidence>,
    ) -> Option<DnsCallerResolution> {
        let activity = observation.correlation.activity_id;
        let blob = observation.correlation.query_blob;
        if activity.is_none() && blob.is_none() {
            return None;
        }
        // A request without caller evidence cannot improve any completion.
        let caller = caller?;

        match self.find_match(
            activity,
            blob,
            name,
            observation.query_type,
            observation.timestamp.at,
        ) {
            Match::Ambiguous => None,
            Match::None => {
                self.push_record(TxnRecord {
                    activity,
                    blob,
                    name: name.to_owned(),
                    qtype: observation.query_type,
                    request: Some(caller),
                    request_conflict: false,
                    completion: None,
                    first_seen: observation.timestamp.at,
                    expires_at: observation.timestamp.at + self.retention,
                });
                None
            }
            Match::One(index) => {
                let record = &mut self.records[index];
                match record.request {
                    None => record.request = Some(caller),
                    Some(existing) if existing.pid == caller.pid => {
                        if caller.strength == CallerStrength::Strong {
                            record.request = Some(caller);
                        }
                    }
                    Some(_) => record.request_conflict = true,
                }
                record.extend(observation, self.retention);
                self.emit_resolution(index)
            }
        }
    }

    fn observe_completion(
        &mut self,
        observation: &DnsCallerObservation,
        name: &str,
        caller: Option<CallerEvidence>,
    ) -> Option<DnsCallerResolution> {
        if observation.status != 0 || observation.answers.is_empty() {
            return None;
        }
        // An explicit zero lifetime means "do not cache"; a missing lifetime
        // (`None`) asks the collector for its configured default.
        if observation.ttl_ms == Some(0) {
            return None;
        }

        let activity = observation.correlation.activity_id;
        let blob = observation.correlation.query_blob;
        // A completion with no correlation id is published as it stands, like an ambiguous one.
        let found = if activity.is_none() && blob.is_none() {
            Match::Ambiguous
        } else {
            self.find_match(
                activity,
                blob,
                name,
                observation.query_type,
                observation.timestamp.at,
            )
        };
        match found {
            Match::Ambiguous => Some(DnsCallerResolution {
                pid: caller.map_or(0, |evidence| evidence.pid),
                query: name.to_owned(),
                answers: observation.answers.clone(),
                ttl_ms: observation.ttl_ms.unwrap_or(0),
                observed_at: observation.timestamp,
            }),
            Match::None => {
                self.push_record(TxnRecord {
                    activity,
                    blob,
                    name: name.to_owned(),
                    qtype: observation.query_type,
                    request: None,
                    request_conflict: false,
                    completion: Some(CompletionEvidence::new(observation, caller)),
                    first_seen: observation.timestamp.at,
                    expires_at: observation.timestamp.at + self.retention,
                });
                self.emit_resolution(self.records.len() - 1)
            }
            Match::One(index) => {
                if let Some(completion) = self.records[index].completion.as_mut() {
                    // A second completion is useful only when it is the first
                    // event that names the caller. Anything else is a duplicate.
                    if completion.caller.is_some() || completion.emitted_process.is_some() {
                        return None;
                    }
                    completion.caller = Some(caller?);
                } else {
                    let record = &mut self.records[index];
                    record.completion = Some(CompletionEvidence::new(observation, caller));
                    record.extend(observation, self.retention);
                }
                self.emit_resolution(index)
            }
        }
    }

    fn emit_resolution(&mut self, index: usize) -> Option<DnsCallerResolution> {
        let answer_pid = resolved_pid(&self.records[index]);
        let record = &mut self.records[index];
        let completion = record.completion.as_mut()?;
        if answer_pid == 0 {
            // Ambiguous and unmatched answers are published as shared. A
            // stronger process emission already made is never downgraded.
            if completion.emitted_shared || completion.emitted_process.is_some() {
                return None;
            }
            completion.emitted_shared = true;
        } else {
            if completion.emitted_process == Some(answer_pid) {
                return None;
            }
            completion.emitted_process = Some(answer_pid);
        }
        Some(DnsCallerResolution {
            pid: answer_pid,
            query: record.name.clone(),
            answers: completion.answers.clone(),
            ttl_ms: completion.ttl_ms.unwrap_or(0),
            observed_at: completion.timestamp,
        })
    }

    /// Finds the record this event belongs to.
    ///
    /// `ActivityId` is authoritative. The query identifier is only a fallback
    /// and additionally requires a compatible name/type inside a short window;
    /// a domain/time match alone is never accepted.
    fn find_match(
        &self,
        activity: Option<[u8; 16]>,
        blob: Option<u64>,
        name: &str,
        qtype: u16,
        now: Instant,
    ) -> Match {
        let by_activity = self.only(|record| activity.is_some() && record.activity == activity);
        if by_activity != Match::None {
            return by_activity;
        }
        self.only(|record| {
            blob.is_some()
                && record.blob == blob
                && record.qtype == qtype
                && record.name == name
                && time_between(now, record.first_seen) <= self.match_window
        })
    }

    /// The one record `belongs` accepts.
    fn only(&self, belongs: impl Fn(&TxnRecord) -> bool) -> Match {
        let mut found = self
            .records
            .iter()
            .enumerate()
            .filter_map(|(index, record)| belongs(record).then_some(index));
        match (found.next(), found.next()) {
            (None, _) => Match::None,
            (Some(index), None) => Match::One(index),
            (Some(_), Some(_)) => Match::Ambiguous,
        }
    }

    fn push_record(&mut self, record: TxnRecord) {
        while self.records.len() >= self.capacity {
            self.records.pop_front();
        }
        self.records.push_back(record);
    }
}

/// The process a record's evidence names, or zero, a shared mapping, when it names none
/// or its callers contradict each other: the stronger of the request's caller and the
/// completion's, which must agree when they are equally strong.
fn resolved_pid(record: &TxnRecord) -> u32 {
    if record.request_conflict {
        return 0;
    }
    let completion = record.completion.as_ref().and_then(|entry| entry.caller);
    match (record.request, completion) {
        (None, None) => 0,
        (Some(only), None) | (None, Some(only)) => only.pid,
        (Some(request), Some(completion)) if request.strength == completion.strength => {
            if request.pid == completion.pid {
                request.pid
            } else {
                0
            }
        }
        (Some(request), Some(completion)) => {
            if request.strength == CallerStrength::Strong {
                request.pid
            } else {
                completion.pid
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::moment;
    use std::net::Ipv4Addr;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
    }

    fn activity_id(byte: u8) -> Option<[u8; 16]> {
        (byte != 0).then_some([byte; 16])
    }

    fn request(
        name: &str,
        activity: Option<[u8; 16]>,
        blob: Option<u64>,
        client_pid: u32,
        logger_pid: u32,
        timestamp: u64,
    ) -> DnsCallerObservation {
        DnsCallerObservation {
            kind: DnsEventKind::Request,
            name: name.to_owned(),
            query_type: 1,
            status: 0,
            caller: DnsCallerIdentity {
                logging_pid: Some(logger_pid),
                requesting_pid: Some(client_pid),
                resolver_pid: None,
            },
            correlation: DnsCorrelationId {
                activity_id: activity,
                query_blob: blob,
            },
            answers: Vec::new(),
            ttl_ms: None,
            timestamp: moment(timestamp),
        }
    }

    fn completion(
        name: &str,
        activity: Option<[u8; 16]>,
        blob: Option<u64>,
        requesting_pid: Option<u32>,
        logger_pid: u32,
        timestamp: u64,
    ) -> DnsCallerObservation {
        DnsCallerObservation {
            kind: DnsEventKind::Completion,
            name: name.to_owned(),
            query_type: 1,
            status: 0,
            caller: DnsCallerIdentity {
                logging_pid: Some(logger_pid),
                requesting_pid,
                resolver_pid: None,
            },
            correlation: DnsCorrelationId {
                activity_id: activity,
                query_blob: blob,
            },
            answers: vec![ip(1)],
            ttl_ms: Some(30_000),
            timestamp: moment(timestamp),
        }
    }

    #[test]
    fn request_supplies_caller_and_completion_supplies_answers() {
        let mut recovery = DnsCallerRecovery::default();
        assert!(
            recovery
                .observe(&request(
                    "example.test",
                    activity_id(1),
                    Some(7),
                    4242,
                    1000,
                    10
                ))
                .is_none()
        );
        let out = recovery.observe(&completion(
            "example.test",
            activity_id(1),
            Some(7),
            None,
            1000,
            20,
        ));
        let out = out.expect("resolution");
        assert_eq!(out.pid, 4242);
        assert_eq!(out.answers, vec![ip(1)]);
        assert_eq!(out.ttl_ms, 30_000);
    }

    #[test]
    fn later_completion_supplies_the_caller_the_first_one_missed() {
        let mut recovery = DnsCallerRecovery::default();
        let first = recovery.observe(&completion(
            "example.test",
            activity_id(1),
            Some(7),
            None,
            1000,
            10,
        ));
        assert_eq!(first.map(|resolution| resolution.pid), Some(0));
        let second = recovery.observe(&completion(
            "example.test",
            activity_id(1),
            Some(7),
            Some(4242),
            1000,
            20,
        ));
        assert_eq!(second.map(|resolution| resolution.pid), Some(4242));
    }

    #[test]
    fn response_before_request_emits_shared_then_upgrade() {
        let mut recovery = DnsCallerRecovery::default();
        let first = recovery.observe(&completion(
            "late.test",
            activity_id(2),
            None,
            None,
            1000,
            100,
        ));
        assert_eq!(first.map(|resolution| resolution.pid), Some(0));

        let second = recovery.observe(&request("late.test", activity_id(2), None, 4242, 1000, 150));
        let second = second.expect("upgrade");
        assert_eq!(second.pid, 4242);
        assert_eq!(
            second.observed_at,
            moment(100),
            "the upgrade keeps the original answer timestamp"
        );
        assert_eq!(second.ttl_ms, 30_000);
    }

    #[test]
    fn concurrent_identical_names_stay_separate() {
        let mut recovery = DnsCallerRecovery::default();
        recovery.observe(&request("same.test", activity_id(10), None, 1111, 1000, 10));
        recovery.observe(&request("same.test", activity_id(11), None, 2222, 1000, 10));
        let first = recovery.observe(&completion(
            "same.test",
            activity_id(10),
            None,
            None,
            1000,
            20,
        ));
        let second = recovery.observe(&completion(
            "same.test",
            activity_id(11),
            None,
            None,
            1000,
            21,
        ));
        assert_eq!(first.map(|resolution| resolution.pid), Some(1111));
        assert_eq!(second.map(|resolution| resolution.pid), Some(2222));
    }

    #[test]
    fn conflicting_callers_remain_ambiguous() {
        let mut recovery = DnsCallerRecovery::default();
        recovery.observe(&request(
            "conflict.test",
            activity_id(20),
            None,
            1111,
            1000,
            10,
        ));
        recovery.observe(&request(
            "conflict.test",
            activity_id(20),
            None,
            2222,
            1000,
            11,
        ));
        let out = recovery.observe(&completion(
            "conflict.test",
            activity_id(20),
            None,
            None,
            1000,
            20,
        ));
        assert_eq!(
            out.map(|resolution| resolution.pid),
            Some(0),
            "ambiguous answers stay shared"
        );
    }

    #[test]
    fn query_identifier_fallback_requires_name_type_and_time() {
        let mut recovery = DnsCallerRecovery::default();
        recovery.observe(&request("match.test", None, Some(99), 4242, 1000, 10));
        let out = recovery.observe(&completion("match.test", None, Some(99), None, 1000, 20));
        assert_eq!(out.map(|resolution| resolution.pid), Some(4242));

        let mut recovery = DnsCallerRecovery::default();
        recovery.observe(&request("first.test", None, Some(99), 4242, 1000, 10));
        let out = recovery.observe(&completion("second.test", None, Some(99), None, 1000, 20));
        assert_eq!(
            out.map(|resolution| resolution.pid),
            Some(0),
            "a different name must not recover"
        );

        let mut recovery = DnsCallerRecovery::default();
        recovery.observe(&request("typed.test", None, Some(99), 4242, 1000, 10));
        let mut typed = completion("typed.test", None, Some(99), None, 1000, 20);
        typed.query_type = 28;
        let out = recovery.observe(&typed);
        assert_eq!(
            out.map(|resolution| resolution.pid),
            Some(0),
            "a different type must not recover"
        );

        let mut recovery = DnsCallerRecovery::with_timings(
            16,
            Duration::from_millis(100),
            Duration::from_millis(50),
        );
        recovery.observe(&request("expired.test", None, Some(99), 4242, 1000, 0));
        let out = recovery.observe(&completion("expired.test", None, Some(99), None, 1000, 500));
        assert_eq!(
            out.map(|resolution| resolution.pid),
            Some(0),
            "expired evidence must not recover"
        );
        assert_eq!(
            recovery.records.len(),
            1,
            "the expired request is dropped, leaving the completion"
        );
    }

    /// Only the identifier says who asked here, and it does so within two seconds of the
    /// question. The system clock is set by more than that between the two.
    #[test]
    fn an_answer_finds_its_question_however_the_clock_was_set_in_between() {
        for step in [-3_600_000, -2_349, 0, 2_349, 3_600_000] {
            let mut recovery = DnsCallerRecovery::default();
            recovery.observe(&request("set.test", None, Some(99), 4242, 1000, 4_000_000));
            let mut answer = completion("set.test", None, Some(99), None, 1000, 4_000_020);
            answer.timestamp.unix_ms = answer.timestamp.unix_ms.checked_add_signed(step).unwrap();
            let out = recovery.observe(&answer).expect("resolution");
            assert_eq!(
                (out.pid, out.observed_at),
                (4242, answer.timestamp),
                "clock set by {step} ms"
            );
        }
    }

    #[test]
    fn header_fallback_caller_yields_to_an_explicit_request_caller() {
        let mut recovery = DnsCallerRecovery::default();
        let weak = completion("fallback.test", activity_id(40), None, Some(1000), 1000, 10);
        let first = recovery.observe(&weak);
        assert_eq!(first.map(|resolution| resolution.pid), Some(1000));

        let second = recovery.observe(&request(
            "fallback.test",
            activity_id(40),
            None,
            4242,
            1000,
            20,
        ));
        assert_eq!(second.map(|resolution| resolution.pid), Some(4242));
    }

    #[test]
    fn failed_duplicate_and_zero_ttl_completions_create_no_hints() {
        let mut recovery = DnsCallerRecovery::default();
        let mut failed = completion("failed.test", activity_id(30), None, None, 1000, 10);
        failed.status = 2;
        assert!(recovery.observe(&failed).is_none());
        assert!(
            recovery
                .observe(&request(
                    "failed.test",
                    activity_id(30),
                    None,
                    4242,
                    1000,
                    20
                ))
                .is_none()
        );
        assert_eq!(recovery.records.len(), 1);

        let mut zero = completion("zero.test", activity_id(31), None, None, 1000, 10);
        zero.ttl_ms = Some(0);
        assert!(recovery.observe(&zero).is_none());
        assert_eq!(recovery.records.len(), 1);

        let mut recovery = DnsCallerRecovery::default();
        recovery.observe(&request("dup.test", activity_id(32), None, 4242, 1000, 10));
        let first = recovery.observe(&completion(
            "dup.test",
            activity_id(32),
            None,
            None,
            1000,
            20,
        ));
        assert_eq!(first.map(|resolution| resolution.pid), Some(4242));
        let duplicate = recovery.observe(&completion(
            "dup.test",
            activity_id(32),
            None,
            None,
            1000,
            30,
        ));
        assert!(
            duplicate.is_none(),
            "a duplicate completion must not re-emit"
        );
    }

    #[test]
    fn contradictory_request_and_response_callers_stay_shared() {
        let mut recovery = DnsCallerRecovery::default();
        recovery.observe(&request(
            "contradict.test",
            activity_id(50),
            None,
            1111,
            1000,
            10,
        ));
        // The completion names a different explicit caller for the same activity.
        let out = recovery.observe(&completion(
            "contradict.test",
            activity_id(50),
            None,
            Some(2222),
            1000,
            20,
        ));
        assert_eq!(out.map(|resolution| resolution.pid), Some(0));
    }

    #[test]
    fn capacity_evictions_bound_retention() {
        let mut recovery =
            DnsCallerRecovery::with_timings(2, Duration::from_secs(100), MATCH_WINDOW);
        for (index, activity_byte) in [1_u8, 2, 3].into_iter().enumerate() {
            let timestamp = u64::try_from(index).unwrap();
            recovery.observe(&completion(
                "cap.test",
                activity_id(activity_byte),
                None,
                None,
                1000,
                timestamp,
            ));
        }
        let kept: Vec<_> = recovery
            .records
            .iter()
            .map(|record| record.activity)
            .collect();
        assert_eq!(
            kept,
            [activity_id(2), activity_id(3)],
            "the third transaction evicted the first"
        );
    }

    #[test]
    fn the_stronger_caller_wins_and_equal_callers_must_agree() {
        // A caller is weak when it only repeats the PID that logged the event.
        const LOGGER: u32 = 1_000;
        let weak = |pid| (pid, pid);
        let strong = |pid| (pid, LOGGER);
        for (asked, completed, expected) in [
            (strong(7), strong(7), 7),
            (strong(7), weak(8), 7),
            (weak(7), strong(8), 8),
            (weak(7), weak(7), 7),
            (weak(7), weak(8), 0),
            (strong(7), strong(8), 0),
        ] {
            let mut recovery = DnsCallerRecovery::default();
            let lookup = activity_id(1);
            assert_eq!(
                recovery.observe(&request("pair.test", lookup, None, asked.0, asked.1, 0)),
                None
            );
            let answer = completion("pair.test", lookup, None, Some(completed.0), completed.1, 1);
            assert_eq!(
                recovery.observe(&answer).map(|resolution| resolution.pid),
                Some(expected),
                "asked by {asked:?}, completed by {completed:?}"
            );
        }
    }
}
