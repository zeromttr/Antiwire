//! Which process asked a DNS question, told by the queries heard of around it.
//!
//! A DNS server knows only the socket a question came from. For most programs that is the
//! system resolver's, which sent the question for them: on Windows the DNS Client service, on
//! Linux `systemd-resolved` or the like. The native sources report the queries themselves,
//! and most of those reports name the program. This keeps them for a few seconds, and matches
//! a question to them by its name, its time and its sender.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::dns_caller::CallerEvidence;
use crate::time::time_between;
use crate::{DnsCorrelationId, DnsQueryObservation, Ownership, UnknownCause, normalize_dns_name};

/// How many reports are remembered.
const CAPACITY: usize = 4_096;
/// How long before a question a report of it can be.
const HEARD_BEFORE: Duration = Duration::from_secs(5);
/// How long after a question a report of it can be. A query is reported again as it
/// completes, which is once the server has answered, and a source that cannot say when an
/// event happened gives the time it read it. A query cannot have asked a question sent
/// before it, so no later one counts.
const HEARD_AFTER: Duration = Duration::from_secs(1);
/// Of several processes that asked for a name, the one that asked nearest the question is
/// taken to have asked it only when it did within this long of it: a question reaches the
/// server almost as it is asked.
const NEAREST_WITHIN: Duration = Duration::from_millis(1_500);
/// And only when the next nearest asked this much further from it.
const NEAREST_BY: Duration = Duration::from_millis(750);
/// The longest name DNS carries, in bytes (RFC 1035, section 2.3.4). No server is asked for a
/// longer one.
const MAX_NAME: usize = 255;

/// Whom a DNS question is put down to ([`DnsQueries::asker`]), by PID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AskerPids {
    /// The process that asked, or else the one that sent the question, or why neither is
    /// known.
    pub asker: Result<u32, UnknownCause>,
    /// The process that sent the question for the asker, when it was another.
    pub via: Option<u32>,
    /// Whether a query names the asker, and not only the question's sender.
    pub by_query: bool,
}

/// The DNS queries reported lately.
#[derive(Debug, Default)]
pub struct DnsQueries {
    /// By when each happened, the earliest first.
    reports: VecDeque<DnsQueryObservation>,
}

/// Who asked for a name, as far as some of the queries tell.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Asked {
    /// No query names a process.
    NoOne,
    /// Every query that names one names this one, or it asked nearest.
    One(u32),
    /// Several processes did, and nothing tells them apart.
    Several,
}

impl Asked {
    /// Who asked, when each of `askers` asked.
    fn by(mut askers: impl Iterator<Item = u32>) -> Self {
        let Some(first) = askers.next() else {
            return Self::NoOne;
        };
        if askers.all(|asker| asker == first) {
            Self::One(first)
        } else {
            Self::Several
        }
    }
}

/// One query, by every report of it. Of what they contradict each other in, this has what
/// the latest says.
#[derive(Debug)]
struct Query {
    /// What tells its reports from those of another query, when they say.
    id: Option<DnsCorrelationId>,
    asker: Option<CallerEvidence>,
    /// The process a report says resolved it for the asker.
    resolver: Option<u32>,
    /// The process that logged a report. It may have asked, or resolved for another.
    logger: Option<u32>,
    /// How far from the question the nearest report of it is.
    apart: Duration,
}

impl Query {
    fn asker(&self) -> Option<u32> {
        self.asker.map(|asker| asker.pid)
    }

    /// Takes in an earlier report of the query.
    fn add(&mut self, earlier: &Self) {
        // The process a report states to have asked outranks one that only logged it.
        if earlier.asker.map(|asker| asker.strength) > self.asker.map(|asker| asker.strength) {
            self.asker = earlier.asker;
        }
        self.resolver = self.resolver.or(earlier.resolver);
        self.logger = self.logger.or(earlier.logger);
        self.apart = self.apart.min(earlier.apart);
    }
}

impl DnsQueries {
    /// Remembers `report`, and forgets the earliest when there is no room for it.
    pub fn record(&mut self, mut report: DnsQueryObservation) {
        report.name = normalize_dns_name(&report.name);
        if report.name.is_empty() || report.name.len() > MAX_NAME {
            return;
        }
        if self.reports.len() >= CAPACITY {
            self.reports.pop_front();
        }
        // Reports arrive almost in order, so this is nearly always the back.
        let place = self.reports.partition_point(|known| known.at <= report.at);
        self.reports.insert(place, report);
    }

    /// Whom the question for `name` is put down to that the process at `sender`'s socket
    /// sent at `at`.
    ///
    /// A query that names the sender, as its resolver or its asker, says who asked. When
    /// none does, whoever asked for the name around then is taken to have, unless the sender
    /// is known to send questions `for_itself` only. The sender is named when no query tells
    /// the asker.
    ///
    /// `relays` says of a process, by a PID and when it had it, whether it asks for others
    /// only. A query of its own then names it as the resolver.
    pub fn asker(
        &self,
        name: &str,
        sender: Ownership,
        at: Instant,
        for_itself: bool,
        relays: impl Fn(u32, Instant) -> bool,
    ) -> AskerPids {
        let queries = self.around(name, at, relays);
        let (asked, resolver) = match sender.resolved_pid() {
            None => asked_nearest(&queries),
            Some(sender) => match asked_through(&queries, sender) {
                told @ (Asked::One(_), _) => told,
                told if for_itself => told,
                told => match asked_nearest(&queries) {
                    (Asked::NoOne, _) => told,
                    nearest => nearest,
                },
            },
        };
        let put_down_to = match (asked, sender) {
            (Asked::One(pid), _) | (_, Ownership::Resolved(pid)) => Ok(pid),
            (Asked::Several, _) => Err(UnknownCause::SeveralAsked),
            (Asked::NoOne, Ownership::Ambiguous) => Err(UnknownCause::SharedPort),
            (Asked::NoOne, Ownership::NotFound) => Err(UnknownCause::NoSource),
        };
        AskerPids {
            asker: put_down_to,
            via: resolver.filter(|resolver| put_down_to != Ok(*resolver)),
            by_query: matches!(asked, Asked::One(_)),
        }
    }

    /// The queries for `name` that may have asked a question sent at `at`, the latest first.
    fn around(&self, name: &str, at: Instant, relays: impl Fn(u32, Instant) -> bool) -> Vec<Query> {
        let name = normalize_dns_name(name);
        let from = self
            .reports
            .partition_point(|report| at.saturating_duration_since(report.at) > HEARD_BEFORE);
        let to = self
            .reports
            .partition_point(|report| report.at.saturating_duration_since(at) <= HEARD_AFTER);
        let mut queries: Vec<Query> = Vec::new();
        for report in self.reports.range(from..to).rev() {
            if report.name != name {
                continue;
            }
            let asker = CallerEvidence::of(&report.caller);
            let relay = asker.filter(|asker| relays(asker.pid, report.at));
            let query = Query {
                id: query_id(report.correlation),
                asker: asker.filter(|_| relay.is_none()),
                resolver: report.caller.resolver_pid.or(relay.map(|relay| relay.pid)),
                logger: report.caller.logging_pid,
                apart: time_between(at, report.at),
            };
            // The reports of one query, as it is sent and as it completes, can name
            // different processes, which are not two that asked.
            let same = |known: &&mut Query| known.id.is_some() && known.id == query.id;
            match queries.iter_mut().find(same) {
                Some(known) => known.add(&query),
                None => queries.push(query),
            }
        }
        queries
    }
}

/// What tells the reports of one query from another's: the activity, which every report of
/// one has, and otherwise the query's own number.
fn query_id(correlation: DnsCorrelationId) -> Option<DnsCorrelationId> {
    let query_blob = match correlation.activity_id {
        Some(_) => None,
        None => Some(correlation.query_blob?),
    };
    Some(DnsCorrelationId {
        query_blob,
        ..correlation
    })
}

/// Who asked through `sender`, by the queries that name it, and which process sent the
/// question for them.
fn asked_through(queries: &[Query], sender: u32) -> (Asked, Option<u32>) {
    let resolved = queries.iter().filter(|q| q.resolver == Some(sender));
    let asked = Asked::by(resolved.filter_map(Query::asker));
    if asked != Asked::NoOne {
        return (asked, Some(sender));
    }
    let mut own = queries.iter().filter(|q| q.asker() == Some(sender));
    if own.clone().next().is_some() {
        return (Asked::One(sender), own.find_map(|query| query.resolver));
    }
    // A process that logged another's query is its resolver only when it also sent the
    // question.
    let logged = queries.iter().filter(|q| q.logger == Some(sender));
    (Asked::by(logged.filter_map(Query::asker)), Some(sender))
}

/// Who asked, by the queries alone, and which process resolved the latest that says. Of
/// several, the one that asked nearest the question, when it did clearly nearer than the
/// others.
fn asked_nearest(queries: &[Query]) -> (Asked, Option<u32>) {
    let resolver = queries.iter().find_map(|query| query.resolver);
    let mut askers: Vec<(u32, Duration)> = Vec::new();
    for query in queries {
        let Some(asker) = query.asker() else {
            continue;
        };
        match askers.iter_mut().find(|(known, _)| *known == asker) {
            Some((_, apart)) => *apart = (*apart).min(query.apart),
            None => askers.push((asker, query.apart)),
        }
    }
    askers.sort_unstable_by_key(|(_, apart)| *apart);
    let asked = match askers[..] {
        [] => Asked::NoOne,
        [(only, _)] => Asked::One(only),
        [(nearest, apart), (_, next), ..]
            if apart <= NEAREST_WITHIN && next.saturating_sub(apart) >= NEAREST_BY =>
        {
            Asked::One(nearest)
        }
        _ => Asked::Several,
    };
    (asked, resolver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DnsCallerIdentity;
    use crate::test_support::at;

    const NAME: &str = "example.test";
    const RESOLVER: u32 = 1_000;
    const APP: u32 = 4_242;
    const OTHER: u32 = 2_222;
    /// When the questions of these tests are sent, in milliseconds.
    const SENT: u64 = 1_000_000;

    fn caller(
        logging: impl Into<Option<u32>>,
        requesting: impl Into<Option<u32>>,
        resolver: impl Into<Option<u32>>,
    ) -> DnsCallerIdentity {
        DnsCallerIdentity {
            logging_pid: logging.into(),
            requesting_pid: requesting.into(),
            resolver_pid: resolver.into(),
        }
    }

    fn report(caller: DnsCallerIdentity, ms: u64) -> DnsQueryObservation {
        DnsQueryObservation {
            name: NAME.to_owned(),
            caller,
            correlation: DnsCorrelationId::default(),
            at: at(ms),
        }
    }

    /// A report of the query `activity` names.
    fn of_activity(activity: u8, caller: DnsCallerIdentity) -> DnsQueryObservation {
        DnsQueryObservation {
            correlation: DnsCorrelationId {
                activity_id: Some([activity; 16]),
                query_blob: Some(1),
            },
            ..report(caller, SENT)
        }
    }

    fn heard(reports: impl IntoIterator<Item = DnsQueryObservation>) -> DnsQueries {
        let mut queries = DnsQueries::default();
        for report in reports {
            queries.record(report);
        }
        queries
    }

    /// Whom `queries` put a question down to that `sender` sent at `ms`.
    fn asker_at(queries: &DnsQueries, sender: Ownership, ms: u64) -> AskerPids {
        queries.asker(NAME, sender, at(ms), false, |_, _| false)
    }

    fn asker(
        reports: impl IntoIterator<Item = DnsQueryObservation>,
        sender: Ownership,
    ) -> AskerPids {
        asker_at(&heard(reports), sender, SENT)
    }

    /// What is answered when a query names `asker`.
    fn asked_by(asker: u32, via: Option<u32>) -> AskerPids {
        AskerPids {
            asker: Ok(asker),
            via,
            by_query: true,
        }
    }

    /// What is answered when only the question's sender is known.
    fn sent_by(sender: u32) -> AskerPids {
        AskerPids {
            asker: Ok(sender),
            via: None,
            by_query: false,
        }
    }

    fn unknown(why: UnknownCause) -> AskerPids {
        AskerPids {
            asker: Err(why),
            via: None,
            by_query: false,
        }
    }

    /// A question the resolver sent is its asker's, whether the report says the resolver
    /// resolved it, only that it logged it, or nothing of it.
    #[test]
    fn a_question_through_a_resolver_is_its_asker_s() {
        let sender = Ownership::Resolved(RESOLVER);
        let through = asked_by(APP, Some(RESOLVER));
        for (named, expected) in [
            (caller(None, APP, RESOLVER), through),
            (caller(RESOLVER, APP, None), through),
            (caller(None, APP, None), asked_by(APP, None)),
        ] {
            assert_eq!(asker([report(named, SENT)], sender), expected, "{named:?}");
        }
    }

    /// A question its asker sent is its own, and names the resolver only when a report does.
    #[test]
    fn a_question_its_asker_sent_is_its_own() {
        let sender = Ownership::Resolved(APP);
        for resolver in [None, Some(RESOLVER)] {
            let reports = [report(caller(None, APP, resolver), SENT)];
            assert_eq!(asker(reports, sender), asked_by(APP, resolver));
        }
        // A report that says the sender resolved it, and names no asker, hides no other.
        let reports = [caller(None, None, APP), caller(None, APP, None)];
        let reports = reports.map(|named| report(named, SENT));
        assert_eq!(asker(reports, sender), asked_by(APP, None));
    }

    /// With no query of the name, or none that names an asker, the question is its sender's,
    /// or no one's when that is not known either.
    #[test]
    fn a_question_no_query_explains_is_its_sender_s() {
        let nameless = || [report(caller(RESOLVER, None, None), SENT)];
        let mut other = report(caller(None, APP, RESOLVER), SENT);
        other.name = "other.test".to_owned();
        for queries in [heard([]), heard([other]), heard(nameless())] {
            for (sender, expected) in [
                (Ownership::Resolved(RESOLVER), sent_by(RESOLVER)),
                (Ownership::NotFound, unknown(UnknownCause::NoSource)),
                (Ownership::Ambiguous, unknown(UnknownCause::SharedPort)),
            ] {
                assert_eq!(asker_at(&queries, sender, SENT), expected);
            }
        }
    }

    /// A program that sends questions for itself keeps its own when another asks for the
    /// same name, and a resolver does not.
    #[test]
    fn only_a_question_sent_for_others_is_another_s() {
        let queries = heard([report(caller(None, APP, None), SENT)]);
        let sent = |for_itself| {
            queries.asker(
                NAME,
                Ownership::Resolved(OTHER),
                at(SENT),
                for_itself,
                |_, _| false,
            )
        };
        assert_eq!(sent(true), sent_by(OTHER));
        assert_eq!(sent(false), asked_by(APP, None));
    }

    /// Two programs that asked through one resolver at once cannot be told apart, so the
    /// question is its sender's, or no one's.
    #[test]
    fn a_question_two_may_have_asked_is_neither_s() {
        let reports = || [APP, OTHER].map(|pid| report(caller(None, pid, RESOLVER), SENT));
        assert_eq!(
            asker(reports(), Ownership::Resolved(RESOLVER)),
            sent_by(RESOLVER)
        );
        for sender in [Ownership::NotFound, Ownership::Ambiguous] {
            let two = AskerPids {
                via: Some(RESOLVER),
                ..unknown(UnknownCause::SeveralAsked)
            };
            assert_eq!(asker(reports(), sender), two);
        }
    }

    /// A question is sent as it is asked, so of several that asked for the name lately the
    /// one clearly nearest asked it.
    #[test]
    fn the_nearest_asker_has_to_be_recent_and_clearly_nearest() {
        for (first, second, expected) in [
            (40, 3_000, Some(APP)),
            (100, 300, None),
            (4_000, 4_900, None),
        ] {
            let reports = [(APP, first), (OTHER, second)];
            let reports = reports.map(|(pid, ago)| report(caller(None, pid, None), SENT - ago));
            let expected = expected.map_or(unknown(UnknownCause::SeveralAsked), |pid| {
                asked_by(pid, None)
            });
            let named = asker(reports, Ownership::NotFound);
            assert_eq!(named, expected, "{first} and {second} ms before");
        }
    }

    /// The reports of one query are one: as it completes the resolver logs it as its own,
    /// which does not make the resolver a second asker. Those of two queries are two.
    #[test]
    fn the_reports_of_one_query_name_one_asker() {
        let sender = Ownership::Resolved(RESOLVER);
        let sent = caller(RESOLVER, APP, None);
        let completed = caller(RESOLVER, RESOLVER, None);
        for order in [[sent, completed], [completed, sent]] {
            let reports = order.map(|named| of_activity(7, named));
            assert_eq!(asker(reports, sender), asked_by(APP, Some(RESOLVER)));
        }
        let queries = [(1, APP), (2, OTHER)];
        let queries = queries.map(|(id, pid)| of_activity(id, caller(None, pid, RESOLVER)));
        assert_eq!(asker(queries, sender), sent_by(RESOLVER));
    }

    /// Only a query up to five seconds before the question, or reported within a second
    /// after it, can have asked it, whatever order the reports arrive in.
    #[test]
    fn only_a_query_around_the_question_can_have_asked_it() {
        let ms = |time: Duration| u64::try_from(time.as_millis()).expect("milliseconds");
        let (earliest, latest) = (SENT - ms(HEARD_BEFORE), SENT + ms(HEARD_AFTER));
        for (heard_at, counts) in [
            (earliest - 1, false),
            (earliest, true),
            (latest, true),
            (latest + 1, false),
        ] {
            let named = asker(
                [report(caller(None, APP, None), heard_at)],
                Ownership::NotFound,
            );
            assert_eq!(named.by_query, counts, "heard at {heard_at}");
        }
        let reports = [(OTHER, latest + 1), (APP, earliest), (OTHER, earliest - 1)];
        let queries = heard(reports.map(|(pid, ms)| report(caller(None, pid, None), ms)));
        assert!(queries.reports.iter().is_sorted_by_key(|report| report.at));
        let named = asker_at(&queries, Ownership::NotFound, SENT);
        assert_eq!(named, asked_by(APP, None));
    }

    /// Names are compared as DNS does, without case or the root dot.
    #[test]
    fn a_name_is_the_same_however_it_is_written() {
        let mut spelled = report(caller(None, APP, None), SENT);
        spelled.name = "Example.TEST.".to_owned();
        assert_eq!(asker([spelled], Ownership::NotFound), asked_by(APP, None));
    }

    /// A process that only asks for others is the resolver of the queries it sends.
    #[test]
    fn a_relay_is_not_the_asker_of_the_queries_it_sends() {
        let relays = |pid, at_: Instant| pid == RESOLVER && at_ == at(SENT);
        let own = report(caller(None, RESOLVER, None), SENT);
        let queries = heard([own.clone()]);
        let named = queries.asker(NAME, Ownership::NotFound, at(SENT), false, relays);
        let through = AskerPids {
            via: Some(RESOLVER),
            ..unknown(UnknownCause::NoSource)
        };
        assert_eq!(named, through);
        let queries = heard([own, report(caller(None, APP, None), SENT)]);
        let sender = Ownership::Resolved(RESOLVER);
        let named = queries.asker(NAME, sender, at(SENT), false, relays);
        assert_eq!(named, asked_by(APP, Some(RESOLVER)));
    }

    /// The memory reports take is bounded: the earliest goes first, and a name no server can
    /// be asked for is not kept.
    #[test]
    fn what_is_remembered_is_bounded() {
        let first = report(caller(None, APP, None), SENT);
        let rest = (1..=CAPACITY).map(|_| report(caller(None, OTHER, None), SENT + 1));
        let queries = heard(std::iter::once(first).chain(rest));
        assert_eq!(queries.reports.len(), CAPACITY);
        let named = asker_at(&queries, Ownership::NotFound, SENT);
        assert_eq!(named, asked_by(OTHER, None));
        for name in ["", ".", &"a".repeat(MAX_NAME + 1)] {
            let mut unusable = report(caller(None, APP, None), SENT);
            unusable.name = name.to_owned();
            assert_eq!(heard([unusable]).reports.len(), 0, "{name:?}");
        }
    }
}
