use crate::dns_parse::canonicalize_ip;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};

type DnsKey = (u32, IpAddr);
type Expiration = (Instant, u64, DnsKey);
const MAX_DOMAINS_PER_KEY: usize = 10;

/// What a hint map says an address was for one process around a point in time.
///
/// Returned by [`DnsHintMap::name_at`], which also uses hints kept past their
/// expiry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsHintAt<'a> {
    /// The one name valid in the window asked about.
    Live(&'a str),
    /// No name was valid in the window, and this is the only one kept.
    Retained(&'a str),
    /// Several names were valid in the window.
    Ambiguous,
    /// No name is kept, or several are and none was valid in the window.
    None,
}

/// When one of several competing names is likely enough the one a connection
/// went to: it was asked for just before the connection opened, and clearly
/// after the others. See [`DnsHintMap::nearest_at`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NearestHint {
    /// The name must have been recorded no longer than this before the window
    /// starts, in milliseconds.
    pub within_ms: u64,
    /// And at least this much later than every other name valid in the
    /// window, in milliseconds.
    pub lead_ms: u64,
}

/// Capacity-bounded, TTL-aware DNS attribution cache.
///
/// Retains up to ten distinct domains per `(pid, address)`, each with its own
/// expiry. A repeated name refreshes that candidate; an eleventh distinct name
/// evicts the least recently recorded candidate.
///
/// The map keeps each candidate for a while after it expires, and
/// [`Self::name_at`] returns it when nothing better is known.
///
/// Every moment is an [`Instant`], so setting the system clock changes no answer. On Linux
/// and macOS that clock stands still while the host sleeps, and the TTL of an answer does
/// not: `netmetrics::counting_sleep` gives a moment that counts the sleep, and every moment
/// given to one map is to be of the same kind.
#[derive(Debug)]
pub struct DnsHintMap {
    entries: HashMap<DnsKey, Vec<DnsEntry>>,
    expirations: BTreeSet<Expiration>,
    generation: u64,
    max_entries: usize,
    /// How long a candidate is kept after it expires.
    retention: Duration,
}

/// A name resolved for a PID and remote address, or the marker for the names the
/// per-key cap discarded.
#[derive(Debug)]
struct DnsEntry {
    /// Lowercase domain without a trailing dot. `None` in the marker, which stands for
    /// the discarded names so the kept ones are not mistaken for the only ones while a
    /// discarded one would still be valid. A pair has at most one.
    domain: Option<String>,
    /// When it expires. The marker has the longest of the discarded names'.
    expires_at: Instant,
    /// Of the insert that `expires_at` came from.
    generation: u64,
    /// When the answer was recorded. The marker has the latest of the discarded names',
    /// so a PID generation cutoff can tell whether any of them belong to the new process.
    recorded_at: Instant,
}

impl DnsEntry {
    /// Whether this was recorded since `since`, or that is not known.
    fn recorded_since(&self, since: Option<Instant>) -> bool {
        since.is_none_or(|since| self.recorded_at >= since)
    }

    /// Whether this may have been valid in a window that starts at `from`: recorded since
    /// `since`, not yet expired at `from`, and recorded by `until`. Nothing says when a
    /// discarded name was recorded, so the marker is not held to `until`.
    fn live(&self, from: Instant, until: Instant, since: Option<Instant>) -> bool {
        self.recorded_since(since)
            && from <= self.expires_at
            && (self.domain.is_none() || self.recorded_at <= until)
    }
}

impl DnsHintMap {
    /// Creates a DNS hint cache limited to `max_entries` PID/address pairs
    /// that keeps each hint for `retention_ms` after it expires.
    ///
    /// A process goes on using an address after the answer that gave it has
    /// expired, from its own cache, so an expired hint is still evidence of
    /// what the address was to that process. Only [`Self::name_at`] reads it.
    ///
    /// # Panics
    ///
    /// Panics when `max_entries` is zero.
    pub fn with_retention(max_entries: usize, retention_ms: u64) -> Self {
        assert!(max_entries > 0, "DNS hint capacity must be non-zero");
        Self {
            entries: HashMap::with_capacity(max_entries.min(1024)),
            expirations: BTreeSet::new(),
            generation: 0,
            max_entries,
            retention: Duration::from_millis(retention_ms),
        }
    }

    /// Associates every answer, given at `now`, with a normalized query until the TTL
    /// expires.
    pub fn insert<I>(&mut self, pid: u32, query: &str, answers: I, now: Instant, ttl_ms: u64)
    where
        I: IntoIterator<Item = IpAddr>,
    {
        let domain = normalize_dns_name(query);
        if domain.is_empty() {
            return;
        }
        self.sweep(now);
        let expires_at = now + Duration::from_millis(ttl_ms);
        for answer in answers.into_iter().map(canonicalize_ip) {
            let key = (pid, answer);
            if self.entries.len() >= self.max_entries && !self.entries.contains_key(&key) {
                self.evict_one();
            }
            self.generation = self.generation.wrapping_add(1);
            let generation = self.generation;
            let candidates = self.entries.entry(key).or_default();
            let position = |candidates: &[DnsEntry], domain: Option<&str>| {
                candidates
                    .iter()
                    .position(|entry| entry.domain.as_deref() == domain)
            };
            let marker = position(candidates, None);
            let named = candidates.len() - usize::from(marker.is_some());
            // The entry this insert makes room for: the name itself when it is known,
            // or with the cap reached the least recently recorded name, which joins the
            // discarded ones.
            let mut leaving = position(candidates, Some(&domain));
            if leaving.is_none() && named == MAX_DOMAINS_PER_KEY {
                let oldest = usize::from(marker == Some(0));
                let (expiry, recorded_at) = (
                    candidates[oldest].expires_at,
                    candidates[oldest].recorded_at,
                );
                match marker.map(|marker| &mut candidates[marker]) {
                    // The marker already outlasts it.
                    Some(marker) if marker.expires_at >= expiry => {
                        marker.recorded_at = marker.recorded_at.max(recorded_at);
                        leaving = Some(oldest);
                    }
                    // It becomes the marker.
                    prior => {
                        let latest =
                            prior.map_or(recorded_at, |prior| prior.recorded_at.max(recorded_at));
                        candidates[oldest].domain = None;
                        candidates[oldest].recorded_at = latest;
                        leaving = marker;
                    }
                }
            }
            if let Some(index) = leaving {
                let left = candidates.remove(index);
                self.expirations
                    .remove(&(left.expires_at, left.generation, key));
            }
            candidates.push(DnsEntry {
                domain: Some(domain.clone()),
                expires_at,
                generation,
                recorded_at: now,
            });
            self.expirations.insert((expires_at, generation, key));
        }
    }

    /// The name `pid` had for `remote` in the window `from..=until`, which is
    /// normally the moment a connection opened and a little after.
    ///
    /// Names valid at some point in the window decide: one is
    /// [`DnsHintAt::Live`] and several are [`DnsHintAt::Ambiguous`]. When none
    /// was, a single kept name, expired before the window or recorded after
    /// it, is [`DnsHintAt::Retained`]. Only `pid`'s own hints are read: there
    /// is no fallback to PID zero.
    ///
    /// Hints recorded before `since` are ignored, as are names the per-address
    /// cap discarded before then. Pass when the process started so a hint an
    /// earlier process with the same PID left behind cannot answer, or `None`
    /// when that is unknown.
    pub fn name_at(
        &self,
        pid: u32,
        remote: IpAddr,
        from: Instant,
        until: Instant,
        since: Option<Instant>,
    ) -> DnsHintAt<'_> {
        let Some(candidates) = self.entries.get(&(pid, canonicalize_ip(remote))) else {
            return DnsHintAt::None;
        };
        let mut known = candidates.iter().filter(|entry| {
            entry.recorded_since(since) && entry.expires_at + self.retention >= from
        });
        let mut live = candidates
            .iter()
            .filter(|entry| entry.live(from, until, since));
        // Discarded names alone are several names, whichever they were.
        match (live.next(), live.next()) {
            (Some(_), Some(_)) => DnsHintAt::Ambiguous,
            (Some(entry), None) => entry
                .domain
                .as_deref()
                .map_or(DnsHintAt::Ambiguous, DnsHintAt::Live),
            (None, _) => match (known.next(), known.next()) {
                (Some(entry), None) => entry
                    .domain
                    .as_deref()
                    .map_or(DnsHintAt::None, DnsHintAt::Retained),
                _ => DnsHintAt::None,
            },
        }
    }

    /// Of the names `pid` had for `remote` that were valid in the window
    /// `from..=until`, the one recorded last, when `rule` accepts it.
    ///
    /// A process asks for a name and then connects, so of several names that
    /// share an address, the one asked for just before a connection opened is
    /// the likeliest one it went to. This is a guess, not evidence: use it to
    /// name what [`Self::name_at`] reports as [`DnsHintAt::Ambiguous`], and
    /// say that the name was inferred. `None` when no name leads by enough,
    /// or when a name the per-address cap discarded may be among them.
    ///
    /// `since` is as for [`Self::name_at`].
    pub fn nearest_at(
        &self,
        pid: u32,
        remote: IpAddr,
        from: Instant,
        until: Instant,
        since: Option<Instant>,
        rule: NearestHint,
    ) -> Option<&str> {
        let candidates = self.entries.get(&(pid, canonicalize_ip(remote)))?;
        let live = || {
            candidates
                .iter()
                .filter(|entry| entry.live(from, until, since))
        };
        if live().any(|entry| entry.domain.is_none()) {
            return None;
        }
        let nearest = live().max_by_key(|entry| entry.recorded_at)?;
        let recent = nearest.recorded_at + Duration::from_millis(rule.within_ms) >= from;
        let leads = live().all(|entry| {
            std::ptr::eq(entry, nearest)
                || entry.recorded_at + Duration::from_millis(rule.lead_ms) <= nearest.recorded_at
        });
        nearest.domain.as_deref().filter(|_| recent && leads)
    }

    /// Forgets the hints `pid` recorded before `started_at`: they belong to an
    /// earlier process that had the same PID.
    ///
    /// Returns the number of PID/address pairs removed.
    pub fn forget_before(&mut self, pid: u32, started_at: Instant) -> usize {
        if pid == 0 {
            return 0;
        }
        let keys: Vec<DnsKey> = self
            .entries
            .keys()
            .filter(|(owner, _)| *owner == pid)
            .copied()
            .collect();
        let mut removed = 0;
        for key in keys {
            let Some(candidates) = self.entries.get_mut(&key) else {
                continue;
            };
            let expirations = &mut self.expirations;
            // Discarded names all recorded before the start belonged to the earlier
            // process too, and must not keep this one's names ambiguous. Nor do they keep
            // a pair that has no name left.
            let named = candidates
                .iter()
                .any(|entry| entry.domain.is_some() && entry.recorded_at >= started_at);
            candidates.retain(|entry| {
                let keep = named && entry.recorded_at >= started_at;
                if !keep {
                    expirations.remove(&(entry.expires_at, entry.generation, key));
                }
                keep
            });
            if !named {
                self.entries.remove(&key);
                removed += 1;
            }
        }
        removed
    }

    /// Deletes candidates that expired longer ago than the map retains them,
    /// and returns the number of PID/address pairs emptied.
    fn sweep(&mut self, now: Instant) -> usize {
        let before = self.entries.len();
        let retention = self.retention;
        while self
            .expirations
            .first()
            .is_some_and(|(expires_at, _, _)| *expires_at + retention < now)
        {
            let Some((_, generation, key)) = self.expirations.pop_first() else {
                break;
            };
            if let Some(candidates) = self.entries.get_mut(&key) {
                candidates.retain(|entry| entry.generation != generation);
                if candidates.is_empty() {
                    self.entries.remove(&key);
                }
            }
        }
        before - self.entries.len()
    }

    fn evict_one(&mut self) {
        while let Some((_, generation, key)) = self.expirations.pop_first() {
            if self
                .entries
                .get(&key)
                .is_some_and(|entries| entries.iter().any(|entry| entry.generation == generation))
            {
                for entry in self.entries.remove(&key).into_iter().flatten() {
                    self.expirations
                        .remove(&(entry.expires_at, entry.generation, key));
                }
                return;
            }
        }
    }
}

/// A DNS name as the hint map keys it: trimmed, without the root dot, lowercase.
#[must_use]
pub fn normalize_dns_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::at;
    use std::net::{IpAddr, Ipv4Addr};

    /// A map that drops a hint the moment it expires.
    fn without_retention(max_entries: usize) -> DnsHintMap {
        DnsHintMap::with_retention(max_entries, 0)
    }

    /// What `pid` had for `ip` at the instant `now`, whenever its process started.
    fn name_now(hints: &DnsHintMap, pid: u32, ip: IpAddr, now: u64) -> DnsHintAt<'_> {
        hints.name_at(pid, ip, at(now), at(now), None)
    }

    #[test]
    fn normalizes_and_expires_hints() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut hints = without_retention(2);
        hints.insert(9, "Example.COM.", [ip], at(100), 50);
        assert_eq!(name_now(&hints, 9, ip, 150), DnsHintAt::Live("example.com"));
        assert_eq!(name_now(&hints, 9, ip, 151), DnsHintAt::None);
        assert_eq!(hints.sweep(at(151)), 1);
    }

    #[test]
    fn an_expired_hint_is_kept_for_the_retention() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut hints = DnsHintMap::with_retention(4, 1_000);
        hints.insert(9, "cached.test", [ip], at(100), 50);

        assert_eq!(hints.sweep(at(1_150)), 0, "still inside the retention");
        assert_eq!(
            hints.name_at(9, ip, at(120), at(130), None),
            DnsHintAt::Live("cached.test")
        );
        assert_eq!(
            hints.name_at(9, ip, at(900), at(910), None),
            DnsHintAt::Retained("cached.test"),
            "the process may still be using the address from its own cache"
        );
        assert_eq!(
            hints.name_at(9, ip, at(10), at(20), None),
            DnsHintAt::Retained("cached.test"),
            "a single name recorded after the window is all that is known"
        );
        assert_eq!(
            hints.name_at(9, ip, at(1_151), at(1_160), None),
            DnsHintAt::None,
            "past the retention it no longer answers, swept or not"
        );
        assert_eq!(
            hints.name_at(8, ip, at(120), at(130), None),
            DnsHintAt::None
        );
        assert_eq!(
            hints.name_at(0, ip, at(120), at(130), None),
            DnsHintAt::None
        );
        assert_eq!(hints.sweep(at(1_151)), 1);
        assert_eq!(hints.entries.len(), 0);
    }

    #[test]
    fn names_valid_in_the_window_decide_before_retained_ones() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut hints = DnsHintMap::with_retention(4, 10_000);
        hints.insert(9, "old.test", [ip], at(0), 100);
        hints.insert(9, "current.test", [ip], at(500), 100);

        assert_eq!(
            hints.name_at(9, ip, at(550), at(560), None),
            DnsHintAt::Live("current.test")
        );
        assert_eq!(
            hints.name_at(9, ip, at(300), at(310), None),
            DnsHintAt::None,
            "two kept names and neither valid then: no telling which"
        );
        hints.insert(9, "also-current.test", [ip], at(520), 100);
        assert_eq!(
            hints.name_at(9, ip, at(550), at(560), None),
            DnsHintAt::Ambiguous
        );
        assert_eq!(
            hints.name_at(9, ip, at(505), at(510), None),
            DnsHintAt::Live("current.test"),
            "the second name was not recorded until after the window"
        );
        assert_eq!(
            hints.name_at(9, ip, at(505), at(520), None),
            DnsHintAt::Ambiguous,
            "a window that reaches the second name's recording includes it"
        );
    }

    #[test]
    fn hints_from_before_the_process_started_do_not_answer() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut hints = DnsHintMap::with_retention(4, 10_000);
        hints.insert(9, "earlier-process.test", [ip], at(100), 50);

        assert_eq!(
            hints.name_at(9, ip, at(400), at(410), None),
            DnsHintAt::Retained("earlier-process.test")
        );
        assert_eq!(
            hints.name_at(9, ip, at(400), at(410), Some(at(200))),
            DnsHintAt::None
        );
        hints.insert(9, "this-process.test", [ip], at(300), 50);
        assert_eq!(
            hints.name_at(9, ip, at(400), at(410), Some(at(200))),
            DnsHintAt::Retained("this-process.test")
        );
        assert_eq!(
            hints.name_at(9, ip, at(320), at(330), Some(at(200))),
            DnsHintAt::Live("this-process.test")
        );
    }

    #[test]
    fn a_name_the_cap_discarded_keeps_name_at_from_answering() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut hints = DnsHintMap::with_retention(1, 100_000);
        hints.insert(9, "discarded.test", [ip], at(0), 1_000);
        for index in 0..10 {
            hints.insert(9, &format!("short-{index}.test"), [ip], at(1), 10);
        }
        assert_eq!(
            hints.name_at(9, ip, at(500), at(510), None),
            DnsHintAt::Ambiguous,
            "the discarded name was valid then, and so competes"
        );
        assert_eq!(
            hints.name_at(9, ip, at(5_000), at(5_010), None),
            DnsHintAt::None,
            "eleven names were known and none was valid then"
        );
    }

    #[test]
    fn the_name_asked_for_just_before_the_window_is_the_nearest() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let rule = NearestHint {
            within_ms: 2_000,
            lead_ms: 750,
        };
        let mut hints = DnsHintMap::with_retention(4, 10_000);
        hints.insert(9, "earlier.test", [ip], at(1_000), 60_000);
        hints.insert(9, "just-asked.test", [ip], at(9_900), 60_000);

        assert_eq!(
            hints.name_at(9, ip, at(10_000), at(10_250), None),
            DnsHintAt::Ambiguous
        );
        assert_eq!(
            hints.nearest_at(9, ip, at(10_000), at(10_250), None, rule),
            Some("just-asked.test")
        );
        assert_eq!(
            hints.nearest_at(9, ip, at(20_000), at(20_250), None, rule),
            None,
            "asked ten seconds before: the process may be reusing either name"
        );
        hints.insert(9, "asked-alongside.test", [ip], at(9_950), 60_000);
        assert_eq!(
            hints.nearest_at(9, ip, at(10_000), at(10_250), None, rule),
            None,
            "two names asked for together cannot be told apart"
        );
        assert_eq!(
            hints.nearest_at(8, ip, at(10_000), at(10_250), None, rule),
            None
        );
    }

    #[test]
    fn the_nearest_name_ignores_hints_outside_the_window_and_before_the_process() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let rule = NearestHint {
            within_ms: 2_000,
            lead_ms: 750,
        };
        let mut hints = DnsHintMap::with_retention(4, 100_000);
        hints.insert(9, "expired.test", [ip], at(9_000), 100);
        hints.insert(9, "valid.test", [ip], at(8_000), 60_000);
        hints.insert(9, "asked-later.test", [ip], at(30_000), 60_000);
        assert_eq!(
            hints.nearest_at(9, ip, at(10_000), at(10_250), None, rule),
            Some("valid.test"),
            "an expired name and one asked for afterwards do not compete"
        );
        assert_eq!(
            hints.nearest_at(9, ip, at(10_000), at(10_250), Some(at(8_500)), rule),
            None,
            "the only valid name was an earlier process's"
        );
    }

    #[test]
    fn a_name_the_cap_discarded_leaves_no_nearest_name() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let rule = NearestHint {
            within_ms: 2_000,
            lead_ms: 750,
        };
        let mut hints = DnsHintMap::with_retention(1, 100_000);
        hints.insert(9, "discarded.test", [ip], at(0), 60_000);
        for index in 0..9 {
            hints.insert(9, &format!("short-{index}.test"), [ip], at(1), 10);
        }
        hints.insert(9, "just-asked.test", [ip], at(9_900), 60_000);
        assert_eq!(
            hints.nearest_at(9, ip, at(10_000), at(10_250), None, rule),
            None
        );
    }

    #[test]
    fn multiple_domains_for_one_process_address_are_ambiguous() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut hints = without_retention(2);
        hints.insert(9, "first.test", [ip], at(0), 100);
        hints.insert(9, "second.test", [ip], at(1), 100);
        assert_eq!(name_now(&hints, 9, ip, 2), DnsHintAt::Ambiguous);
    }

    #[test]
    fn older_domain_remains_when_a_newer_candidate_expires() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut hints = without_retention(2);
        hints.insert(9, "long-lived.test", [ip], at(0), 100);
        hints.insert(9, "short-lived.test", [ip], at(1), 10);
        assert_eq!(
            name_now(&hints, 9, ip, 12),
            DnsHintAt::Live("long-lived.test")
        );
        assert_eq!(
            hints.sweep(at(12)),
            0,
            "the PID/IP still has a live candidate"
        );
        assert_eq!(
            name_now(&hints, 9, ip, 12),
            DnsHintAt::Live("long-lived.test")
        );
    }

    #[test]
    fn retains_ten_distinct_candidates_and_evicts_the_least_recently_recorded() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut hints = without_retention(1);
        for index in 0..10 {
            hints.insert(9, &format!("{index}.test"), [ip], at(index), 100);
        }
        // Most recently recorded first.
        let names = |hints: &DnsHintMap| {
            hints.entries[&(9, ip)]
                .iter()
                .rev()
                .filter_map(|entry| entry.domain.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(&hints),
            (0..10)
                .rev()
                .map(|i| format!("{i}.test"))
                .collect::<Vec<_>>()
        );
        hints.insert(9, "0.TEST.", [ip], at(10), 100);
        hints.insert(9, "10.test", [ip], at(11), 100);
        assert_eq!(
            names(&hints),
            [
                "10.test", "0.test", "9.test", "8.test", "7.test", "6.test", "5.test", "4.test",
                "3.test", "2.test"
            ]
        );
        assert_eq!(hints.entries.len(), 1);
        assert_eq!(
            hints.expirations.len(),
            11,
            "expiry indexes are bounded by ten candidates plus one omitted-evidence marker"
        );
    }

    #[test]
    fn repeated_normalized_names_refresh_only_their_own_ttl() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut hints = without_retention(1);
        hints.insert(9, "first.test", [ip], at(0), 10);
        hints.insert(9, "second.test", [ip], at(0), 20);
        hints.insert(9, " FIRST.TEST. ", [ip], at(5), 100);
        assert_eq!(hints.entries[&(9, ip)].len(), 2);
        assert_eq!(name_now(&hints, 9, ip, 21), DnsHintAt::Live("first.test"));
        assert_eq!(hints.sweep(at(21)), 0);
        assert_eq!(hints.expirations.len(), 1);
        assert_eq!(name_now(&hints, 9, ip, 105), DnsHintAt::Live("first.test"));
        assert_eq!(hints.sweep(at(106)), 1);
        assert_eq!(hints.entries.len(), 0);
        assert_eq!(hints.expirations.len(), 0);
    }

    #[test]
    fn capacity_eviction_removes_a_whole_pair_and_all_its_candidate_indexes() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut hints = without_retention(2);
        hints.insert(9, "first.test", [ip], at(0), 10);
        hints.insert(9, "second.test", [ip], at(0), 20);
        hints.insert(10, "other.test", [ip], at(0), 100);
        hints.insert(11, "new.test", [ip], at(0), 100);
        assert!(!hints.entries.contains_key(&(9, ip)));
        assert_eq!(name_now(&hints, 10, ip, 1), DnsHintAt::Live("other.test"));
        assert_eq!(name_now(&hints, 11, ip, 1), DnsHintAt::Live("new.test"));
        assert_eq!(hints.entries.len(), 2);
        assert_eq!(hints.expirations.len(), 2);
    }

    #[test]
    fn an_unexpired_evicted_name_keeps_the_remaining_candidate_ambiguous() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut hints = without_retention(1);
        hints.insert(9, "evicted.test", [ip], at(0), 1_000);
        for index in 0..9 {
            hints.insert(9, &format!("short-{index}.test"), [ip], at(1), 10);
        }
        hints.insert(9, "retained.test", [ip], at(2), 1_000);
        assert_eq!(
            name_now(&hints, 9, ip, 12),
            DnsHintAt::Ambiguous,
            "a still-live evicted name makes the retained name uncertain"
        );
        assert_eq!(name_now(&hints, 9, ip, 1_000), DnsHintAt::Ambiguous);
        assert_eq!(
            name_now(&hints, 9, ip, 1_001),
            DnsHintAt::Live("retained.test")
        );
    }

    #[test]
    fn an_unexpired_evicted_name_keeps_its_pair_after_the_retained_names_expire() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut hints = without_retention(2);
        hints.insert(0, "shared.test", [ip], at(0), 2_000);
        hints.insert(9, "evicted.test", [ip], at(0), 1_000);
        for index in 0..10 {
            hints.insert(9, &format!("short-{index}.test"), [ip], at(1), 10);
        }
        hints.sweep(at(12));
        assert_eq!(name_now(&hints, 9, ip, 12), DnsHintAt::Ambiguous);
        assert_eq!(name_now(&hints, 9, ip, 1_001), DnsHintAt::None);
        assert_eq!(
            name_now(&hints, 0, ip, 1_001),
            DnsHintAt::Live("shared.test")
        );
        hints.sweep(at(1_001));
        assert_eq!(hints.entries.len(), 1);
        assert_eq!(hints.expirations.len(), 1);
    }

    #[test]
    fn repeated_overflow_keeps_one_longest_expiry_marker_and_releases_it_on_eviction() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut hints = without_retention(1);
        for index in 0..100 {
            hints.insert(9, &format!("{index}.test"), [ip], at(0), 1_000 - index);
            assert!(hints.expirations.len() <= 11);
        }
        assert!(
            hints.entries[&(9, ip)]
                .iter()
                .all(|entry| entry.domain.is_none() || entry.expires_at < at(950)),
            "no kept name is still valid"
        );
        assert_eq!(name_now(&hints, 9, ip, 950), DnsHintAt::Ambiguous);
        hints.sweep(at(950));
        assert_eq!(hints.expirations.len(), 1);
        hints.insert(10, "other.test", [ip], at(950), 100);
        assert_eq!(name_now(&hints, 9, ip, 950), DnsHintAt::None);
        assert_eq!(name_now(&hints, 10, ip, 950), DnsHintAt::Live("other.test"));
        assert_eq!(hints.expirations.len(), 1);
    }

    #[test]
    fn a_reused_pid_forgets_only_the_earlier_process_hints() {
        let old = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let new = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11));
        let mut hints = without_retention(8);
        hints.insert(9, "old.test", [old], at(100), 10_000);
        hints.insert(9, "new.test", [new], at(300), 10_000);
        hints.insert(10, "other.test", [old], at(100), 10_000);
        assert_eq!(hints.forget_before(9, at(200)), 1);
        assert_eq!(name_now(&hints, 9, old, 400), DnsHintAt::None);
        assert_eq!(name_now(&hints, 9, new, 400), DnsHintAt::Live("new.test"));
        assert_eq!(
            name_now(&hints, 10, old, 400),
            DnsHintAt::Live("other.test")
        );
        assert_eq!(hints.expirations.len(), 2);
    }

    #[test]
    fn a_reused_pid_forgets_names_the_cap_discarded_before_its_start() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12));
        let mut hints = without_retention(8);
        for index in 0..11 {
            hints.insert(
                9,
                &format!("old-{index}.test"),
                [ip],
                at(100 + index),
                10_000,
            );
        }
        hints.insert(9, "new-process.test", [ip], at(300), 10_000);
        hints.forget_before(9, at(200));
        assert_eq!(
            name_now(&hints, 9, ip, 400),
            DnsHintAt::Live("new-process.test")
        );
        assert_eq!(hints.expirations.len(), 1);
    }

    #[test]
    fn names_the_cap_discarded_after_a_start_stay_ambiguous() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 13));
        let mut hints = without_retention(8);
        for index in 0..11 {
            hints.insert(
                9,
                &format!("new-{index}.test"),
                [ip],
                at(300 + index),
                10_000,
            );
        }
        hints.forget_before(9, at(200));
        assert_eq!(name_now(&hints, 9, ip, 400), DnsHintAt::Ambiguous);
    }

    #[test]
    fn a_name_the_cap_discarded_competes_whenever_it_was_recorded() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 14));
        let mut hints = DnsHintMap::with_retention(1, 100_000);
        for index in 0..11 {
            hints.insert(9, &format!("{index}.test"), [ip], at(100), 10_000);
        }
        // No kept name had been recorded by then, but nothing says when the discarded
        // one was.
        assert_eq!(
            hints.name_at(9, ip, at(5), at(6), None),
            DnsHintAt::Ambiguous
        );
    }

    #[test]
    fn a_pair_left_with_only_discarded_names_is_forgotten_whole() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 15));
        let mut hints = without_retention(8);
        hints.insert(9, "discarded.test", [ip], at(300), 10_000);
        for index in 0..10 {
            hints.insert(9, &format!("early-{index}.test"), [ip], at(100), 10_000);
        }
        // The discarded name is the new process's, and every kept one the earlier's.
        assert_eq!(hints.forget_before(9, at(200)), 1);
        assert_eq!(hints.entries.len(), 0);
        assert_eq!(hints.expirations.len(), 0);
    }

    #[test]
    fn capacity_evicts_earliest_live_expiration() {
        let first = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let second = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
        let third = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3));
        let mut hints = without_retention(2);
        hints.insert(1, "first.test", [first], at(0), 10);
        hints.insert(1, "second.test", [second], at(0), 20);
        hints.insert(1, "third.test", [third], at(1), 30);
        assert_eq!(name_now(&hints, 1, first, 1), DnsHintAt::None);
        assert_eq!(
            name_now(&hints, 1, second, 1),
            DnsHintAt::Live("second.test")
        );
        assert_eq!(name_now(&hints, 1, third, 1), DnsHintAt::Live("third.test"));
    }

    #[test]
    fn refreshes_replace_expiration_index_entries() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let mut hints = without_retention(2);
        for now in 0..10_000 {
            hints.insert(1, "refresh.test", [ip], at(now), 100);
        }
        assert_eq!(hints.entries.len(), 1);
        assert_eq!(hints.expirations.len(), 1);
    }

    #[test]
    fn ipv4_mapped_answers_resolve_as_ipv4() {
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let mapped = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped());
        let mut hints = without_retention(8);
        hints.insert(4, "dual.test", [mapped], at(0), 100);
        assert_eq!(name_now(&hints, 4, v4, 1), DnsHintAt::Live("dual.test"));
        assert_eq!(name_now(&hints, 4, mapped, 1), DnsHintAt::Live("dual.test"));
        assert_eq!(hints.entries.len(), 1);
    }
}
