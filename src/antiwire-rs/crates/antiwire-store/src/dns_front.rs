//! Bounded in-memory front cache for persistent IP→domain inference.
//!
//! Sits in front of the `dns_cache_entries` table and is shared by every
//! reader and writer in the process — flow enrichment, the DNS stub recorder,
//! and both the single and batch upsert paths — so a write through any path is
//! immediately visible to reads through any other path.
//!
//! Two independent clocks bound an entry:
//!
//! * Residency (5 minutes positive, 60 seconds negative) avoids re-reading
//!   SQLite. These are experiment settings, not correctness bounds.
//! * Eligibility ([`DNS_INFERENCE_MAX_AGE`]) is always recomputed from the
//!   mapping's original observation timestamp, so a recently loaded entry can
//!   never stay authoritative past the inference policy.
//!
//! Store serializes SQLite fills, writes and purges with `dns_write_lock`.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use antiwire_tuning::{
    DNS_INFERENCE_CLOCK_SKEW_TOLERANCE, DNS_INFERENCE_FRONT_CACHE_CAP,
    DNS_INFERENCE_FRONT_NEGATIVE_TTL, DNS_INFERENCE_FRONT_POSITIVE_TTL, DNS_INFERENCE_MAX_AGE,
};
use moka::ops::compute::Op;
use moka::policy::{EvictionPolicy, Expiry};
use moka::sync::Cache;
use time::OffsetDateTime;

/// Whether a persistent IP→domain mapping may back flow inference: its age
/// must not exceed [`DNS_INFERENCE_MAX_AGE`].
///
/// Clock-skew handling is explicit: observations up to
/// [`DNS_INFERENCE_CLOCK_SKEW_TOLERANCE`] in the future are treated as current,
/// while anything further ahead is untrustworthy and ineligible. In particular
/// this rejects the old whole-hours comparison, which admitted mappings almost
/// 25 hours old.
#[must_use]
pub fn dns_inference_eligible(observed_at: OffsetDateTime, now: OffsetDateTime) -> bool {
    let max_age = time::Duration::new(
        i64::try_from(DNS_INFERENCE_MAX_AGE.as_secs()).unwrap_or(i64::MAX),
        0,
    );
    let skew = time::Duration::new(
        i64::try_from(DNS_INFERENCE_CLOCK_SKEW_TOLERANCE.as_secs()).unwrap_or(i64::MAX),
        0,
    );
    let age = now - observed_at;
    if age < -skew {
        return false;
    }
    age.max(time::Duration::ZERO) <= max_age
}

/// Outcome of a front-cache probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FrontLookup {
    /// Resident positive entry still eligible for inference, carrying the
    /// mapping's original observation timestamp.
    Positive {
        domain: String,
        observed_at: OffsetDateTime,
    },
    /// Resident negative entry: the address is genuinely absent from the table.
    Negative,
    /// No usable entry: read SQLite.
    Miss,
}

#[derive(Debug, Clone)]
struct FrontEntry {
    /// `None` marks a negative entry for a genuinely absent mapping.
    domain: Option<String>,
    /// Original observation timestamp (positive) or miss time (negative).
    observed_at: OffsetDateTime,
}

struct FrontExpiry;

impl Expiry<IpAddr, FrontEntry> for FrontExpiry {
    fn expire_after_create(&self, _: &IpAddr, entry: &FrontEntry, _: Instant) -> Option<Duration> {
        Some(if entry.domain.is_some() {
            DNS_INFERENCE_FRONT_POSITIVE_TTL
        } else {
            DNS_INFERENCE_FRONT_NEGATIVE_TTL
        })
    }

    fn expire_after_update(
        &self,
        ip: &IpAddr,
        entry: &FrontEntry,
        updated_at: Instant,
        _: Option<Duration>,
    ) -> Option<Duration> {
        self.expire_after_create(ip, entry, updated_at)
    }
}

pub(crate) struct DnsFrontCache {
    cache: Cache<IpAddr, FrontEntry>,
    hits: AtomicU64,
    sqlite_reads: AtomicU64,
}

impl DnsFrontCache {
    pub(crate) fn new() -> Self {
        Self::with_capacity(u64::try_from(DNS_INFERENCE_FRONT_CACHE_CAP).unwrap())
    }

    fn with_capacity(capacity: u64) -> Self {
        Self {
            cache: Cache::builder()
                .max_capacity(capacity)
                .eviction_policy(EvictionPolicy::lru())
                .expire_after(FrontExpiry)
                .support_invalidation_closures()
                .build(),
            hits: AtomicU64::new(0),
            sqlite_reads: AtomicU64::new(0),
        }
    }

    /// Probes the cache. Hits count both served positives and served negatives;
    /// anything else is a miss and the caller must read SQLite.
    pub(crate) fn lookup(&self, ip: &IpAddr, now: OffsetDateTime) -> FrontLookup {
        let Some(entry) = self.cache.get(ip) else {
            return FrontLookup::Miss;
        };
        if entry.domain.as_ref().is_some_and(String::is_empty)
            || !dns_inference_eligible(entry.observed_at, now)
        {
            self.cache.invalidate(ip);
            return FrontLookup::Miss;
        }
        self.hits.fetch_add(1, Ordering::Relaxed);
        match entry.domain {
            Some(domain) => FrontLookup::Positive {
                domain,
                observed_at: entry.observed_at,
            },
            None => FrontLookup::Negative,
        }
    }

    /// Records that a SQLite read actually ran (test observability: repeated
    /// front hits must not advance this counter).
    pub(crate) fn note_sqlite_read(&self) {
        self.sqlite_reads.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn fill_from_read(&self, ip: &IpAddr, result: Option<(&str, OffsetDateTime)>) {
        let now = OffsetDateTime::now_utc();
        match result {
            Some((domain, at)) if dns_inference_eligible(at, now) => {
                self.apply_write(ip, domain, at);
            }
            Some(_) => {}
            None => {
                self.cache.insert(
                    *ip,
                    FrontEntry {
                        domain: None,
                        observed_at: now,
                    },
                );
            }
        }
    }

    pub(crate) fn apply_write(&self, ip: &IpAddr, domain: &str, observed_at: OffsetDateTime) {
        self.cache.entry(*ip).and_compute_with(|current| {
            if current.is_some_and(|entry| {
                let previous = entry.value();
                previous.domain.is_some() && previous.observed_at > observed_at
            }) {
                return Op::Nop;
            }
            Op::Put(FrontEntry {
                domain: Some(domain.to_owned()),
                observed_at,
            })
        });
    }

    /// Removes resident entries whose mapping predates `cutoff`, keeping the
    /// front cache consistent with retention purges of the underlying table.
    pub(crate) fn purge_older_than(&self, cutoff: OffsetDateTime) {
        self.cache
            .invalidate_entries_if(move |_, entry| entry.observed_at < cutoff)
            .expect("invalidation closures are enabled");
    }

    #[cfg(test)]
    pub(crate) fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn sqlite_reads(&self) -> u64 {
        self.sqlite_reads.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> u64 {
        self.cache.run_pending_tasks();
        self.cache.entry_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    #[test]
    fn positive_entries_hit_until_residency_expires() {
        let cache = DnsFrontCache::new();
        let now = OffsetDateTime::now_utc();
        cache.apply_write(&ip(1), "example.test", now);
        assert_eq!(
            cache.lookup(&ip(1), now),
            FrontLookup::Positive {
                domain: "example.test".to_owned(),
                observed_at: now,
            }
        );
        assert_eq!(cache.hits(), 1);
    }

    #[test]
    fn older_observations_never_displace_newer_residents() {
        let cache = DnsFrontCache::new();
        let older = OffsetDateTime::now_utc() - time::Duration::seconds(10);
        let newer = OffsetDateTime::now_utc();
        cache.apply_write(&ip(2), "new.test", newer);
        cache.apply_write(&ip(2), "old.test", older);
        assert_eq!(
            cache.lookup(&ip(2), newer),
            FrontLookup::Positive {
                domain: "new.test".to_owned(),
                observed_at: newer,
            }
        );
    }

    #[test]
    fn equal_timestamps_go_to_the_later_writer() {
        let cache = DnsFrontCache::new();
        let at = OffsetDateTime::now_utc();
        cache.apply_write(&ip(3), "first.test", at);
        cache.apply_write(&ip(3), "second.test", at);
        assert_eq!(
            cache.lookup(&ip(3), at),
            FrontLookup::Positive {
                domain: "second.test".to_owned(),
                observed_at: at,
            }
        );
    }

    #[test]
    fn writes_replace_cached_negatives_immediately() {
        let cache = DnsFrontCache::new();
        let now = OffsetDateTime::now_utc();
        cache.fill_from_read(&ip(4), None);
        assert_eq!(cache.lookup(&ip(4), now), FrontLookup::Negative);

        cache.apply_write(&ip(4), "late.test", now);
        assert_eq!(
            cache.lookup(&ip(4), now),
            FrontLookup::Positive {
                domain: "late.test".to_owned(),
                observed_at: now,
            }
        );
    }

    #[test]
    fn expired_mappings_are_neither_served_nor_admitted() {
        let cache = DnsFrontCache::new();
        let now = OffsetDateTime::now_utc();
        let ancient = now - time::Duration::seconds(25 * 60 * 60);
        cache.apply_write(&ip(6), "ancient.test", ancient);
        assert_eq!(cache.lookup(&ip(6), now), FrontLookup::Miss);

        cache.fill_from_read(&ip(6), Some(("ancient.test", ancient)));
        assert_eq!(
            cache.lookup(&ip(6), now),
            FrontLookup::Miss,
            "an expired row must not populate the front cache"
        );
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn evicts_least_recently_used_mapping() {
        let cache = DnsFrontCache::with_capacity(2);
        let now = OffsetDateTime::now_utc();
        for i in 1..=2 {
            cache.apply_write(&ip(i), "recent.test", now);
        }
        cache.cache.run_pending_tasks();
        cache.lookup(&ip(1), now);
        cache.cache.run_pending_tasks();
        cache.apply_write(&ip(3), "third.test", now);
        cache.cache.run_pending_tasks();
        assert_eq!(cache.lookup(&ip(2), now), FrontLookup::Miss);
        assert_ne!(cache.lookup(&ip(1), now), FrontLookup::Miss);
        cache.purge_older_than(now + time::Duration::SECOND);
        assert_eq!(cache.lookup(&ip(1), now), FrontLookup::Miss);
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn eligibility_uses_exact_durations_with_explicit_skew() {
        use antiwire_tuning::{DNS_INFERENCE_CLOCK_SKEW_TOLERANCE, DNS_INFERENCE_MAX_AGE};

        let now = OffsetDateTime::now_utc();
        let max_age = time::Duration::new(
            i64::try_from(DNS_INFERENCE_MAX_AGE.as_secs()).unwrap_or(i64::MAX),
            0,
        );
        let skew = time::Duration::new(
            i64::try_from(DNS_INFERENCE_CLOCK_SKEW_TOLERANCE.as_secs()).unwrap_or(i64::MAX),
            0,
        );

        // Exactly at the maximum age is eligible; one second past is not.
        // (The old whole-hours comparison admitted almost 25 hours.)
        assert!(dns_inference_eligible(now - max_age, now));
        assert!(!dns_inference_eligible(
            now - max_age - time::Duration::seconds(1),
            now
        ));
        // Small future drift is treated as current...
        assert!(dns_inference_eligible(
            now + time::Duration::minutes(1),
            now
        ));
        // ...but large future timestamps are skew, not fresh data.
        assert!(!dns_inference_eligible(
            now + skew + time::Duration::seconds(1),
            now
        ));
    }
}
