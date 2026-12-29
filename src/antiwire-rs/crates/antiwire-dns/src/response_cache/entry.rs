//! Cached answer representation, admission, and expiry.

use std::sync::Arc;
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, Query};
use hickory_proto::rr::Record;
use moka::Expiry;
use parking_lot::Mutex;

use antiwire_tuning::{
    DNS_MIN_PREFETCH_TTL, DNS_PREFETCH_FRACTION, DNS_RESPONSE_CACHE_BYTE_CAP,
    DNS_RESPONSE_CACHE_HARD_CAP, DNS_RESPONSE_CACHE_MAX_ENTRY_BYTES, DNS_SERVE_STALE_GRACE,
};

use crate::upstream::UpstreamAnswer;
use crate::{DnsError, Result};

use super::aging::{KeptHint, cap_record_ttls, is_negative};
use super::key::CacheKey;

/// Cached DNS answer with freshness metadata.
#[derive(Debug, Clone)]
pub(crate) struct CachedAnswer {
    /// What every clone of this entry shares. One reference count covers all
    /// of it, so handing a hit its copy of the entry costs one increment.
    pub(crate) stored: Arc<StoredAnswer>,
    /// Encoded response size used for admission, cache weighting, and response
    /// buffer sizing without retaining a second copy of the DNS payload.
    pub(crate) encoded_len: usize,
    pub(crate) fresh_until: Instant,
    pub(crate) stale_until: Instant,
    pub(crate) prefetch_at: Instant,
    pub(crate) serve_stale: bool,
    /// When the answer entered the cache; used to count TTLs down on serve.
    pub(crate) cached_at: Instant,
    /// False for answers that are too large to store or have a lifetime of
    /// zero. They are still returned to the clients waiting for them; they are
    /// just never retained.
    pub(crate) cacheable: bool,
    /// Set when the answer is a block and not what the name resolves to.
    pub(crate) withheld: Option<Withheld>,
}

/// Why an answer does not say what its name resolves to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Withheld {
    /// It resolved a public name into the local network.
    Rebinding,
    /// The configured resolver blocks the name.
    ByProvider,
}

/// The parts of a cached answer that all its clones share.
#[derive(Debug)]
pub(crate) struct StoredAnswer {
    /// Parsed response the cache-hit path encodes from.
    pub(crate) message: Message,
    /// The address hint last worked out (see `ServedAnswer::hint`).
    pub(super) hint: Mutex<Option<KeptHint>>,
}

impl CachedAnswer {
    /// The parsed response this entry holds.
    #[must_use]
    pub(crate) fn message(&self) -> &Message {
        &self.stored.message
    }
}

/// Result of a synchronous cache probe.
#[derive(Debug, Clone)]
pub(crate) enum CacheProbe {
    Fresh(CachedAnswer),
    Stale(CachedAnswer),
    Miss,
}

/// Moka expiry: an entry lives until the end of its stale window.
///
/// A read does not move that end, so `expire_after_read` keeps its default.
/// Working out the remaining time again there differs by nanoseconds, which
/// moka 0.12 takes for a new expiry: it sets a timer for an entry it may not
/// have admitted yet, and keeps the timer until it is due if it then turns
/// the entry away.
pub(super) struct AnswerExpiry;

/// Time left in `value`'s stale window, zero once it has passed.
///
/// Never `None`: to moka that clears the expiry, keeping a past-due entry
/// until size-based eviction.
fn time_to_live(value: &CachedAnswer, now: Instant) -> Duration {
    value.stale_until.saturating_duration_since(now)
}

impl Expiry<CacheKey, CachedAnswer> for AnswerExpiry {
    fn expire_after_create(
        &self,
        _key: &CacheKey,
        value: &CachedAnswer,
        current_time: Instant,
    ) -> Option<Duration> {
        Some(time_to_live(value, current_time))
    }

    fn expire_after_update(
        &self,
        _key: &CacheKey,
        value: &CachedAnswer,
        current_time: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(time_to_live(value, current_time))
    }
}

/// About what moka 0.12 allocates to track one entry, besides its key and
/// value, measured over a full cache.
const MOKA_ENTRY_BYTES: usize = 256;

/// Estimates the resident memory of one entry while also translating the
/// configured hard entry cap into a minimum per-entry weight. Moka has one
/// scalar capacity, so this enforces the byte budget and ensures even tiny
/// responses cannot exceed the entry-count bound.
pub(super) fn cache_entry_weight(key: &CacheKey, value: &CachedAnswer) -> u32 {
    let byte_cap = usize::try_from(DNS_RESPONSE_CACHE_BYTE_CAP).unwrap_or(usize::MAX);
    let hard_cap = usize::try_from(DNS_RESPONSE_CACHE_HARD_CAP)
        .unwrap_or(1)
        .max(1);
    let minimum_weight = byte_cap.saturating_add(hard_cap - 1) / hard_cap;

    // A parsed record is far larger than its bytes in the packet, and every
    // one is the same size however short it is, so records are counted, not
    // derived from the packet's length. That length stands in for what names
    // and record data keep outside the record.
    let message = value.message();
    let records = message.answers.len() + message.authorities.len() + message.additionals.len();
    let bytes = std::mem::size_of::<(CacheKey, CachedAnswer, StoredAnswer)>()
        .saturating_add(MOKA_ENTRY_BYTES)
        .saturating_add(crate::domain_key::heap_bytes(&key.domain))
        .saturating_add(message.queries.len() * std::mem::size_of::<Query>())
        .saturating_add(records * std::mem::size_of::<Record>())
        .saturating_add(value.encoded_len)
        .max(minimum_weight)
        .max(1);
    u32::try_from(bytes).unwrap_or(u32::MAX)
}

/// The size of `message` on the wire.
fn wire_len(message: &Message) -> Result<usize> {
    message
        .to_vec()
        .map(|wire| wire.len())
        .map_err(|error| DnsError::Encode(error.to_string()))
}

impl super::ResponseCache {
    /// Builds a cached entry from an upstream `Message`.
    pub(crate) fn entry_from_message(message: &Message, negative: bool) -> Result<CachedAnswer> {
        let encoded_len = wire_len(message)?;
        Ok(Self::entry(encoded_len, negative, message.clone()))
    }

    /// Moves a normal upstream answer into the cache without cloning its parse
    /// tree or re-encoding it when the transport supplied its encoded size.
    /// NXDOMAIN and NODATA are cached as negative, including after aliases.
    pub(crate) fn entry_from_upstream(answer: UpstreamAnswer) -> Result<CachedAnswer> {
        let UpstreamAnswer {
            message,
            encoded_len,
        } = answer;
        let encoded_len = match encoded_len {
            Some(encoded_len) => encoded_len,
            None => wire_len(&message)?,
        };
        Ok(Self::entry(encoded_len, false, message))
    }

    fn entry(encoded_len: usize, force_negative: bool, mut message: Message) -> CachedAnswer {
        let negative = force_negative || is_negative(&message);
        let ttl_seconds = Self::ttl_seconds(&message, negative);
        cap_record_ttls(&mut message, negative);
        // The parser sizes each section by its record count, which includes the
        // OPT record it moves out, and grows a long one by doubling.
        for section in [
            &mut message.answers,
            &mut message.authorities,
            &mut message.additionals,
        ] {
            section.shrink_to_fit();
        }
        let cacheable =
            ttl_seconds.is_some() && encoded_len <= DNS_RESPONSE_CACHE_MAX_ENTRY_BYTES as usize;

        let now = Instant::now();
        let fresh_for = Duration::from_secs(u64::from(ttl_seconds.unwrap_or(0)));
        let fresh_until = now + fresh_for;
        let stale_until = if negative {
            fresh_until
        } else {
            fresh_until + DNS_SERVE_STALE_GRACE
        };
        // Below the prefetch floor there is no useful lead time to compute, so the
        // entry simply expires and the next query re-fetches on the miss path.
        // Collapsing `prefetch_at` to `now` instead would make *every* fresh hit
        // on a short-TTL entry schedule a background refresh, turning the cache
        // into a continuous upstream refresh loop for exactly the popular
        // low-TTL domains it should be absorbing.
        let prefetch_at = if fresh_for >= DNS_MIN_PREFETCH_TTL {
            let lead = Duration::from_secs_f64(fresh_for.as_secs_f64() * DNS_PREFETCH_FRACTION);
            fresh_until.checked_sub(lead).unwrap_or(now)
        } else {
            fresh_until
        };
        CachedAnswer {
            stored: Arc::new(StoredAnswer {
                message,
                hint: Mutex::new(None),
            }),
            encoded_len,
            fresh_until,
            stale_until,
            prefetch_at,
            serve_stale: !negative,
            cached_at: now,
            cacheable,
            withheld: None,
        }
    }
}
