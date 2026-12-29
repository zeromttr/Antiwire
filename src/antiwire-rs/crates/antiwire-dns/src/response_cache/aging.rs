//! Ageing of cached record TTLs and RFC 2308 negative-TTL derivation.

use std::time::Instant;

use hickory_proto::ProtoError;
use hickory_proto::op::{EmitAndCount, Message, ResponseCode};
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};

use antiwire_tuning::{
    DNS_MAX_UPSTREAM_TTL_SECONDS, DNS_MIN_UPSTREAM_TTL_SECONDS, DNS_NEGATIVE_ANSWER_TTL_SECONDS,
    DNS_STALE_ANSWER_TTL_SECONDS,
};

use super::entry::CachedAnswer;
use crate::answers::{AnswerHint, answered_addresses};

/// A cached answer as one serve sends it.
///
/// The clock is read once for a serve, so the records sent, the addresses and
/// TTL hinted to the flow tracker, and the stale mark all describe the same
/// instant.
pub(crate) struct ServedAnswer {
    pub(crate) cached: CachedAnswer,
    /// Served from the cache past its TTL, which the reply marks EDE 3.
    pub(crate) stale: bool,
    /// Whole seconds spent in the cache, which its TTLs are counted down by.
    elapsed_secs: u32,
}

/// An answer's address hint, and the serves it holds for.
#[derive(Debug)]
pub(super) struct KeptHint {
    elapsed_secs: u32,
    stale: bool,
    hint: Option<AnswerHint>,
}

impl CachedAnswer {
    /// This answer as a serve at `now` sends it.
    #[must_use]
    pub(crate) fn serve_at(self, now: Instant) -> ServedAnswer {
        ServedAnswer {
            // An answer that is not kept was fetched for this serve, however
            // short its lifetime.
            stale: self.cacheable && now >= self.fresh_until,
            elapsed_secs: u32::try_from(now.saturating_duration_since(self.cached_at).as_secs())
                .unwrap_or(u32::MAX),
            cached: self,
        }
    }
}

// Answers define positive-entry freshness and the SOA defines negative-entry
// freshness. Those records keep a one-second floor when the configured minimum
// cache TTL is longer than their original TTL; auxiliary sections do not get
// extended. A stale serve keeps every section, its expired records at the
// RFC 8767 stale TTL.
impl ServedAnswer {
    #[must_use]
    pub(crate) fn answers(&self) -> SentSection<'_> {
        self.section(&self.cached.message().answers, Expired::Floor)
    }

    #[must_use]
    pub(crate) fn authorities(&self) -> SentSection<'_> {
        let message = self.cached.message();
        let expired = if is_negative(message) {
            Expired::Floor
        } else {
            Expired::Drop
        };
        self.section(&message.authorities, expired)
    }

    #[must_use]
    pub(crate) fn additionals(&self) -> SentSection<'_> {
        self.section(&self.cached.message().additionals, Expired::Drop)
    }

    fn section<'a>(&self, records: &'a [Record], while_fresh: Expired) -> SentSection<'a> {
        SentSection {
            records,
            elapsed_secs: self.elapsed_secs,
            expired: if self.stale {
                Expired::Stale
            } else {
                while_fresh
            },
        }
    }

    /// The addresses the answer gives for the name asked about, as this serve
    /// sends them: an expired additional record is left out, and the TTL is
    /// the one counted down.
    ///
    /// Following a CNAME chain to its addresses costs more than serving the
    /// answer does, so the hint is kept with the entry and worked out once per
    /// elapsed second, not on every hit.
    #[must_use]
    pub(crate) fn hint(&self) -> Option<AnswerHint> {
        let mut kept = self.cached.stored.hint.lock();
        if let Some(kept) = kept.as_ref()
            && kept.elapsed_secs == self.elapsed_secs
            && kept.stale == self.stale
        {
            return kept.hint.clone();
        }
        let hint = answered_addresses(self.cached.message(), self.answers(), self.additionals());
        *kept = Some(KeptHint {
            elapsed_secs: self.elapsed_secs,
            stale: self.stale,
            hint: hint.clone(),
        });
        hint
    }
}

/// One record section as a reply carries it.
///
/// The stored records are borrowed and their TTLs counted down as they are
/// read, so serving a cached answer copies none of them.
#[derive(Clone, Copy)]
pub(crate) struct SentSection<'a> {
    records: &'a [Record],
    elapsed_secs: u32,
    expired: Expired,
}

/// A stored record under the TTL a reply gives it.
#[derive(Clone, Copy)]
pub(crate) struct SentRecord<'a> {
    pub(crate) record: &'a Record,
    pub(crate) ttl: u32,
}

impl<'a> SentSection<'a> {
    pub(crate) const EMPTY: Self = Self::unaged(&[]);

    /// `records` exactly as they are.
    #[must_use]
    pub(crate) const fn unaged(records: &'a [Record]) -> Self {
        Self {
            records,
            elapsed_secs: 0,
            expired: Expired::Floor,
        }
    }

    pub(crate) fn iter(self) -> impl Iterator<Item = SentRecord<'a>> {
        self.records.iter().filter_map(move |record| {
            let ttl = self.expired.count_down(record.ttl, self.elapsed_secs)?;
            Some(SentRecord { record, ttl })
        })
    }
}

impl EmitAndCount for SentSection<'_> {
    /// Emits the records that fit, as Hickory does for a section of its own.
    fn emit(&mut self, encoder: &mut BinEncoder<'_>) -> Result<usize, ProtoError> {
        let mut count = 0;
        for record in self.iter() {
            // One at a time, because the encoder takes only references. It
            // takes back a record that does not fit, and counts only its own
            // call, so the records before that one are added here.
            if let Err(mut error) = encoder.emit_all(std::iter::once(&record)) {
                if let ProtoError::NotAllRecordsWritten { count: written, .. } = &mut error {
                    *written = count;
                }
                return Err(error);
            }
            count += 1;
        }
        Ok(count)
    }
}

impl BinEncodable for SentRecord<'_> {
    /// [`Record`]'s own encoding (RFC 1035 §4.1.3) with this TTL in place of
    /// the stored one.
    fn emit(&self, encoder: &mut BinEncoder<'_>) -> Result<(), ProtoError> {
        self.record.name.emit(encoder)?;
        self.record.record_type().emit(encoder)?;
        self.record.dns_class.emit(encoder)?;
        encoder.emit_u32(self.ttl)?;
        let length = encoder.place::<u16>()?;
        self.record.data.emit(encoder)?;
        let written = u16::try_from(encoder.len_since_place(&length))
            .map_err(|_| ProtoError::Message("record data is longer than its length field"))?;
        length.replace(encoder, written)
    }
}

impl super::ResponseCache {
    #[cfg(test)]
    pub(crate) fn message_ttl_seconds(message: &Message) -> Option<u32> {
        Self::ttl_seconds(message, is_negative(message))
    }

    /// Cache lifetime for `message`, in seconds.
    ///
    /// A positive answer is held for its shortest answer TTL. NXDOMAIN and
    /// NODATA are also bounded by the RFC 2308 §5 negative TTL, the
    /// lesser of the authority SOA's own TTL and its MINIMUM field, so a zone
    /// that publishes a shorter negative TTL than the limit here is not
    /// over-cached. Either kind is held no longer than [`ttl_ceiling`] allows,
    /// which is also how long an answer that names no lifetime is held.
    ///
    /// `None` for a lifetime of zero, which allows the answer to be used only
    /// for the queries it was fetched for (RFC 1035 §3.2.1, RFC 8767 §4).
    #[must_use]
    pub(super) fn ttl_seconds(message: &Message, negative: bool) -> Option<u32> {
        let ceiling = ttl_ceiling(negative);
        let negative_ttl = negative.then(|| negative_ttl_seconds(message)).flatten();
        let ttl = message
            .answers
            .iter()
            .map(|record| record.ttl)
            .chain(negative_ttl)
            .min()
            .unwrap_or(ceiling);
        (ttl > 0).then(|| ttl.clamp(DNS_MIN_UPSTREAM_TTL_SECONDS as u32, ceiling))
    }
}

/// Whether `message` says the name, or a record of the asked type, does not exist.
pub(super) fn is_negative(message: &Message) -> bool {
    if message.metadata.response_code == ResponseCode::NXDomain || message.answers.is_empty() {
        return true;
    }
    // A CNAME chain can end in NODATA even with a nonempty answer section.
    message.metadata.response_code == ResponseCode::NoError
        && message.queries.first().is_some_and(|question| {
            let qtype = question.query_type();
            !matches!(qtype, RecordType::CNAME | RecordType::ANY)
                && !message
                    .answers
                    .iter()
                    .any(|record| record.record_type() == qtype)
        })
}

/// The longest `message` is held, in seconds: far less for a negative answer than for
/// records. See `DNS_NEGATIVE_ANSWER_TTL_SECONDS` for why.
fn ttl_ceiling(negative: bool) -> u32 {
    if negative {
        DNS_NEGATIVE_ANSWER_TTL_SECONDS
    } else {
        DNS_MAX_UPSTREAM_TTL_SECONDS as u32
    }
}

/// Caps every record TTL at the longest this cache holds the answer.
///
/// The cap bounds how long an entry stays fresh, but clients cache what the
/// records say. Uncapped, a one-day TTL would keep an answer in a client for a
/// day after this resolver refreshed it or a block took effect, and a zone's
/// half-hour negative TTL would keep "does not exist" there as long. TTL is a
/// fixed-width field, so the encoded size does not change.
pub(super) fn cap_record_ttls(message: &mut Message, negative: bool) {
    let max = ttl_ceiling(negative);
    for record in message
        .answers
        .iter_mut()
        .chain(message.authorities.iter_mut())
        .chain(message.additionals.iter_mut())
    {
        record.ttl = record.ttl.min(max);
    }
}

/// RFC 2308 §5 negative-caching TTL: `min(SOA.ttl, SOA.MINIMUM)`.
fn negative_ttl_seconds(message: &Message) -> Option<u32> {
    message
        .authorities
        .iter()
        .find_map(|record| match &record.data {
            RData::SOA(soa) => Some(record.ttl.min(soa.minimum)),
            _ => None,
        })
}

/// What a serve does with a record whose TTL has run out.
#[derive(Clone, Copy)]
enum Expired {
    /// Leaves it out: glue and authority data can expire while the answer
    /// section, which determines the entry's lifetime, is still fresh.
    Drop,
    /// Keeps it at one second: it is held past its TTL by the configured
    /// minimum cache TTL, and the entry is still fresh. A TTL of zero asks not
    /// to be cached at all, so it stays zero.
    Floor,
    /// Keeps it at the RFC 8767 §4 stale TTL. The RFC requires more than
    /// zero and recommends 30 s, so clients do not re-ask every second.
    Stale,
}

impl Expired {
    /// The TTL to send for a record stored with `ttl`, `elapsed` seconds on,
    /// or `None` to leave the record out.
    fn count_down(self, ttl: u32, elapsed: u32) -> Option<u32> {
        if elapsed == 0 {
            return Some(ttl);
        }
        match (ttl.saturating_sub(elapsed), self) {
            (0, Self::Drop) => None,
            (0, Self::Floor) => Some(ttl.min(1)),
            (0, Self::Stale) => Some(DNS_STALE_ANSWER_TTL_SECONDS),
            (remaining, _) => Some(remaining),
        }
    }
}
