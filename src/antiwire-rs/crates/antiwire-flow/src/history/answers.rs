//! DNS answers on their way to the store's address cache.
//!
//! Answers are recorded on the DNS reply path, on the DNS attribution worker and on the flow
//! tracker, and none of those may wait on a `SQLite` transaction.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use antiwire_store::DnsCacheEntry;
use antiwire_tuning::FLOW_DNS_ANSWER_HARD_CAP;
use time::OffsetDateTime;

type ByAddress = HashMap<IpAddr, DnsCacheEntry>;

#[derive(Default)]
pub(super) struct Answers {
    /// Answers recorded since the writer last took a batch.
    recorded: ByAddress,
    /// The batch the writer has in hand. A lookup reads it after `recorded`, whose answers
    /// are newer.
    writing: Arc<ByAddress>,
}

impl Answers {
    pub(super) fn is_empty(&self) -> bool {
        self.recorded.is_empty()
    }

    /// Answers no writer has in hand.
    pub(super) fn len(&self) -> usize {
        self.recorded.len()
    }

    /// Records `addresses` as answers for `domain`, seen at `seen`, and returns those there
    /// was room for.
    ///
    /// Past the hard cap, which counts the batch being written too, an address not already
    /// recorded is dropped: a connection to it then has no address-only name to fall back
    /// on.
    pub(super) fn record(
        &mut self,
        domain: &str,
        addresses: &[IpAddr],
        seen: OffsetDateTime,
    ) -> Vec<IpAddr> {
        let mut kept = Vec::new();
        for ip in addresses {
            if self.recorded.len() + self.writing.len() >= FLOW_DNS_ANSWER_HARD_CAP
                && !self.recorded.contains_key(ip)
            {
                continue;
            }
            self.recorded.insert(
                *ip,
                DnsCacheEntry {
                    id: ip.to_string(),
                    domain: domain.to_owned(),
                    last_seen: seen,
                },
            );
            kept.push(*ip);
        }
        kept
    }

    /// The domain last answered with `ip`, of the answers recorded or being written.
    pub(super) fn domain_of(&self, ip: &IpAddr) -> Option<String> {
        self.recorded
            .get(ip)
            .or_else(|| self.writing.get(ip))
            .map(|entry| entry.domain.clone())
    }

    /// Takes the answers to write. Lookups find them until [`Self::settle`].
    pub(super) fn take(&mut self) -> Arc<ByAddress> {
        self.writing = Arc::new(std::mem::take(&mut self.recorded));
        Arc::clone(&self.writing)
    }

    /// The batch last taken is in the store if `saved`, and otherwise is recorded again,
    /// except for the addresses answered since.
    pub(super) fn settle(&mut self, saved: bool) {
        let batch = std::mem::take(&mut self.writing);
        if !saved {
            for (ip, entry) in batch.iter() {
                self.recorded.entry(*ip).or_insert_with(|| entry.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn addresses(from: u32, count: usize) -> Vec<IpAddr> {
        (from..)
            .take(count)
            .map(|index| Ipv4Addr::from(0x0A00_0000 + index).into())
            .collect()
    }

    /// The batch being written counts, since it may have to be kept.
    #[test]
    fn answers_past_the_cap_are_not_kept() {
        let now = OffsetDateTime::now_utc();
        let mut answers = Answers::default();
        let half = FLOW_DNS_ANSWER_HARD_CAP / 2;
        answers.record("written.example", &addresses(0, half), now);
        answers.take();
        let kept = answers.record("kept.example", &addresses(1_000_000, half + 3), now);
        assert_eq!(kept.len(), FLOW_DNS_ANSWER_HARD_CAP - half);
        let again = answers.record("again.example", &kept[..1], now);
        assert_eq!(again.len(), 1, "a known address takes a newer answer");

        answers.settle(false);
        assert_eq!(answers.len(), FLOW_DNS_ANSWER_HARD_CAP);
    }

    /// A lookup finds an answer the whole time it is on its way to the store, and a newer
    /// answer for the same address ahead of it.
    #[test]
    fn an_answer_being_written_still_names_its_address() {
        let now = OffsetDateTime::now_utc();
        let ips = addresses(0, 2);
        let mut answers = Answers::default();
        let named = |answers: &Answers| answers.domain_of(&ips[0]);
        answers.record("first.example", &ips, now);
        answers.take();
        assert_eq!(named(&answers).as_deref(), Some("first.example"));
        answers.record("second.example", &ips[..1], now);
        assert_eq!(named(&answers).as_deref(), Some("second.example"));

        answers.settle(false);
        assert_eq!(named(&answers).as_deref(), Some("second.example"));
        assert_eq!(answers.domain_of(&ips[1]).as_deref(), Some("first.example"));

        answers.take();
        answers.settle(true);
        assert_eq!(named(&answers), None);
    }
}
