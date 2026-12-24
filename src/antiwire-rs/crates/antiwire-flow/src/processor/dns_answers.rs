//! The name each address was last an answer for, whoever asked.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use antiwire_tuning::{DNS_INFERENCE_CAP, DNS_INFERENCE_MAX_AGE};
use moka::policy::EvictionPolicy;
use moka::sync::Cache;

/// Names addresses for connections no hint names.
///
/// It is held in memory only, so it starts empty with the daemon. A name from
/// it is a guess about history, never an input to resolving or enforcement.
pub(super) struct DnsAnswers {
    names: Cache<IpAddr, Arc<str>>,
}

impl DnsAnswers {
    pub(super) fn new() -> Self {
        Self::with_limits(DNS_INFERENCE_CAP, DNS_INFERENCE_MAX_AGE)
    }

    fn with_limits(capacity: u64, max_age: Duration) -> Self {
        Self {
            // The default policy can turn a new address away to keep a popular
            // one, and the newest answers are the ones connections follow.
            names: Cache::builder()
                .max_capacity(capacity)
                .eviction_policy(EvictionPolicy::lru())
                .time_to_live(max_age)
                .build(),
        }
    }

    /// Records `addresses` as answers for `query`, already sanitized, in place
    /// of the names they had.
    pub(super) fn record(&self, query: &str, addresses: &[IpAddr]) {
        if query.is_empty() {
            return;
        }
        let name: Arc<str> = query.into();
        for address in addresses {
            self.names.insert(*address, Arc::clone(&name));
        }
    }

    /// The name `address` was last an answer for.
    pub(super) fn domain_of(&self, address: &IpAddr) -> Option<Arc<str>> {
        self.names.get(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn address(index: u32) -> IpAddr {
        Ipv4Addr::from(0x0A00_0000 + index).into()
    }

    #[test]
    fn the_newest_answer_names_an_address() {
        let answers = DnsAnswers::new();
        answers.record("first.example", &[address(1), address(2)]);
        answers.record("second.example", &[address(1)]);
        answers.record("", &[address(2)]);

        assert_eq!(
            answers.domain_of(&address(1)).as_deref(),
            Some("second.example")
        );
        assert_eq!(
            answers.domain_of(&address(2)).as_deref(),
            Some("first.example"),
            "an answer without a name replaces nothing"
        );
        assert_eq!(answers.domain_of(&address(3)), None);
    }

    #[test]
    fn a_full_table_keeps_the_newest_addresses() {
        let answers = DnsAnswers::with_limits(8, DNS_INFERENCE_MAX_AGE);
        for index in 0..100 {
            answers.record("burst.example", &[address(index)]);
            answers.names.run_pending_tasks();
        }

        assert_eq!(answers.names.entry_count(), 8);
        assert!(answers.domain_of(&address(0)).is_none());
        assert!(answers.domain_of(&address(99)).is_some());
    }

    #[test]
    fn an_answer_past_its_age_names_nothing() {
        let answers = DnsAnswers::with_limits(8, Duration::from_millis(20));
        answers.record("old.example", &[address(1)]);
        std::thread::sleep(Duration::from_millis(40));

        assert_eq!(answers.domain_of(&address(1)), None);
    }
}
