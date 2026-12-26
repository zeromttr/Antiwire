//! Last known addresses of custom upstreams, independent of DNS response caching.

use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use antiwire_tuning::DNS_UPSTREAM_ADDRESS_CAP;
use lru::LruCache;
use parking_lot::Mutex;

/// Resolver addresses shared by the record inspector and every resolver
/// built by one daemon. Retain expired entries in case the network blocks
/// the provider that looks up the upstream's name.
#[derive(Clone)]
pub struct UpstreamAddresses(Arc<Mutex<LruCache<String, Known>>>);

impl Default for UpstreamAddresses {
    fn default() -> Self {
        let capacity = NonZeroUsize::new(DNS_UPSTREAM_ADDRESS_CAP).expect("positive capacity");
        Self(Arc::new(Mutex::new(LruCache::new(capacity))))
    }
}

#[derive(Clone)]
pub(super) struct Known {
    pub(super) addresses: Vec<IpAddr>,
    pub(super) expires: Instant,
}

impl UpstreamAddresses {
    pub(super) fn known(&self, host: &str) -> Option<Known> {
        self.0.lock().get(host).cloned()
    }

    pub(super) fn remember(&self, host: &str, addresses: Vec<IpAddr>, ttl: Duration) {
        let expires = Instant::now() + ttl;
        self.0
            .lock()
            .put(host.to_owned(), Known { addresses, expires });
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn only_clones_share_addresses_and_the_least_recently_used_name_is_evicted() {
        let cache = UpstreamAddresses::default();
        let other = cache.clone();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for i in 0..DNS_UPSTREAM_ADDRESS_CAP {
            cache.remember(&format!("{i}.example"), vec![ip], Duration::ZERO);
        }
        assert_eq!(other.known("0.example").unwrap().addresses, [ip]);
        assert!(UpstreamAddresses::default().known("0.example").is_none());
        other.remember("another.example", vec![ip], Duration::ZERO);
        assert!(cache.known("0.example").is_some());
        assert!(cache.known("1.example").is_none());
    }
}
