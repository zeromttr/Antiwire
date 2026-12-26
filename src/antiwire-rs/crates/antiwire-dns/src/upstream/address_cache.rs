//! Last known addresses of custom upstreams, independent of DNS response caching.

use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use antiwire_tuning::{DNS_REFRESH_RETRY, DNS_UPSTREAM_ADDRESS_CAP};
use hickory_resolver::net::NetError;
use lru::LruCache;
use parking_lot::Mutex;
use tokio::sync::watch;
use tokio::time::Instant;

/// Resolver addresses shared by the record inspector and every resolver
/// built by one daemon. Retain expired entries in case the network blocks
/// the provider that looks up the upstream's name.
#[derive(Clone)]
pub struct UpstreamAddresses(Arc<Mutex<LruCache<String, Slot>>>);

impl Default for UpstreamAddresses {
    fn default() -> Self {
        let capacity = NonZeroUsize::new(DNS_UPSTREAM_ADDRESS_CAP).expect("positive capacity");
        Self(Arc::new(Mutex::new(LruCache::new(capacity))))
    }
}

pub(super) struct Known {
    pub(super) addresses: Vec<IpAddr>,
    expires: Instant,
}

impl Known {
    pub(super) fn expired(&self) -> bool {
        Instant::now() >= self.expires
    }
}

type Lookup = Result<Arc<Known>, NetError>;
type Slot = Arc<Mutex<Entry>>;

#[derive(Default)]
struct Entry {
    known: Option<Arc<Known>>,
    pending: Option<watch::Receiver<Option<Lookup>>>,
    failure: Option<Failure>,
}

struct Failure {
    count: u32,
    retry_after: Instant,
    error: NetError,
}

impl Entry {
    fn record(&mut self, result: &Lookup) {
        self.pending = None;
        match result {
            Ok(known) => {
                self.known = Some(Arc::clone(known));
                self.failure = None;
            }
            // The transport already throttles cold failures. A new pool on
            // another network must be able to try again immediately.
            Err(_) if self.known.is_none() => {}
            Err(error) => {
                let count = self
                    .failure
                    .as_ref()
                    .map_or(1, |old| old.count.saturating_add(1));
                self.failure = Some(Failure {
                    count,
                    retry_after: Instant::now() + DNS_REFRESH_RETRY.delay(count),
                    error: error.clone(),
                });
            }
        }
    }
}

impl UpstreamAddresses {
    fn slot(&self, host: &str) -> Slot {
        let mut entries = self.0.lock();
        Arc::clone(entries.get_or_insert_ref(host, Slot::default))
    }

    pub(super) fn known(&self, host: &str) -> Option<Arc<Known>> {
        self.0.lock().get(host)?.lock().known.clone()
    }

    #[cfg(test)]
    pub(super) fn remember(&self, host: &str, addresses: Vec<IpAddr>, ttl: Duration) {
        let expires = Instant::now() + ttl;
        self.slot(host)
            .lock()
            .record(&Ok(Arc::new(Known { addresses, expires })));
    }

    /// Join a lookup already running for this hostname. The cache keeps a
    /// receiver so a successful dial can stop waiting without cancelling the
    /// refresh. Eviction or shutdown drops that interest too.
    pub(super) async fn refresh(
        &self,
        host: &str,
        previous: Option<&Arc<Known>>,
        lookup: impl Future<Output = Result<(Vec<IpAddr>, Duration), NetError>> + Send + 'static,
    ) -> Lookup {
        let slot = self.slot(host);
        let mut result = {
            let mut entry = slot.lock();
            // Another connection may have refreshed while this one was dialing.
            if let Some(current) = &entry.known
                && previous.is_none_or(|old| !Arc::ptr_eq(old, current))
            {
                return Ok(Arc::clone(current));
            }
            if let Some(failure) = &entry.failure
                && Instant::now() < failure.retry_after
            {
                return Err(failure.error.clone());
            }
            if let Some(pending) = &entry.pending
                && pending.has_changed().is_ok()
            {
                pending.clone()
            } else {
                let (send, receive) = watch::channel(None);
                entry.pending = Some(receive.clone());
                let target = Arc::downgrade(&slot);
                tokio::spawn(async move {
                    let answer = tokio::select! {
                        () = send.closed() => return,
                        result = lookup => result,
                    };
                    let answer = answer.map(|(addresses, ttl)| {
                        Arc::new(Known {
                            addresses,
                            expires: Instant::now() + ttl,
                        })
                    });
                    if let Some(slot) = target.upgrade() {
                        slot.lock().record(&answer);
                    }
                    send.send_replace(Some(answer));
                });
                receive
            }
        };
        result
            .changed()
            .await
            .map_err(|_| NetError::NoConnections)?;
        result
            .borrow_and_update()
            .clone()
            .ok_or(NetError::NoConnections)?
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn failed_refreshes_back_off_and_a_success_clears_the_hold() {
        let cache = UpstreamAddresses::default();
        let host = "held.example";
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        cache.remember(host, vec![ip], Duration::ZERO);
        let old = cache.known(host).unwrap();
        for attempt in 1..=2 {
            let failure = async { Err(NetError::NoConnections) };
            assert!(cache.refresh(host, Some(&old), failure).await.is_err());
            let unexpected = async move { Ok((vec![ip], Duration::from_secs(60))) };
            assert!(cache.refresh(host, Some(&old), unexpected).await.is_err());
            assert!(Arc::ptr_eq(&old, &cache.known(host).unwrap()));
            tokio::time::advance(DNS_REFRESH_RETRY.delay(attempt)).await;
        }
        let answer = async move { Ok((vec![ip], Duration::from_secs(60))) };
        let refreshed = cache
            .refresh(host, Some(&old), answer)
            .await
            .expect("retry");
        assert!(!refreshed.expired());
        let late = cache
            .refresh(host, Some(&old), async { Err(NetError::NoConnections) })
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&refreshed, &late));
        let failure = async { Err(NetError::NoConnections) };
        assert!(
            cache
                .refresh(host, Some(&refreshed), failure)
                .await
                .is_err()
        );
        tokio::time::advance(DNS_REFRESH_RETRY.base).await;
        let answer = async move { Ok((vec![ip], Duration::from_secs(60))) };
        assert!(cache.refresh(host, Some(&refreshed), answer).await.is_ok());
    }

    #[tokio::test]
    async fn a_failed_first_lookup_does_not_delay_a_new_pool() {
        let cache = UpstreamAddresses::default();
        let host = "cold.example";
        let failure = async { Err(NetError::NoConnections) };
        assert!(cache.refresh(host, None, failure).await.is_err());
        let answer = async { Ok((vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], Duration::ZERO)) };
        assert!(cache.refresh(host, None, answer).await.is_ok());
    }

    #[tokio::test]
    async fn dropping_the_last_cache_owner_cancels_a_background_lookup() {
        let cache = UpstreamAddresses::default();
        let (drop_signal, dropped) = tokio::sync::oneshot::channel::<()>();
        let lookup = async move {
            let result = std::future::pending().await;
            drop(drop_signal);
            result
        };
        {
            let refresh = cache.refresh("pending.example", None, lookup);
            tokio::pin!(refresh);
            assert!(futures_util::poll!(refresh).is_pending());
        }
        tokio::task::yield_now().await;
        drop(cache);
        assert!(
            tokio::time::timeout(DNS_REFRESH_RETRY.base, dropped)
                .await
                .expect("cancelled")
                .is_err()
        );
    }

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
