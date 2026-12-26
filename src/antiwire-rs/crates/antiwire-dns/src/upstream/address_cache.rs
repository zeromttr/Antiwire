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
/// built by one daemon.
#[derive(Clone, Default)]
pub struct UpstreamAddresses(Arc<Mutex<AddressCache>>);

impl UpstreamAddresses {
    /// The cache for a pool built now, which keeps it for life.
    pub(crate) fn current(&self) -> AddressCache {
        self.0.lock().clone()
    }

    /// Starts the cache for a new network with every address known so far. A
    /// lookup that failed or is still running says nothing about the new
    /// network, so it stays in the old cache, with the pools that hold it.
    pub(crate) fn network_changed(&self) -> AddressCache {
        let mut current = self.0.lock();
        let next = current.with_known_addresses();
        *current = next.clone();
        next
    }
}

/// The addresses the pools built on one network share, and their lookups.
/// Retain expired entries in case the network blocks the provider that looks
/// up the upstream's name.
#[derive(Clone)]
pub(crate) struct AddressCache(Arc<Mutex<LruCache<String, Slot>>>);

impl Default for AddressCache {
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
            // The transport already throttles cold failures, and there is no
            // address to fall back on until a lookup succeeds.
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

impl AddressCache {
    fn with_known_addresses(&self) -> Self {
        let next = Self::default();
        {
            let mut copied = next.0.lock();
            // Least recently used first, so eviction keeps its order.
            for (host, slot) in self.0.lock().iter().rev() {
                if let Some(known) = slot.lock().known.clone() {
                    let entry = Entry {
                        known: Some(known),
                        ..Entry::default()
                    };
                    copied.put(host.clone(), Arc::new(Mutex::new(entry)));
                }
            }
        }
        next
    }

    /// Whether both are the cache of one network.
    pub(crate) fn same_network(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    fn slot(&self, host: &str) -> Slot {
        let mut entries = self.0.lock();
        Arc::clone(entries.get_or_insert_ref(host, Slot::default))
    }

    pub(super) fn known(&self, host: &str) -> Option<Arc<Known>> {
        self.0.lock().get(host)?.lock().known.clone()
    }

    #[cfg(test)]
    pub(crate) fn remember(&self, host: &str, addresses: Vec<IpAddr>, ttl: Duration) {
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

    use futures_util::poll;
    use tokio::sync::oneshot;

    use super::*;
    use crate::query_engine::{EngineServices, QueryEngine};
    use crate::settings::DnsConfig;
    use crate::test_support::AllowAll;

    #[tokio::test(start_paused = true)]
    async fn failed_refreshes_back_off_and_a_success_clears_the_hold() {
        let cache = AddressCache::default();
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
        let cache = AddressCache::default();
        let host = "cold.example";
        let failure = async { Err(NetError::NoConnections) };
        assert!(cache.refresh(host, None, failure).await.is_err());
        let answer = async { Ok((vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], Duration::ZERO)) };
        assert!(cache.refresh(host, None, answer).await.is_ok());
    }

    #[tokio::test]
    async fn concurrent_first_lookups_share_one() {
        let cache = AddressCache::default();
        let host = "first.example";
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let first = cache.refresh(host, None, async move {
            tokio::task::yield_now().await;
            Ok((vec![ip], Duration::ZERO))
        });
        let second = cache.refresh(host, None, async { panic!("a second lookup ran") });
        let (first, second) = tokio::join!(first, second);
        assert!(Arc::ptr_eq(&first.unwrap(), &second.unwrap()));
    }

    /// The regression this guards: on a new network the resolver waited out the
    /// retry delay of the old one, or joined a lookup that could not finish.
    #[tokio::test(start_paused = true)]
    async fn a_network_change_keeps_the_addresses_but_not_their_lookups() {
        const FAILED: &str = "failed.example";
        const RUNNING: &str = "running.example";
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let addresses = UpstreamAddresses::default();
        let services = EngineServices {
            upstream_addresses: addresses.clone(),
            ..EngineServices::default()
        };
        let engine =
            QueryEngine::try_new(AllowAll, &DnsConfig::default(), services).expect("engine");

        let old = addresses.current();
        let known = [FAILED, RUNNING].map(|host| {
            old.remember(host, vec![ip], Duration::ZERO);
            (host, old.known(host).unwrap())
        });
        let failure = async { Err(NetError::NoConnections) };
        assert!(
            old.refresh(FAILED, Some(&known[0].1), failure)
                .await
                .is_err()
        );
        let (finish, finished) = oneshot::channel::<()>();
        let running = old.refresh(RUNNING, Some(&known[1].1), async move {
            let _ = finished.await;
            Err(NetError::NoConnections)
        });
        tokio::pin!(running);
        assert!(poll!(running.as_mut()).is_pending());

        engine
            .reset_after_network_change()
            .await
            .expect("rebuild upstream resolver");

        let new = addresses.current();
        let look_up = |host, previous| {
            let answer = async move { Ok((vec![ip], Duration::from_secs(60))) };
            let new = &new;
            async move {
                tokio::time::timeout(DNS_REFRESH_RETRY.base, new.refresh(host, previous, answer))
                    .await
                    .expect("joined a lookup of the old network")
                    .expect("held by a failure on the old network")
            }
        };
        for (host, known) in &known {
            assert!(Arc::ptr_eq(known, &new.known(host).unwrap()));
            assert!(!look_up(host, Some(known)).await.expired());
        }

        // The old lookup ends only now, and its failure must not count here.
        let refreshed = new.known(RUNNING).unwrap();
        finish.send(()).expect("still running");
        assert!(running.await.is_err());
        assert!(Arc::ptr_eq(&refreshed, &new.known(RUNNING).unwrap()));
        look_up(RUNNING, Some(&refreshed)).await;
    }

    #[tokio::test]
    async fn dropping_the_last_cache_owner_cancels_a_background_lookup() {
        let cache = AddressCache::default();
        let (drop_signal, dropped) = oneshot::channel::<()>();
        let lookup = async move {
            let result = std::future::pending().await;
            drop(drop_signal);
            result
        };
        {
            let refresh = cache.refresh("pending.example", None, lookup);
            tokio::pin!(refresh);
            assert!(poll!(refresh).is_pending());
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
        let cache = AddressCache::default();
        let other = cache.clone();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for i in 0..DNS_UPSTREAM_ADDRESS_CAP {
            cache.remember(&format!("{i}.example"), vec![ip], Duration::ZERO);
        }
        assert_eq!(other.known("0.example").unwrap().addresses, [ip]);
        assert!(AddressCache::default().known("0.example").is_none());
        other.remember("another.example", vec![ip], Duration::ZERO);
        assert!(cache.known("0.example").is_some());
        assert!(cache.known("1.example").is_none());

        let next = cache.with_known_addresses();
        next.remember("one-more.example", vec![ip], Duration::ZERO);
        assert!(next.known("2.example").is_none(), "still the oldest");
        assert!(next.known("0.example").is_some());
    }
}
