//! Names seen for the first time on this host.

use std::num::NonZeroUsize;
use std::sync::Arc;

use antiwire_platform::SiemExporter;
use antiwire_policy::AppIdentity;
use antiwire_store::Store;
use antiwire_tuning::SEEN_DOMAINS_CAP;
use lru::LruCache;
use parking_lot::Mutex;
use time::OffsetDateTime;
use tracing::warn;

use crate::sanitize;

const SEEN: NonZeroUsize = NonZeroUsize::new(SEEN_DOMAINS_CAP).expect("room for a name");

/// Announces each name the first time an application connects to it, or is kept from it.
pub(crate) struct DomainSightings {
    store: Arc<Store>,
    siem: SiemExporter,
    /// Names already recorded, so that one seen again does not go to the store. A name
    /// that falls out is offered again, which the store ignores.
    seen: Mutex<LruCache<String, ()>>,
}

impl DomainSightings {
    pub(crate) fn new(store: Arc<Store>, siem: SiemExporter) -> Self {
        Self {
            store,
            siem,
            seen: Mutex::new(LruCache::new(SEEN)),
        }
    }

    /// `app` asked for or connected to `domain` at `seen_at`.
    pub(crate) fn note(&self, domain: &str, seen_at: OffsetDateTime, app: &AppIdentity) {
        let domain = sanitize::trimmed(domain, sanitize::MAX_DOMAIN_CHARS);
        if domain.is_empty() || self.seen.lock().put(domain.clone(), ()).is_some() {
            return;
        }
        match self.store.record_domain_sighting(&domain, seen_at) {
            Ok(true) => self
                .siem
                .queue_new_domain_event(&domain, &app.name, &app.path),
            Ok(false) => {}
            Err(error) => {
                // Let a later sighting retry after a transient failure.
                self.seen.lock().pop(&domain);
                warn!(%error, %domain, "domain sighting failed");
            }
        }
    }
}
