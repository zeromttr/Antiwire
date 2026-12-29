//! The saved daemon settings, published to every service that acts on them.

use std::sync::Arc;

use antiwire_store::{DaemonSetting, Store, StoreError};
use arc_swap::ArcSwap;
use parking_lot::Mutex;

/// The saved settings, and the one way services change them.
///
/// A change is saved and then published here, so every service decides from
/// the same snapshot instead of each re-reading the store or polling it.
#[derive(Clone)]
pub struct SettingsFeed {
    store: Arc<Store>,
    current: Arc<ArcSwap<DaemonSetting>>,
    /// Held across each save and its publish, so publishes happen in the
    /// order the saves did.
    publish: Arc<Mutex<()>>,
}

impl SettingsFeed {
    /// A feed over the settings saved in `store`. Blocking.
    ///
    /// # Errors
    ///
    /// A store failure reading the settings.
    pub fn load(store: Arc<Store>) -> Result<Self, StoreError> {
        let settings = store.get_settings()?;
        Ok(Self {
            store,
            current: Arc::new(ArcSwap::from_pointee(settings)),
            publish: Arc::new(Mutex::new(())),
        })
    }

    /// The settings as last saved.
    #[must_use]
    pub fn current(&self) -> Arc<DaemonSetting> {
        self.current.load_full()
    }

    /// Saves the row `merge` derives from the saved one and publishes it.
    /// `merge` may refuse the change. Returns the row as it was and as it
    /// was saved. Blocking.
    ///
    /// # Errors
    ///
    /// What `merge` returned, or a store failure; nothing is published.
    pub fn modify(
        &self,
        merge: impl FnOnce(&DaemonSetting) -> Result<DaemonSetting, StoreError>,
    ) -> Result<(DaemonSetting, DaemonSetting), StoreError> {
        let _publish = self.publish.lock();
        let (previous, updated) = self.store.modify_settings(merge)?;
        self.current.store(Arc::new(updated.clone()));
        Ok((previous, updated))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed() -> (tempfile::NamedTempFile, Arc<Store>, SettingsFeed) {
        let file = tempfile::NamedTempFile::new().expect("temp");
        let store = Arc::new(Store::open(file.path()).expect("open"));
        let feed = SettingsFeed::load(Arc::clone(&store)).expect("feed");
        (file, store, feed)
    }

    #[test]
    fn a_change_is_saved_then_published() {
        let (_file, store, feed) = feed();

        let (previous, updated) = feed
            .modify(|saved| {
                Ok(DaemonSetting {
                    geoip_enabled: !saved.geoip_enabled,
                    ..saved.clone()
                })
            })
            .expect("modify");

        assert_ne!(previous.geoip_enabled, updated.geoip_enabled);
        assert_eq!(feed.current().geoip_enabled, updated.geoip_enabled);
        assert_eq!(
            store.get_settings().expect("settings").geoip_enabled,
            updated.geoip_enabled
        );
    }
}
