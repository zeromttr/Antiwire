//! Service contexts over isolated stores.
use crate::{context::ServiceContext, settings_feed::SettingsFeed};
use antiwire_events::{AlertPublisher, NotificationHub};
use antiwire_platform::DataPaths;
use antiwire_store::Store;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

pub(crate) fn context(data_paths: DataPaths, store: Arc<Store>, capacity: usize) -> ServiceContext {
    ServiceContext {
        settings: SettingsFeed::load(store.clone()).expect("feed"),
        store,
        alerts: AlertPublisher::unsaved(NotificationHub::with_capacity(capacity), None),
        data_paths,
        shutdown: CancellationToken::new(),
    }
}

pub(crate) fn temp_context(dir: &std::path::Path, capacity: usize) -> ServiceContext {
    let paths = DataPaths::new(dir);
    let store = Arc::new(Store::open(paths.database()).expect("open store"));
    context(paths, store, capacity)
}
