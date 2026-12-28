//! Store and processor setup shared with the live pipeline integration test.
use crate::{AppIdResolver, DnsQueryCorrelator, FlowProcessor, HistoryWriter};
use antiwire_events::{AlertPublisher, CollectorHealth, NotificationHub, TrafficStreamingHub};
use antiwire_platform::{SiemConfig, SiemExporter};
use antiwire_policy::RuleEngine;
use antiwire_secrets::UnixSecureFileKeyProvider;
use antiwire_store::Store;
use parking_lot::RwLock;
use std::sync::Arc;

pub fn open_store(dir: &std::path::Path) -> Arc<Store> {
    let keys = UnixSecureFileKeyProvider::new(dir.join("key"));
    Arc::new(Store::open_with_keystore(dir.join("db.sqlite"), &keys).expect("open"))
}

pub fn fixture() -> (tempfile::TempDir, Arc<Store>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open_store(dir.path());
    (dir, store)
}

/// A history writer over `store`, which names applications by `resolver`.
pub fn history_writer(store: &Arc<Store>, resolver: &Arc<AppIdResolver>) -> HistoryWriter {
    HistoryWriter::start(
        Arc::clone(store),
        Arc::clone(resolver),
        Arc::new(CollectorHealth::default()),
    )
    .expect("history writer")
}

pub fn build_processor(
    store: Arc<Store>,
    traffic_hub: TrafficStreamingHub,
    engine: RuleEngine,
    capacity: usize,
) -> (FlowProcessor, AlertPublisher, HistoryWriter) {
    let alerts = AlertPublisher::unsaved(NotificationHub::with_capacity(capacity), None);
    let rule_engine = Arc::new(RwLock::new(engine));
    let siem = SiemExporter::new(SiemConfig::default());
    let resolver = Arc::new(AppIdResolver::new(
        Arc::clone(&store),
        alerts.clone(),
        SiemExporter::new(SiemConfig::default()),
    ));
    let history = history_writer(&store, &resolver);
    let processor = FlowProcessor::with_correlator(
        resolver,
        None,
        rule_engine,
        store,
        history.clone(),
        traffic_hub,
        alerts.clone(),
        siem,
        Arc::new(DnsQueryCorrelator::default()),
    );
    (processor, alerts, history)
}
