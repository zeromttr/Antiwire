//! Store and processor setup shared with the live pipeline integration test.
use crate::{AppIdResolver, DnsQueryCorrelator, FlowProcessor};
use antiwire_events::{AlertPublisher, NotificationHub, TrafficStreamingHub};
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
    let dir = antiwire_store::test_support::tempdir().expect("tempdir");
    let store = open_store(dir.path());
    (dir, store)
}

pub fn build_processor(
    store: Arc<Store>,
    traffic_hub: TrafficStreamingHub,
    engine: RuleEngine,
    capacity: usize,
) -> (FlowProcessor, AlertPublisher) {
    let alerts = AlertPublisher::unsaved(NotificationHub::with_capacity(capacity), None);
    let rule_engine = Arc::new(RwLock::new(engine));
    let siem = SiemExporter::new(SiemConfig::default());
    let processor = FlowProcessor::with_correlator(
        Arc::new(AppIdResolver::new(
            Arc::clone(&store),
            alerts.clone(),
            SiemExporter::new(SiemConfig::default()),
        )),
        None,
        rule_engine,
        store,
        traffic_hub,
        alerts.clone(),
        siem,
        Arc::new(DnsQueryCorrelator::default()),
    );
    (processor, alerts)
}
