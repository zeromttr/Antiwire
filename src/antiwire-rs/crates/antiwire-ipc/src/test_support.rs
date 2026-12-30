//! A gRPC service over a temporary store, for tests.

use std::ops::Deref;
use std::sync::Arc;

use antiwire_capture::CaptureSession;
use antiwire_enforce::{EnforcementClient, test_support::FakeFirewall};
use antiwire_events::{
    ActiveConnectionCounter, AlertPublisher, CollectorHealth, NotificationHub, TrafficStreamingHub,
    ZeroActiveConnectionCounter,
};
use antiwire_geo::GeoIpLookup;
use antiwire_platform::{DataPaths, SiemConfig, SiemExporter};
use antiwire_policy::RuleEngine;
use antiwire_services::{
    ApplicationHistoryService, DomainServices, DomainServicesParts, LookupClients, ProgramChecks,
    RuleService, ServiceContext, SignerChangeService,
};
use antiwire_store::{SettingsFeed, Store};
use antiwire_update::launcher::DetachedLauncher;
use antiwire_update::service::no_helper;
use antiwire_update::{Channel, UpdateService, UpdateSupport};
use arc_swap::ArcSwap;
use parking_lot::RwLock;
use tokio_util::sync::CancellationToken;

use crate::service::{ServiceImpl, ServiceParts};

/// A [`ServiceImpl`] over a temporary store, wired the way the daemon wires
/// its own, with no flow tracker and a firewall that installs nothing.
pub struct TestService {
    service: ServiceImpl,
    /// The store the service reads and writes.
    pub store: Arc<Store>,
    /// Publishes alerts to the service's notification stream.
    pub alerts: AlertPublisher,
    /// The domain services the RPCs reach, for arranging their state.
    pub services: DomainServices,
    /// The firewall that installs nothing.
    pub firewall: FakeFirewall,
    /// Ends the service's streams when cancelled.
    pub shutdown: CancellationToken,
    // Last, so the store's files close before the directory is removed.
    _dir: tempfile::TempDir,
}

impl TestService {
    /// # Panics
    ///
    /// Panics if the temporary store or firewall worker cannot be created.
    #[must_use]
    pub fn new() -> Self {
        Self::with_active_connections(Arc::new(ZeroActiveConnectionCounter))
    }

    /// A service whose connection counts come from `active_connections`.
    ///
    /// # Panics
    ///
    /// Panics if the temporary store or firewall worker cannot be created.
    #[must_use]
    pub fn with_active_connections(active_connections: Arc<dyn ActiveConnectionCounter>) -> Self {
        let parts = TestParts::new(active_connections);
        Self {
            store: Arc::clone(&parts.service.store),
            alerts: parts.service.alerts.clone(),
            services: parts.service.services.clone(),
            firewall: parts.firewall,
            shutdown: parts.service.shutdown.clone(),
            service: ServiceImpl(parts.service),
            _dir: parts.dir,
        }
    }

    /// Starts the daemon's shutdown, as the runtime does.
    pub fn begin_shutdown(&self) {
        self.shutdown.cancel();
    }
}

/// What a [`TestService`] is built from, for a test that serves it.
pub(crate) struct TestParts {
    pub(crate) service: ServiceParts,
    firewall: FakeFirewall,
    /// Holds the store's files; drop it after the service.
    pub(crate) dir: tempfile::TempDir,
}

impl TestParts {
    pub(crate) fn new(active_connections: Arc<dyn ActiveConnectionCounter>) -> Self {
        let dir = antiwire_store::test_support::tempdir().expect("temporary directory");
        let data_paths = DataPaths::new(dir.path());
        let store = Arc::new(Store::open(data_paths.database()).expect("open the temporary store"));
        let siem = SiemExporter::new(SiemConfig::default());
        let alerts = AlertPublisher::saved(
            NotificationHub::new(),
            Arc::clone(&store),
            Some(siem.clone()),
        );
        let firewall = FakeFirewall::default();
        let enforce = EnforcementClient::with_filter(firewall.clone()).expect("firewall worker");
        enforce.start().expect("start the firewall worker");
        let engine = Arc::new(RwLock::new(RuleEngine::new()));
        let checks = Arc::new(ProgramChecks::new(CancellationToken::new()));
        let rules = Arc::new(RuleService::new(
            Arc::clone(&store),
            Arc::clone(&engine),
            enforce,
            alerts.clone(),
            Arc::clone(&checks),
        ));
        let services = DomainServices::assemble(DomainServicesParts {
            context: ServiceContext {
                store: Arc::clone(&store),
                settings: SettingsFeed::load(Arc::clone(&store)).expect("settings"),
                alerts: alerts.clone(),
                data_paths,
                shutdown: CancellationToken::new(),
            },
            rules: Arc::clone(&rules),
            signer_changes: Arc::new(SignerChangeService::new(
                Arc::clone(&store),
                rules,
                alerts.clone(),
                Arc::clone(&checks),
            )),
            application_history: Arc::new(ApplicationHistoryService::new(
                Arc::clone(&store),
                checks,
            )),
            engine,
            geo: Arc::new(ArcSwap::from_pointee(GeoIpLookup::new())),
            dns_interceptor: Arc::new(antiwire_dns::DnsInterceptorSlot::new()),
            dns_block_sink: None,
            dns_hint_sink: None,
            siem,
            oui: None,
            lookups: LookupClients::online().expect("lookup clients"),
        });
        let service = ServiceParts {
            services,
            store,
            traffic_hub: TrafficStreamingHub::new(),
            alerts,
            active_connections,
            collector_health: Arc::new(CollectorHealth::default()),
            capture: Arc::new(CaptureSession::new()),
            updates: UpdateService::with_channel(
                UpdateSupport::Unsupported {
                    reason: "test".into(),
                    trust: None,
                },
                Arc::new(DetachedLauncher),
                no_helper(),
                Arc::new(|| Channel::Stable),
            ),
            shutdown: CancellationToken::new(),
        };
        Self {
            service,
            firewall,
            dir,
        }
    }
}

impl Default for TestService {
    fn default() -> Self {
        Self::new()
    }
}

impl Deref for TestService {
    type Target = ServiceImpl;

    fn deref(&self) -> &ServiceImpl {
        &self.service
    }
}
