//! Wiring every domain service together, in one place.

use std::sync::Arc;

use antiwire_dns::{DnsBlockSink, DnsDependencies, DnsHintSink, DnsInterceptorSlot};
use antiwire_geo::{GeoIpLookup, OuiResolver};
use antiwire_platform::SiemExporter;
use antiwire_policy::RuleEngine;
use arc_swap::ArcSwap;
use parking_lot::RwLock;

use crate::ai_decisions::AiDecisionService;
use crate::application_history::ApplicationHistoryService;
use crate::context::ServiceContext;
use crate::domain_lookup::DomainLookupService;
use crate::geo_database::GeoDatabaseService;
use crate::hosts_blocklist::HostsBlocklistService;
use crate::lookup_clients::LookupClients;
use crate::network_mapping::NetworkMappingWorker;
use crate::rule_service::RuleService;
use crate::settings_service::{SettingsService, SettingsServiceParts};
use crate::signer_changes::SignerChangeService;

/// What the domain services are built from.
pub struct DomainServicesParts {
    pub context: ServiceContext,
    /// Built first, because the flow layer that reports application moves
    /// to it is built before the rest.
    pub rules: Arc<RuleService>,
    /// Built first for the same reason: the flow layer reports programs to it and to the next.
    pub application_history: Arc<ApplicationHistoryService>,
    pub signer_changes: Arc<SignerChangeService>,
    /// Evaluates rules, blocklists, and AI decisions; DNS answers from it.
    pub engine: Arc<RwLock<RuleEngine>>,
    /// The lookup flows are enriched from; the `GeoIP` service fills it.
    pub geo: Arc<ArcSwap<GeoIpLookup>>,
    pub dns_interceptor: Arc<DnsInterceptorSlot>,
    pub dns_block_sink: Option<Arc<dyn DnsBlockSink>>,
    pub dns_hint_sink: Option<Arc<dyn DnsHintSink>>,
    pub siem: SiemExporter,
    pub oui: Option<OuiResolver>,
    /// The registries, certificate index, and classifier asked on request.
    pub lookups: LookupClients,
}

/// Every domain service, wired to one context. The daemon and the tests
/// both build their services here, so they cannot drift apart.
#[derive(Clone)]
pub struct DomainServices {
    firewall_checks: crate::background::BackgroundTasks,
    pub rules: Arc<RuleService>,
    pub application_history: Arc<ApplicationHistoryService>,
    pub signer_changes: Arc<SignerChangeService>,
    pub hosts_blocklist: Arc<HostsBlocklistService>,
    pub geo_database: Arc<GeoDatabaseService>,
    pub network_mapping: Arc<NetworkMappingWorker>,
    pub settings: Arc<SettingsService>,
    pub ai_decisions: Arc<AiDecisionService>,
    pub domain_lookup: Arc<DomainLookupService>,
    /// What the DNS interceptor is started with.
    pub dns: DnsDependencies,
}

impl DomainServices {
    /// Run one blocking verification at a time, after the startup installs.
    pub fn start_firewall_checks(&self) {
        let rules = Arc::clone(&self.rules);
        self.firewall_checks
            .every(antiwire_tuning::FIREWALL_CHECK_INTERVAL, move || {
                let rules = Arc::clone(&rules);
                async move {
                    if let Err(error) =
                        tokio::task::spawn_blocking(move || rules.check_enforcement()).await
                    {
                        tracing::error!(%error, "firewall check failed");
                    }
                }
            });
    }

    /// Called once the daemon shutdown token is cancelled.
    pub async fn join_firewall_checks(&self) {
        self.firewall_checks.join().await;
    }

    #[must_use]
    pub fn assemble(parts: DomainServicesParts) -> Self {
        let DomainServicesParts {
            context,
            rules,
            application_history,
            signer_changes,
            engine,
            geo,
            dns_interceptor,
            dns_block_sink,
            dns_hint_sink,
            siem,
            oui,
            lookups,
        } = parts;
        let hosts_blocklist = Arc::new(HostsBlocklistService::new(&context, Arc::clone(&engine)));
        let geo_database = Arc::new(GeoDatabaseService::new(&context, geo));
        let network_mapping = Arc::new(NetworkMappingWorker::new(&context, oui));
        let ai_decisions = Arc::new(AiDecisionService::new(&context, &lookups));
        let upstream_addresses = antiwire_dns::UpstreamAddresses::default();
        let domain_lookup = Arc::new(DomainLookupService::new(
            &context,
            &lookups,
            upstream_addresses.clone(),
        ));
        let dns = DnsDependencies {
            upstream_addresses,
            engine,
            store: Arc::clone(&context.store),
            data_dir: context.data_paths.root.clone(),
            block_sink: dns_block_sink,
            hint_sink: dns_hint_sink,
            alerts: Some(context.alerts.clone()),
            registration_dates: Some(lookups.registration_dates.clone()),
        };
        let settings = Arc::new(SettingsService::new(SettingsServiceParts {
            rules: Arc::clone(&rules),
            settings: context.settings.clone(),
            dns: dns.clone(),
            dns_interceptor,
            hosts_blocklist: Arc::clone(&hosts_blocklist),
            geo_database: Arc::clone(&geo_database),
            siem,
        }));
        Self {
            firewall_checks: crate::background::BackgroundTasks::new(context.shutdown.clone()),
            rules,
            application_history,
            signer_changes,
            hosts_blocklist,
            geo_database,
            network_mapping,
            settings,
            ai_decisions,
            domain_lookup,
            dns,
        }
    }
}
