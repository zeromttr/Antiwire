//! Domain services of the Antiwire daemon.
//!
//! Rule persistence and enforcement, the `DoH` block, hosts blocklists, the
//! `GeoIP` database, network mapping, the saved AI decisions, and domain
//! lookups. Nothing here depends on the IPC
//! transport: the IPC layer calls these services and converts their results
//! to wire types.

mod ai_decisions;
mod assemble;
mod background;
mod context;
mod doh;
mod domain_lookup;
mod geo_database;
mod hosts_blocklist;
mod lookup_clients;
#[cfg(test)]
mod lookup_fakes;
mod network_mapping;
mod rule_service;
mod settings_feed;
mod settings_service;
mod sync_runner;

pub use ai_decisions::{AiDecisionError, AiDecisionService, Scan};
pub use assemble::{DomainServices, DomainServicesParts};
pub use context::ServiceContext;
pub use doh::{DohBlockError, DohBlocker};
pub use domain_lookup::{
    CertificateLookup, DomainLookupError, DomainLookupService, RegistrationLookup,
    SEEN_SUBDOMAIN_LIMIT, SeenSubdomains,
};
pub use geo_database::GeoDatabaseService;
pub use hosts_blocklist::HostsBlocklistService;
pub use lookup_clients::LookupClients;
pub use network_mapping::{
    DeviceWatchRequest, NetworkMappingWorker, NetworkMappingWorkerError, NetworkOverview,
    watch_matches_addr,
};
pub use rule_service::{
    CountryRuleSummary, CountrySelector, DomainBlock, NewCountryBlock, NewRule, RetargetOutcome,
    RuleListing, RuleSelector, RuleService, RuleServiceError,
};
pub use settings_feed::SettingsFeed;
pub use settings_service::{SettingsError, SettingsService, SettingsServiceParts, SettingsUpdate};

/// Run synchronous store work outside the async runtime.
async fn blocking<E, T>(
    work: impl FnOnce() -> Result<T, antiwire_store::StoreError> + Send + 'static,
) -> Result<T, E>
where
    E: From<antiwire_store::StoreError> + From<tokio::task::JoinError>,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(work).await?.map_err(Into::into)
}

#[cfg(test)]
mod test_support;
