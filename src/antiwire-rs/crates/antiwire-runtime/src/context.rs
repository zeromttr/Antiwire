//! Shared daemon service graph for gRPC and background workers.

use std::sync::Arc;
use std::time::Duration;

use antiwire_capture::CaptureSession;
use antiwire_dns::DnsInterceptorSlot;
use antiwire_enforce::EnforcementClient;
use antiwire_events::{AlertPublisher, CollectorHealth, NotificationHub, TrafficStreamingHub};
use antiwire_flow::{
    AppIdResolver, AppRuleRetargeter, DnsBlockRecorder, FlowProcessor, FlowTracker, HistoryWriter,
    ProgramObserver,
};
use antiwire_geo::{GeoIpLookup, OuiResolver};
use antiwire_platform::{DataPaths, SiemConfig, SiemExporter};
use antiwire_policy::RuleEngine;
use antiwire_services::{
    ApplicationHistoryService, DomainServices, DomainServicesParts, LookupClients, ProgramChecks,
    RuleService, ServiceContext, SignerChangeService,
};
use antiwire_store::{DaemonSetting, SettingsFeed, Store};
use antiwire_tuning::{DEFAULT_UPDATE_CHECK_INTERVAL_HOURS, UPDATE_CHECK_INTERVAL_HOURS};
use antiwire_update::launcher::DetachedLauncher;
use antiwire_update::service::{HelperLock, no_helper};
use antiwire_update::{Channel, UpdateService, UpdateSupport};
use arc_swap::ArcSwap;
use parking_lot::RwLock;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::application_recorder::ApplicationRecorder;
use crate::rule_retarget::RuleRetargeter;

/// Live handles shared between gRPC, collectors, and schedulers.
pub(crate) struct DaemonContext {
    pub(crate) store: Arc<Store>,
    pub(crate) enforce: EnforcementClient,
    pub(crate) services: DomainServices,
    pub(crate) flow_tracker: Arc<FlowTracker<HistoryWriter>>,
    /// The tracker's processor, which the collector's bridge hands evidence to.
    pub(crate) flow_processor: Arc<FlowProcessor>,
    /// Writes what the tracker, the processor and the blocked-query recorder hand over.
    pub(crate) history: HistoryWriter,
    /// Collector capability status, written by the flow tracker and read by gRPC stats.
    pub(crate) collector_health: Arc<CollectorHealth>,
    pub(crate) capture: Arc<CaptureSession>,
    pub(crate) siem: SiemExporter,
    pub(crate) traffic_hub: TrafficStreamingHub,
    pub(crate) alerts: AlertPublisher,
    pub(crate) dns_interceptor: Arc<DnsInterceptorSlot>,
    pub(crate) dns_block_recorder: Arc<DnsBlockRecorder>,
    pub(crate) updates: Arc<UpdateService>,
    pub(crate) settings: SettingsFeed,
    /// Cancelled once, at shutdown; every background service stops on it.
    pub(crate) shutdown: CancellationToken,
    /// Joined at shutdown.
    pub(crate) rule_retargeter: Arc<RuleRetargeter>,
    /// Joined at shutdown.
    pub(crate) application_recorder: Arc<ApplicationRecorder>,
}

impl DaemonContext {
    pub(crate) fn request_shutdown(&self) {
        self.shutdown.cancel();
        self.traffic_hub.cancel_all();
    }
}

fn rule_service(
    store: &Arc<Store>,
    engine: &Arc<RwLock<RuleEngine>>,
    enforce: &EnforcementClient,
    alerts: &AlertPublisher,
    checks: &Arc<ProgramChecks>,
) -> RuleService {
    RuleService::new(
        Arc::clone(store),
        Arc::clone(engine),
        enforce.clone(),
        alerts.clone(),
        Arc::clone(checks),
    )
    // The system's resolver may hold the answer a changed rule replaces.
    .on_domain_rule_change(antiwire_dns::forget_cached_answers)
}

/// What becomes of the programs that the flow layer reports.
struct ApplicationWatch {
    history: Arc<ApplicationHistoryService>,
    changes: Arc<SignerChangeService>,
    retargeter: Arc<RuleRetargeter>,
    recorder: Arc<ApplicationRecorder>,
}

impl ApplicationWatch {
    fn start(
        store: &Arc<Store>,
        rules: &Arc<RuleService>,
        alerts: &AlertPublisher,
        checks: Arc<ProgramChecks>,
        shutdown: &CancellationToken,
    ) -> Self {
        let changes = Arc::new(SignerChangeService::new(
            Arc::clone(store),
            Arc::clone(rules),
            alerts.clone(),
            Arc::clone(&checks),
        ));
        let history = Arc::new(ApplicationHistoryService::new(Arc::clone(store), checks));
        Self {
            retargeter: Arc::new(RuleRetargeter::spawn(
                Arc::clone(rules),
                Arc::clone(&changes),
                alerts.clone(),
                shutdown.clone(),
            )),
            recorder: Arc::new(ApplicationRecorder::spawn(
                Arc::clone(&history),
                Arc::clone(&changes),
                shutdown.clone(),
            )),
            history,
            changes,
        }
    }
}

/// Builds the service graph the runtime, the IPC server and the background
/// workers share.
pub(crate) fn assemble_daemon_context(
    data_paths: DataPaths,
    store: Arc<Store>,
    settings_feed: SettingsFeed,
    enforce: EnforcementClient,
    updates: Arc<UpdateService>,
    lookups: LookupClients,
) -> anyhow::Result<Arc<DaemonContext>> {
    let settings = &*settings_feed.current();
    let rule_engine = Arc::new(RwLock::new(RuleEngine::new()));
    let traffic_hub = TrafficStreamingHub::new();
    let siem = SiemExporter::new(SiemConfig::from_settings(settings));
    let alerts = AlertPublisher::saved(
        NotificationHub::new(),
        Arc::clone(&store),
        Some(siem.clone()),
    );
    let shutdown = CancellationToken::new();
    let checks = Arc::new(ProgramChecks::new(shutdown.clone()));
    let rule_service = Arc::new(rule_service(
        &store,
        &rule_engine,
        &enforce,
        &alerts,
        &checks,
    ));
    // Empty until the `GeoIP` service loads the database at start.
    let geo = Arc::new(ArcSwap::from_pointee(GeoIpLookup::new()));
    let ApplicationWatch {
        history: application_history,
        changes: signer_changes,
        retargeter: rule_retargeter,
        recorder: application_recorder,
    } = ApplicationWatch::start(&store, &rule_service, &alerts, checks, &shutdown);
    let app_resolver = Arc::new(
        AppIdResolver::new(Arc::clone(&store), alerts.clone(), siem.clone())
            .with_rule_retargeter(Arc::clone(&rule_retargeter) as Arc<dyn AppRuleRetargeter>)
            .with_program_observer(Arc::clone(&application_recorder) as Arc<dyn ProgramObserver>),
    );
    let collector_health = Arc::new(CollectorHealth::default());
    let history = HistoryWriter::start(
        Arc::clone(&store),
        Arc::clone(&app_resolver),
        Arc::clone(&collector_health),
    )?;
    let flow_processor = Arc::new(FlowProcessor::new(
        Arc::clone(&app_resolver),
        Some(Arc::clone(&geo)),
        Arc::clone(&rule_engine),
        Arc::clone(&store),
        history.clone(),
        traffic_hub.clone(),
        alerts.clone(),
        siem.clone(),
    ));
    let dns_block_recorder = DnsBlockRecorder::new(
        app_resolver,
        Arc::clone(&store),
        settings_feed.clone(),
        history.clone(),
        alerts.clone(),
        siem.clone(),
    );
    let flow_tracker = Arc::new(
        FlowTracker::new(history.clone(), Arc::clone(&flow_processor))
            .with_collector_health(Arc::clone(&collector_health)),
    );
    let dns_interceptor = Arc::new(antiwire_dns::DnsInterceptorSlot::new());
    let services = DomainServices::assemble(DomainServicesParts {
        context: ServiceContext {
            store: Arc::clone(&store),
            settings: settings_feed.clone(),
            alerts: alerts.clone(),
            data_paths,
            shutdown: shutdown.clone(),
        },
        rules: rule_service,
        application_history,
        signer_changes,
        engine: rule_engine,
        geo,
        dns_interceptor: Arc::clone(&dns_interceptor),
        dns_block_sink: Some(Arc::clone(&dns_block_recorder) as Arc<dyn antiwire_dns::DnsBlockSink>),
        dns_hint_sink: Some(Arc::clone(&flow_tracker) as Arc<dyn antiwire_dns::DnsHintSink>),
        siem: siem.clone(),
        oui: OuiResolver::from_embedded().ok(),
        lookups,
    });

    Ok(Arc::new(DaemonContext {
        store,
        enforce,
        services,
        flow_tracker,
        flow_processor,
        history,
        collector_health,
        capture: Arc::new(CaptureSession::new()),
        siem,
        traffic_hub,
        alerts,
        dns_interceptor,
        dns_block_recorder,
        updates,
        settings: settings_feed,
        shutdown,
        rule_retargeter,
        application_recorder,
    }))
}

/// On the first start of this build, moves the saved update channel to the
/// build's own channel when that is less stable, so a beta or nightly that was
/// installed by hand, fresh or over a stable install, keeps updating from its
/// channel. Runs before the settings are loaded. A failure only leaves the
/// saved channel as it was.
pub(crate) fn adopt_build_update_channel(store: &Store, running: &semver::Version) {
    let recorded = store.record_running_version(&running.to_string(), |saved| {
        Channel::parse_or_stable(saved)
            .on_first_start(running)
            .name()
            .to_owned()
    });
    match recorded {
        Ok(Some(channel)) => info!(version = %running, channel, "first start of this version"),
        Ok(None) => {}
        Err(error) => warn!(error = %error, "cannot record the running version"),
    }
}

/// Builds the updater. Only a service install on a release build with the
/// versioned layout can install; everything else reports why it cannot. A
/// service gives the lock its update helpers take as `helper_lock`. The
/// update channel is read from the saved settings at each check, so a change
/// applies to the next check without a restart.
pub(crate) fn build_update_service(
    data_dir: &std::path::Path,
    helper_lock: Option<HelperLock>,
    settings: SettingsFeed,
) -> Arc<UpdateService> {
    let support = match std::env::current_exe() {
        Ok(daemon_exe) => UpdateSupport::detect(data_dir, &daemon_exe, helper_lock.is_some()),
        Err(error) => {
            warn!(error = %error, "cannot locate the daemon executable; updates are unavailable");
            UpdateSupport::Unsupported {
                reason: "the daemon executable path is unknown".to_owned(),
                trust: None,
            }
        }
    };
    UpdateService::with_channel(
        support,
        Arc::new(DetachedLauncher),
        helper_lock.unwrap_or_else(no_helper),
        Arc::new(move || Channel::parse_or_stable(&settings.current().update_channel)),
    )
}

/// How long the updater waits between checks. A saved value the daemon does not
/// offer, which only an edited database holds, counts as the default.
pub(crate) fn update_check_interval(settings: &DaemonSetting) -> Duration {
    let saved = settings.update_check_interval_hours;
    let hours = if UPDATE_CHECK_INTERVAL_HOURS.contains(&saved) {
        saved
    } else {
        DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
    };
    Duration::from_secs(u64::from(hours) * 60 * 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(text: &str) -> semver::Version {
        semver::Version::parse(text).expect("version")
    }

    fn saved_channel(store: &Store) -> String {
        store.get_settings().expect("settings").update_channel
    }

    #[test]
    fn a_beta_installed_over_stable_adopts_beta_and_keeps_a_later_opt_out() {
        let file = tempfile::NamedTempFile::with_suffix(".libsql").expect("temp file");
        // From before the running version was recorded, on the stable channel.
        Store::create_at_schema(file.path(), 2).expect("older database");
        let beta = version("0.1.2-beta.5");

        // The first start of the beta upgrades the schema and moves to beta.
        let store = Store::open(file.path()).expect("migrate");
        assert_eq!(saved_channel(&store), "stable");
        adopt_build_update_channel(&store, &beta);
        assert_eq!(saved_channel(&store), "beta");

        // The user goes back to stable, then the daemon restarts.
        store
            .modify_settings(|current| {
                let mut next = current.clone();
                next.update_channel = "stable".to_owned();
                Ok(next)
            })
            .expect("opt out");
        drop(store);
        let store = Store::open(file.path()).expect("reopen");
        adopt_build_update_channel(&store, &beta);
        assert_eq!(saved_channel(&store), "stable");

        // The stable release that follows starts on stable too.
        adopt_build_update_channel(&store, &version("0.1.2"));
        assert_eq!(saved_channel(&store), "stable");
    }

    #[test]
    fn updates_are_checked_as_often_as_the_settings_say() {
        let interval = |hours| {
            update_check_interval(&DaemonSetting {
                update_check_interval_hours: hours,
                ..DaemonSetting::default()
            })
        };
        assert_eq!(interval(1), Duration::from_secs(60 * 60));
        assert_eq!(interval(24), Duration::from_secs(24 * 60 * 60));
        // Zero would check without a pause.
        assert_eq!(interval(0), interval(DEFAULT_UPDATE_CHECK_INTERVAL_HOURS));
    }

    #[test]
    fn a_nightly_moves_a_beta_user_to_nightly() {
        let file = tempfile::NamedTempFile::with_suffix(".libsql").expect("temp file");
        let store = Store::open(file.path()).expect("open");
        adopt_build_update_channel(&store, &version("0.1.2-beta.5"));
        adopt_build_update_channel(&store, &version("0.1.3-nightly.20261214.7"));
        assert_eq!(saved_channel(&store), "nightly");
    }
}
