//! Fully wired daemon state and lifecycle.

use std::sync::Arc;

use antiwire_dns::{bootstrap_dns_interceptor, shutdown_dns_interceptor};
use antiwire_enforce::EnforcementClient;
use antiwire_events::ActiveConnectionCounter;
use antiwire_flow::{NetmetBridge, TrackerActiveConnectionCounter};
use antiwire_ipc::ServiceParts;
use antiwire_platform::{DataPaths, RetentionPolicy, RetentionScheduler, SiemConfig};
use antiwire_services::{LookupClients, SettingsFeed};
use antiwire_store::Store;
use antiwire_tuning::{FLOW_EVENT_QUEUE_CAPACITY, SHUTDOWN_DRAIN_TIMEOUT, SHUTDOWN_REVERT_TIMEOUT};
use antiwire_update::service::HelperLock;
use anyhow::{Context, Result, bail};
use parking_lot::Mutex;
use tokio_util::task::AbortOnDropHandle;
use tracing::{error, info, warn};

use crate::context::{
    DaemonContext, adopt_build_update_channel, assemble_daemon_context, build_update_service,
    update_check_interval,
};
use crate::host_revert::OrphanedPending;

/// How a runtime is hosted, which decides how it is built.
enum Host {
    /// Run by a service manager, with the native firewall. Only a service
    /// can install updates, and tells from the lock whether an update helper
    /// is at work.
    Service(HelperLock),
    /// An interactive Windows run, with the native firewall. It registers
    /// the boot DNS heal task, since no service manager stops it on shutdown.
    Interactive,
    /// Embedded with a caller-supplied firewall worker, for tests and embedders.
    Embedded(EnforcementClient),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Lifecycle {
    Idle,
    Started,
    Stopped,
}

/// Fully wired daemon state.
pub struct AntiwireRuntime {
    context: Arc<DaemonContext>,
    bridge: Arc<Mutex<NetmetBridge>>,
    retention_scheduler: Mutex<Option<RetentionScheduler>>,
    /// The supervised flow tracker. Dropped unjoined, as when a drain timeout
    /// aborts the drain holding it, it stops the tracker.
    flow_task: Mutex<Option<AbortOnDropHandle<()>>>,
    /// Held for the whole of a start or a stop, so a stop that arrives during
    /// the start waits for it and then tears down what it started.
    lifecycle: tokio::sync::Mutex<Lifecycle>,
    /// Whether the DNS redirect arms boot recovery: an interactive daemon,
    /// which nothing stops cleanly at shutdown, does; a service does not.
    arm_boot_recovery: bool,
}

impl AntiwireRuntime {
    /// Builds the service's runtime, using the native firewall backend.
    /// `helper_lock` takes the lock update helpers hold while they work.
    ///
    /// # Errors
    ///
    /// Returns an error when the data directory, store, or service graph cannot
    /// be initialized.
    pub fn bootstrap(
        data_dir: impl Into<std::path::PathBuf>,
        helper_lock: HelperLock,
    ) -> Result<Self> {
        Self::bootstrap_inner(data_dir.into(), Host::Service(helper_lock))
    }

    /// Interactive (non-service) Windows entry: the DNS redirect arms boot recovery.
    ///
    /// # Errors
    ///
    /// Returns an error when the data directory, store, or service graph cannot
    /// be initialized.
    pub fn bootstrap_interactive(data_dir: impl Into<std::path::PathBuf>) -> Result<Self> {
        Self::bootstrap_inner(data_dir.into(), Host::Interactive)
    }

    /// Builds a runtime with a caller-supplied firewall worker.
    ///
    /// This keeps lifecycle tests and embedders independent of privileged host
    /// firewall access while [`Self::bootstrap`] continues to use the native backend.
    ///
    /// # Errors
    ///
    /// Returns an error when the data directory, store, or service graph cannot
    /// be initialized.
    pub fn bootstrap_with_enforcement(
        data_dir: impl Into<std::path::PathBuf>,
        enforce: EnforcementClient,
    ) -> Result<Self> {
        Self::bootstrap_inner(data_dir.into(), Host::Embedded(enforce))
    }

    fn bootstrap_inner(data_dir: std::path::PathBuf, host: Host) -> Result<Self> {
        let arm_boot_recovery = matches!(host, Host::Interactive);
        let data_paths = DataPaths::new(data_dir);
        data_paths.ensure_root().context("data dir")?;
        #[cfg(windows)]
        let keystore = antiwire_secrets::WindowsDpapiKeyProvider::new(data_paths.db_key());
        #[cfg(not(windows))]
        let keystore = antiwire_secrets::UnixSecureFileKeyProvider::new(data_paths.db_key());

        // Once before the store opens, to restrict files left by an earlier run before
        // anything reads them, and once after, to cover the WAL sidecars SQLite creates while
        // entering WAL mode. `secure_database` skips files that do not exist, so on first
        // launch the first call does nothing: a database created by `open_with_keystore`
        // inherits the data directory's ACL until the second call.
        data_paths.secure_database();
        let store = Arc::new(
            Store::open_with_keystore(data_paths.database(), &keystore).context("open store")?,
        );
        data_paths.secure_database();
        adopt_build_update_channel(&store, &antiwire_update::version::product_version());

        let settings = SettingsFeed::load(Arc::clone(&store)).context("load settings")?;
        let (enforce, helper_lock) = match host {
            Host::Embedded(enforce) => (Some(enforce), None),
            Host::Interactive => (None, None),
            Host::Service(helper_lock) => (None, Some(helper_lock)),
        };
        let enforce = match enforce {
            Some(enforce) => enforce,
            None => EnforcementClient::try_new(&data_paths.root).context("firewall worker")?,
        };
        let updates = build_update_service(&data_paths.root, helper_lock, settings.clone());
        let lookups = LookupClients::online().context("lookup clients")?;
        let context =
            assemble_daemon_context(data_paths, store, settings, enforce, updates, lookups);
        let bridge = NetmetBridge::new();

        Ok(Self {
            context,
            bridge: Arc::new(Mutex::new(bridge)),
            retention_scheduler: Mutex::new(None),
            flow_task: Mutex::new(None),
            lifecycle: tokio::sync::Mutex::new(Lifecycle::Idle),
            arm_boot_recovery,
        })
    }

    /// What the IPC server serves for this runtime.
    ///
    /// `shutdown` is a child of the runtime's token: cancelling it stops the
    /// server on its own, and stopping the runtime stops the server too.
    #[must_use]
    pub fn ipc_service_parts(&self) -> ServiceParts {
        ServiceParts {
            services: self.context.services.clone(),
            store: Arc::clone(&self.context.store),
            traffic_hub: self.context.traffic_hub.clone(),
            alerts: self.context.alerts.clone(),
            active_connections: Arc::new(TrackerActiveConnectionCounter::new(Arc::clone(
                &self.context.flow_tracker,
            ))) as Arc<dyn ActiveConnectionCounter>,
            collector_health: Arc::clone(&self.context.collector_health),
            capture: Arc::clone(&self.context.capture),
            updates: Arc::clone(&self.context.updates),
            shutdown: self.context.shutdown.child_token(),
        }
    }

    /// Starts DNS, firewall rules, collectors, and background schedulers.
    ///
    /// The runtime is single-use. A second start, or a start after stop or a
    /// failed start, returns an error. Any failure after this method begins
    /// rolls host state back through the same teardown as [`Self::stop`].
    ///
    /// # Errors
    ///
    /// Returns an error when settings cannot be loaded, firewall rules cannot
    /// be installed, flow collection cannot start, or the runtime is not idle.
    pub async fn start(&self) -> Result<()> {
        let Ok(mut lifecycle) = self.lifecycle.try_lock() else {
            bail!("antiwire runtime is already starting or stopping");
        };
        match *lifecycle {
            Lifecycle::Idle => {}
            Lifecycle::Started => bail!("antiwire runtime already started"),
            Lifecycle::Stopped => bail!("antiwire runtime cannot be restarted"),
        }

        match self.start_inner().await {
            Ok(()) => {
                *lifecycle = Lifecycle::Started;
                info!("antiwire runtime started");
                Ok(())
            }
            Err(error) => {
                *lifecycle = Lifecycle::Stopped;
                if let Err(stop_error) = self.stop_inner().await {
                    warn!(
                        error = %stop_error,
                        "rollback after failed start also failed"
                    );
                }
                Err(error)
            }
        }
    }

    async fn start_inner(&self) -> Result<()> {
        let settings = self.context.settings.current();

        // Before the resolver and the flow collector start: both use the driver only once
        // this allows it. Where it cannot be allowed they start without it, and the
        // resolver tells the user what that leaves unfiltered.
        if let Err(error) = antiwire_dns::apply_windivert_setting(&settings) {
            error!(%error, "WinDivert was not turned on");
        }

        // Before DNS starts: ordinary DNS stays fail-closed until the
        // selected hosts blocklists load.
        self.context.services.hosts_blocklist.start();

        // Before the flow tracker starts, so the first flows are enriched.
        self.context.services.geo_database.start().await;

        // Before DNS starts: the collector reports the processes already running,
        // which names the senders of the queries the resolver blocks or answers.
        let bridge = Arc::clone(&self.bridge);
        let processor = Arc::clone(&self.context.flow_processor);
        let rx = run_blocking("start netmet bridge", move || {
            bridge.lock().start(FLOW_EVENT_QUEUE_CAPACITY, processor)
        })
        .await?
        .context("netmet bridge")?;

        let tracker = Arc::clone(&self.context.flow_tracker);
        let task = tracker.spawn_supervised(
            rx,
            Arc::clone(&self.context.collector_health),
            self.context.shutdown.clone(),
        );
        *self.flow_task.lock() = Some(AbortOnDropHandle::new(task));

        bootstrap_dns_interceptor(
            &self.context.dns_interceptor,
            self.context.services.dns.clone(),
            &settings,
            self.arm_boot_recovery,
            self.context.shutdown.clone(),
        )
        .await
        .context("bootstrap dns interceptor")?;

        antiwire_dns::attach_dns_hint_sink(
            &self.context.dns_interceptor,
            Arc::clone(&self.context.flow_tracker) as Arc<dyn antiwire_dns::DnsHintSink>,
        )
        .await;

        let rule_service = Arc::clone(&self.context.services.rules);
        run_blocking("install saved firewall rules", move || {
            rule_service.install_saved_rules()
        })
        .await?
        .context("install saved firewall rules")?;
        // After the rules: installing them clears every managed rule, this
        // block included. A failure leaves the saved rules enforced.
        let doh = Arc::clone(&self.context.services.doh);
        match run_blocking("apply DoH blocking", move || doh.reconcile()).await? {
            Ok(()) => {}
            Err(error) => warn!(%error, "could not apply DoH blocking"),
        }

        self.context.services.start_firewall_checks();
        if let Err(error) = self.context.services.network_mapping.start().await {
            warn!(%error, "network mapping did not start; scans and presence checks are off");
        }
        let saved = self.context.settings.clone();
        self.context.updates.spawn_checker(
            move || update_check_interval(&saved.current()),
            self.context.shutdown.clone(),
        );

        // Waits for the export worker to take the configuration.
        let siem = self.context.siem.clone();
        let config = SiemConfig::from_settings(&settings);
        if let Err(error) = run_blocking("update SIEM configuration", move || {
            siem.update_config(config)
        })
        .await?
        {
            warn!(error = %error, "failed to update SIEM configuration");
        }

        let scheduler = RetentionScheduler::start(Arc::clone(&self.context.store));
        *self.retention_scheduler.lock() = Some(scheduler);
        Ok(())
    }

    /// Tears the daemon down: one signal, then everything stops at once.
    ///
    /// Teardown is racing a deadline it does not control — an OS shutdown kills
    /// the process a few seconds in, whether or not this returned — so nothing
    /// waits for anything it does not need. Cancelling the shutdown token
    /// reaches every background service, traffic stream and the IPC server at
    /// the same moment. The host revert (adapter DNS and firewall rules, the
    /// only state that outlives the process) then runs beside the drain of
    /// collectors and buffers, as a task of its own, so a blocklist download
    /// refusing to cancel or a slow final flow flush can neither delay the
    /// DNS restore nor be delayed by it.
    ///
    /// The revert cannot be undone by work still running beside it: the DNS
    /// slot and the firewall worker close for good as they stop, so a request
    /// that is still finishing cannot start a resolver or install a rule
    /// again. Only the blocked-query recorder and the alert flush wait, for
    /// the revert and the drain both feed them.
    ///
    /// Stop is idempotent: calling it before start, or twice, succeeds without
    /// repeating teardown. A stop during the start waits for it to finish,
    /// then tears down whatever it started; a second stop returns once the
    /// first has finished.
    ///
    /// # Errors
    ///
    /// Returns an error when the flow tracker's supervisor task fails to join; a
    /// tracker fault inside it is reported through collector health instead.
    /// Also returns an error, after every drain phase has run, when the host
    /// was not fully reverted: adapter DNS not confirmed restored, or firewall
    /// rules not removed. Recovery state is kept for the reaper or the next
    /// start then, and the error lets a service host report the failed stop.
    pub async fn stop(&self) -> Result<()> {
        let mut lifecycle = self.lifecycle.lock().await;
        match *lifecycle {
            // A failed start rolled back already; an idle runtime changed nothing.
            Lifecycle::Idle | Lifecycle::Stopped => Ok(()),
            Lifecycle::Started => {
                *lifecycle = Lifecycle::Stopped;
                self.stop_inner().await
            }
        }
    }

    async fn stop_inner(&self) -> Result<()> {
        self.context.request_shutdown();
        let deadline = tokio::time::Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;

        let drain = tokio::spawn(drain(self.drain_parts()));
        let pending = revert_host_state(&self.context).await;
        let drained = join_drain(drain, deadline).await;
        self.save_final_records(deadline).await;

        if pending.any() {
            if let Err(error) = drained {
                warn!(error = %error, "shutdown drain failed");
            }
            bail!("{}", pending.describe())
        }
        drained
    }

    /// What the drain takes out of the runtime to run as a task of its own.
    fn drain_parts(&self) -> DrainParts {
        DrainParts {
            context: Arc::clone(&self.context),
            bridge: Arc::clone(&self.bridge),
            scheduler: self.retention_scheduler.lock().take(),
            flow_task: self.flow_task.lock().take(),
        }
    }

    /// Saves the blocked queries, DNS answers and alerts still queued, by
    /// `deadline`.
    ///
    /// After the revert and the drain, because both feed these: the resolver
    /// records blocked queries and answers until it stops, the collector
    /// records answers until the drain stops it, and the revert and the final
    /// flow window raise alerts. Each is bounded on its own; the deadline
    /// only keeps a stuck store write from holding the stop past it.
    async fn save_final_records(&self, deadline: tokio::time::Instant) {
        let saved = tokio::time::timeout_at(deadline, async {
            self.context.dns_block_recorder.shutdown().await;
            self.context.flow_processor.shutdown().await;
            let alerts = self.context.alerts.clone();
            if let Err(error) = run_blocking("flush alerts", move || alerts.flush()).await {
                warn!(error = %error, "alert flush task failed");
            }
        })
        .await;
        if saved.is_err() {
            warn!(
                timeout = ?SHUTDOWN_DRAIN_TIMEOUT,
                "blocked queries, dns answers or alerts were still being saved at the shutdown deadline"
            );
        }
    }
}

/// Waits for the drain until `deadline`, then stops what is left of it.
///
/// Aborting the drain drops the flow tracker's handle it holds, which aborts
/// the tracker too, so a wedged task cannot keep polling past `stop` in an
/// embedder that stays alive after this returns.
async fn join_drain(
    mut drain: tokio::task::JoinHandle<Result<()>>,
    deadline: tokio::time::Instant,
) -> Result<()> {
    match tokio::time::timeout_at(deadline, &mut drain).await {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => Err(error).context("shutdown drain task failed"),
        Err(_) => {
            warn!(
                timeout = ?SHUTDOWN_DRAIN_TIMEOUT,
                "shutdown drain did not finish in time; exiting anyway"
            );
            drain.abort();
            Ok(())
        }
    }
}

/// What [`drain`] stops and flushes, owned so it can run as a task.
struct DrainParts {
    context: Arc<DaemonContext>,
    bridge: Arc<Mutex<NetmetBridge>>,
    scheduler: Option<RetentionScheduler>,
    flow_task: Option<AbortOnDropHandle<()>>,
}

/// Undoes every change this daemon made to the host, under a hard deadline,
/// and returns what it could not.
///
/// The two reverts run concurrently rather than in sequence: they touch
/// unrelated subsystems (adapter DNS via IP Helper, rules via the firewall
/// backend's own worker thread), and serializing them would let a slow
/// restore spend the entire budget before the rules were even looked at.
///
/// Timing the DNS restore out is not the same as abandoning it: the DNS stop
/// runs as a task of its own, which carries on past the deadline, waiting
/// first for any settings change still holding the resolver. Whatever still
/// does not land is recovered on the next start — the interceptor recovers
/// from the persisted redirect state and `RuleService::install_saved_rules`
/// clears the managed namespace — so the failure mode here is a boot with
/// stale state rather than a permanent one.
///
/// With "persist rules offline" set, firewall rules are left installed, as
/// the reaper leaves them after a crash; only the rules that depend on the
/// resolver are removed.
///
/// Both close for good: the DNS slot takes no new interceptor and the
/// firewall worker installs no rule after this, whatever is still running.
async fn revert_host_state(context: &DaemonContext) -> OrphanedPending {
    let dns = tokio::time::timeout(
        SHUTDOWN_REVERT_TIMEOUT,
        shutdown_dns_interceptor(&context.dns_interceptor, &context.services.dns.data_dir),
    );

    // `EnforcementClient::close` blocks on a reply from the firewall worker
    // thread, so it cannot be awaited directly on a runtime worker.
    let enforce = context.enforce.clone();
    let keep_rules = context.settings.current().persist_rules_offline;
    let firewall = tokio::time::timeout(
        SHUTDOWN_REVERT_TIMEOUT,
        tokio::task::spawn_blocking(move || {
            if keep_rules {
                info!("leaving firewall rules installed while the daemon is offline");
            }
            enforce.close(keep_rules)
        }),
    );

    let (dns, firewall) = tokio::join!(dns, firewall);

    // `shutdown_dns_interceptor` logs its own failure.
    let dns_restored = if let Ok(result) = dns {
        result.is_ok()
    } else {
        warn!(
            timeout = ?SHUTDOWN_REVERT_TIMEOUT,
            "adapter DNS restore did not finish in time; it will be retried on next start"
        );
        false
    };

    let firewall_stopped = match firewall {
        Ok(Ok(Ok(()))) => true,
        Ok(Ok(Err(error))) => {
            warn!(error = %error, "failed to stop firewall enforcement");
            false
        }
        Ok(Err(error)) => {
            warn!(error = %error, "firewall teardown task failed");
            false
        }
        Err(_) => {
            warn!(
                timeout = ?SHUTDOWN_REVERT_TIMEOUT,
                "firewall rule removal did not finish in time; rules will be cleared on next start"
            );
            false
        }
    };

    OrphanedPending {
        dns: (!dns_restored).then_some(crate::PendingDns::Retry),
        divert: false,
        firewall: !firewall_stopped,
    }
}

/// Stops the collectors and background services and flushes what they
/// buffered. Runs beside the host revert; nothing here outlives the process.
///
/// The flows and the background services drain side by side: the services
/// were cancelled with everything else, and one slow to stop cannot hold up
/// the final flow window. Every failure is logged rather than allowed to skip
/// a later phase.
async fn drain(parts: DrainParts) -> Result<()> {
    let DrainParts {
        context,
        bridge,
        scheduler,
        flow_task,
    } = parts;
    let services = async {
        tokio::join!(
            context.services.join_firewall_checks(),
            context.services.settings.shutdown(),
            context.services.hosts_blocklist.shutdown(),
            context.services.geo_database.shutdown(),
            context.services.network_mapping.shutdown(),
            context.rule_retargeter.shutdown(),
        );
    };
    let flows = drain_flows(
        Arc::clone(&context.store),
        bridge,
        scheduler,
        flow_task,
        context.settings.clone(),
    );
    let (joined, ()) = tokio::join!(flows, services);
    joined
}

/// Stops the collector, then waits for the flow tracker to persist its final
/// window, then purges expired connection logs.
async fn drain_flows(
    store: Arc<Store>,
    bridge: Arc<Mutex<NetmetBridge>>,
    scheduler: Option<RetentionScheduler>,
    flow_task: Option<AbortOnDropHandle<()>>,
    settings: SettingsFeed,
) -> Result<()> {
    if let Some(mut scheduler) = scheduler {
        scheduler.stop();
    }

    // Stop the native collector on the blocking pool. Its forwarding worker
    // retains the channel sender until queued events drain; awaiting the flow
    // task below therefore includes the collector's final window.
    match run_blocking("stop netmet bridge", move || bridge.lock().stop()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => warn!(error = %error, "failed to stop netmet bridge"),
        Err(error) => warn!(error = %error, "netmet bridge stop task failed"),
    }

    let joined = match flow_task {
        Some(task) => task.await.context("join flow tracker"),
        None => Ok(()),
    };

    purge_connection_logs_best_effort(store, &settings).await;
    joined
}

/// Purges connection logs past the retention period the saved settings give;
/// a failure is logged.
async fn purge_connection_logs_best_effort(store: Arc<Store>, settings: &SettingsFeed) {
    let policy = RetentionPolicy::from_settings(&settings.current());
    let purged: Result<u64> = run_blocking("retention purge", move || {
        antiwire_platform::purge_connection_logs(&store, &policy)
    })
    .await
    .and_then(|purged| purged.context("retention purge"));
    if let Err(error) = purged {
        warn!(error = %format!("{error:#}"), "shutdown retention purge failed");
    }
}

async fn run_blocking<T, F>(label: &'static str, work: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .with_context(|| format!("{label} task panicked"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use antiwire_enforce::{EnforceError, FirewallFilter};
    use antiwire_policy::EnforcementOp;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::tempdir;

    struct FailingStartFirewall {
        starts: Arc<AtomicUsize>,
        stops: Arc<AtomicUsize>,
        /// When set, the start waits until the test drops its sender.
        gate: Option<std::sync::mpsc::Receiver<()>>,
    }

    impl FirewallFilter for FailingStartFirewall {
        fn start(&mut self) -> antiwire_enforce::Result<()> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            if let Some(gate) = &self.gate {
                let _ = gate.recv();
            }
            Err(EnforceError::InvalidOp(
                "injected firewall start failure".into(),
            ))
        }

        fn stop(&mut self) -> antiwire_enforce::Result<()> {
            self.stops.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn is_enforcing(&self) -> bool {
            false
        }

        fn apply(&mut self, _op: &EnforcementOp) -> antiwire_enforce::Result<()> {
            Err(EnforceError::NotStarted)
        }
    }

    /// Starts at once; stops only once the test drops `gate`'s sender, as
    /// a backend removing many rules would take its time.
    struct GatedStopFirewall {
        started: bool,
        gate: std::sync::mpsc::Receiver<()>,
    }

    impl FirewallFilter for GatedStopFirewall {
        fn start(&mut self) -> antiwire_enforce::Result<()> {
            self.started = true;
            Ok(())
        }

        fn stop(&mut self) -> antiwire_enforce::Result<()> {
            let _ = self.gate.recv();
            self.started = false;
            Ok(())
        }

        fn is_enforcing(&self) -> bool {
            self.started
        }

        fn apply(&mut self, _op: &EnforcementOp) -> antiwire_enforce::Result<()> {
            if self.started {
                Ok(())
            } else {
                Err(EnforceError::NotStarted)
            }
        }
    }

    /// A runtime whose firewall is started and holds its stop until the
    /// returned sender is dropped.
    fn runtime_with_gated_firewall(
        dir: &std::path::Path,
    ) -> (AntiwireRuntime, std::sync::mpsc::Sender<()>) {
        let (release, gate) = std::sync::mpsc::channel();
        let enforce = EnforcementClient::with_filter(GatedStopFirewall {
            started: false,
            gate,
        })
        .expect("firewall worker");
        let runtime = AntiwireRuntime::bootstrap_with_enforcement(dir, enforce).expect("bootstrap");
        runtime.context.enforce.start().expect("firewall start");
        (runtime, release)
    }

    fn expired_connection_log() -> antiwire_store::NewConnectionLog {
        let long_ago = time::OffsetDateTime::UNIX_EPOCH;
        antiwire_store::NewConnectionLog {
            timestamp: long_ago,
            app_id: 1,
            app_path: String::new(),
            protocol: "TCP".to_owned(),
            src_ip: "192.0.2.1".to_owned(),
            src_port: 50000,
            dst_ip: "192.0.2.2".to_owned(),
            dst_port: 443,
            dst_domain: antiwire_store::RemoteName::confirmed("expired.example.com"),
            bytes_sent: 0,
            bytes_received: 0,
            action_taken: "ALLOWED".to_owned(),
            last_seen: long_ago,
            country_code: String::new(),
            isp: String::new(),
            blocklist_names: String::new(),
            conn_id: 0,
            conn_pid: 0,
            is_close: false,
            replace_domain: false,
            updates: 1,
        }
    }

    fn holds_the_expired_log(runtime: &AntiwireRuntime) -> bool {
        !runtime
            .context
            .store
            .seen_subdomains("example.com", 10)
            .expect("read logs")
            .is_empty()
    }

    /// The regression this guards: each part of shutdown waited for the one
    /// before it, so a slow firewall revert held the flow drain back, and the
    /// whole stop took the sum of their times.
    ///
    /// The drain's last step purges expired connection logs. It must land
    /// while the firewall revert is still held.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_drain_finishes_while_the_revert_is_still_running() {
        let dir = tempdir().expect("tempdir");
        let (runtime, release) = runtime_with_gated_firewall(dir.path());
        let runtime = Arc::new(runtime);
        runtime
            .context
            .store
            .insert_connection_logs(&[expired_connection_log()])
            .expect("seed log");
        assert!(holds_the_expired_log(&runtime));

        let stopping = tokio::spawn({
            let runtime = Arc::clone(&runtime);
            async move { runtime.stop_inner().await }
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while holds_the_expired_log(&runtime) {
            assert!(
                std::time::Instant::now() < deadline,
                "the drain waited for the firewall revert"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(!stopping.is_finished(), "the firewall revert is still held");

        drop(release);
        stopping.await.expect("stop task").expect("stop");
    }

    /// The regression this guards: with every part stopping at once, a
    /// settings change or rule install still running when shutdown began
    /// could start a new resolver or reinstall rules after the revert.
    ///
    /// The settings change turns the resolver off, so that a regression
    /// fails here rather than redirecting this host's DNS.
    #[tokio::test]
    async fn work_still_running_after_the_revert_cannot_reinstall_host_state() {
        let dir = tempdir().expect("tempdir");
        let (runtime, release) = runtime_with_gated_firewall(dir.path());
        drop(release);

        runtime.stop_inner().await.expect("stop");

        let update = runtime
            .context
            .services
            .settings
            .update(|saved| antiwire_store::DaemonSetting {
                dns_resolver_enabled: !saved.dns_resolver_enabled,
                ..saved.clone()
            })
            .await
            .expect("the change is still saved");
        assert!(
            update
                .not_applied
                .iter()
                .any(|part| part.starts_with("DNS:")),
            "the resolver change must be refused: {:?}",
            update.not_applied
        );
        assert!(runtime.context.dns_interceptor.is_closed());
        assert!(!runtime.context.dns_interceptor.is_occupied().await);

        assert!(matches!(
            runtime.context.enforce.start(),
            Err(EnforceError::Closed)
        ));
        assert!(matches!(
            runtime
                .context
                .enforce
                .apply(EnforcementOp::RemoveDohBlocks),
            Err(EnforceError::Closed)
        ));
    }

    #[tokio::test]
    async fn failed_start_rolls_back_dns_and_firewall() {
        let dir = tempdir().expect("tempdir");
        let starts = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        let enforce = EnforcementClient::with_filter(FailingStartFirewall {
            starts: Arc::clone(&starts),
            stops: Arc::clone(&stops),
            gate: None,
        })
        .expect("firewall worker");
        let runtime =
            AntiwireRuntime::bootstrap_with_enforcement(dir.path(), enforce).expect("bootstrap");

        let error = runtime.start().await.expect_err("start should fail");
        let message = format!("{error:#}");
        assert!(
            message.contains("injected firewall start failure"),
            "unexpected start error: {message}"
        );
        assert!(
            starts.load(Ordering::SeqCst) >= 1,
            "firewall start should have been attempted"
        );
        assert!(
            stops.load(Ordering::SeqCst) >= 1,
            "failed start must stop the firewall worker during rollback"
        );
        assert!(
            !runtime.context.dns_interceptor.is_occupied().await,
            "failed start must drop the DNS interceptor rather than leave it running"
        );
        assert!(
            !runtime
                .context
                .enforce
                .is_enforcing()
                .expect("enforcing query"),
            "rollback must leave the firewall unenforcing"
        );
    }

    /// The regression this guards: a stop that arrived while the runtime was
    /// starting returned at once, before anything was torn down.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_during_the_start_waits_for_its_rollback() {
        let dir = tempdir().expect("tempdir");
        let starts = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        let (release, gate) = std::sync::mpsc::channel();
        let enforce = EnforcementClient::with_filter(FailingStartFirewall {
            starts: Arc::clone(&starts),
            stops: Arc::clone(&stops),
            gate: Some(gate),
        })
        .expect("firewall worker");
        let runtime = Arc::new(
            AntiwireRuntime::bootstrap_with_enforcement(dir.path(), enforce).expect("bootstrap"),
        );

        let starting = tokio::spawn({
            let runtime = Arc::clone(&runtime);
            async move { runtime.start().await }
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while starts.load(Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the start never reached the firewall"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let stopping = tokio::spawn({
            let runtime = Arc::clone(&runtime);
            async move { runtime.stop().await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!stopping.is_finished(), "the stop waits for the start");

        drop(release);
        starting
            .await
            .expect("start task")
            .expect_err("start should fail");
        stopping.await.expect("stop task").expect("stop");
        assert!(
            stops.load(Ordering::SeqCst) >= 1,
            "the rollback ran before the stop returned"
        );
    }
}
