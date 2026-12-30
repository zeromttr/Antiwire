use std::hash::Hash;
use std::sync::Arc;

use antiwire_events::{Alert, AlertKind, AlertPublisher, Severity};
use antiwire_platform::SiemExporter;
use antiwire_policy::{AppIdentity, AppKind};
use antiwire_store::{ApplicationSighting, Origin, Store};
use antiwire_tuning::{KNOWN_APP_IDS_CACHE_CAP, ORIGIN_CACHE_CAP, PROGRAM_REPORT_INTERVAL};
use moka::sync::Cache;
use netmetrics::Owner;
use time::OffsetDateTime;
use tracing::warn;

use crate::process_resolver::ProcessIdentities;
use crate::sanitize;

/// Is told which programs use the network, and what they come from. What follows from that,
/// such as rules that are to follow an application to its new version, is decided above the flow
/// layer.
///
/// Each call returns whether that was taken in; when it was not, it is reported again at the
/// next connection. It is called where traffic is processed, so it must not wait for anything.
pub trait ProgramObserver: Send + Sync {
    /// The application `app_id` is running the program at `path`, and was updated to it when
    /// that is `updated_from` another. An update that was not taken in is not reported again.
    fn program_seen(&self, app_id: i32, path: &str, updated_from: Option<&str>) -> bool;

    /// A process that comes from `origin` is using the network.
    fn origin_seen(&self, origin: &Arc<Origin>) -> bool;
}

/// Resolves executable paths to persisted application ids, creating rows on first sight.
///
/// Applications are identified by executable path. A binary that adopts another
/// application's file name is a different application and can neither share its
/// row nor repoint its stored path, so historical connection logs (which keep
/// only `app_id`) can no longer be rewritten by a name collision. A known name
/// appearing at a new path raises a path-change alert.
pub struct AppIdResolver {
    store: Arc<Store>,
    alerts: AlertPublisher,
    siem: SiemExporter,
    known: Cache<ApplicationKey, i32>,
    observer: Option<Arc<dyn ProgramObserver>>,
    /// The runs of programs reported to `observer` of late.
    reported: Cache<ProgramRun, ()>,
    /// The processes whose origin was, each with that.
    reported_origins: Cache<(ProcessRun, Arc<Origin>), ()>,
    /// The process evidence every resolution through this resolver draws on.
    processes: ProcessIdentities,
}

/// An application, and its row.
pub(crate) struct ResolvedApplication {
    /// Zero when the store would not take one.
    pub app_id: i32,
    pub app: AppIdentity,
    /// What it comes from, as far as more than its program is known.
    pub origin: Option<Arc<Origin>>,
}

/// The PID and start time of a process, as far as they are known.
type ProcessRun = (Option<u32>, Option<u64>);

fn process_run(owner: &Owner) -> ProcessRun {
    (owner.pid(), owner.start_ts())
}

/// One run of a program: its path, and its process.
type ProgramRun = (String, ProcessRun);

/// What tells one application from another here: its kind, and its path or, when it is
/// known by name only, its name. The name shown for a path is no part of its identity.
type ApplicationKey = (AppKind, String);

fn application_key(kind: AppKind, path: &str, name: &str) -> ApplicationKey {
    let key = if kind == AppKind::NameOnly {
        name
    } else {
        path
    };
    (kind, key.to_owned())
}

fn build_known_app_cache(max_capacity: u64) -> Cache<ApplicationKey, i32> {
    Cache::builder().max_capacity(max_capacity).build()
}

fn build_report_cache<K: Hash + Eq + Send + Sync + 'static>(capacity: u64) -> Cache<K, ()> {
    Cache::builder()
        .max_capacity(capacity)
        .time_to_live(PROGRAM_REPORT_INTERVAL)
        .build()
}

impl AppIdResolver {
    pub fn new(store: Arc<Store>, alerts: AlertPublisher, siem: SiemExporter) -> Self {
        let resolver = Self {
            store,
            alerts,
            siem,
            known: build_known_app_cache(KNOWN_APP_IDS_CACHE_CAP),
            observer: None,
            reported: build_report_cache(KNOWN_APP_IDS_CACHE_CAP),
            reported_origins: build_report_cache(ORIGIN_CACHE_CAP),
            processes: ProcessIdentities::new(),
        };
        resolver.warm_cache();
        resolver
    }

    /// Has `observer` told of each program that uses the network.
    ///
    /// Optional so that a resolver without one (tests, collectors) keeps working; production
    /// always installs it.
    #[must_use]
    pub fn with_program_observer(mut self, observer: Arc<dyn ProgramObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// The process identities this resolver draws on, which lifecycle events feed.
    ///
    /// Naming an owner through them touches no applications table: a caller that
    /// may fold a flow into `System` does so before [`Self::application_for`] mints
    /// the owner's row and its new-application alert.
    pub(crate) fn processes(&self) -> &ProcessIdentities {
        &self.processes
    }

    /// `app`, which `owner` is, with its row, created on first sight, and what it comes
    /// from.
    pub(crate) fn application_for(&self, app: AppIdentity, owner: &Owner) -> ResolvedApplication {
        ResolvedApplication {
            app_id: self.app_id_of(&app, Some(owner)),
            // Nothing but a program was started by another.
            origin: (app.kind == AppKind::Program)
                .then(|| self.origin_of(owner))
                .flatten(),
            app,
        }
    }

    fn origin_of(&self, owner: &Owner) -> Option<Arc<Origin>> {
        let origin = self.processes.origin_of(owner)?;
        if let Some(observer) = &self.observer {
            // More of it may come to be known, which is then reported too.
            let seen = (process_run(owner), Arc::clone(&origin));
            if !self.reported_origins.contains_key(&seen) && observer.origin_seen(&origin) {
                self.reported_origins.insert(seen, ());
            }
        }
        Some(origin)
    }

    /// As [`Self::app_id_of`], for an owner that is no longer at hand.
    pub(crate) fn get_or_create_app_id(&self, app: &AppIdentity) -> i32 {
        self.app_id_of(app, None)
    }

    /// Returns the database id for `app`, creating the application row when needed, or
    /// zero when the store would not take one. `owner` is the process it was seen as.
    ///
    /// A program is its path, so a first sighting of a path always reaches
    /// the store and a later name collision cannot repoint an existing row.
    /// Its strings are sanitized here, the single boundary through which
    /// process-chosen strings enter the applications table and its alerts.
    fn app_id_of(&self, app: &AppIdentity, owner: Option<&Owner>) -> i32 {
        let app = AppIdentity {
            kind: app.kind,
            path: sanitize::trimmed(&app.path, sanitize::MAX_PATH_CHARS),
            name: sanitize::trimmed(&app.name, sanitize::MAX_NAME_CHARS),
        };
        let (app_id, updated_from) = self.recorded_app_id(&app);
        if app_id > 0 && app.kind == AppKind::Program {
            let run = (app.path, owner.map(process_run).unwrap_or_default());
            self.report_program(app_id, run, updated_from.as_deref());
        }
        app_id
    }

    /// Tells the observer of a program that an application was updated to, that was started
    /// anew, or that it has not heard of for a while. The file at its path may be another one by
    /// then.
    fn report_program(&self, app_id: i32, run: ProgramRun, updated_from: Option<&str>) {
        let Some(observer) = &self.observer else {
            return;
        };
        let is_due = updated_from.is_some() || !self.reported.contains_key(&run);
        if is_due && observer.program_seen(app_id, &run.0, updated_from) {
            self.reported.insert(run, ());
        }
    }

    /// The row of `app`, whose strings are sanitized, or zero, and the path of the version it
    /// was just updated from, if it was.
    fn recorded_app_id(&self, app: &AppIdentity) -> (i32, Option<String>) {
        let cache_key = application_key(app.kind, &app.path, &app.name);
        if let Some(app_id) = self.known.get(&cache_key) {
            return (app_id, None);
        }

        let sighting = match self
            .store
            .record_application_sighting(app, OffsetDateTime::now_utc())
        {
            Ok(sighting) => sighting,
            Err(error) => {
                warn!(%error, app_path = app.path, app_name = app.name, "failed to record application sighting");
                // A program's path is its identity. A failed write must
                // not fall back to an older same-name row: caching that id
                // would make the resolver stop retrying after the database
                // recovers and could keep an update from being reported.
                return (0, None);
            }
        };
        // Any other kind of owner is no program, so it can be neither new nor moved.
        if app.kind == AppKind::Program {
            self.notify_sighting(app, &sighting);
        }
        self.known.insert(cache_key, sighting.app_id);
        let updated_from = sighting
            .previous_path
            .filter(|_| !sighting.is_new_application);
        (sighting.app_id, updated_from)
    }

    /// Raises a program seen for the first time, or running from a new place.
    fn notify_sighting(&self, app: &AppIdentity, sighting: &ApplicationSighting) {
        match &sighting.previous_path {
            // The same name is already known from another location: this is a move (or an
            // impersonation), not a first sighting.
            Some(previous_path) if sighting.is_new_application => {
                self.notify_path_change(&app.name, previous_path, &app.path, Severity::Warning);
            }
            // A version bump inside the same install family keeps one identity; the move is
            // informational, not a new application or a relocation.
            Some(previous_path) => {
                self.notify_path_change(&app.name, previous_path, &app.path, Severity::Info);
            }
            None if sighting.is_new_application => {
                self.notify_new_application(&app.name, &app.path);
            }
            None => {}
        }
    }

    fn notify_new_application(&self, app_name: &str, app_path: &str) {
        self.siem.queue_new_app_event(app_name, app_path);
        self.alerts.publish(Alert::new(
            AlertKind::NewApplication,
            Severity::Warning,
            "New Application Detected",
            format!("Program '{app_name}' at '{app_path}' is attempting to establish connections."),
        ));
    }

    /// Raises an executable that has started running from somewhere new.
    ///
    /// Routine for self-updating apps, but it is also what a name being run out
    /// of a temp or profile directory looks like, so a relocation is a warning.
    /// A version-only move inside an existing identity is informational.
    fn notify_path_change(
        &self,
        app_name: &str,
        previous_path: &str,
        app_path: &str,
        severity: Severity,
    ) {
        let previous_path = sanitize::trimmed(previous_path, sanitize::MAX_PATH_CHARS);
        self.alerts.publish(Alert::new(
            AlertKind::ApplicationPathChanged,
            severity,
            "Application Running From a New Location",
            format!(
                "Program '{app_name}' is now running from '{app_path}', previously '{previous_path}'."
            ),
        ));
    }

    /// Loads the saved applications, so that one seen again does not go to the store.
    fn warm_cache(&self) {
        match self.store.list_applications() {
            Ok(apps) => {
                for app in apps {
                    self.known.insert(
                        application_key(app.kind, &app.app_path, &app.app_name),
                        app.id,
                    );
                }
                self.known.run_pending_tasks();
            }
            Err(error) => warn!(error = %error, "failed to warm application cache"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support;
    use antiwire_events::NotificationHub;
    use antiwire_store::test_support::tempdir;

    fn fixture(dir: &std::path::Path) -> (Arc<Store>, AlertPublisher, AppIdResolver) {
        let store = test_support::open_store(dir);
        let publisher = AlertPublisher::unsaved(NotificationHub::with_capacity(8), None);
        let resolver = AppIdResolver::new(
            Arc::clone(&store),
            publisher.clone(),
            antiwire_platform::SiemExporter::new(antiwire_platform::SiemConfig::default()),
        );
        (store, publisher, resolver)
    }

    /// Notes what it is told, and refuses it for as long as `refusing`.
    #[derive(Default)]
    struct RecordingObserver {
        told: std::sync::Mutex<Vec<Report>>,
        told_origins: std::sync::Mutex<Vec<Arc<Origin>>>,
        refusing: std::sync::atomic::AtomicBool,
    }

    /// An application, its program, and the one it was updated from.
    type Report = (i32, String, Option<String>);

    impl RecordingObserver {
        /// What it was told since this was last asked.
        fn take(&self) -> Vec<Report> {
            std::mem::take(&mut *self.told.lock().expect("told"))
        }
    }

    impl ProgramObserver for RecordingObserver {
        fn program_seen(&self, app_id: i32, path: &str, updated_from: Option<&str>) -> bool {
            self.told.lock().expect("told").push((
                app_id,
                path.to_owned(),
                updated_from.map(str::to_owned),
            ));
            !self.refusing.load(std::sync::atomic::Ordering::Relaxed)
        }

        fn origin_seen(&self, origin: &Arc<Origin>) -> bool {
            self.told_origins
                .lock()
                .expect("told")
                .push(Arc::clone(origin));
            !self.refusing.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    #[test]
    fn each_program_is_reported_once_in_a_while_and_again_when_refused() {
        let dir = tempdir().expect("tempdir");
        let (_, _, resolver) = fixture(dir.path());
        let observer = Arc::new(RecordingObserver::default());
        let resolver =
            resolver.with_program_observer(Arc::clone(&observer) as Arc<dyn ProgramObserver>);
        let refuse = |refusing| {
            observer
                .refusing
                .store(refusing, std::sync::atomic::Ordering::Relaxed);
        };
        let run = |app: &AppIdentity| resolver.get_or_create_app_id(app);
        let app = AppIdentity::program(r"C:\apps\app.exe", "app.exe");

        refuse(true);
        let app_id = run(&app);
        run(&app);
        let report = (app_id, app.path.clone(), None);
        assert_eq!(observer.take(), [report.clone(), report.clone()]);

        refuse(false);
        run(&app);
        run(&app);
        assert_eq!(observer.take(), [report]);

        for other in [
            AppIdentity::system(),
            AppIdentity::no_owner(),
            AppIdentity::unidentified(),
            AppIdentity::name_only("app.exe"),
        ] {
            run(&other);
        }
        assert_eq!(observer.take(), [], "none of these is a program");
    }

    #[test]
    fn a_program_that_is_started_again_is_reported_again() {
        let dir = tempdir().expect("tempdir");
        let (_, _, resolver) = fixture(dir.path());
        let observer = Arc::new(RecordingObserver::default());
        let resolver =
            resolver.with_program_observer(Arc::clone(&observer) as Arc<dyn ProgramObserver>);
        let path = r"C:\apps\app.exe";
        let runs = |pid, start_ts| {
            for _ in 0..2 {
                let owner = test_support::program(pid, path, "app.exe", start_ts);
                resolver.application_for(AppIdentity::program(path, "app.exe"), &owner);
            }
            observer.take().len()
        };
        assert_eq!(runs(41, 1_000), 1);
        assert_eq!(runs(42, 1_000), 1, "another process");
        assert_eq!(runs(41, 2_000), 1, "a later process with the same PID");
        assert_eq!(runs(41, 1_000), 0, "one already reported");
    }

    /// Netmet reports how a process was started after the process itself, so more of an origin
    /// can be known at a later connection.
    #[test]
    fn an_origin_is_reported_once_and_again_when_refused_or_when_more_of_it_is_known() {
        let dir = tempdir().expect("tempdir");
        let (_, _, resolver) = fixture(dir.path());
        let observer = Arc::new(RecordingObserver::default());
        let resolver =
            resolver.with_program_observer(Arc::clone(&observer) as Arc<dyn ProgramObserver>);
        let (go, built) = (
            test_support::app_path("go"),
            test_support::app_path("go-build1/exe/late"),
        );
        let (starter, pid) = (test_support::NO_SUCH_PID - 1, test_support::NO_SUCH_PID);
        let start_ts = netmetrics_core::unix_now_ms();
        let processes = resolver.processes();
        processes.started(starter, &go, "go", start_ts - 1_000);
        processes.started(pid, &built, "late", start_ts);
        let launch = |pid, parent, line: &str| {
            let launch = netmetrics::Launch {
                parent,
                command_line: Some(line.to_owned()),
            };
            let now = std::time::Instant::now();
            processes.owners().report_launch(pid, launch, now);
        };
        let owner = test_support::program(pid, &built, "late", start_ts);
        let connects = || {
            resolver.application_for(AppIdentity::program(&built, "late"), &owner);
            let told = std::mem::take(&mut *observer.told_origins.lock().expect("told"));
            told.iter()
                .map(|origin| (origin.script.is_some(), origin.parents.len()))
                .collect::<Vec<_>>()
        };
        let refuse = |refusing| {
            observer
                .refusing
                .store(refusing, std::sync::atomic::Ordering::Relaxed);
        };
        assert_eq!(connects(), []);

        launch(pid, starter, "late");
        assert_eq!(connects(), [(false, 1)]);
        assert_eq!(connects(), []);

        launch(starter, 0, "go run late.go");
        refuse(true);
        assert_eq!(connects(), [(true, 1)]);
        refuse(false);
        assert_eq!(connects(), [(true, 1)]);
        assert_eq!(connects(), []);
    }

    #[test]
    fn owners_that_are_no_program_keep_a_row_each() {
        let dir = tempdir().expect("tempdir");
        let (store, _, resolver) = fixture(dir.path());

        let owners = [
            AppIdentity::system(),
            AppIdentity::unidentified(),
            AppIdentity::no_owner(),
            AppIdentity::unowned_protocol("mDNS"),
            AppIdentity::name_only("curl"),
            AppIdentity::name_only("wget"),
        ];
        let ids = owners
            .each_ref()
            .map(|app| resolver.get_or_create_app_id(app));
        assert!(ids.iter().all(|id| *id > 0));
        assert_eq!(
            ids,
            owners
                .each_ref()
                .map(|app| resolver.get_or_create_app_id(app))
        );
        assert_eq!(
            store.list_applications().expect("apps").len(),
            owners.len(),
            "each reason an owner is not known has a row of its own"
        );
    }

    #[tokio::test]
    async fn owners_that_are_no_program_do_not_raise_new_application_alerts() {
        let dir = tempdir().expect("tempdir");
        let (_, publisher, resolver) = fixture(dir.path());
        let mut events = publisher.subscribe();

        for app in [
            AppIdentity::no_owner(),
            AppIdentity::unidentified(),
            AppIdentity::name_only("curl"),
            AppIdentity::system(),
        ] {
            assert!(resolver.get_or_create_app_id(&app) > 0);
        }

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), events.recv())
                .await
                .is_err(),
            "none of these is a new application"
        );
    }

    #[test]
    fn maps_executable_path_to_application_id() {
        let dir = tempdir().expect("tempdir");
        let (_, _, resolver) = fixture(dir.path());

        let first = resolver.get_or_create_app_id(&AppIdentity::program(
            r"C:\Program Files\Example\app.exe",
            "app.exe",
        ));
        assert!(first > 0);

        let second = resolver.get_or_create_app_id(&AppIdentity::program(
            r"C:\Program Files\Example\app.exe",
            "app.exe",
        ));
        assert_eq!(first, second);
    }

    #[test]
    fn known_application_cache_is_bounded() {
        let cache = build_known_app_cache(2);
        let key = |name: &str| (AppKind::Program, name.to_owned());
        cache.insert(key("one.exe"), 1);
        assert_eq!(cache.get(&key("one.exe")), Some(1));

        cache.insert(key("two.exe"), 2);
        cache.insert(key("three.exe"), 3);
        cache.run_pending_tasks();

        assert!(cache.entry_count() <= 2);
    }

    #[test]
    fn only_an_application_known_by_name_is_cached_by_it() {
        for (app, key) in [
            (
                AppIdentity::program(r"C:\apps\app.exe", "app.exe"),
                r"C:\apps\app.exe",
            ),
            (AppIdentity::name_only("svchost.exe"), "svchost.exe"),
        ] {
            assert_eq!(
                application_key(app.kind, &app.path, &app.name),
                (app.kind, key.to_owned())
            );
        }
    }

    #[tokio::test]
    async fn relocating_an_application_forks_identity_and_raises_the_move() {
        let dir = tempdir().expect("tempdir");
        let (store, publisher, resolver) = fixture(dir.path());
        let mut events = publisher.subscribe();

        let installed = resolver.get_or_create_app_id(&AppIdentity::program(
            r"C:\Program Files\Vendor\v1\updater.exe",
            "updater.exe",
        ));
        assert_eq!(
            events.recv().await.expect("new app").kind,
            AlertKind::NewApplication
        );

        let relocated = resolver.get_or_create_app_id(&AppIdentity::program(
            r"C:\Users\me\AppData\Local\Temp\updater.exe",
            "updater.exe",
        ));
        assert_ne!(
            relocated, installed,
            "a different path is a different application identity"
        );

        let event = events.recv().await.expect("path change");
        assert_eq!(event.kind, AlertKind::ApplicationPathChanged);
        assert!(
            event
                .message
                .contains(r"C:\Users\me\AppData\Local\Temp\updater.exe")
        );
        assert!(
            event
                .message
                .contains(r"C:\Program Files\Vendor\v1\updater.exe")
        );

        // Both locations remain independently attributable.
        assert_eq!(store.list_applications().expect("apps").len(), 2);
        assert_eq!(
            store
                .find_application_by_name("updater.exe")
                .expect("application")
                .expect("exists")
                .app_path,
            r"C:\Program Files\Vendor\v1\updater.exe"
        );
    }

    #[tokio::test]
    async fn version_bump_keeps_identity_and_raises_an_informational_move() {
        let dir = tempdir().expect("tempdir");
        let (store, publisher, resolver) = fixture(dir.path());
        let mut events = publisher.subscribe();

        let first = resolver.get_or_create_app_id(&AppIdentity::program(
            r"C:\Users\me\AppData\Local\GitHubDesktop\app-3.6.5\GitHubDesktop.exe",
            "GitHubDesktop.exe",
        ));
        assert_eq!(
            events.recv().await.expect("new app").kind,
            AlertKind::NewApplication
        );

        let updated = resolver.get_or_create_app_id(&AppIdentity::program(
            r"C:\Users\me\AppData\Local\GitHubDesktop\app-3.6.6\GitHubDesktop.exe",
            "GitHubDesktop.exe",
        ));
        assert_eq!(updated, first, "a version bump is the same application");
        assert_eq!(store.list_applications().expect("apps").len(), 1);

        let event = events.recv().await.expect("path change");
        assert_eq!(event.kind, AlertKind::ApplicationPathChanged);
        assert_eq!(
            event.severity,
            Severity::Info,
            "a version move is informational"
        );
        assert!(event.message.contains("app-3.6.6"));
        assert!(event.message.contains("app-3.6.5"));

        // Re-running the current version raises nothing further.
        assert_eq!(
            resolver.get_or_create_app_id(&AppIdentity::program(
                r"C:\Users\me\AppData\Local\GitHubDesktop\app-3.6.6\GitHubDesktop.exe",
                "GitHubDesktop.exe"
            )),
            first
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), events.recv())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_same_named_copy_outside_the_install_root_is_a_new_application() {
        let dir = tempdir().expect("tempdir");
        let (store, publisher, resolver) = fixture(dir.path());
        let mut events = publisher.subscribe();

        let installed = resolver.get_or_create_app_id(&AppIdentity::program(
            r"C:\Users\me\AppData\Local\GitHubDesktop\app-3.6.6\GitHubDesktop.exe",
            "GitHubDesktop.exe",
        ));
        assert_eq!(
            events.recv().await.expect("new app").kind,
            AlertKind::NewApplication
        );

        let desktop = resolver.get_or_create_app_id(&AppIdentity::program(
            r"C:\Users\me\Desktop\GitHubDesktop.exe",
            "GitHubDesktop.exe",
        ));
        assert_ne!(desktop, installed);
        assert_eq!(store.list_applications().expect("apps").len(), 2);
        assert_eq!(
            events.recv().await.expect("path change").kind.as_str(),
            "APP_PATH_CHANGED"
        );
    }

    #[test]
    fn a_new_version_is_reported_as_an_update_but_a_relocation_is_not() {
        let dir = tempdir().expect("tempdir");
        let (_, _, resolver) = fixture(dir.path());
        let observer = Arc::new(RecordingObserver::default());
        let resolver =
            resolver.with_program_observer(Arc::clone(&observer) as Arc<dyn ProgramObserver>);
        let run = |path: &str| {
            let app = AppIdentity::program(path, "app.exe");
            let app_id = resolver.get_or_create_app_id(&app);
            resolver.get_or_create_app_id(&app);
            app_id
        };
        let v1 = r"C:\Users\me\app-1.0\app.exe";
        let v2 = r"C:\Users\me\app-2.0\app.exe";
        // Outside the install root, so an application of its own: the rules on the installed
        // one are not for it.
        let copy = r"C:\Users\me\Desktop\app.exe";

        let app_id = run(v1);
        assert_eq!(run(v2), app_id);
        let copy_id = run(copy);

        assert_eq!(
            observer.take(),
            [
                (app_id, v1.to_owned(), None),
                (app_id, v2.to_owned(), Some(v1.to_owned())),
                (copy_id, copy.to_owned(), None),
            ]
        );
    }

    #[tokio::test]
    async fn same_named_binary_cannot_repoint_another_application() {
        let dir = tempdir().expect("tempdir");
        let (store, publisher, resolver) = fixture(dir.path());
        let mut events = publisher.subscribe();

        let chrome = resolver.get_or_create_app_id(&AppIdentity::program(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "chrome.exe",
        ));
        assert_eq!(
            events.recv().await.expect("new app").kind,
            AlertKind::NewApplication
        );

        let impostor = resolver.get_or_create_app_id(&AppIdentity::program(
            r"C:\Users\me\AppData\Local\Temp\chrome.exe",
            "chrome.exe",
        ));
        assert_ne!(impostor, chrome);

        // The impostor raises an alert and gets its own row; Chrome's stored
        // path is untouched, so historical logs keep their original attribution.
        assert_eq!(
            events.recv().await.expect("path change").kind.as_str(),
            "APP_PATH_CHANGED"
        );
        let chrome_app = store
            .find_application_by_name("chrome.exe")
            .expect("application")
            .expect("exists");
        assert_eq!(
            chrome_app.app_path,
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        );
        assert_eq!(store.list_applications().expect("apps").len(), 2);
    }

    #[test]
    fn case_only_path_change_keeps_one_identity_only_on_windows() {
        let dir = tempdir().expect("tempdir");
        let (store, _, resolver) = fixture(dir.path());

        let first =
            resolver.get_or_create_app_id(&AppIdentity::program(r"C:\apps\Tool.exe", "Tool.exe"));
        let recased =
            resolver.get_or_create_app_id(&AppIdentity::program(r"C:\Apps\tool.exe", "Tool.exe"));

        assert_eq!(first == recased, cfg!(windows));
        let expected = if cfg!(windows) { 1 } else { 2 };
        assert_eq!(store.list_applications().expect("apps").len(), expected);
    }

    /// A process known by name only is filed under that name, not under the
    /// program of that name (#29), and raises no alert.
    #[tokio::test]
    async fn failed_path_resolution_does_not_look_like_a_relocation() {
        let dir = tempdir().expect("tempdir");
        let (store, publisher, resolver) = fixture(dir.path());
        let mut events = publisher.subscribe();

        let real = resolver
            .get_or_create_app_id(&AppIdentity::program(r"C:\apps\guarded.exe", "guarded.exe"));
        assert_eq!(
            events.recv().await.expect("new app").kind,
            AlertKind::NewApplication
        );
        let fallback = resolver.get_or_create_app_id(&AppIdentity::name_only("guarded.exe"));

        assert_ne!(fallback, real);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), events.recv())
                .await
                .is_err(),
            "a failed resolution is no new application and no move"
        );
        assert_eq!(
            store
                .find_application_by_name("guarded.exe")
                .expect("application")
                .expect("application exists")
                .app_path,
            r"C:\apps\guarded.exe"
        );
    }

    /// A process known only by its name is at no earlier location: the first path is
    /// a new application, and the next path a move from the first.
    #[tokio::test]
    async fn a_process_known_by_name_first_is_no_earlier_location() {
        let dir = tempdir().expect("tempdir");
        let (_store, publisher, resolver) = fixture(dir.path());
        let mut events = publisher.subscribe();
        let wait = std::time::Duration::from_millis(50);

        resolver.get_or_create_app_id(&AppIdentity::name_only("guarded.exe"));
        let none = tokio::time::timeout(wait, events.recv()).await;
        assert!(none.is_err(), "a name alone raises nothing");
        resolver.get_or_create_app_id(&AppIdentity::program(r"C:\apps\guarded.exe", "guarded.exe"));
        let first = events.recv().await.expect("new app");
        assert_eq!(first.kind, AlertKind::NewApplication);
        resolver.get_or_create_app_id(&AppIdentity::program(
            r"C:\other\guarded.exe",
            "guarded.exe",
        ));
        let moved = events.recv().await.expect("path change");
        assert_eq!(moved.kind.as_str(), "APP_PATH_CHANGED");
        assert!(
            moved.message.contains(r"C:\apps\guarded.exe"),
            "{}",
            moved.message
        );
    }

    #[test]
    fn failed_authoritative_write_returns_zero_and_retries_after_recovery() {
        let (_dir, store) = test_support::fixture();
        let publisher = AlertPublisher::unsaved(NotificationHub::with_capacity(8), None);
        let seen = OffsetDateTime::now_utc();
        let first = store
            .record_application_sighting(
                &AppIdentity::program(r"C:\one\same.exe", "same.exe"),
                seen,
            )
            .expect("first application")
            .app_id;
        let second = store
            .record_application_sighting(
                &AppIdentity::program(r"C:\two\same.exe", "same.exe"),
                seen,
            )
            .expect("second application")
            .app_id;
        assert!(
            first < second,
            "fixture rows must have stable oldest-first order"
        );

        let resolver = AppIdResolver::new(
            Arc::clone(&store),
            publisher,
            antiwire_platform::SiemExporter::new(antiwire_platform::SiemConfig::default()),
        );
        let db = rusqlite::Connection::open(store.path()).expect("fault-injection connection");
        db.execute_batch(
            "CREATE TRIGGER fail_authoritative_application_insert
             BEFORE INSERT ON applications
             BEGIN SELECT RAISE(ABORT, 'injected application insert failure'); END;",
        )
        .expect("install insert fault");

        let candidate = r"C:\three\same.exe";
        assert_eq!(
            resolver.get_or_create_app_id(&AppIdentity::program(candidate, "same.exe")),
            0,
            "a real-path write failure must not use an older same-name row"
        );
        assert_eq!(
            store.list_applications().expect("applications").len(),
            2,
            "the failed insert must not create a row"
        );

        db.execute_batch("DROP TRIGGER fail_authoritative_application_insert")
            .expect("remove insert fault");
        let recovered = resolver.get_or_create_app_id(&AppIdentity::program(candidate, "same.exe"));
        assert!(recovered > 0);
        assert_ne!(recovered, first);
        assert_ne!(recovered, second);
        assert_eq!(
            store
                .find_application_by_name("same.exe")
                .expect("application lookup")
                .expect("candidate application")
                .app_path,
            r"C:\one\same.exe",
            "oldest-name lookup remains the old row while the real path gets its own row"
        );
        assert!(
            store
                .list_applications()
                .expect("applications")
                .iter()
                .any(|app| app.id == recovered && app.app_path == candidate)
        );
    }

    #[test]
    fn an_update_that_could_not_be_saved_is_reported_after_database_recovery() {
        let dir = tempdir().expect("tempdir");
        let (store, _hub, resolver) = fixture(dir.path());
        let observer = Arc::new(RecordingObserver::default());
        let resolver =
            resolver.with_program_observer(Arc::clone(&observer) as Arc<dyn ProgramObserver>);
        let previous = r"C:\Users\me\app-1.0\app.exe";
        let updated = r"C:\Users\me\app-2.0\app.exe";
        let app_id = resolver.get_or_create_app_id(&AppIdentity::program(previous, "app.exe"));
        assert!(app_id > 0);
        observer.take();

        let db = rusqlite::Connection::open(store.path()).expect("fault-injection connection");
        db.execute_batch(
            "CREATE TRIGGER fail_application_move
             BEFORE UPDATE ON applications
             BEGIN SELECT RAISE(ABORT, 'injected application move failure'); END;",
        )
        .expect("install update fault");

        assert_eq!(
            resolver.get_or_create_app_id(&AppIdentity::program(updated, "app.exe")),
            0
        );
        assert_eq!(observer.take(), []);

        db.execute_batch("DROP TRIGGER fail_application_move")
            .expect("remove update fault");
        assert_eq!(
            resolver.get_or_create_app_id(&AppIdentity::program(updated, "app.exe")),
            app_id
        );
        assert_eq!(
            observer.take(),
            [(app_id, updated.to_owned(), Some(previous.to_owned()))]
        );
    }

    #[tokio::test]
    async fn notification_text_strips_control_characters() {
        let dir = tempdir().expect("tempdir");
        let (_, publisher, resolver) = fixture(dir.path());
        let mut events = publisher.subscribe();

        let app_path = "C:\\apps\\evil\nINFO forged.exe";
        let app_name = "evil\nINFO forged.exe";
        assert!(resolver.get_or_create_app_id(&AppIdentity::program(app_path, app_name)) > 0);

        let event = events.recv().await.expect("new app event");
        assert!(!event.message.contains('\n'));
        assert!(!event.message.contains('\u{0}'));
    }
}
