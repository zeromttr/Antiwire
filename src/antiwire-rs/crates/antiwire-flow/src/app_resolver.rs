use std::sync::Arc;

use antiwire_events::{Alert, AlertKind, AlertPublisher, Severity};
use antiwire_platform::SiemExporter;
use antiwire_policy::{AppIdentity, AppKind};
use antiwire_store::{ApplicationSighting, Store};
use antiwire_tuning::{KNOWN_APP_IDS_CACHE_CAP, PROGRAM_REPORT_INTERVAL};
use moka::sync::Cache;
use netmetrics::Owner;
use time::OffsetDateTime;
use tracing::warn;

use crate::process_resolver::ProcessIdentities;
use crate::sanitize;

/// Re-points persisted firewall rules when an application's executable moves.
///
/// The flow layer observes the move; rule persistence and native enforcement
/// live above it, so the wiring is injected as a callback. Implementations
/// must be best-effort: the resolver cannot recover from a failed retarget.
pub trait AppRuleRetargeter: Send + Sync {
    /// Points rules targeting `previous_path` at `new_path`, where the application `app_id`
    /// runs from now.
    fn retarget_app_rules(&self, app_id: i32, previous_path: &str, new_path: &str);
}

/// Is told which programs use the network, to keep a history of them.
pub trait ProgramObserver: Send + Sync {
    /// The application `app_id` is running the program at `path`. Returns whether that was
    /// taken in; when it was not, the program is reported again at its next connection.
    ///
    /// Called where traffic is processed, so it must not wait for anything.
    fn program_seen(&self, app_id: i32, path: &str) -> bool;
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
    rule_retargeter: Option<Arc<dyn AppRuleRetargeter>>,
    observer: Option<Arc<dyn ProgramObserver>>,
    /// The runs of programs reported to `observer` of late.
    reported: Cache<ProgramRun, ()>,
    /// The process evidence every resolution through this resolver draws on.
    processes: ProcessIdentities,
}

/// An application, and its row.
pub(crate) struct ResolvedApplication {
    /// Zero when the store would not take one.
    pub app_id: i32,
    pub app: AppIdentity,
}

/// One run of a program: its path, and the PID and start time of its process, as far as they
/// are known.
type ProgramRun = (String, Option<u32>, Option<u64>);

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

impl AppIdResolver {
    pub fn new(store: Arc<Store>, alerts: AlertPublisher, siem: SiemExporter) -> Self {
        let resolver = Self {
            store,
            alerts,
            siem,
            known: build_known_app_cache(KNOWN_APP_IDS_CACHE_CAP),
            rule_retargeter: None,
            observer: None,
            reported: Cache::builder()
                .max_capacity(KNOWN_APP_IDS_CACHE_CAP)
                .time_to_live(PROGRAM_REPORT_INTERVAL)
                .build(),
            processes: ProcessIdentities::new(),
        };
        resolver.warm_cache();
        resolver
    }

    /// Injects the callback that re-points firewall rules after a version move.
    ///
    /// Optional so a resolver without rule wiring (tests, collectors) keeps
    /// working; production always installs it.
    #[must_use]
    pub fn with_rule_retargeter(mut self, retargeter: Arc<dyn AppRuleRetargeter>) -> Self {
        self.rule_retargeter = Some(retargeter);
        self
    }

    /// Has `observer` told of each program that uses the network. Optional like
    /// [`Self::with_rule_retargeter`].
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

    /// `app`, which `owner` is, with its row, created on first sight.
    pub(crate) fn application_for(&self, app: AppIdentity, owner: &Owner) -> ResolvedApplication {
        ResolvedApplication {
            app_id: self.app_id_of(&app, Some(owner)),
            app,
        }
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
    pub(crate) fn app_id_of(&self, app: &AppIdentity, owner: Option<&Owner>) -> i32 {
        let app = AppIdentity {
            kind: app.kind,
            path: sanitize::trimmed(&app.path, sanitize::MAX_PATH_CHARS),
            name: sanitize::trimmed(&app.name, sanitize::MAX_NAME_CHARS),
        };
        let app_id = self.recorded_app_id(&app);
        if app_id > 0 && app.kind == AppKind::Program {
            let process = (owner.and_then(Owner::pid), owner.and_then(Owner::start_ts));
            self.report_program(app_id, (app.path, process.0, process.1));
        }
        app_id
    }

    /// Tells the observer of a program that was started anew, or that it has not heard of for a
    /// while. The file at its path may be another one by then.
    fn report_program(&self, app_id: i32, run: ProgramRun) {
        let Some(observer) = &self.observer else {
            return;
        };
        if !self.reported.contains_key(&run) && observer.program_seen(app_id, &run.0) {
            self.reported.insert(run, ());
        }
    }

    /// The row of `app`, whose strings are sanitized, or zero.
    fn recorded_app_id(&self, app: &AppIdentity) -> i32 {
        let cache_key = application_key(app.kind, &app.path, &app.name);
        if let Some(app_id) = self.known.get(&cache_key) {
            return app_id;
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
                // recovers and could suppress a version-move retarget.
                return 0;
            }
        };
        // Any other kind of owner is no program, so it can be neither new nor moved.
        if app.kind == AppKind::Program {
            self.notify_sighting(app, &sighting);
        }
        self.known.insert(cache_key, sighting.app_id);
        sighting.app_id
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
                if let Some(retargeter) = &self.rule_retargeter {
                    retargeter.retarget_app_rules(sighting.app_id, previous_path, &app.path);
                }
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

    #[derive(Default)]
    struct RecordingRetargeter {
        calls: std::sync::Mutex<Vec<(String, String)>>,
    }

    impl AppRuleRetargeter for RecordingRetargeter {
        fn retarget_app_rules(&self, _app_id: i32, previous_path: &str, new_path: &str) {
            self.calls
                .lock()
                .expect("calls")
                .push((previous_path.to_owned(), new_path.to_owned()));
        }
    }

    /// Notes what it is told, and refuses it for as long as `refusing`.
    #[derive(Default)]
    struct RecordingObserver {
        told: std::sync::Mutex<Vec<(i32, String)>>,
        refusing: std::sync::atomic::AtomicBool,
    }

    impl ProgramObserver for RecordingObserver {
        fn program_seen(&self, app_id: i32, path: &str) -> bool {
            self.told
                .lock()
                .expect("told")
                .push((app_id, path.to_owned()));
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
        let told = || std::mem::take(&mut *observer.told.lock().expect("told"));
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
        let report = (app_id, app.path.clone());
        assert_eq!(told(), [report.clone(), report.clone()]);

        refuse(false);
        run(&app);
        run(&app);
        assert_eq!(told(), [report]);

        for other in [
            AppIdentity::system(),
            AppIdentity::no_owner(),
            AppIdentity::unidentified(),
            AppIdentity::name_only("app.exe"),
        ] {
            run(&other);
        }
        assert_eq!(told(), [], "none of these is a program");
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
            std::mem::take(&mut *observer.told.lock().expect("told")).len()
        };
        assert_eq!(runs(41, 1_000), 1);
        assert_eq!(runs(42, 1_000), 1, "another process");
        assert_eq!(runs(41, 2_000), 1, "a later process with the same PID");
        assert_eq!(runs(41, 1_000), 0, "one already reported");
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

    #[tokio::test]
    async fn a_version_move_retargets_firewall_rules_but_a_relocation_does_not() {
        let dir = tempdir().expect("tempdir");
        let (_, publisher, resolver) = fixture(dir.path());
        let retargeter = Arc::new(RecordingRetargeter::default());
        let resolver = resolver.with_rule_retargeter(retargeter.clone());
        let mut events = publisher.subscribe();

        resolver.get_or_create_app_id(&AppIdentity::program(
            r"C:\Users\me\app-1.0\app.exe",
            "app.exe",
        ));
        assert_eq!(
            events.recv().await.expect("new app").kind,
            AlertKind::NewApplication
        );

        resolver.get_or_create_app_id(&AppIdentity::program(
            r"C:\Users\me\app-2.0\app.exe",
            "app.exe",
        ));
        assert_eq!(
            events.recv().await.expect("path change").kind.as_str(),
            "APP_PATH_CHANGED"
        );

        // A copy outside the install root is a new application, so its rules
        // must not be re-pointed at the installed binary's path.
        resolver.get_or_create_app_id(&AppIdentity::program(
            r"C:\Users\me\Desktop\app.exe",
            "app.exe",
        ));
        assert_eq!(
            events.recv().await.expect("path change").kind.as_str(),
            "APP_PATH_CHANGED"
        );

        let calls = retargeter.calls.lock().expect("calls");
        assert_eq!(calls.len(), 1, "only the version move retargets");
        assert_eq!(calls[0].0, r"C:\Users\me\app-1.0\app.exe");
        assert_eq!(calls[0].1, r"C:\Users\me\app-2.0\app.exe");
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
    fn failed_version_move_retries_retarget_after_database_recovery() {
        let dir = tempdir().expect("tempdir");
        let (store, _hub, resolver) = fixture(dir.path());
        let retargeter = Arc::new(RecordingRetargeter::default());
        let retargeter_for_resolver: Arc<dyn AppRuleRetargeter> = retargeter.clone();
        let resolver = resolver.with_rule_retargeter(retargeter_for_resolver);
        let previous = r"C:\Users\me\app-1.0\app.exe";
        let updated = r"C:\Users\me\app-2.0\app.exe";
        let app_id = resolver.get_or_create_app_id(&AppIdentity::program(previous, "app.exe"));
        assert!(app_id > 0);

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
        assert!(retargeter.calls.lock().expect("calls").is_empty());

        db.execute_batch("DROP TRIGGER fail_application_move")
            .expect("remove update fault");
        assert_eq!(
            resolver.get_or_create_app_id(&AppIdentity::program(updated, "app.exe")),
            app_id
        );
        assert_eq!(
            retargeter.calls.lock().expect("calls").as_slice(),
            &[(previous.to_owned(), updated.to_owned())]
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
