//! Tests of the swap, by step, over one scriptable fake daemon service.

mod database;
mod image;
mod rollback;
mod swap;

use std::cell::{Cell, RefCell};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use semver::Version;

use super::image::{install_live, live_leftovers, same_contents};
use crate::service_control::{DaemonService, Proof, StoppedGuard};
use crate::state::{ApplyPhase, InstallState, PendingInstall};
use crate::test_support::add_client;
use crate::{UpdateError, UpdatePaths};

const DB: &str = "antiwire.libsql";
const WAL: &str = "antiwire.libsql-wal";

/// Records every call. Starting the `failing` version first migrates the
/// database, as a new daemon does, and then fails.
struct FakeDaemonService {
    data_dir: PathBuf,
    image: RefCell<PathBuf>,
    failing: Option<Version>,
    stop_fails: bool,
    verification_fails: bool,
    /// Whether a guard [`DaemonService::hold_stopped`] gave is still held.
    held: Rc<Cell<bool>>,
    calls: RefCell<Vec<String>>,
    state_path: PathBuf,
    /// The install state each started daemon read, as a daemon reads it
    /// once when it starts.
    read_at_start: RefCell<Vec<InstallState>>,
}

impl FakeDaemonService {
    /// A service that runs `running` from the live path, where a swap puts
    /// it if it is not there yet.
    fn new(paths: &UpdatePaths, running: &Version) -> Self {
        let live = paths.live_daemon_exe();
        if !same_contents(&live, &paths.daemon_exe(running)) {
            install_live(&paths.daemon_exe(running), &live).expect("swap");
        }
        Self::running(paths, live)
    }

    fn running(paths: &UpdatePaths, image: PathBuf) -> Self {
        Self {
            data_dir: paths.data_dir().to_path_buf(),
            state_path: paths.install_state(),
            image: RefCell::new(image),
            failing: None,
            stop_fails: false,
            verification_fails: false,
            held: Rc::default(),
            calls: RefCell::new(Vec::new()),
            read_at_start: RefCell::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.take()
    }

    /// "live", or "tree" for a daemon in a version's tree.
    fn place(image: &Path) -> &'static str {
        let in_tree = image.parent().is_some_and(|dir| dir.ends_with("daemon"));
        if in_tree { "tree" } else { "live" }
    }
}

impl DaemonService for FakeDaemonService {
    fn stop(&self, _timeout: Duration) -> Result<(), UpdateError> {
        self.calls.borrow_mut().push("stop".to_owned());
        if self.stop_fails {
            return Err(UpdateError::Service("it did not stop".into()));
        }
        Ok(())
    }

    fn hold_stopped(&self) -> Result<StoppedGuard, UpdateError> {
        /// The daemon lock: released when dropped.
        struct Lock(Rc<Cell<bool>>);
        impl Drop for Lock {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        if self.verification_fails {
            return Err(UpdateError::Service("DNS recovery blocked".into()));
        }
        self.held.set(true);
        Ok(Box::new(Lock(Rc::clone(&self.held))))
    }

    fn set_image(&self, daemon_exe: &Path, _data_dir: &Path) -> Result<(), UpdateError> {
        assert!(self.held.get(), "another process could open the database");
        *self.image.borrow_mut() = daemon_exe.to_path_buf();
        let call = format!("image {}", Self::place(daemon_exe));
        self.calls.borrow_mut().push(call);
        Ok(())
    }

    fn start_healthy(
        &self,
        proof: Proof,
        _start: Duration,
        _settle: Duration,
    ) -> Result<(), UpdateError> {
        assert!(!self.held.get(), "the daemon would wait for the lock");
        let image = self.image.borrow().clone();
        let version = fs::read_to_string(&image).expect("the image is there");
        // Only the version being installed is known to announce itself.
        assert!(proof == Proof::Running || version == new().to_string());
        let call = format!("start {} {version}", Self::place(&image));
        self.calls.borrow_mut().push(call);
        self.read_at_start
            .borrow_mut()
            .push(InstallState::load(&self.state_path).expect("read state at start"));
        if self.failing.as_ref().map(Version::to_string) == Some(version) {
            fs::write(self.data_dir.join(DB), b"migrated").expect("migrate db");
            fs::write(self.data_dir.join(WAL), b"wal").expect("write wal");
            return Err(UpdateError::Unhealthy("the new daemon exited".to_owned()));
        }
        Ok(())
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    paths: UpdatePaths,
}

fn version(text: &str) -> Version {
    Version::parse(text).expect("test version")
}

fn old() -> Version {
    version("1.0.0")
}

fn new() -> Version {
    version("1.1.0")
}

fn add_daemon(paths: &UpdatePaths, version: &Version) {
    let exe = paths.daemon_exe(version);
    fs::create_dir_all(exe.parent().expect("daemon dir")).expect("daemon dir");
    fs::write(exe, version.to_string()).expect("daemon exe");
    add_client(paths, version);
}

fn db(paths: &UpdatePaths) -> String {
    fs::read_to_string(paths.data_dir().join(DB)).expect("db")
}

fn set_db(paths: &UpdatePaths, content: &str) {
    fs::write(paths.data_dir().join(DB), content).expect("db");
}

/// The version the live executable holds. Checks that a swap left nothing
/// beside it.
fn live(paths: &UpdatePaths) -> Option<String> {
    let live = paths.live_daemon_exe();
    for path in live_leftovers(&live) {
        assert!(!path.exists(), "{} was left", path.display());
    }
    fs::read_to_string(live).ok()
}

/// Whether the junction the shortcut goes through leads to `version`.
#[cfg(windows)]
fn is_linked(paths: &UpdatePaths, version: &Version) -> bool {
    let target = fs::canonicalize(paths.current_link()).expect("link resolves");
    target == fs::canonicalize(paths.version_root(version)).expect("tree")
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("temp dir");
    let data = dir.path().join("data");
    fs::create_dir_all(&data).expect("data dir");
    let paths = UpdatePaths::new(&data, dir.path().join("install"));
    add_daemon(&paths, &old());
    add_daemon(&paths, &new());
    fs::copy(paths.daemon_exe(&old()), paths.live_daemon_exe()).expect("live daemon");
    fs::write(data.join(DB), b"schema-1").expect("db");
    Fixture { _dir: dir, paths }
}

fn fixture_in(state: &InstallState) -> Fixture {
    let fx = fixture();
    save(&fx.paths, state);
    fx
}

/// An install whose service still runs [`old`] from its version tree, with
/// a swap asked for, and [`new`] failing to start if `fails`.
fn versioned_fixture(fails: bool) -> (Fixture, FakeDaemonService) {
    let fx = fixture_in(&requested());
    fs::remove_file(fx.paths.live_daemon_exe()).expect("no live daemon yet");
    let service = FakeDaemonService {
        failing: fails.then(new),
        ..FakeDaemonService::running(&fx.paths, fx.paths.daemon_exe(&old()))
    };
    (fx, service)
}

fn pending(phase: ApplyPhase) -> PendingInstall {
    PendingInstall {
        request_id: "req-1".to_owned(),
        phase,
        ..PendingInstall::requested(new())
    }
}

/// [`old`] installed and a swap to [`new`] asked for.
fn requested() -> InstallState {
    InstallState {
        current: Some(old()),
        pending: Some(pending(ApplyPhase::Requested)),
        last_error: None,
    }
}

/// A swap to [`new`] that its helper took and did not finish.
fn interrupted() -> InstallState {
    InstallState {
        pending: Some(pending(ApplyPhase::Swapping)),
        ..requested()
    }
}

/// Whether `state` holds a rollback that is to be tried again.
fn is_rolling_back(state: &InstallState) -> bool {
    state.in_flight() && state.pending.as_ref().is_some_and(|it| it.rolling_back)
}

fn save(paths: &UpdatePaths, state: &InstallState) {
    state.store(&paths.install_state()).expect("save state");
}
