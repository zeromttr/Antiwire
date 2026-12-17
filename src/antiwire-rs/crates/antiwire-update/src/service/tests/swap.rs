//! Following a swap, recovering one, and removing old versions.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use semver::Version;

use super::{
    RecordingLauncher, Serving, offer, store_pending, store_state, store_swap, supported,
    temp_paths,
};
use crate::service::swap::{PRUNE_EVERY, SWAP_POLL, SWAP_RETRY, SwapWatch, recovery_helper};
use crate::service::{UpdateService, recover_interrupted_install};
use crate::service_control::SETTLE_TIME;
use crate::state::{ApplyPhase, InstallState, PendingInstall};
use crate::status::UpdateState;
use crate::test_support::{add_client, load};
use crate::version::product_version;
use crate::{UpdateError, UpdatePaths, readiness};

#[test]
fn a_swap_in_flight_at_start_up_is_handed_to_the_recovery_helper() {
    let (_dir, paths) = temp_paths();
    for rolling_back in [false, true] {
        store_swap(&paths, Version::new(0, 3, 0), rolling_back);
        let launcher = RecordingLauncher::default();

        recover_interrupted_install(paths.data_dir(), &launcher);

        assert_eq!(*launcher.recovers.lock(), 1, "rolling_back={rolling_back}");
    }
}

#[test]
fn only_a_swap_in_flight_starts_the_recovery_helper() {
    let (_dir, paths) = temp_paths();
    let launcher = RecordingLauncher::default();
    recover_interrupted_install(paths.data_dir(), &launcher);
    store_pending(&paths, ApplyPhase::Requested);
    recover_interrupted_install(paths.data_dir(), &launcher);

    assert_eq!(*launcher.recovers.lock(), 0);
}

#[test]
fn requested_install_is_dropped_on_start() {
    let (_dir, paths) = temp_paths();
    store_pending(&paths, ApplyPhase::Requested);

    let launcher = Arc::new(RecordingLauncher::default());
    let service = UpdateService::new(supported(&paths), launcher.clone());

    assert_eq!(*launcher.recovers.lock(), 0);
    assert!(service.status().detail.contains("press Install"));
    let state = InstallState::load(&paths.install_state()).expect("state");
    assert_eq!(state.pending, None);
}

#[test]
fn the_recovery_helper_runs_from_the_version_tree_when_it_can() {
    let (_dir, paths) = temp_paths();
    let live = paths.live_daemon_exe();
    let staged = paths.daemon_exe(&product_version());
    let helper = |running: &Path| recovery_helper(paths.data_dir(), running.to_path_buf());
    assert_eq!(
        helper(Path::new("antiwire-daemon")),
        Path::new("antiwire-daemon")
    );
    assert_eq!(helper(&live), live);
    std::fs::create_dir_all(staged.parent().expect("parent")).expect("tree");
    std::fs::write(&staged, b"daemon").expect("staged daemon");
    assert_eq!(helper(&live), staged);
}

/// A daemon a swap started reports `Installing`, so the client does not ask
/// to be reopened before the swap ends, and refuses another install.
#[test]
fn a_daemon_started_during_a_swap_reports_installing_until_it_ends() {
    let (_dir, paths) = temp_paths();
    store_pending(&paths, ApplyPhase::Swapping);
    let launcher = Arc::new(RecordingLauncher::default());
    let service = UpdateService::new(supported(&paths), launcher.clone());
    offer(&service, "0.4.0");

    assert_eq!(service.status().state, UpdateState::Installing);
    assert!(matches!(
        service.request_install("0.4.0"),
        Err(UpdateError::AlreadyInstalling)
    ));
    assert_eq!(
        *launcher.recovers.lock(),
        0,
        "recovery is started before the service is built"
    );

    // The helper records the swap as finished.
    InstallState {
        current: Some(Version::new(0, 3, 0)),
        ..InstallState::default()
    }
    .store(&paths.install_state())
    .expect("store");
    assert_eq!(service.status().state, UpdateState::Available);
}

#[test]
fn a_daemon_restarted_by_a_rollback_shows_why_once_it_ends() {
    let (_dir, paths) = temp_paths();
    store_pending(&paths, ApplyPhase::Swapping);
    let service = UpdateService::new(supported(&paths), Arc::new(RecordingLauncher::default()));
    assert_eq!(service.status().state, UpdateState::Installing);

    InstallState {
        last_error: Some("the new version did not start correctly".to_owned()),
        ..InstallState::default()
    }
    .store(&paths.install_state())
    .expect("store");

    let status = service.status();
    assert_eq!(status.state, UpdateState::Failed);
    assert_eq!(status.detail, "the new version did not start correctly");
}

/// A scanner can hold the file for a moment.
#[test]
fn a_swap_is_still_followed_after_its_state_could_not_be_read() {
    let (_dir, paths) = temp_paths();
    store_pending(&paths, ApplyPhase::Swapping);
    let service = UpdateService::new(supported(&paths), Arc::new(RecordingLauncher::default()));
    std::fs::remove_file(paths.install_state()).expect("remove state");
    std::fs::create_dir(paths.install_state()).expect("block the state file");
    assert_eq!(service.status().state, UpdateState::Installing);

    std::fs::remove_dir(paths.install_state()).expect("unblock the state file");
    store_state(&paths, &InstallState::default());
    assert_ne!(service.status().state, UpdateState::Installing);
}

#[test]
fn a_swap_is_left_to_the_helper_that_holds_its_lock() {
    let (_dir, paths) = temp_paths();
    store_swap(&paths, product_version(), false);
    let serving = Serving::new(&paths);
    *serving.lock_free.lock() = false;

    assert_eq!(serving.follow_for(SETTLE_TIME + SWAP_RETRY * 3), 0);
    assert!(serving.installing() && load(&paths).in_flight());
}

#[test]
fn the_new_version_finishes_a_swap_its_helper_left() {
    let (_dir, paths) = temp_paths();
    add_client(&paths, &product_version());
    store_swap(&paths, product_version(), false);
    let mut serving = Serving::new(&paths);
    drop(serving.announced.take());
    serving.follow_for(SETTLE_TIME + SWAP_RETRY * 3);
    assert!(serving.installing(), "it has not shown that it works");

    serving.announced = readiness::Announcement::publish(paths.data_dir()).ok();
    serving.follow_for(SETTLE_TIME.checked_sub(SWAP_POLL).expect("settle time"));
    assert!(serving.installing());

    assert_eq!(serving.follow_for(SETTLE_TIME), 0, "nothing to roll back");
    assert!(!serving.installing());
    let state = load(&paths);
    assert_eq!(
        (state.current, state.pending),
        (Some(product_version()), None)
    );
}

#[cfg(any(windows, target_os = "macos"))]
#[test]
fn a_swap_whose_client_cannot_be_put_in_place_goes_to_recovery() {
    let (_dir, paths) = temp_paths();
    store_swap(&paths, product_version(), false);
    let before = load(&paths);

    assert_eq!(Serving::new(&paths).follow_for(SETTLE_TIME), 1);
    assert_eq!(load(&paths), before);
}

/// A rollback that failed can leave the new version running. It looks
/// healthy, but its database or files may not all be its own.
#[test]
fn another_version_or_a_failed_rollback_goes_to_recovery() {
    for (version, rolling_back) in [(Version::new(0, 3, 0), false), (product_version(), true)] {
        let (_dir, paths) = temp_paths();
        store_swap(&paths, version, rolling_back);
        let before = load(&paths);
        let serving = Serving::new(&paths);

        // The one started with the daemon gets its chance first.
        let first = SWAP_RETRY.checked_sub(SWAP_POLL).expect("retry time");
        assert_eq!(serving.follow_for(first), 0);
        assert_eq!(serving.follow_for(SWAP_RETRY * 2), 2);
        assert!(serving.installing());
        assert_eq!(load(&paths), before);
    }
}

/// This version installed and recorded, beside the tree of 0.0.1, which is
/// the returned path.
fn updated() -> (tempfile::TempDir, UpdatePaths, PathBuf) {
    let (dir, paths) = temp_paths();
    let old = paths.version_root(&Version::new(0, 0, 1));
    for tree in [&old, &paths.version_root(&product_version())] {
        std::fs::create_dir_all(tree).expect("tree");
    }
    store_state(&paths, &InstallState::installed(product_version()));
    (dir, paths, old)
}

#[test]
fn old_versions_stay_while_anything_may_need_them() {
    let (_dir, paths, old) = updated();
    let mut serving = Serving::new(&paths);
    let kept = |serving: &Serving, why: &str| {
        serving.service.prune_old_versions();
        assert!(old.exists(), "{why}");
    };
    let recorded = load(&paths);
    let mut pending = recorded.clone();
    pending.pending = Some(PendingInstall::requested(Version::new(9, 9, 9)));
    store_state(&paths, &pending);
    kept(&serving, "an install is pending");
    store_state(&paths, &InstallState::installed(Version::new(0, 0, 1)));
    kept(&serving, "another version is recorded");
    store_state(&paths, &recorded);
    *serving.lock_free.lock() = false;
    kept(&serving, "a helper or an installer is at work");
    *serving.lock_free.lock() = true;
    serving.service.inner.lock().installing = true;
    kept(&serving, "an install is being staged");
    serving.service.inner.lock().installing = false;
    drop(serving.announced.take());
    kept(&serving, "it does not serve its clients");

    serving.announced = readiness::Announcement::publish(paths.data_dir()).ok();
    serving.service.prune_old_versions();
    assert!(!old.exists(), "nothing needs them any more");
    assert!(paths.version_root(&product_version()).exists());
    assert!(serving.service.inner.lock().pruned);
}

/// The old client is still exiting when its daemon's swap ends.
#[test]
fn old_versions_are_looked_for_several_times_right_after_a_swap() {
    let (_dir, paths) = temp_paths();
    store_swap(&paths, product_version(), false);
    let serving = Serving::new(&paths);
    let mut watch = SwapWatch::default();
    let mut due = || {
        serving.service.follow_swap(&mut watch, Instant::now());
        watch.prune_due()
    };
    assert!(!due() && !due(), "the swap is in flight");

    store_state(&paths, &InstallState::installed(product_version()));
    let polls: Vec<u32> = (1..=PRUNE_EVERY).filter(|_| due()).collect();
    assert_eq!(polls, [1, 2, 3, 4, PRUNE_EVERY]);
}

/// The client of the old version runs from its tree until it is restarted, and
/// loads some of its files only when it needs them.
#[cfg(windows)]
#[test]
fn a_version_in_use_is_tried_again() {
    use std::os::windows::fs::OpenOptionsExt as _;

    let (_dir, paths, old) = updated();
    let client = paths.client_exe(&Version::new(0, 0, 1));
    let resource = client.with_file_name("a-resource.pak");
    std::fs::create_dir_all(client.parent().expect("ui")).expect("ui");
    std::fs::write(&client, b"client").expect("client");
    std::fs::write(&resource, b"loaded later").expect("resource");
    // Like a running executable, it cannot be deleted.
    let in_use = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&client)
        .expect("open the old client");
    let serving = Serving::new(&paths);

    serving.service.prune_old_versions();
    assert!(client.exists() && resource.exists());
    drop(in_use);
    serving.service.prune_old_versions();
    assert!(!old.exists());
}
