//! Accepting an install, carrying it out, and the handoff to the helper.

use std::sync::Arc;

use semver::Version;

use super::{
    RecordingLauncher, Serving, manifest_for, offer, store_pending, supported, temp_paths,
    test_trust,
};
use crate::UpdateError;
use crate::channel::Channel;
use crate::manifest::Manifest;
use crate::service::{Release, UpdateService, UpdateSupport};
use crate::state::{ApplyPhase, InstallState};
use crate::status::UpdateState;

#[test]
fn request_refused_when_unsupported() {
    let service = UpdateService::new(
        UpdateSupport::Unsupported {
            reason: "this is a development build".to_owned(),
            trust: None,
        },
        Arc::new(RecordingLauncher::default()),
    );
    assert!(matches!(
        service.request_install("0.3.0"),
        Err(UpdateError::Unsupported(_))
    ));
}

#[test]
fn request_refused_for_other_version() {
    let (_dir, paths) = temp_paths();
    let service = UpdateService::new(supported(&paths), Arc::new(RecordingLauncher::default()));
    service.inner.lock().available = Some(Release::Tree(manifest_for(
        &Version::new(0, 3, 0),
        b"a",
        b"b",
    )));

    assert!(matches!(
        service.request_install("0.4.0"),
        Err(UpdateError::VersionMismatch { .. })
    ));
    assert!(matches!(
        service.request_install("not a version"),
        Err(UpdateError::VersionMismatch { .. })
    ));
}

#[test]
fn request_refused_while_installing() {
    let (_dir, paths) = temp_paths();
    let service = UpdateService::new(supported(&paths), Arc::new(RecordingLauncher::default()));
    {
        let mut inner = service.inner.lock();
        inner.available = Some(Release::Tree(manifest_for(
            &Version::new(0, 3, 0),
            b"a",
            b"b",
        )));
        inner.checked_channel = Some(Channel::Stable);
        inner.installing = true;
    }

    assert!(matches!(
        service.request_install("0.3.0"),
        Err(UpdateError::AlreadyInstalling)
    ));
}

/// Whatever this daemon remembers, or has given up waiting for.
#[test]
fn an_install_is_refused_whenever_another_may_be_in_flight() {
    let (_dir, paths) = temp_paths();
    let serving = Serving::new(&paths);
    offer(&serving.service, "0.4.0");
    let refused = || {
        serving
            .service
            .request_install("0.4.0")
            .expect_err("refused")
    };
    *serving.lock_free.lock() = false;
    assert!(matches!(refused(), UpdateError::AlreadyInstalling));

    *serving.lock_free.lock() = true;
    store_pending(&paths, ApplyPhase::Swapping);
    assert!(matches!(refused(), UpdateError::AlreadyInstalling));
    assert!(serving.installing());

    std::fs::remove_file(paths.install_state()).expect("remove state");
    serving.service.inner.lock().swapping = false;
    std::fs::create_dir(paths.install_state()).expect("block the state file");
    assert!(matches!(refused(), UpdateError::Io { .. }));
}

/// An install that fails before the helper starts leaves no download.
#[tokio::test]
async fn a_failed_install_removes_its_download() {
    let (_dir, paths) = temp_paths();
    let service = UpdateService::new(supported(&paths), Arc::new(RecordingLauncher::default()));
    let version = Version::new(0, 3, 0);
    // Left by an earlier attempt that got as far as verifying the files.
    let verified = paths.verified(&version);
    std::fs::create_dir_all(&verified).expect("verified dir");
    std::fs::write(verified.join("antiwire-ui.zip"), b"client").expect("verified file");
    service.inner.lock().installing = true;
    // No files for this platform, so the install fails before it downloads.
    let release = Release::Tree(Manifest {
        version: version.clone(),
        notes: String::new(),
        files: Vec::new(),
    });

    Arc::clone(&service)
        .run_install(paths.clone(), test_trust(), release)
        .await;

    assert!(!verified.exists());
    assert!(!paths.incoming(&version).exists());
    assert_eq!(service.status().state, UpdateState::Failed);
}

/// An install stopped by shutdown is not recorded as a failure.
#[tokio::test]
async fn shutdown_stops_an_install_without_a_failure() {
    let (_dir, paths) = temp_paths();
    let service = UpdateService::new(supported(&paths), Arc::new(RecordingLauncher::default()));
    service.inner.lock().installing = true;
    service.stopping.cancel();
    let release = Release::Tree(Manifest {
        version: Version::new(0, 3, 0),
        notes: String::new(),
        files: Vec::new(),
    });

    Arc::clone(&service)
        .run_install(paths.clone(), test_trust(), release)
        .await;

    let state = InstallState::load(&paths.install_state()).expect("state");
    assert_eq!(state.last_error, None);
    assert_eq!(service.status().state, UpdateState::Installing);
}

#[test]
fn unclaimed_request_ends_installing_with_an_error() {
    let (_dir, paths) = temp_paths();
    let service = UpdateService::new(supported(&paths), Arc::new(RecordingLauncher::default()));
    store_pending(&paths, ApplyPhase::Requested);
    service.inner.lock().installing = true;

    service.reconcile_after_handoff(&paths);

    let status = service.status();
    assert_eq!(status.state, UpdateState::Failed);
    assert!(status.detail.contains("did not start the install"));
    let state = InstallState::load(&paths.install_state()).expect("state");
    assert_eq!(state.pending, None);
}

/// The helper took the request but never stopped this daemon: it died or
/// hung after recording the swap.
#[test]
fn a_swap_whose_helper_never_stopped_the_daemon_goes_to_recovery() {
    let (_dir, paths) = temp_paths();
    let launcher = Arc::new(RecordingLauncher::default());
    let service = UpdateService::new(supported(&paths), launcher.clone());
    store_pending(&paths, ApplyPhase::Swapping);
    service.inner.lock().installing = true;

    service.reconcile_after_handoff(&paths);

    assert_eq!(*launcher.recovers.lock(), 1);
    assert_eq!(service.status().state, UpdateState::Installing);
    let state = InstallState::load(&paths.install_state()).expect("state");
    assert!(state.pending.is_some(), "the swap is left to the helpers");

    // The recovery rolls the swap back and records why.
    InstallState {
        last_error: Some("the swap to 0.3.0 was interrupted".to_owned()),
        ..InstallState::default()
    }
    .store(&paths.install_state())
    .expect("store");
    let status = service.status();
    assert_eq!(status.state, UpdateState::Failed);
    assert_eq!(status.detail, "the swap to 0.3.0 was interrupted");
}

#[test]
fn an_unreadable_install_state_ends_installing() {
    let (_dir, paths) = temp_paths();
    let service = UpdateService::new(supported(&paths), Arc::new(RecordingLauncher::default()));
    std::fs::create_dir(paths.install_state()).expect("block the state file");
    service.inner.lock().installing = true;

    service.reconcile_after_handoff(&paths);

    assert_eq!(service.status().state, UpdateState::Failed);
}
