//! Applying a requested install, and finishing one its helper left.

use std::fs;

#[cfg(windows)]
use super::is_linked;
use super::{
    FakeDaemonService, add_daemon, db, fixture, fixture_in, interrupted, live, new, old, pending,
    save, version, versioned_fixture,
};
use crate::UpdateError;
use crate::apply::database::backup_database;
use crate::apply::{ImageInstall, apply, finalize, recover};
#[cfg(windows)]
use crate::service_control::DaemonService as _;
use crate::state::{ApplyPhase, InstallState};
use crate::test_support::load;

#[test]
fn success_commits_state_and_removes_stale_trees() {
    let fx = fixture();
    let paths = &fx.paths;
    add_daemon(paths, &version("0.9.0"));
    fs::create_dir_all(paths.incoming(&new())).expect("incoming");
    save(
        paths,
        &InstallState {
            current: Some(old()),
            pending: Some(pending(ApplyPhase::Requested)),
            last_error: Some("an earlier failure".to_owned()),
        },
    );
    let service = FakeDaemonService::new(paths, &old());

    apply(paths, &new(), "req-1", &service).expect("apply");

    assert_eq!(service.calls(), ["stop", "image live", "start live 1.1.0"]);
    // The new daemon reads the state while the swap is still in flight.
    assert!(service.read_at_start.borrow()[0].names_installed(&new()));
    assert_eq!(
        load(paths),
        InstallState {
            current: Some(new()),
            pending: None,
            last_error: None,
        }
    );
    assert!(!paths.version_root(&version("0.9.0")).exists());
    assert!(!paths.version_root(&old()).exists());
    assert_eq!(live(paths).as_deref(), Some("1.1.0"));
    assert!(!paths.incoming(&new()).exists());
    assert!(!paths.db_backup(&new()).exists());
    // The shortcut's link now leads into the new tree.
    #[cfg(windows)]
    assert_eq!(
        fs::canonicalize(paths.current_link()).expect("link resolves"),
        fs::canonicalize(paths.version_root(&new())).expect("new tree")
    );
}

/// The new daemon tells the client to reopen once the swap is recorded as
/// finished, so the new client has to be in place by then. Recording is
/// made to fail here to show which came first.
#[cfg(windows)]
#[test]
fn the_new_client_is_in_place_before_the_swap_is_recorded() {
    let fx = fixture();
    let paths = &fx.paths;
    save(
        paths,
        &InstallState {
            current: Some(old()),
            pending: Some(pending(ApplyPhase::Requested)),
            last_error: None,
        },
    );
    let fake = FakeDaemonService::new(paths, &old());
    let state_path = paths.install_state();
    let service = crate::test_support::OnStart {
        inner: &fake,
        start: |proof, start, settle| {
            fake.start_healthy(proof, start, settle)?;
            fs::remove_file(&state_path).expect("remove state");
            fs::create_dir(&state_path).expect("block the state file");
            Ok(())
        },
    };

    apply(paths, &new(), "req-1", &service).expect_err("the record cannot be written");

    assert_eq!(
        fs::canonicalize(paths.current_link()).expect("link resolves"),
        fs::canonicalize(paths.version_root(&new())).expect("new tree")
    );
}

#[test]
fn mismatched_request_id_is_refused_without_touching_the_service() {
    let fx = fixture();
    let paths = &fx.paths;
    let state = InstallState {
        current: Some(old()),
        pending: Some(pending(ApplyPhase::Requested)),
        last_error: None,
    };
    save(paths, &state);
    let service = FakeDaemonService::new(paths, &old());

    let error = apply(paths, &new(), "not-the-request", &service).expect_err("refused");

    assert!(matches!(error, UpdateError::NoRequest));
    assert!(service.calls.borrow().is_empty());
    assert_eq!(load(paths), state);
}

#[test]
fn a_request_already_swapping_is_not_applied_again() {
    let fx = fixture();
    let paths = &fx.paths;
    save(
        paths,
        &InstallState {
            current: Some(old()),
            pending: Some(pending(ApplyPhase::Swapping)),
            last_error: None,
        },
    );
    let service = FakeDaemonService::new(paths, &old());

    let error = apply(paths, &new(), "req-1", &service).expect_err("refused");

    assert!(matches!(error, UpdateError::NoRequest));
    assert!(service.calls.borrow().is_empty());
}

#[test]
fn missing_daemon_exe_fails_before_the_service_is_touched() {
    let fx = fixture();
    let paths = &fx.paths;
    fs::remove_file(paths.daemon_exe(&new())).expect("remove exe");
    save(
        paths,
        &InstallState {
            current: Some(old()),
            pending: Some(pending(ApplyPhase::Requested)),
            last_error: None,
        },
    );
    let service = FakeDaemonService::new(paths, &old());

    let error = apply(paths, &new(), "req-1", &service).expect_err("missing exe");

    assert!(matches!(error, UpdateError::Io { .. }));
    assert!(service.calls.borrow().is_empty());
    let state = load(paths);
    assert_eq!(state.pending, None);
    assert!(state.last_error.is_some());
}

#[test]
fn an_install_from_before_the_live_path_moves_to_it() {
    let (fx, service) = versioned_fixture(false);
    apply(&fx.paths, &new(), "req-1", &service).expect("apply");
    assert_eq!(service.calls(), ["stop", "image live", "start live 1.1.0"]);
    assert_eq!(live(&fx.paths).as_deref(), Some("1.1.0"));
}

/// The machine lost power before the helper recorded the new version.
#[test]
fn recovery_keeps_a_new_version_only_if_it_works() {
    let rolled_back = ["start live 1.1.0", "stop", "image live", "start live 1.0.0"];
    for (failing, calls, current) in [
        (None, &rolled_back[..1], new()),
        (Some(new()), &rolled_back[..], old()),
    ] {
        let fx = fixture_in(&interrupted());
        let paths = &fx.paths;
        backup_database(paths, &new()).expect("back up");
        let service = FakeDaemonService {
            failing,
            ..FakeDaemonService::new(paths, &new())
        };

        recover(paths, &new(), &service).expect("recover");

        assert_eq!(service.calls(), calls);
        assert_eq!(db(paths), "schema-1");
        let state = load(paths);
        assert_eq!((state.current, state.pending), (Some(current), None));
    }
}

#[test]
fn a_swap_its_helper_never_recorded_is_finished_once() {
    let fx = fixture_in(&interrupted());
    let paths = &fx.paths;
    backup_database(paths, &new()).expect("back up");

    finalize(&ImageInstall, paths, &new()).expect("finalize");

    let state = load(paths);
    assert_eq!((state.current, state.pending), (Some(new()), None));
    assert!(!paths.db_backup(&new()).exists());
    #[cfg(windows)]
    assert!(is_linked(paths, &new()));
    let again = finalize(&ImageInstall, paths, &new());
    assert!(matches!(again, Err(UpdateError::NoRequest)));
}

#[test]
fn recover_with_nothing_to_roll_back_makes_no_service_calls() {
    let fx = fixture();
    let paths = &fx.paths;
    let service = FakeDaemonService::new(paths, &old());

    save(
        paths,
        &InstallState {
            current: Some(old()),
            pending: None,
            last_error: None,
        },
    );
    recover(paths, &old(), &service).expect("no pending");

    save(
        paths,
        &InstallState {
            current: Some(old()),
            pending: Some(pending(ApplyPhase::Requested)),
            last_error: None,
        },
    );
    recover(paths, &old(), &service).expect("requested but not started");

    assert!(service.calls.borrow().is_empty());
}
