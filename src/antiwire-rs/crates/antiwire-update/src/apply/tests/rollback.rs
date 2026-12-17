//! Going back to the previous version, and giving up on it.

use std::fs;
use std::path::Path;

use semver::Version;

#[cfg(windows)]
use super::is_linked;
use super::{
    DB, FakeDaemonService, WAL, add_daemon, db, fixture, fixture_in, interrupted, is_rolling_back,
    live, new, old, pending, requested, save, set_db, versioned_fixture,
};
use crate::apply::database::backup_database;
use crate::apply::files::with_suffix;
#[cfg(windows)]
use crate::apply::image::point_current_link;
use crate::apply::image::{NEW, OLD, install_live};
use crate::apply::rollback::roll_back;
use crate::apply::{ImageInstall, apply, finalize, recover};
use crate::state::{ApplyPhase, InstallState};
use crate::test_support::load;
use crate::{UpdateError, UpdatePaths};

#[test]
fn failed_start_restores_database_and_previous_image() {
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
    let service = FakeDaemonService {
        failing: Some(new()),
        ..FakeDaemonService::new(paths, &old())
    };

    let error = apply(paths, &new(), "req-1", &service).expect_err("start fails");

    assert!(matches!(error, UpdateError::Unhealthy(_)));
    assert_eq!(
        *service.calls.borrow(),
        [
            ["stop", "image live", "start live 1.1.0"],
            ["stop", "image live", "start live 1.0.0"],
        ]
        .concat()
    );
    let data = paths.data_dir();
    assert_eq!(fs::read(data.join(DB)).expect("db"), b"schema-1");
    assert!(
        !paths.db_backup(&new()).exists(),
        "the restored backup is deleted"
    );
    assert!(
        !data.join(WAL).exists(),
        "wal absent before the swap must go"
    );
    let state = load(paths);
    assert_eq!(state.current, Some(old()));
    assert_eq!(live(paths).as_deref(), Some("1.0.0"));
    assert!(!paths.version_root(&new()).exists());
    assert!(paths.version_root(&old()).exists());
    assert_eq!(state.pending, None);
    assert_eq!(
        state.last_error.as_deref(),
        Some("the new version did not start correctly: the new daemon exited")
    );
    // The previous version reads why when it starts, and a rollback cut
    // short after that is still recovered.
    let read_at_start = service.read_at_start.borrow();
    let restarted = read_at_start.last().expect("the previous version started");
    assert_eq!(restarted.last_error, state.last_error);
    assert!(is_rolling_back(restarted));
}

#[test]
fn recover_with_a_swap_in_progress_rolls_back() {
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
    let backup = paths.db_backup(&new());
    fs::create_dir_all(&backup).expect("backup");
    fs::write(backup.join(DB), b"schema-1").expect("backup db");
    fs::write(paths.data_dir().join(DB), b"migrated").expect("migrated db");
    // The interrupted swap had already pointed the service at the new tree.
    let service = FakeDaemonService::new(paths, &new());

    recover(paths, &old(), &service).expect("recover");

    assert_eq!(service.calls(), ["stop", "image live", "start live 1.0.0"]);
    assert_eq!(
        fs::read(paths.data_dir().join(DB)).expect("db"),
        b"schema-1"
    );
    assert!(!backup.exists(), "the restored backup is deleted");
    let state = load(paths);
    assert_eq!(state.current, Some(old()));
    assert_eq!(state.pending, None);
}

#[test]
fn recover_without_a_backup_leaves_the_database_alone() {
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

    recover(paths, &old(), &service).expect("recover");

    assert_eq!(
        fs::read(paths.data_dir().join(DB)).expect("db"),
        b"schema-1"
    );
    assert_eq!(load(paths).pending, None);
}

#[test]
fn a_service_that_is_not_confirmed_stopped_restarts_without_replacing_the_database() {
    for (stop_fails, why) in [(true, "did not stop"), (false, "DNS recovery blocked")] {
        let fx = fixture_in(&requested());
        let paths = &fx.paths;
        let service = FakeDaemonService {
            stop_fails,
            verification_fails: !stop_fails,
            ..FakeDaemonService::new(paths, &old())
        };
        apply(paths, &new(), "req-1", &service).expect_err(why);
        assert_eq!(service.calls(), ["stop", "start live 1.0.0"]);
        let state = load(paths);
        assert_eq!(state.pending, None);
        assert!(state.last_error.as_ref().expect("why").contains(why));
        // The resumed daemon does not wait for the swap.
        assert_eq!(service.read_at_start.take(), [state]);

        save(paths, &interrupted());
        backup_database(paths, &new()).expect("back up");
        set_db(paths, "live");
        recover(paths, &old(), &service).expect_err(why);
        assert!(is_rolling_back(&load(paths)));
        assert!(paths.db_backup(&new()).exists());
        assert_eq!(db(paths), "live");
    }
}

/// Either daemon would open a database that is not its own.
#[test]
fn a_database_that_cannot_be_restored_stops_the_rollback_there() {
    let fx = fixture_in(&interrupted());
    let paths = &fx.paths;
    // A copy without its main file, as a damaged disk would leave it.
    let backup = paths.db_backup(&new());
    fs::create_dir_all(&backup).expect("backup");
    fs::write(backup.join(WAL), b"wal").expect("backup wal");
    set_db(paths, "migrated");
    let service = FakeDaemonService::new(paths, &new());

    // Then the machine restarts, and the new version comes up on what is there.
    for running in [old(), new()] {
        recover(paths, &running, &service).expect_err("no database to restore");

        assert_eq!(service.calls(), ["stop"]);
        assert!(backup.exists(), "the copy is kept");
        assert_eq!(db(paths), "migrated", "the live database is untouched");
        assert!(!paths.data_dir().join(WAL).exists());
        let state = load(paths);
        assert!(is_rolling_back(&state));
        assert_eq!(state.current, Some(old()));
        assert!(state.last_error.unwrap().contains("could not be restored"));
    }
    let recorded = finalize(&ImageInstall, paths, &new());
    assert!(matches!(recorded, Err(UpdateError::NoRequest)));
}

/// Undoing it unrecorded could leave half a database that the next
/// recovery would take for a finished install's.
#[test]
fn a_rollback_that_cannot_be_recorded_undoes_nothing() {
    let fx = fixture();
    let paths = &fx.paths;
    backup_database(paths, &new()).expect("back up");
    set_db(paths, "migrated");
    fs::create_dir(paths.install_state()).expect("block the state file");
    let fake = FakeDaemonService::new(paths, &new());
    let service = crate::test_support::OnStart {
        inner: &fake,
        start: |_, _, _| Ok(()),
    };
    let cause = UpdateError::Unhealthy("it crashed".to_owned());

    roll_back(&ImageInstall, paths, &mut interrupted(), &service, &cause)
        .expect_err("not recorded");

    assert_eq!(fake.calls(), [""; 0]);
    assert!(paths.db_backup(&new()).exists());
    assert_eq!(db(paths), "migrated");
}

/// The new version keeps running; asking for the missing one again and
/// again would only restart it.
#[test]
fn a_rollback_to_a_version_that_is_gone_is_given_up_at_once() {
    let fx = fixture_in(&interrupted());
    let paths = &fx.paths;
    fs::remove_dir_all(paths.version_root(&old())).expect("remove old tree");
    let service = FakeDaemonService::new(paths, &new());
    fs::remove_file(with_suffix(&paths.live_daemon_exe(), OLD)).expect("remove old daemon");

    recover(paths, &old(), &service).expect_err("nothing to go back to");

    assert_eq!(service.calls(), ["stop", "start live 1.1.0"]);
    let state = load(paths);
    assert_eq!(state.pending, None);
    assert!(state.last_error.expect("why").contains("is missing"));
}

#[test]
fn a_rollback_that_keeps_failing_is_given_up() {
    let fx = fixture_in(&interrupted());
    let paths = &fx.paths;
    backup_database(paths, &new()).expect("back up");
    let service = FakeDaemonService {
        stop_fails: true,
        ..FakeDaemonService::new(paths, &new())
    };

    let mut attempts = 0;
    while load(paths).pending.is_some() {
        attempts += 1;
        assert!(attempts < 100, "it is never given up");
        recover(paths, &old(), &service).expect_err("the service does not stop");
    }

    assert!(attempts > 1, "a failure that may pass is tried again");
    assert!(!paths.db_backup(&new()).exists());
    let kept = paths.db_recovery().join("1.1.0.unrestored-1");
    assert_eq!(fs::read(kept.join(DB)).expect("kept"), b"schema-1");
    let reason = load(paths).last_error.expect("why");
    assert!(reason.contains("did not stop"));
}

/// A crash or power cut during the last attempt leaves it counted.
#[test]
fn an_attempt_cut_short_still_counts() {
    let mut state = interrupted();
    state.last_error = Some("the first reason".to_owned());
    state.pending.as_mut().expect("pending").recoveries = u32::MAX;
    let fx = fixture_in(&state);
    let service = FakeDaemonService::new(&fx.paths, &new());

    let error = recover(&fx.paths, &old(), &service).expect_err("given up");

    assert!(matches!(error, UpdateError::NoRollback(_)));
    assert_eq!(service.calls(), [""; 0]);
    state.pending = None;
    assert_eq!(load(&fx.paths), state);
}

/// A helper cut short after it published the new client and before it
/// recorded the swap.
#[cfg(windows)]
#[test]
fn a_rollback_puts_the_previous_client_back() {
    let fx = fixture_in(&interrupted());
    let paths = &fx.paths;
    point_current_link(&paths.current_link(), &paths.version_root(&new())).expect("published");
    recover(paths, &old(), &FakeDaemonService::new(paths, &new())).expect("recover");
    assert!(is_linked(paths, &old()));
}

/// A committed update whose client was not replaced would have the old client
/// restart itself again and again.
#[cfg(any(windows, target_os = "macos"))]
#[test]
fn a_client_that_cannot_be_put_in_place_rolls_the_install_back() {
    type Install = fn(&UpdatePaths, &FakeDaemonService) -> Result<(), UpdateError>;
    let cases: [(InstallState, Version, Install); 2] = [
        (requested(), old(), |paths, service| {
            let error = apply(paths, &new(), "req-1", service).expect_err("not published");
            assert!(matches!(error, UpdateError::Unhealthy(_)));
            Ok(())
        }),
        (interrupted(), new(), |paths, service| {
            let recorded = finalize(&ImageInstall, paths, &new());
            assert!(matches!(recorded, Err(UpdateError::Unhealthy(_))));
            assert_eq!(load(paths), interrupted());
            recover(paths, &new(), service)
        }),
    ];
    for (state, running, install) in cases {
        let fx = fixture_in(&state);
        let paths = &fx.paths;
        #[cfg(windows)]
        {
            point_current_link(&paths.current_link(), &paths.version_root(&old())).expect("link");
            // In the way of the next link, also of the one the rollback makes.
            let blocked = with_suffix(&paths.current_link(), NEW).join("file");
            fs::create_dir_all(blocked).expect("block the link");
        }
        #[cfg(target_os = "macos")]
        for version in [old(), new()] {
            fs::remove_dir(paths.client_exe(&version)).expect("remove the bundle");
        }
        let service = FakeDaemonService::new(paths, &running);

        install(paths, &service).expect("rolled back");

        let calls = service.calls();
        let rolled_back = ["start live 1.1.0", "stop", "image live", "start live 1.0.0"];
        assert_eq!(calls[calls.len() - 4..], rolled_back);
        assert_eq!(db(paths), "schema-1");
        assert_eq!(live(paths).as_deref(), Some("1.0.0"));
        let state = load(paths);
        assert_eq!((state.current, state.pending), (Some(old()), None));
        #[cfg(windows)]
        assert!(is_linked(paths, &old()));
    }
}

/// The versions released before the live path do not recognize it, and
/// would refuse every later update if a rollback left them there.
#[test]
fn a_failed_move_to_the_live_path_goes_back_to_the_version_tree() {
    // Left by a failed install whose own helper rolled back to the tree.
    for left in [None, Some("1.0.9")] {
        let (fx, service) = versioned_fixture(true);
        let paths = &fx.paths;
        if let Some(left) = left {
            fs::write(paths.live_daemon_exe(), left).expect("live daemon");
        }
        apply(paths, &new(), "req-1", &service).expect_err("start fails");
        let calls = service.calls();
        assert_eq!(calls[calls.len() - 2..], ["image tree", "start tree 1.0.0"]);
        assert_eq!(live(paths), None);
        assert_eq!(load(paths).pending, None);

        // The same, cut short once the new daemon was in place.
        let mut state = service.read_at_start.borrow()[0].clone();
        let pending = state.pending.as_mut().expect("pending");
        assert!(pending.previous_image_versioned, "recorded before the swap");
        pending.rolling_back = false;
        save(paths, &state);
        add_daemon(paths, &new());
        install_live(&paths.daemon_exe(&new()), &paths.live_daemon_exe()).expect("swap");
        service.image.replace(paths.live_daemon_exe());
        recover(paths, &new(), &service).expect("recover");
        let calls = service.calls();
        assert_eq!(calls[calls.len() - 2..], ["image tree", "start tree 1.0.0"]);
        assert_eq!(live(paths), None);
    }
}

#[test]
fn a_rollback_puts_the_previous_daemon_back_whatever_is_left_of_it() {
    type Damage = fn(&UpdatePaths, &Path);
    let cases: [(&str, Version, Damage); 6] = [
        ("swapped", new(), |_, _| {}),
        ("without its tree", new(), |paths, _| {
            fs::remove_dir_all(paths.version_root(&old())).expect("remove old tree");
        }),
        ("without the replaced file", new(), |_, live| {
            fs::remove_file(with_suffix(live, OLD)).expect("remove");
        }),
        ("with another version's replaced file", new(), |_, live| {
            fs::write(with_suffix(live, OLD), "0.9.0").expect("stale");
        }),
        ("between the two renames", new(), |_, live| {
            fs::rename(live, with_suffix(live, NEW)).expect("undo the second rename");
        }),
        ("before the swap", old(), |_, live| {
            fs::write(with_suffix(live, OLD), "0.9.0").expect("stale");
        }),
    ];
    for (case, running, damage) in cases {
        let fx = fixture_in(&interrupted());
        let paths = &fx.paths;
        let service = FakeDaemonService::new(paths, &running);
        damage(paths, &paths.live_daemon_exe());

        recover(paths, &old(), &service).expect(case);

        let calls = ["stop", "image live", "start live 1.0.0"];
        assert_eq!(service.calls(), calls, "{case}");
        assert_eq!(live(paths).as_deref(), Some("1.0.0"), "{case}");
    }
}

#[test]
fn a_version_that_failed_is_removed_once_its_rollback_ends() {
    let fx = fixture_in(&interrupted());
    let paths = &fx.paths;
    let downloads = [paths.verified(&new()), paths.incoming(&new())];
    for dir in &downloads {
        fs::create_dir_all(dir).expect("download");
    }
    let mut service = FakeDaemonService::new(paths, &new());
    service.stop_fails = true;
    recover(paths, &old(), &service).expect_err("the service does not stop");
    assert!(paths.daemon_exe(&new()).exists(), "it is tried again");

    service.stop_fails = false;
    recover(paths, &old(), &service).expect("recover");

    assert!(!paths.version_root(&new()).exists());
    assert!(downloads.iter().all(|dir| !dir.exists()));
    assert!(paths.daemon_exe(&old()).exists());
}
