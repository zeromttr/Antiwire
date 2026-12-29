use antiwire_policy::AppIdentity;
use time::macros::datetime;

use super::*;
use crate::models::to_unix_nanos;

#[test]
fn relocating_an_application_forks_a_new_row_and_reports_the_move() {
    let (_file, store) = temp_store();
    let first = store
        .record_application_sighting(
            &AppIdentity::program(r"C:\Program Files\Vendor\v1\updater.exe", "updater.exe"),
            datetime!(2026-01-01 00:00:00 UTC),
        )
        .expect("first sighting");
    assert!(first.is_new_application);
    assert_eq!(first.previous_path, None);

    let moved = store
        .record_application_sighting(
            &AppIdentity::program(r"C:\Users\me\AppData\Local\Temp\updater.exe", "updater.exe"),
            datetime!(2026-01-02 00:00:00 UTC),
        )
        .expect("relocated sighting");
    assert_ne!(moved.app_id, first.app_id);
    assert!(moved.is_new_application);
    assert_eq!(
        moved.previous_path.as_deref(),
        Some(r"C:\Program Files\Vendor\v1\updater.exe")
    );

    // The first location keeps its own row and path, so its historical logs
    // are not rewritten by the move.
    let app = store.get_application(first.app_id).expect("application");
    assert_eq!(app.app_path, r"C:\Program Files\Vendor\v1\updater.exe");
    assert_eq!(store.list_applications().expect("apps").len(), 2);
}

#[test]
fn a_same_named_binary_cannot_repoint_an_existing_application() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-01-01 00:00:00 UTC);
    let chrome = store
        .record_application_sighting(
            &AppIdentity::program(
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "chrome.exe",
            ),
            base,
        )
        .expect("chrome");
    let impostor = store
        .record_application_sighting(
            &AppIdentity::program(r"C:\Users\me\AppData\Local\Temp\chrome.exe", "chrome.exe"),
            base,
        )
        .expect("impostor");

    assert_ne!(chrome.app_id, impostor.app_id);
    assert_eq!(
        store
            .get_application(chrome.app_id)
            .expect("chrome")
            .app_path,
        r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    );
    assert_eq!(store.list_applications().expect("apps").len(), 2);
}

#[test]
fn a_version_bump_joins_the_existing_application_and_reports_the_move() {
    let (_file, store) = temp_store();
    let first = store
        .record_application_sighting(
            &AppIdentity::program(
                r"C:\Users\me\AppData\Local\GitHubDesktop\app-3.6.5\GitHubDesktop.exe",
                "GitHubDesktop.exe",
            ),
            datetime!(2026-01-01 00:00:00 UTC),
        )
        .expect("first version");
    assert!(first.is_new_application);

    let updated = store
        .record_application_sighting(
            &AppIdentity::program(
                r"C:\Users\me\AppData\Local\GitHubDesktop\app-3.6.6\GitHubDesktop.exe",
                "GitHubDesktop.exe",
            ),
            datetime!(2026-01-02 00:00:00 UTC),
        )
        .expect("updated version");

    assert_eq!(updated.app_id, first.app_id);
    assert!(!updated.is_new_application);
    assert_eq!(
        updated.previous_path.as_deref(),
        Some(r"C:\Users\me\AppData\Local\GitHubDesktop\app-3.6.5\GitHubDesktop.exe")
    );

    // One row now reports the current install and keeps both locations.
    assert_eq!(store.list_applications().expect("apps").len(), 1);
    let app = store.get_application(first.app_id).expect("application");
    assert_eq!(
        app.app_path,
        r"C:\Users\me\AppData\Local\GitHubDesktop\app-3.6.6\GitHubDesktop.exe"
    );
    let history = store
        .list_application_path_history(first.app_id)
        .expect("history");
    assert_eq!(history.len(), 2);

    // Re-running the new version is no longer a move.
    let again = store
        .record_application_sighting(
            &AppIdentity::program(
                r"C:\Users\me\AppData\Local\GitHubDesktop\app-3.6.6\GitHubDesktop.exe",
                "GitHubDesktop.exe",
            ),
            datetime!(2026-01-03 00:00:00 UTC),
        )
        .expect("same version");
    assert_eq!(again.app_id, first.app_id);
    assert_eq!(again.previous_path, None);
}

#[test]
fn the_same_name_outside_the_install_root_stays_its_own_row() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-01-01 00:00:00 UTC);
    let installed = store
        .record_application_sighting(
            &AppIdentity::program(
                r"C:\Users\me\AppData\Local\GitHubDesktop\app-3.6.6\GitHubDesktop.exe",
                "GitHubDesktop.exe",
            ),
            base,
        )
        .expect("installed");
    let portable = store
        .record_application_sighting(
            &AppIdentity::program(
                r"C:\Users\me\Desktop\GitHubDesktop.exe",
                "GitHubDesktop.exe",
            ),
            base,
        )
        .expect("portable");

    assert_ne!(installed.app_id, portable.app_id);
    assert!(portable.is_new_application);
    assert_eq!(
        portable.previous_path.as_deref(),
        Some(r"C:\Users\me\AppData\Local\GitHubDesktop\app-3.6.6\GitHubDesktop.exe")
    );
    assert_eq!(store.list_applications().expect("apps").len(), 2);
}

#[test]
fn non_version_numeric_directories_do_not_merge() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-01-01 00:00:00 UTC);
    let first = store
        .record_application_sighting(
            &AppIdentity::program(r"C:\data\2024\report.exe", "report.exe"),
            base,
        )
        .expect("first year");
    let second = store
        .record_application_sighting(
            &AppIdentity::program(r"C:\data\2025\report.exe", "report.exe"),
            base,
        )
        .expect("second year");
    assert_ne!(first.app_id, second.app_id);
    assert_eq!(store.list_applications().expect("apps").len(), 2);
}

#[test]
fn re_running_from_a_known_path_is_not_reported_as_a_move() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-01-01 00:00:00 UTC);
    let first = store
        .record_application_sighting(&AppIdentity::program(r"C:\apps\app.exe", "app.exe"), base)
        .expect("first");
    let again = store
        .record_application_sighting(&AppIdentity::program(r"C:\apps\app.exe", "app.exe"), base)
        .expect("same path");
    assert_eq!(again.app_id, first.app_id);
    assert!(!again.is_new_application);
    assert_eq!(again.previous_path, None);
}

/// Windows filenames are case-insensitive: a differently-cased spelling is the same file, and
/// must not read as a relocation. Elsewhere it is another file, which must not take over the
/// record of the first.
#[test]
fn a_recased_path_is_the_same_program_only_on_windows() {
    let (_file, store) = temp_store();
    let see = |path: &str| {
        store
            .record_application_sighting(
                &AppIdentity::program(path, "app"),
                datetime!(2026-01-01 00:00:00 UTC),
            )
            .expect("sighting")
    };
    let first = see("/apps/tool/app");
    let recased = see("/apps/Tool/app");
    if cfg!(windows) {
        assert_eq!(recased.app_id, first.app_id);
        assert_eq!(recased.previous_path, None);
    } else {
        assert_ne!(recased.app_id, first.app_id);
        assert_eq!(recased.previous_path.as_deref(), Some("/apps/tool/app"));
    }
}

#[test]
fn path_history_keeps_the_ten_most_recent_distinct_paths() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-01-01 00:00:00 UTC);
    let app_id = store
        .record_application_sighting(
            &AppIdentity::program(r"C:\dir0\rover.exe", "rover.exe"),
            base,
        )
        .expect("sighting")
        .app_id;
    for index in 1..15 {
        store
            .record_application_location(
                app_id,
                &format!(r"C:\dir{index}\rover.exe"),
                base + time::Duration::hours(index),
            )
            .expect("history append");
    }

    let history = store
        .list_application_path_history(app_id)
        .expect("history");
    assert_eq!(
        history.len(),
        usize::try_from(APPLICATION_PATH_HISTORY_LIMIT).expect("limit fits")
    );
    assert_eq!(history[0].app_path, r"C:\dir14\rover.exe");
    assert_eq!(history[9].app_path, r"C:\dir5\rover.exe");
}

#[test]
fn revisiting_a_path_refreshes_it_instead_of_consuming_a_second_slot() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-01-01 00:00:00 UTC);
    let stable = r"C:\apps\flip.exe";
    let other = r"C:\temp\flip.exe";
    let app_id = store
        .record_application_sighting(&AppIdentity::program(stable, "flip.exe"), base)
        .expect("sighting")
        .app_id;
    for index in 1..=7 {
        let path = if index % 2 == 0 { other } else { stable };
        store
            .record_application_location(app_id, path, base + time::Duration::hours(index))
            .expect("history append");
    }

    let history = store
        .list_application_path_history(app_id)
        .expect("history");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].app_path, stable);
    assert_eq!(history[0].first_seen, base);
    assert_eq!(history[0].last_seen, base + time::Duration::hours(7));
}

/// A sighting known only by name cannot tell which program of that name ran, so it joins
/// only the name's placeholder row, never a row with a real path: a name-only `curl` is not
/// stored under `/usr/bin/curl`, which would name a program that may not have run (#29).
#[test]
fn a_name_only_sighting_joins_only_its_names_placeholder() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-01-01 00:00:00 UTC);
    let real = store
        .record_application_sighting(
            &AppIdentity::program(r"C:\apps\guarded.exe", "guarded.exe"),
            base,
        )
        .expect("real path");

    let later = base + time::Duration::hours(1);
    let sighting = |name: &str| {
        store
            .record_application_sighting(&AppIdentity::name_only(name), later)
            .expect("failed resolution")
    };
    let fallback = sighting("guarded.exe");
    assert_ne!(fallback.app_id, real.app_id);
    assert!(fallback.is_new_application);
    assert_eq!(fallback.previous_path, None);
    let again = sighting("GUARDED.EXE");
    assert_eq!(again.app_id, fallback.app_id);
    assert!(!again.is_new_application);

    let application = store.get_application(real.app_id).expect("application");
    assert_eq!(application.app_path, r"C:\apps\guarded.exe");
    let history = store.list_application_path_history(real.app_id);
    assert_eq!(history.expect("history").len(), 1);
}

#[test]
fn placeholder_first_sighting_is_not_auto_merged_by_a_later_real_path() {
    // Order dependence, documented: a fallback sighting that arrives
    // before any real path owns the name's first row, and the later real
    // path forks rather than healing. Same-instance evidence lives in the
    // flow layer (PID plus creation time); the store cannot tell a
    // recovery from a relocation, so it must not guess.
    let (_file, store) = temp_store();
    let base = datetime!(2026-01-01 00:00:00 UTC);
    let fallback = store
        .record_application_sighting(&AppIdentity::name_only("guarded.exe"), base)
        .expect("failed resolution");
    assert!(fallback.is_new_application);

    let real = store
        .record_application_sighting(
            &AppIdentity::program(r"C:\apps\guarded.exe", "guarded.exe"),
            base + time::Duration::hours(1),
        )
        .expect("real path");

    assert_ne!(real.app_id, fallback.app_id);
    assert_eq!(
        real.previous_path, None,
        "a placeholder is no earlier location"
    );
    assert_eq!(store.list_applications().expect("apps").len(), 2);

    let moved = store
        .record_application_sighting(
            &AppIdentity::program(r"C:\other\guarded.exe", "guarded.exe"),
            base + time::Duration::hours(2),
        )
        .expect("another path");
    assert_eq!(moved.previous_path.as_deref(), Some(r"C:\apps\guarded.exe"));
}

#[test]
fn unreferenced_placeholders_are_pruned_but_nothing_else_is() {
    let (file, store) = temp_store();
    let base = datetime!(2026-01-01 00:00:00 UTC);
    let orphan = store
        .record_application_sighting(&AppIdentity::name_only("ghost.exe"), base)
        .expect("placeholder")
        .app_id;
    let real = store
        .record_application_sighting(&AppIdentity::program(r"C:\apps\real.exe", "real.exe"), base)
        .expect("real")
        .app_id;

    let system = store
        .record_application_sighting(&AppIdentity::system(), base)
        .expect("system")
        .app_id;
    let unknown = store
        .record_application_sighting(&AppIdentity::unidentified(), base)
        .expect("unknown")
        .app_id;
    // Cleanup only happens after the previous lifetime's owners are gone.
    drop(store);
    let store = Store::open(file.path()).expect("reopen");
    assert!(store.get_application(orphan).is_err());
    assert!(store.get_application(unknown).is_err());
    // Real rows are identities, never residue — even with no logs yet.
    assert!(store.get_application(real).is_ok());
    assert!(store.get_application(system).is_ok());
}

#[test]
fn referenced_placeholders_survive_pruning() {
    let (file, store) = temp_store();
    let base = datetime!(2026-01-01 00:00:00 UTC);
    let placeholder = store
        .record_application_sighting(&AppIdentity::name_only("busy.exe"), base)
        .expect("placeholder")
        .app_id;
    store
        .db
        .execute(
            "INSERT INTO connection_logs (timestamp, app_id, last_seen) VALUES (?1, ?2, ?1)",
            rusqlite::params![to_unix_nanos(base), placeholder],
        )
        .expect("log referencing the placeholder");

    drop(store);
    let store = Store::open(file.path()).expect("reopen");
    assert!(store.get_application(placeholder).is_ok());
}

#[test]
fn nameless_applications_do_not_collapse_onto_each_other() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-01-01 00:00:00 UTC);
    let first = store
        .record_application_sighting(&AppIdentity::program(r"C:\one\alpha.exe", ""), base)
        .expect("first nameless");
    let second = store
        .record_application_sighting(&AppIdentity::program(r"C:\two\beta.exe", ""), base)
        .expect("second nameless");

    assert_ne!(first.app_id, second.app_id);
    assert_eq!(
        store.get_application(first.app_id).expect("first").app_name,
        "alpha.exe"
    );
}

#[test]
fn a_refreshed_location_does_not_become_the_current_one() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-01-01 00:00:00 UTC);
    let [older, newer] = ["1.0", "1.1"].map(|version| format!(r"C:\apps\app-{version}\app.exe"));
    let sighting = |path: &str| {
        store
            .record_application_sighting(&AppIdentity::program(path, "app.exe"), base)
            .expect("sighting")
            .app_id
    };
    let app_id = sighting(&older);
    assert_eq!(sighting(&newer), app_id);

    let later = base + time::Duration::hours(1);
    store
        .record_application_location(app_id, &older, later)
        .expect("refresh");

    assert_eq!(store.get_application(app_id).expect("app").app_path, newer);
    let history = store
        .list_application_path_history(app_id)
        .expect("history");
    let locations: Vec<_> = history
        .iter()
        .map(|entry| (entry.app_path.as_str(), entry.first_seen, entry.last_seen))
        .collect();
    assert_eq!(
        locations,
        [(older.as_str(), base, later), (newer.as_str(), base, base)]
    );
}

#[test]
fn programs_of_one_name_know_of_each_other_and_of_nothing_else() {
    let (_file, store) = temp_store();
    let sighting = |app: AppIdentity| {
        store
            .record_application_sighting(&app, OffsetDateTime::UNIX_EPOCH)
            .expect("sighting")
            .app_id
    };
    let tool = sighting(AppIdentity::program(r"C:\one\tool.exe", "tool.exe"));
    let second = sighting(AppIdentity::program(r"C:\two\tool.exe", "Tool.exe"));
    let third = sighting(AppIdentity::program(r"C:\three\tool.exe", "tool.exe"));
    sighting(AppIdentity::program(r"C:\one\other.exe", "other.exe"));
    sighting(AppIdentity::name_only("tool.exe"));

    let tool = store.get_application(tool).expect("tool");
    let same: Vec<_> = store
        .list_same_named_programs(&tool)
        .expect("programs")
        .into_iter()
        .map(|app| app.id)
        .collect();
    assert_eq!(same, [third, second]);
}
