use antiwire_policy::AppIdentity;
use time::macros::datetime;

use super::*;
use crate::RemoteName;
use crate::models::{ConnectionLogQuery, NewConnectionLog};

#[test]
fn a_version_update_keeps_each_records_own_path() {
    let (_file, store) = temp_store();
    let first_seen = datetime!(2026-03-01 00:00:00 UTC);
    let moved_at = datetime!(2026-03-02 00:00:00 UTC);
    let first_path = r"C:\Apps\App-1.0\App.exe";
    let second_path = r"C:\Apps\App-2.0\App.exe";

    let app_id = store
        .record_application_sighting(&AppIdentity::program(first_path, "App.exe"), first_seen)
        .expect("first version")
        .app_id;
    store
        .insert_connection_logs(&[NewConnectionLog {
            app_id,
            app_path: first_path.to_owned(),
            ..test_log(first_seen)
        }])
        .expect("first record");

    let updated = store
        .record_application_sighting(&AppIdentity::program(second_path, "App.exe"), moved_at)
        .expect("second version");
    assert_eq!(updated.app_id, app_id);
    store
        .insert_connection_logs(&[NewConnectionLog {
            app_id,
            app_path: second_path.to_owned(),
            ..test_log(moved_at)
        }])
        .expect("second record");

    // Each record keeps the version it ran from, under the one application.
    let page = store
        .query_connection_logs(&ConnectionLogQuery::default())
        .expect("logs");
    let mut paths: Vec<&str> = page.logs.iter().map(|log| log.app_path.as_str()).collect();
    paths.sort_unstable();
    assert_eq!(paths, vec![first_path, second_path]);

    // The application row and its summary still report the current install.
    assert_eq!(
        store.get_application(app_id).expect("application").app_path,
        second_path
    );
    let summaries = store
        .query_application_log_summaries(&crate::models::ApplicationLogSummaryQuery::default())
        .expect("summaries");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].app_path, second_path);
}

/// A later name replaces the row's own, whichever is the stronger.
#[test]
fn a_row_takes_the_name_judged_for_it_since() {
    let (_file, store) = temp_store();
    let now = datetime!(2026-03-01 12:00:00 UTC);
    let row = || NewConnectionLog {
        dst_domain: RemoteName::confirmed("first.example"),
        ..test_log(now)
    };
    let (weakened, withdrawn, unwritten) = (row(), row(), row());
    store
        .insert_connection_logs(&[weakened.clone(), withdrawn.clone()])
        .unwrap();
    let second = RemoteName::inferred("second.example");
    store
        .rename_connections([
            (weakened.id, &second),
            (withdrawn.id, &RemoteName::default()),
            (unwritten.id, &second),
        ])
        .unwrap();
    let name = |log: &NewConnectionLog| row_of(&store, log).dst_domain;
    assert_eq!(name(&weakened), second);
    assert_eq!(name(&withdrawn), RemoteName::default());
}

/// The first write of a connection may come before its owner is known. The row takes the
/// owner, with the path the program ran from, and keeps what it has moved.
#[test]
fn a_row_takes_the_owner_found_after_it_was_written() {
    let (_file, store) = temp_store();
    let base = datetime!(2026-02-01 10:00:00 UTC);
    let unowned = NewConnectionLog {
        app_path: "Unknown (No Owner)".to_owned(),
        blocklist_names: "hagezi_light".to_owned(),
        ..test_log(base)
    };
    let other = NewConnectionLog {
        app_path: "Unknown (No Owner)".to_owned(),
        ..test_log(base)
    };
    store
        .insert_connection_logs(&[unowned.clone(), other.clone()])
        .expect("insert unowned flows");
    store
        .insert_connection_logs(&[NewConnectionLog {
            app_id: 2,
            app_path: r"C:\Apps\Real.exe".to_owned(),
            bytes_sent: 0,
            bytes_received: 0,
            blocklist_names: String::new(),
            ..unowned.clone()
        }])
        .expect("name the owner");

    let row = row_of(&store, &unowned);
    assert_eq!(
        (row.app_id, row.app_path.as_str()),
        (2, r"C:\Apps\Real.exe")
    );
    assert_eq!((row.bytes_sent, row.bytes_received), (1024, 4096));
    assert_eq!(row.blocklist_names, "hagezi_light");
    assert_eq!(row_of(&store, &other).app_id, 1, "only the one connection");
}
