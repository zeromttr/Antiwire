use time::macros::datetime;

use super::*;
use crate::models::NewAlert;

/// An alert raised `minute` minutes past ten.
fn alert(minute: u8) -> NewAlert {
    NewAlert {
        alert_type: "NEW_APP".to_owned(),
        title: format!("alert {minute}"),
        message: String::new(),
        timestamp: datetime!(2026-08-03 10:00:00 UTC) + time::Duration::minutes(minute.into()),
        severity: "INFO".to_owned(),
    }
}

#[test]
fn alerts_round_trip_and_can_be_dismissed_or_cleared() {
    let (_file, store) = temp_store();
    let first = NewAlert {
        alert_type: "MALICIOUS_FLOW".to_owned(),
        title: "Blocked connection".to_owned(),
        message: "example.com was blocked".to_owned(),
        timestamp: datetime!(2026-08-03 10:00:00 UTC),
        severity: "WARNING".to_owned(),
    };
    let second = NewAlert {
        timestamp: datetime!(2026-08-03 10:01:00 UTC),
        title: "New application".to_owned(),
        alert_type: "NEW_APP".to_owned(),
        message: "example.exe was seen".to_owned(),
        severity: "INFO".to_owned(),
    };

    let ids = store
        .insert_alerts(&[first, second])
        .expect("insert alerts");
    let (first_id, second_id) = (ids[0], ids[1]);
    let alerts = store.list_alerts().expect("list alerts");
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[0].id, second_id);
    assert_eq!(alerts[0].title, "New application");
    assert_eq!(alerts[1].id, first_id);

    assert!(store.delete_alert(first_id).expect("dismiss alert"));
    assert!(!store.delete_alert(first_id).expect("dismiss again"));
    assert_eq!(store.list_alerts().expect("list after dismiss").len(), 1);

    assert_eq!(store.clear_alerts().expect("clear alerts"), 1);
    assert_eq!(store.list_alerts().expect("list after clear"), []);
}

#[test]
fn a_batch_of_alerts_is_saved_in_order_with_its_ids() {
    let (_file, store) = temp_store();
    let ids = store
        .insert_alerts(&[alert(0), alert(1), alert(2)])
        .expect("insert batch");

    assert_eq!(ids.len(), 3);
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
    let saved = store.list_alerts().expect("list alerts");
    assert_eq!(saved[0].id, ids[2]);
    assert_eq!(saved[0].title, "alert 2");
    assert_eq!(store.insert_alerts(&[]).expect("empty batch"), []);
}

#[test]
fn recent_alerts_returns_only_the_newest_rows() {
    let (_file, store) = temp_store();
    let alerts: Vec<_> = (0..5).map(alert).collect();
    store.insert_alerts(&alerts).expect("insert alerts");

    let recent = store.list_recent_alerts(2).expect("recent alerts");
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0].title, "alert 4");
    assert_eq!(recent[1].title, "alert 3");
}
