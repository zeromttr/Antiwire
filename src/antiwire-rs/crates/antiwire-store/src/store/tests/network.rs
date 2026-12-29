use time::macros::datetime;

use super::*;
use crate::models::{NetworkDevice, NetworkDeviceWatch};

#[test]
fn network_scan_atomically_marks_missing_devices_offline() {
    let (_file, store) = temp_store();
    let first_seen = datetime!(2026-08-03 10:00:00 UTC);
    let first = NetworkDevice {
        mac_address: "00:1B:63:00:00:01".to_owned(),
        ip_address: "192.168.1.2".to_owned(),
        manufacturer: "Apple, Inc.".to_owned(),
        mdns_name: "living-room-tv.local".to_owned(),
        adapter_id: String::new(),
        first_seen,
        last_seen: first_seen,
        present: true,
    };
    let second = NetworkDevice {
        mac_address: "00:1B:63:00:00:02".to_owned(),
        ip_address: "192.168.1.3".to_owned(),
        ..first.clone()
    };
    store
        .apply_network_scan(&[first.clone(), second])
        .expect("initial scan");

    let seen_again = NetworkDevice {
        mdns_name: String::new(),
        last_seen: datetime!(2026-08-03 11:00:00 UTC),
        ..first
    };
    store
        .apply_network_scan(&[seen_again])
        .expect("second scan");

    let devices = store.list_network_devices().expect("devices");
    assert_eq!(devices.len(), 2);
    assert!(devices[0].present);
    assert_eq!(devices[0].first_seen, first_seen);
    assert_eq!(devices[0].mdns_name, "living-room-tv.local");
    assert!(!devices[1].present);
}

#[test]
fn device_watch_round_trip_keeps_ip_and_transition_state() {
    let (_file, store) = temp_store();
    let watch = NetworkDeviceWatch {
        id: 0,
        ip_address: "192.168.1.7".to_owned(),
        mac_address: "00:1B:63:00:00:07".to_owned(),
        adapter_id: String::new(),
        cidr: "192.168.1.0/24".to_owned(),
        interval_minutes: 5,
        enabled: true,
        present: false,
        baseline_established: false,
        last_checked: datetime!(1970-01-01 00:00:00 UTC),
    };
    let id = store.insert_device_watch(&watch).expect("insert watch");
    let checked_at = datetime!(2026-08-03 12:00:00 UTC);
    store
        .update_device_watch_state(id, true, true, checked_at)
        .expect("update state");

    let saved = store.list_device_watches().expect("list watches");
    assert_eq!(saved[0].ip_address, "192.168.1.7");
    assert!(saved[0].present);
    assert!(saved[0].baseline_established);
    assert_eq!(saved[0].last_checked, checked_at);
}
