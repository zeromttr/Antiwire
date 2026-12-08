use super::attribution::closed_owner_kind;
use super::*;
use crate::test_support::owner;
use crate::test_support::{allocations, fixture, processor};
use antiwire_events::TrafficStreamingHub;

fn key(port: u16) -> FlowKey {
    FlowKey {
        protocol: Protocol::Tcp,
        local_addr: "127.0.0.1".parse().unwrap(),
        local_port: port,
        remote_addr: "203.0.113.1".parse().unwrap(),
        remote_port: 443,
    }
}

fn metadata(pid: u32, path: &str, name: &str, start_ts: u64) -> FlowMeta {
    FlowMeta {
        owner: owner(
            pid,
            Some(ProcessIdentity {
                executable: path.to_owned(),
                name: name.to_owned(),
                start_ts,
                replaced: false,
                start_key: 0,
            }),
        ),
        open_ts: 0,
        cookie: None,
    }
}

#[test]
fn byte_deltas_without_subscribers_allocate_no_identity_strings() {
    let f = fixture();
    let traffic = TrafficStreamingHub::with_capacity(4);
    let p = processor(&f, traffic.clone());
    let tracker = FlowTracker::with_processor(|_logs: &[NewConnectionLog]| Ok(()), Some(p));
    let name = format!("{}.exe", "n".repeat(83));
    let path = format!(r"C:\AllocationValidation\{}\{name}", "p".repeat(257));
    let k = key(59101);
    tracker.on_opened(k, &metadata(991_205, &path, &name, 10_000));
    tracker.on_bytes(
        k,
        ByteDelta {
            sent: 1,
            received: 2,
        },
    );
    assert!(!traffic.has_subscribers());
    let counts = allocations(name.len(), path.len(), || {
        for _ in 0..1000 {
            tracker.on_bytes(
                k,
                ByteDelta {
                    sent: 1,
                    received: 2,
                },
            );
        }
    });
    assert_eq!(
        counts,
        [0, 0, 0],
        "unobserved byte events should allocate nothing"
    );
    assert_eq!(traffic.total_bytes_sent(), 1001);
    assert_eq!(traffic.total_bytes_received(), 2002);
}

#[test]
fn a_closed_connection_is_counted_by_the_kind_of_owner_it_ended_with() {
    let system_path = crate::system_services::SYSTEM_APP_PATH;
    let system_name = crate::system_services::SYSTEM_APP_NAME;
    for (path, name, kind) in [
        (r"C:\Program Files\App\app.exe", "app.exe", 0),
        (system_path, system_name, 1),
        ("Path unavailable", "app.exe", 2),
        ("", "", 3),
        (
            "Unknown (No Owner)",
            crate::process_resolver::UNKNOWN_APP_NAME,
            3,
        ),
        (
            "Unknown (Exited)",
            crate::process_resolver::UNKNOWN_APP_NAME,
            4,
        ),
        (
            "Unknown (Access Denied)",
            crate::process_resolver::UNKNOWN_APP_NAME,
            5,
        ),
    ] {
        assert_eq!(closed_owner_kind(path, name), kind, "{path:?}");
    }
}
