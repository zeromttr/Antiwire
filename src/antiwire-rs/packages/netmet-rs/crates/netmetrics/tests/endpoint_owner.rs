//! All backends feed the same history and the same public lookup API.

use netmetrics::{ClientSocket, FlowKey, Ownership, Protocol, TableUse};
use netmetrics_core::endpoint_owner::endpoint_owners_available;
use netmetrics_sys::endpoint_owner::EndpointOwnerSource;
use std::time::{Duration, Instant};

#[cfg(unix)]
mod common;

#[test]
fn native_history_survives_socket_closure_and_port_reuse_through_the_public_api() {
    assert!(!endpoint_owners_available());
    let source = EndpointOwnerSource::default();
    assert!(endpoint_owners_available());
    let key = FlowKey {
        protocol: Protocol::Udp,
        local_addr: "127.0.0.1".parse().unwrap(),
        local_port: 50_000,
        remote_addr: "127.0.0.1".parse().unwrap(),
        remote_port: 53,
        sharer: 0,
    };
    let now = Instant::now();
    let old = now.checked_sub(Duration::from_millis(30)).unwrap();
    let query = now.checked_sub(Duration::from_millis(20)).unwrap();
    let reused = now.checked_sub(Duration::from_millis(10)).unwrap();
    // Delivery is delayed; event time, not processing time, selects the owner.
    source.record(key, 111, None, old);
    source.record(key, 222, None, reused);
    source.drained();
    for (asked_at, owner) in [(query, 111), (now, 222)] {
        let client = ClientSocket::new(
            Protocol::Udp,
            (key.local_addr, key.local_port).into(),
            asked_at,
            asked_at + Duration::from_secs(5),
        );
        let (lookup, read) = client.owner(TableUse::Everywhere);
        assert!(read.is_none(), "the record answers, not the tables");
        assert_eq!(lookup.finish(), Ownership::Resolved(owner));
    }
    drop(source);
    assert!(!endpoint_owners_available());
}

/// Both Unix backends must retain the sender after a short-lived socket closes.
#[cfg(unix)]
#[test]
#[ignore = "requires root with working eBPF on Linux or NETMETRICS_PKTAP_INTERFACE on macOS"]
fn elevated_native_source_retains_a_closed_udp_sender() {
    use netmetrics::{Collector, FlowEvent};
    use netmetrics_core::endpoint_owner::endpoint_owner_at;
    use netmetrics_core::{EndpointOwner, LocalEndpoint};
    use std::net::UdpSocket;
    // The collector's own events are the only account of why a lookup failed: a source
    // that did not start says so in a degradation, and the flows show what it saw.
    let (mut collector, events) =
        common::start(Collector::builder().ignore_loopback(false).dns_hints(false));
    let degraded = || {
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, FlowEvent::Degraded { .. }))
            .cloned()
            .collect::<Vec<_>>()
    };
    common::wait_until(Duration::from_secs(5), endpoint_owners_available);
    assert!(
        endpoint_owners_available(),
        "native ownership source did not start: {:#?}",
        degraded()
    );
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .send_to(b"query", server.local_addr().unwrap())
        .unwrap();
    let (_, sender) = server.recv_from(&mut [0; 32]).unwrap();
    let received_at = Instant::now();
    drop(client);
    let owner = endpoint_owner_at(
        Protocol::Udp,
        LocalEndpoint {
            address: sender.ip(),
            port: sender.port(),
        },
        received_at,
        Duration::from_secs(2),
    );
    collector.stop().unwrap();
    let ports = [sender.port(), server.local_addr().unwrap().port()];
    let events = events.lock().unwrap();
    let on_ports: Vec<_> = events
        .iter()
        .filter(|event| match event {
            FlowEvent::Opened(key, _) | FlowEvent::Closed(key) | FlowEvent::Bytes(key, _) => {
                ports.contains(&key.local_port) || ports.contains(&key.remote_port)
            }
            FlowEvent::Degraded { .. } => true,
            _ => false,
        })
        .collect();
    let byte_events = events
        .iter()
        .filter(|event| matches!(event, FlowEvent::Bytes(..)))
        .count();
    assert_eq!(
        owner,
        EndpointOwner::Resolved(std::process::id()),
        "events on ports {ports:?} and degradations: {on_ports:#?}; {byte_events} byte events in all"
    );
}
