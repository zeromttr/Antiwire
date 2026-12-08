use super::dns_trace::{DNS_CLIENT_EVENT_IDS, classify_dns_caller};
use super::fallback::{IP_HELPER_SOURCE, IpHelperFallback};
#[cfg(target_arch = "x86_64")]
use super::network::PreferredOwner;
use super::network::prefer_flow_owner;
use super::network::{
    CONNID_CACHE_CAPACITY, CONNID_RETENTION, ConnIdCache, DecodedNetwork, NetworkAttribution,
    NetworkClass, PROCESS_REANNOUNCE, ProcessAnnouncements, bound_start_key,
    classify_network_opcode, emit_decoded, fallback_cause, tuple_is_reversed, udp_owner,
    users_disagree,
};
use super::session::{
    Buffers, EtwError, KERNEL_TRACE_BUFFER_MB, LossWatch, ProcessingWorker, SIDE_TRACE_BUFFER_MB,
    SessionLosses, etw_trace_properties, failed_start_may_own_session, session_losses,
};
use super::*;
use crate::owner_module::OwnedSocket;
use ferrisetw::native::EvntraceNativeError;
use ferrisetw::trace::{LoggingMode, TraceError};
use netmetrics_core::{DnsCallerIdentity, FlowKey, ProcessIdentity, ProcessInfo};
use netmetrics_sys::BackendErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc::Receiver;
use std::thread;

#[test]
fn a_flow_owner_identity_is_announced_once_until_it_changes_or_goes_stale() {
    let (sink, receiver) = EventSink::channel(16);
    let mut announced = ProcessAnnouncements::default();
    let process = |start_ts| ProcessInfo {
        pid: 42,
        identity: ProcessIdentity {
            executable: r"C:\app.exe".to_owned(),
            name: "app.exe".to_owned(),
            start_ts,
            replaced: false,
            start_key: 0,
        },
    };
    let packet = |start_ts| DecodedNetwork {
        event: BackendEvent::ProcessStopped {
            pid: 1,
            timestamp: 0,
            identity: None,
        },
        process: Some(process(start_ts)),
    };
    let starts = |receiver: &Receiver<BackendEvent>| {
        receiver
            .try_iter()
            .filter(|event| matches!(event, BackendEvent::ProcessStarted(_)))
            .count()
    };
    for _ in 0..3 {
        emit_decoded(&sink, packet(10), &mut announced);
    }
    assert_eq!(
        starts(&receiver),
        1,
        "repeats of one identity are suppressed"
    );
    emit_decoded(&sink, packet(20), &mut announced);
    assert_eq!(
        starts(&receiver),
        1,
        "a reused PID's new identity is announced"
    );

    let earlier = Instant::now()
        .checked_sub(PROCESS_REANNOUNCE)
        .expect("monotonic clock past the re-announce interval");
    announced.record(process(20), earlier);
    emit_decoded(&sink, packet(20), &mut announced);
    assert_eq!(starts(&receiver), 1, "a stale announcement is repeated");
}

#[test]
fn a_rejected_announcement_is_retried_on_the_next_packet() {
    let (sink, receiver) = EventSink::channel(0);
    let mut announced = ProcessAnnouncements::default();
    let process = ProcessInfo {
        pid: 42,
        identity: ProcessIdentity {
            executable: r"C:\app.exe".to_owned(),
            name: "app.exe".to_owned(),
            start_ts: 10,
            replaced: false,
            start_key: 0,
        },
    };
    emit_decoded(
        &sink,
        DecodedNetwork {
            event: BackendEvent::ProcessStopped {
                pid: 1,
                timestamp: 0,
                identity: None,
            },
            process: Some(process.clone()),
        },
        &mut announced,
    );
    drop(receiver);
    assert!(announced.is_due(&process, Instant::now()));
}

#[test]
fn ip_helper_fallback_yields_to_etw_retries_without_reannouncing_sockets() {
    // An established connection of our own, so the owner table has a known row.
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
    let client =
        std::net::TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
    let _accepted = listener.accept().expect("accept");
    let ours = client.local_addr().expect("client addr");

    let (sink, receiver) = EventSink::channel(65_536);
    let interval = Duration::from_millis(250);
    let stop = StopFlag::new();
    let mut fallback = SnapshotFallback::new(IP_HELPER_SOURCE);
    let mut ip_helper = IpHelperFallback::default();
    let opened_ours = |events: &[BackendEvent]| {
        events
            .iter()
            .filter(|event| {
                matches!(event, BackendEvent::Opened { key, .. }
                    if key.local_port == ours.port() && key.local_addr == ours.ip())
            })
            .count()
    };
    let snapshot_only = |events: &[BackendEvent]| {
        events
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    BackendEvent::Degraded(DegradeReason::SnapshotOnly { .. })
                )
            })
            .count()
    };

    let exit = fallback
        .run(&sink, &stop, interval, Duration::ZERO, || {
            ip_helper.poll(&sink)
        })
        .expect("first cycle");
    assert_eq!(
        exit,
        FallbackExit::RetryNative,
        "an elapsed interval hands back to ETW"
    );
    let first: Vec<_> = receiver.try_iter().collect();
    assert_eq!(opened_ours(&first), 1);
    assert_eq!(snapshot_only(&first), 1);

    let exit = fallback
        .run(&sink, &stop, interval, Duration::ZERO, || {
            ip_helper.poll(&sink)
        })
        .expect("second cycle");
    assert_eq!(exit, FallbackExit::RetryNative);
    let second: Vec<_> = receiver.try_iter().collect();
    assert_eq!(
        opened_ours(&second),
        0,
        "a known socket is not announced again"
    );
    assert_eq!(
        snapshot_only(&second),
        0,
        "snapshot-only mode is announced once"
    );

    stop.stop();
    assert_eq!(
        fallback
            .run(&sink, &stop, interval, NATIVE_RETRY_INTERVAL, || {
                ip_helper.poll(&sink)
            })
            .expect("stopped"),
        FallbackExit::Stopped
    );
}

#[test]
#[cfg(target_arch = "x86_64")]
fn flow_cache_supplies_image_for_matching_payload_pid() {
    let cache = Mutex::new(crate::flow_owner::FlowOwnerCache::default());
    let key = network_key(443);
    let now = Instant::now();
    cache.lock().expect("cache").insert(
        key,
        crate::flow_owner::FlowOwner {
            pid: 42,
            executable: r"C:\apps\short-lived.exe".to_owned(),
            name: "short-lived.exe".to_owned(),
            start_ts: 9,
            start_key: 0,
            logged_at: 0,
        },
        now,
    );
    let snapshot = Some((42, None));
    let PreferredOwner { owner, process, .. } = prefer_flow_owner(42, &key, snapshot, &cache, now);
    assert_eq!(owner, snapshot);
    let process = process.expect("captured image must remain usable with a payload PID");
    assert_eq!(process.pid, 42);
    assert_eq!(process.identity.executable, r"C:\apps\short-lived.exe");
    assert_eq!(process.identity.start_ts, 9);
    let PreferredOwner {
        process: conflicting,
        ..
    } = prefer_flow_owner(42, &key, Some((7, None)), &cache, now);
    assert!(conflicting.is_none());
    let PreferredOwner {
        process: expired, ..
    } = prefer_flow_owner(42, &key, snapshot, &cache, now + Duration::from_secs(31));
    assert!(expired.is_none());
}

#[test]
#[cfg(target_arch = "x86_64")]
fn flow_cache_supplies_pid_and_process_when_payload_pid_is_missing() {
    let cache = Mutex::new(crate::flow_owner::FlowOwnerCache::default());
    let key = network_key(443);
    cache.lock().expect("cache").insert(
        key,
        crate::flow_owner::FlowOwner {
            pid: 42,
            executable: r"C:\apps\browser.exe".to_owned(),
            name: "browser.exe".to_owned(),
            start_ts: 9,
            start_key: 0,
            logged_at: 0,
        },
        Instant::now(),
    );
    let snapshot = Some((7, None));
    let PreferredOwner { owner, process, .. } =
        prefer_flow_owner(0, &key, snapshot, &cache, Instant::now());
    assert_eq!(owner.map(|(pid, _)| pid), Some(42));
    let process = process.expect("process identity");
    assert_eq!(process.pid, 42);
    assert_eq!(process.identity.executable, r"C:\apps\browser.exe");
    let PreferredOwner {
        owner: payload_owner,
        process: payload_process,
        ..
    } = prefer_flow_owner(11, &key, snapshot, &cache, Instant::now());
    assert_eq!(payload_owner.map(|(pid, _)| pid), Some(7));
    assert!(payload_process.is_none());
}

/// The System process sends for others, so a payload naming it gives way to a user process
/// FLOW recorded for the flow (#27).
#[test]
#[cfg(target_arch = "x86_64")]
fn a_system_payload_pid_yields_to_the_recorded_user_owner() {
    let cache = Mutex::new(crate::flow_owner::FlowOwnerCache::default());
    let key = network_key(443);
    let now = Instant::now();
    let PreferredOwner { owner, .. } = prefer_flow_owner(4, &key, None, &cache, now);
    assert_eq!(owner, None, "nothing else names the flow");
    let browser = crate::flow_owner::FlowOwner {
        pid: 42,
        executable: r"C:\apps\browser.exe".to_owned(),
        name: "browser.exe".to_owned(),
        start_ts: 9,
        start_key: 0,
        logged_at: 0,
    };
    cache.lock().expect("cache").insert(key, browser, now);
    let PreferredOwner { owner, process, .. } =
        prefer_flow_owner(4, &key, Some((4, None)), &cache, now);
    assert_eq!(owner.map(|(pid, _)| pid), Some(42));
    assert_eq!(process.expect("the recorded image").pid, 42);
}

#[test]
#[cfg(target_arch = "x86_64")]
fn a_snapshot_cookie_never_attaches_to_a_different_owner() {
    let cookie = |value| {
        Some(netmetrics_core::SocketCookie {
            value,
            source: netmetrics_core::CookieSource::WindowsCreateTimestamp,
        })
    };
    let cache = Mutex::new(crate::flow_owner::FlowOwnerCache::default());
    let key = network_key(443);
    let now = Instant::now();
    cache.lock().expect("cache").insert(
        key,
        crate::flow_owner::FlowOwner {
            pid: 42,
            executable: String::new(),
            name: String::new(),
            start_ts: 0,
            start_key: 0,
            logged_at: 0,
        },
        now,
    );
    let PreferredOwner { owner, .. } =
        prefer_flow_owner(0, &key, Some((7, cookie(700))), &cache, now);
    assert_eq!(
        owner,
        Some((42, None)),
        "FLOW's owner keeps no foreign cookie"
    );
    let PreferredOwner { owner, .. } =
        prefer_flow_owner(0, &key, Some((42, cookie(420))), &cache, now);
    assert_eq!(owner, Some((42, cookie(420))));

    let mut connids = ConnIdCache::default();
    let conflicting = connids.observe(Some(1), &key, 42, Some((7, cookie(700))), now);
    assert_eq!((conflicting.pid, conflicting.cookie), (42, None));
    let agreeing = connids.observe(Some(1), &key, 42, Some((42, cookie(420))), now);
    assert_eq!((agreeing.pid, agreeing.cookie), (42, cookie(420)));
    let remembered = connids.observe(Some(1), &key, 42, Some((7, cookie(700))), now);
    assert_eq!(
        (remembered.pid, remembered.cookie),
        (42, cookie(420)),
        "the connection's own cookie survives a conflicting snapshot"
    );
}

#[test]
fn classifies_every_documented_network_opcode() {
    // https://learn.microsoft.com/en-us/windows/win32/etw/tcpip
    for opcode in [
        10_u8, 11, 12, 13, 14, 15, 16, 18, 26, 27, 28, 29, 30, 31, 32, 34,
    ] {
        assert!(
            classify_network_opcode(Protocol::Tcp, opcode).is_some(),
            "{opcode}"
        );
    }
    for opcode in [10_u8, 11, 26, 27] {
        let class = classify_network_opcode(Protocol::Udp, opcode);
        assert!(
            matches!(
                class,
                Some(NetworkClass::Bytes {
                    protocol: Protocol::Udp,
                    ..
                })
            ),
            "{opcode}"
        );
    }
    assert!(classify_network_opcode(Protocol::Tcp, 255).is_none());
    assert!(classify_network_opcode(Protocol::Udp, 42).is_none());
}

fn network_key(remote_port: u16) -> FlowKey {
    FlowKey {
        protocol: Protocol::Tcp,
        local_addr: "10.0.0.2".parse().unwrap(),
        local_port: 51_000,
        remote_addr: "203.0.113.7".parse().unwrap(),
        remote_port,
    }
}

fn test_cookie(key: FlowKey, pid: u32, created: i64) -> netmetrics_core::SocketCookie {
    OwnedSocket { key, pid, created }.cookie()
}

#[test]
fn connid_supplies_a_missing_payload_pid_from_the_same_connection() {
    let mut cache = ConnIdCache::default();
    let now = Instant::now();
    let key = network_key(443);
    let cookie = test_cookie(key, 42, 100);

    assert_eq!(
        cache.observe(Some(7), &key, 42, Some((42, Some(cookie))), now),
        NetworkAttribution {
            pid: 42,
            cookie: Some(cookie),
        }
    );
    // A later byte event lost its payload PID and missed the owner table;
    // the connection id supplies both the PID and the cookie.
    assert_eq!(
        cache.observe(Some(7), &key, 0, None, now),
        NetworkAttribution {
            pid: 42,
            cookie: Some(cookie),
        }
    );
}

/// A payload naming the System process gives way to a user owner from the owner lookup, or
/// remembered for the connection; with neither, it stands (#27).
#[test]
fn a_system_payload_pid_yields_to_a_user_owner() {
    let mut cache = ConnIdCache::default();
    let now = Instant::now();
    let key = network_key(443);
    let cookie = test_cookie(key, 42, 100);
    let owned = NetworkAttribution {
        pid: 42,
        cookie: Some(cookie),
    };
    assert_eq!(
        cache.observe(Some(7), &key, 4, Some((42, Some(cookie))), now),
        owned
    );
    assert_eq!(cache.observe(Some(7), &key, 4, None, now), owned);
    assert_eq!(cache.observe(Some(7), &key, 4, Some((4, None)), now), owned);
    let other = network_key(444);
    assert_eq!(cache.observe(Some(8), &other, 4, None, now).pid, 4);
    assert_eq!(
        cache.observe(Some(9), &other, 4, Some((4, None)), now).pid,
        4
    );
}

/// A System owner from the snapshot or FLOW never replaces a user owner the connection
/// already has, whatever the payload (#27).
#[test]
fn a_system_owner_never_replaces_a_cached_user_owner() {
    let mut cache = ConnIdCache::default();
    let now = Instant::now();
    let key = network_key(443);
    let cookie = test_cookie(key, 42, 100);
    let owned = NetworkAttribution {
        pid: 42,
        cookie: Some(cookie),
    };
    assert_eq!(
        cache.observe(Some(7), &key, 42, Some((42, Some(cookie))), now),
        owned
    );
    assert_eq!(cache.observe(Some(7), &key, 0, Some((4, None)), now), owned);
    assert_eq!(cache.observe(Some(7), &key, 0, None, now), owned);
    let other = network_key(444);
    assert_eq!(
        cache.observe(Some(8), &other, 0, Some((4, None)), now).pid,
        4,
        "with no user owner, System is still the owner"
    );
}

/// A user owner in the socket snapshot, with its cookie, wins over a System owner FLOW
/// recorded when the payload names nobody (#27).
#[test]
#[cfg(target_arch = "x86_64")]
fn a_snapshot_user_owner_wins_over_a_recorded_system_owner() {
    let cache = Mutex::new(crate::flow_owner::FlowOwnerCache::default());
    let key = network_key(443);
    let now = Instant::now();
    let system = crate::flow_owner::FlowOwner {
        pid: 4,
        executable: String::new(),
        name: String::new(),
        start_ts: 0,
        start_key: 0,
        logged_at: 0,
    };
    cache.lock().expect("cache").insert(key, system, now);
    let cookie = Some(test_cookie(key, 42, 100));
    let PreferredOwner { owner, process, .. } =
        prefer_flow_owner(0, &key, Some((42, cookie)), &cache, now);
    assert_eq!(owner, Some((42, cookie)));
    assert!(process.is_none());
}

#[test]
fn per_event_owner_wins_over_the_cached_connection_owner() {
    let mut cache = ConnIdCache::default();
    let now = Instant::now();
    let key = network_key(443);
    cache.observe(
        Some(7),
        &key,
        42,
        Some((42, Some(test_cookie(key, 42, 100)))),
        now,
    );

    let replacement = test_cookie(key, 99, 500);
    assert_eq!(
        cache.observe(Some(7), &key, 0, Some((99, Some(replacement))), now),
        NetworkAttribution {
            pid: 99,
            cookie: Some(replacement),
        }
    );
    assert_eq!(cache.observe(Some(7), &key, 0, None, now).pid, 99);
}

#[test]
fn payload_pid_keeps_the_connections_remembered_cookie() {
    let mut cache = ConnIdCache::default();
    let now = Instant::now();
    let key = network_key(443);
    let cookie = test_cookie(key, 42, 100);
    cache.observe(Some(7), &key, 42, Some((42, Some(cookie))), now);

    assert_eq!(
        cache.observe(Some(7), &key, 42, None, now),
        NetworkAttribution {
            pid: 42,
            cookie: Some(cookie),
        }
    );
}

#[test]
fn payload_pid_change_drops_the_previous_sockets_cookie() {
    let mut cache = ConnIdCache::default();
    let now = Instant::now();
    let key = network_key(443);
    let old_cookie = test_cookie(key, 42, 100);
    cache.observe(Some(7), &key, 42, Some((42, Some(old_cookie))), now);

    assert_eq!(
        cache.observe(Some(7), &key, 99, None, now),
        NetworkAttribution {
            pid: 99,
            cookie: None,
        }
    );
    assert_eq!(
        cache.observe(Some(7), &key, 0, None, now),
        NetworkAttribution {
            pid: 99,
            cookie: None,
        }
    );
}

#[test]
fn connid_refresh_extends_retention_without_growing_the_expiration_queue() {
    let mut cache = ConnIdCache::default();
    let key = network_key(443);
    let start = Instant::now();
    cache.observe(Some(1), &key, 42, None, start);
    for _ in 0..10_000 {
        cache.observe(Some(1), &key, 42, None, start);
    }
    assert_eq!(cache.entries.len(), 1);

    let refreshed = start + Duration::from_secs(20);
    cache.observe(Some(1), &key, 42, None, refreshed);

    let still_live_at = start + CONNID_RETENTION + Duration::from_secs(1);
    let still_live = cache.observe(Some(1), &key, 0, None, still_live_at);
    assert_eq!(still_live.pid, 42);

    let expired = cache.observe(
        Some(1),
        &key,
        0,
        None,
        still_live_at + CONNID_RETENTION + Duration::from_millis(1),
    );
    assert_eq!(expired.pid, 0);
    assert!(cache.entries.is_empty());
}

#[test]
fn connid_mappings_expire() {
    let mut cache = ConnIdCache::default();
    let key = network_key(443);
    let start = Instant::now();
    cache.observe(Some(1), &key, 42, None, start);

    let expired = cache.observe(
        Some(1),
        &key,
        0,
        None,
        start + CONNID_RETENTION + Duration::from_millis(1),
    );
    assert_eq!(
        expired,
        NetworkAttribution {
            pid: 0,
            cookie: None,
        }
    );
}

#[test]
fn connid_mappings_are_bounded() {
    let mut cache = ConnIdCache::default();
    let key = network_key(443);
    let now = Instant::now();
    for connid in 1..=u64::try_from(CONNID_CACHE_CAPACITY).unwrap() + 64 {
        cache.observe(Some(connid), &key, 42, None, now);
    }
    assert!(cache.entries.len() <= CONNID_CACHE_CAPACITY);
}

#[test]
fn connid_refresh_cannot_hide_an_expired_owner_behind_a_later_deadline() {
    let mut cache = ConnIdCache::default();
    let key = network_key(443);
    let start = Instant::now();
    let cookie = test_cookie(network_key(443), 42, 100);
    cache.observe(Some(1), &key, 42, Some((42, Some(cookie))), start);
    cache.observe(Some(2), &key, 43, None, start + Duration::from_secs(1));
    cache.observe(Some(1), &key, 42, None, start + Duration::from_secs(29));
    cache.observe(
        Some(3),
        &key,
        44,
        None,
        start + Duration::from_millis(29_500),
    );
    cache.entries.expire(start + Duration::from_secs(30));
    cache.entries.expire(start + Duration::from_secs(31));

    let owner = cache.observe(
        Some(1),
        &key,
        0,
        None,
        start + Duration::from_millis(59_100),
    );
    assert_eq!(
        owner,
        NetworkAttribution {
            pid: 0,
            cookie: None,
        }
    );
    assert_eq!(cache.entries.len(), 1, "only the later connection survives");
}

#[test]
fn recycled_connid_does_not_keep_the_previous_flows_pid() {
    let mut cache = ConnIdCache::default();
    let now = Instant::now();
    let first = network_key(443);
    let second = network_key(8443);
    cache.observe(Some(7), &first, 42, None, now);
    assert_eq!(
        cache.observe(Some(7), &second, 0, None, now),
        NetworkAttribution {
            pid: 0,
            cookie: None,
        }
    );
    assert_eq!(cache.observe(Some(7), &first, 0, None, now).pid, 42);
}

#[test]
fn udp_connid_follows_the_local_socket_across_remotes() {
    let mut cache = ConnIdCache::default();
    let now = Instant::now();
    let mut first = network_key(53);
    first.protocol = Protocol::Udp;
    let mut second = first;
    second.remote_addr = "203.0.113.8".parse().unwrap();
    let mut other_socket = first;
    other_socket.local_port = 51_001;
    cache.observe(Some(7), &first, 42, None, now);
    assert_eq!(cache.observe(Some(7), &second, 0, None, now).pid, 42);
    assert_eq!(cache.observe(Some(7), &other_socket, 0, None, now).pid, 0);
}

#[test]
fn absent_connid_leaves_attribution_to_owner_evidence() {
    let mut cache = ConnIdCache::default();
    let key = network_key(443);
    let now = Instant::now();
    assert_eq!(
        cache.observe(None, &key, 0, None, now),
        NetworkAttribution {
            pid: 0,
            cookie: None,
        }
    );
    assert_eq!(
        cache.observe(None, &key, 0, Some((42, None)), now),
        NetworkAttribution {
            pid: 42,
            cookie: None,
        }
    );
}

#[test]
fn reconnect_and_copy_are_attribution_observations() {
    for (opcode, ipv6) in [(16, false), (32, true), (18, false), (34, true)] {
        assert_eq!(
            classify_network_opcode(Protocol::Tcp, opcode),
            Some(NetworkClass::Open {
                protocol: Protocol::Tcp,
                ipv6
            })
        );
    }
}

#[test]
fn udp_receive_first_uses_the_destination_as_local_bind() {
    for (opcode, local, remote) in [
        (11, "192.0.2.1", "198.51.100.1"),
        (27, "2001:db8::1", "2001:db8::2"),
    ] {
        let wire = FlowKey {
            protocol: Protocol::Udp,
            local_addr: remote.parse().unwrap(),
            local_port: 9999,
            remote_addr: local.parse().unwrap(),
            remote_port: 12345,
        };
        let class = classify_network_opcode(Protocol::Udp, opcode).expect("UDP receive");
        let key = if tuple_is_reversed(class) {
            wire.reverse()
        } else {
            wire
        };
        let mut owners = netmetrics_core::SocketOwnerSnapshot::default();
        owners.insert_udp(
            netmetrics_core::LocalEndpoint {
                address: key.local_addr,
                port: 12345,
            },
            42,
        );
        assert_eq!(owners.lookup_owner_pid(&key), Some(42));
        assert_eq!(key.local_addr, local.parse::<IpAddr>().unwrap());
        assert_eq!(key.local_port, 12345);
    }
}

#[test]
fn tcp_accept_keeps_saddr_as_the_local_listener() {
    for (opcode, local, remote) in [
        (15, "192.0.2.1", "198.51.100.1"),
        (31, "2001:db8::1", "2001:db8::2"),
    ] {
        let wire = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: local.parse().unwrap(),
            local_port: 53,
            remote_addr: remote.parse().unwrap(),
            remote_port: 51_000,
        };
        let class = classify_network_opcode(Protocol::Tcp, opcode).expect("TCP accept");
        let key = if tuple_is_reversed(class) {
            wire.reverse()
        } else {
            wire
        };
        assert_eq!(key.local_addr, local.parse::<IpAddr>().unwrap());
        assert_eq!(key.local_port, 53);
        let mut owners = netmetrics_core::SocketOwnerSnapshot::default();
        owners.insert_tcp_listener(
            netmetrics_core::LocalEndpoint {
                address: key.local_addr,
                port: key.local_port,
            },
            42,
        );
        assert_eq!(owners.lookup_owner_pid(&key), Some(42));
    }
}

#[test]
fn tcp_recv_keeps_saddr_as_local_so_upstream_dns_is_not_inverted() {
    for (opcode, local, remote) in [
        (11, "192.168.68.50", "9.9.9.9"),
        (27, "2001:db8::1", "2001:db8::2"),
    ] {
        let wire = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: local.parse().unwrap(),
            local_port: 52_946,
            remote_addr: remote.parse().unwrap(),
            remote_port: 53,
        };
        let class = classify_network_opcode(Protocol::Tcp, opcode).expect("TCP recv");
        assert!(
            matches!(class, NetworkClass::Bytes { received: true, .. }),
            "{opcode} must still count as received bytes"
        );
        let key = if tuple_is_reversed(class) {
            wire.reverse()
        } else {
            wire
        };
        assert_eq!(key.local_addr, local.parse::<IpAddr>().unwrap());
        assert_eq!(key.local_port, 52_946);
        assert_eq!(key.remote_addr, remote.parse::<IpAddr>().unwrap());
        assert_eq!(key.remote_port, 53);

        let mut owners = netmetrics_core::SocketOwnerSnapshot::default();
        owners.insert_tcp(key, 4242);
        owners.insert_tcp_listener(
            netmetrics_core::LocalEndpoint {
                address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 53,
            },
            7,
        );
        assert_eq!(
            owners.lookup_owner_pid(&key),
            Some(4242),
            "a loopback DNS listener must not claim an outbound resolver flow"
        );

        let mut listener_only = netmetrics_core::SocketOwnerSnapshot::default();
        listener_only.insert_tcp_listener(
            netmetrics_core::LocalEndpoint {
                address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 53,
            },
            7,
        );
        assert_eq!(
            listener_only.lookup_owner_pid(&key),
            None,
            "recv-first outbound DNS with no established row stays unknown"
        );
    }
}

/// The header PID is always the logging process. The requester is the event's explicit
/// `ClientPID`, which the completion, outcome and error events carry (so a blocked
/// NXDOMAIN, NODATA or timeout still names it when the request and completion were
/// missed); without one, only 3008 v0 is known to be logged by the caller itself.
#[test]
fn the_requester_is_the_client_pid_or_the_header_only_for_3008_v0() {
    let with_client_pid = [1013, 1015, 1016, 1017, 1018, 1027, 3012, 3023]
        .map(|event_id| (event_id, 0))
        .into_iter()
        .chain([(3018, 2)])
        .map(|(event_id, version)| (event_id, version, 1000, Some(4242), Some(4242)));
    let header_only = [
        (3008, 0, 4242, None, Some(4242)),
        (3018, 0, 1000, None, None),
    ];
    for (event_id, version, header_pid, client_pid, requesting_pid) in
        header_only.into_iter().chain(with_client_pid)
    {
        assert!(
            DNS_CLIENT_EVENT_IDS.contains(&event_id),
            "{event_id} is decoded"
        );
        assert_eq!(
            classify_dns_caller(event_id, version, header_pid, client_pid),
            DnsCallerIdentity {
                logging_pid: Some(header_pid),
                requesting_pid,
                resolver_pid: None,
            },
            "event {event_id} v{version}"
        );
    }
}

#[test]
fn a_refused_caller_is_told_apart_by_the_error_code_not_its_text() {
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_NO_SYSTEM_RESOURCES, ERROR_PRIVILEGE_NOT_HELD, WIN32_ERROR,
    };
    let io = |raw: i32| {
        EtwError::Native(TraceError::EtwNativeError(EvntraceNativeError::IoError(
            std::io::Error::from_raw_os_error(raw),
        )))
    };
    let hresult = |code: WIN32_ERROR| io(code.to_hresult().0);
    let win32 = |code: WIN32_ERROR| io(i32::try_from(code.0).expect("a Win32 code"));
    let cases = [
        (
            hresult(ERROR_ACCESS_DENIED),
            BackendErrorKind::PermissionDenied,
        ),
        (
            win32(ERROR_ACCESS_DENIED),
            BackendErrorKind::PermissionDenied,
        ),
        (
            hresult(ERROR_PRIVILEGE_NOT_HELD),
            BackendErrorKind::PermissionDenied,
        ),
        (
            win32(ERROR_PRIVILEGE_NOT_HELD),
            BackendErrorKind::PermissionDenied,
        ),
        (
            hresult(ERROR_NO_SYSTEM_RESOURCES),
            BackendErrorKind::SessionLost,
        ),
        (
            EtwError::Native(TraceError::InvalidTraceName),
            BackendErrorKind::SessionLost,
        ),
        (
            EtwError::Worker("Access is denied".to_owned()),
            BackendErrorKind::SessionLost,
        ),
    ];
    for (error, kind) in cases {
        let detail = error.detail();
        let reported = error.into_backend_error("kernel ETW");
        assert_eq!(
            reported,
            BackendError::new(kind, "kernel ETW", detail),
            "{reported:?}"
        );
    }
}

#[test]
fn a_failed_start_may_have_left_a_session_unless_etw_never_saw_the_name() {
    assert!(!failed_start_may_own_session(&TraceError::InvalidTraceName));
    // The name is this run's alone, so a session that already has it is this run's own.
    assert!(failed_start_may_own_session(&TraceError::EtwNativeError(
        EvntraceNativeError::AlreadyExist
    )));
    assert!(failed_start_may_own_session(&TraceError::EtwNativeError(
        EvntraceNativeError::InvalidHandle
    )));
}

#[test]
fn processing_worker_exposes_success_and_failure() {
    for expected in [Ok(()), Err("process trace failed".to_owned())] {
        let returned = expected.clone();
        let worker = ProcessingWorker::spawn_job("netmetrics-worker-test", move || returned)
            .expect("worker starts");
        let deadline = Instant::now() + Duration::from_secs(1);
        let observed = loop {
            if let Some(result) = worker.poll() {
                break result;
            }
            assert!(
                Instant::now() < deadline,
                "worker did not report completion"
            );
            thread::yield_now();
        };
        assert_eq!(observed, expected);
        worker.join().expect("worker joins");
    }
}

#[test]
fn a_failed_etw_start_uses_ip_helper_instead_of_exiting() {
    let (sink, receiver) = EventSink::channel(65_536);
    let stop = StopFlag::new();
    let worker_stop = stop.clone();
    let worker = thread::spawn(move || {
        let mut reports = Vec::new();
        let started =
            start_or_poll_ip_helper(&sink, &worker_stop, Duration::from_millis(250), |report| {
                reports.push(report);
                None::<()>
            });
        (
            started.map(|native| native.map(|(native, _)| native)),
            reports,
        )
    });

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut saw_fallback = false;
    while Instant::now() < deadline && !saw_fallback {
        saw_fallback = matches!(
            receiver.recv_timeout(Duration::from_millis(50)),
            Ok(BackendEvent::Degraded(DegradeReason::SnapshotOnly { source }))
                if source == IP_HELPER_SOURCE
        );
    }
    assert!(!worker.is_finished(), "a failed start must not end the run");
    stop.stop();
    let (started, reports) = worker.join().expect("backend thread");
    assert!(saw_fallback, "IP Helper fallback should run");
    assert_eq!(
        started.expect("the fallback polls without error"),
        None,
        "the run ends only because it was stopped"
    );
    assert_eq!(
        reports,
        [true],
        "the first failure is reported, and the next attempt is a minute away"
    );
}

#[test]
fn a_session_that_does_not_exist_reports_no_losses() {
    assert_eq!(session_losses("netmetrics-test-no-such-session"), None);
}

#[test]
fn a_session_loses_each_event_and_at_least_one_per_buffer() {
    let mut watch = LossWatch::default();
    let lost = |events, buffers| SessionLosses { events, buffers };
    assert_eq!(watch.since_last(lost(0, 0)), 0);
    assert_eq!(watch.since_last(lost(5, 0)), 5);
    assert_eq!(watch.since_last(lost(5, 2)), 2);
    assert_eq!(watch.since_last(lost(9, 3)), 5);
    assert_eq!(watch.since_last(lost(9, 3)), 0, "nothing new was lost");
}

/// The buffer count covers the memory asked for, rounded up, never below two buffers
/// nor above 1,024, and the maximum is twice the minimum under the same ceiling.
#[test]
fn etw_buffer_counts_cover_the_memory_asked_for_within_their_bounds() {
    for (megabytes, min_buffer, max_buffer) in [
        (0, 2, 4),
        (1, 16, 32),
        (SIDE_TRACE_BUFFER_MB, 128, 256),
        (KERNEL_TRACE_BUFFER_MB, 512, 1024),
        (64, 1024, 1024),
        (u32::MAX, 1024, 1024),
    ] {
        let properties = etw_trace_properties(megabytes, Buffers::Shared);
        assert_eq!(
            (properties.min_buffer, properties.max_buffer),
            (min_buffer, max_buffer),
            "{megabytes} MB"
        );
    }
}

/// Every session is real time. A shared one logs the events of every CPU to one buffer, so
/// the process session delivers them in the order they were logged, as the collector's
/// hold relies on; the TCPIP session has a buffer for each CPU.
#[test]
fn etw_sessions_are_real_time_with_the_buffers_asked_for() {
    for megabytes in [SIDE_TRACE_BUFFER_MB, KERNEL_TRACE_BUFFER_MB] {
        assert_eq!(
            etw_trace_properties(megabytes, Buffers::Shared).log_file_mode,
            LoggingMode::EVENT_TRACE_REAL_TIME_MODE
                | LoggingMode::EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING,
            "{megabytes} MB"
        );
    }
    assert_eq!(
        etw_trace_properties(SIDE_TRACE_BUFFER_MB, Buffers::PerCpu).log_file_mode,
        LoggingMode::EVENT_TRACE_REAL_TIME_MODE
    );
}

/// An event's own PID and the owner recorded for its flow disagree only when both are user
/// processes, and different ones: the System process sends for others (#27).
#[test]
fn only_two_different_user_processes_disagree_on_a_flows_owner() {
    assert!(users_disagree(7_777, 4_242));
    for (event, recorded) in [
        (4_242, 4_242),
        (0, 4_242),
        (4, 4_242),
        (7_777, 4),
        (7_777, 0),
    ] {
        assert!(!users_disagree(event, recorded), "{event} {recorded}");
    }
}

/// The regression this guards: the owner lookup falls back to the flow's
/// addresses swapped. Between two endpoints on this host that record is the
/// process at the other end, and an event that carried no PID of its own was
/// given it, so a resolver's side of a loopback query could be attributed to
/// the client that sent it. With a PID on the event the pair was counted as
/// a disagreement, though each was right about its own end.
#[test]
#[cfg(target_arch = "x86_64")]
fn the_other_ends_record_is_not_this_ends_owner_between_local_endpoints() {
    let loopback = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
    let server_side = FlowKey {
        protocol: Protocol::Udp,
        local_addr: loopback,
        local_port: 53,
        remote_addr: loopback,
        remote_port: 59_702,
    };
    let cache = Mutex::new(crate::flow_owner::FlowOwnerCache::default());
    let now = Instant::now();
    // Only the client's flow was recorded.
    cache.lock().expect("cache").insert(
        server_side.reverse(),
        crate::flow_owner::FlowOwner {
            pid: 3_128,
            executable: r"C:\apps\client.exe".to_owned(),
            name: "client.exe".to_owned(),
            start_ts: 9,
            start_key: 0,
            logged_at: 0,
        },
        now,
    );

    let PreferredOwner { owner, process, .. } =
        prefer_flow_owner(0, &server_side, None, &cache, now);
    assert_eq!(owner, None, "the client does not own the server's end");
    assert!(process.is_none());
    let table = Some((21_612, None));
    let PreferredOwner { owner, .. } = prefer_flow_owner(0, &server_side, table, &cache, now);
    assert_eq!(owner, table, "the socket table still answers for this end");

    // The client's own events still find the client's record.
    let PreferredOwner { owner, process, .. } =
        prefer_flow_owner(0, &server_side.reverse(), None, &cache, now);
    assert_eq!(owner, Some((3_128, None)));
    assert!(process.is_some());

    // The same address at each end is local too, loopback or not.
    let lan = IpAddr::V4(Ipv4Addr::new(192, 168, 68, 50));
    let same_host = FlowKey {
        local_addr: lan,
        remote_addr: lan,
        ..server_side
    };
    cache.lock().expect("cache").insert(
        same_host.reverse(),
        crate::flow_owner::FlowOwner {
            pid: 3_128,
            executable: r"C:\apps\client.exe".to_owned(),
            name: "client.exe".to_owned(),
            start_ts: 9,
            start_key: 0,
            logged_at: 0,
        },
        now,
    );
    assert_eq!(
        prefer_flow_owner(0, &same_host, None, &cache, now).owner,
        None
    );
}

/// A side session whose processing has ended when `ended` holds a result.
struct FakeSession {
    ended: Option<Result<(), String>>,
}

impl SideSession for FakeSession {
    fn processing_result(&self) -> Option<Result<(), String>> {
        self.ended.clone()
    }

    fn report_losses(&mut self, _sink: &EventSink) -> bool {
        false
    }
}

fn degraded(receiver: &Receiver<BackendEvent>) -> Vec<DegradeReason> {
    receiver
        .try_iter()
        .filter_map(|event| match event {
            BackendEvent::Degraded(reason) => Some(reason),
            _ => None,
        })
        .collect()
}

#[test]
fn a_side_trace_is_restarted_on_a_schedule_and_each_kind_reports_as_before() {
    let refused = || {
        Err::<FakeSession, _>(BackendError::new(
            BackendErrorKind::SessionLost,
            "test ETW",
            "no slot",
        ))
    };
    let lost = |backend: &str| DegradeReason::SessionLost {
        backend: backend.to_owned(),
        detail: "no slot".to_owned(),
    };
    let second = Duration::from_secs(1);
    for (kind, reports_restarts) in [(&PROCESS_IMAGE, false), (&DNS_CLIENT, true)] {
        let (sink, receiver) = EventSink::channel(64);
        let start = Instant::now();
        let running = Arc::new(AtomicBool::new(false));
        let mut slot = SideTrace::start(kind, &sink, start, Arc::clone(&running), refused);
        let is_running = |slot: &SideTrace<FakeSession>| {
            assert_eq!(slot.trace.is_some(), running.load(Ordering::Acquire));
            slot.trace.is_some()
        };
        assert!(!is_running(&slot));
        assert_eq!(degraded(&receiver), [lost(kind.backend)], "{}", kind.label);

        // Retries come after 1 s, then 2 s, then 4 s, then every 5 s.
        let mut at = start;
        for wait in [1, 2, 4, 5, 5] {
            slot.poll(
                &sink,
                at + (second * wait).saturating_sub(Duration::from_millis(1)),
                || panic!("{}: a retry came early", kind.label),
            );
            at += second * wait;
            slot.poll(&sink, at, refused);
            let expected = if reports_restarts {
                vec![lost(kind.backend)]
            } else {
                Vec::new()
            };
            assert_eq!(degraded(&receiver), expected, "{}", kind.label);
        }

        slot.poll(&sink, at + second * 5, || Ok(FakeSession { ended: None }));
        assert!(is_running(&slot));
        slot.poll(&sink, at + second * 60, || {
            panic!("a running trace is not restarted")
        });
        assert_eq!(degraded(&receiver), []);

        // A trace that ends is reported under its source and tried again a second later,
        // whatever the waits before it started had grown to.
        slot.trace = Some(FakeSession {
            ended: Some(Err("buffers lost".to_owned())),
        });
        let ended = at + second * 100;
        slot.poll(&sink, ended, || panic!("no retry before the first wait"));
        assert!(!is_running(&slot));
        assert_eq!(
            degraded(&receiver),
            [DegradeReason::SourceUnavailable {
                source: kind.source.to_owned(),
                detail: format!("{} processing failed: buffers lost", kind.label),
            }]
        );
        slot.poll(&sink, ended + second, || Ok(FakeSession { ended: None }));
        assert!(is_running(&slot));
    }
}

/// A flow no source names is in fallback mode while the TCPIP source is not read, and
/// otherwise has no source; a flow with a PID has an owner.
#[test]
fn a_flow_without_a_pid_is_in_fallback_mode_until_tcpip_is_read() {
    assert_eq!(
        fallback_cause(0, false),
        Some(netmetrics_core::UnknownCause::FallbackMode)
    );
    assert_eq!(fallback_cause(0, true), None);
    assert_eq!(fallback_cause(42, false), None);
}

/// A flow's open carries the start key TCPIP recorded for its process, and none recorded
/// for another process, on this host for the other end, or before the open by more than the
/// clocks can disagree (an earlier socket's on the same addresses, perhaps of the PID's
/// previous process, whose record lives 30 s).
#[test]
fn an_open_carries_the_start_key_recorded_for_its_process() {
    let owners = Mutex::new(crate::flow_owner::FlowOwnerCache::default());
    let now = Instant::now();
    let key = FlowKey {
        protocol: Protocol::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        local_port: 50_000,
        remote_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        remote_port: 443,
    };
    let keyed = |pid| crate::flow_owner::FlowOwner {
        pid,
        executable: String::new(),
        name: String::new(),
        start_ts: 0,
        start_key: 7,
        logged_at: 1_000,
    };
    let start_key_at = |key: &FlowKey, pid, opened| {
        prefer_flow_owner(pid, key, None, &owners, now).start_key_of(pid, opened)
    };
    let start_key = |key: &FlowKey, pid| start_key_at(key, pid, 1_500);
    assert_eq!(start_key(&key, 42), 0);
    owners.lock().unwrap().insert(key, keyed(42), now);
    assert_eq!(start_key(&key, 42), 7);
    assert_eq!(start_key(&key, 43), 0);
    assert_eq!(start_key(&key.reverse(), 42), 0);
    let skew = netmetrics_core::PROCESS_CLOCK_SKEW_MS;
    assert_eq!(start_key_at(&key, 42, 1_000 + skew), 7);
    assert_eq!(start_key_at(&key, 42, 1_001 + skew), 0);
}

/// A UDP flow's owner is the process TCPIP saw bind its socket before the socket table's,
/// which keeps its cookie only for the same process.
#[test]
fn a_udp_flow_is_owned_by_the_process_tcpip_saw_bind_it() {
    let cookie = Some(netmetrics_core::SocketCookie {
        source: netmetrics_core::CookieSource::WindowsCreateTimestamp,
        value: 9,
    });
    assert_eq!(udp_owner(0, None, Some((7, cookie))), Some((7, cookie)));
    assert_eq!(
        udp_owner(0, Some((42, 3)), Some((7, cookie))),
        Some((42, None))
    );
    assert_eq!(
        udp_owner(0, Some((42, 3)), Some((42, cookie))),
        Some((42, cookie))
    );
    assert_eq!(udp_owner(0, Some((42, 3)), None), Some((42, None)));
    assert_eq!(udp_owner(0, None, None), None);
    // An event that names the table's process keeps the table's cookie, though another
    // process bound the port last (a shared port).
    assert_eq!(
        udp_owner(7, Some((42, 3)), Some((7, cookie))),
        Some((7, cookie))
    );
    assert_eq!(
        udp_owner(42, Some((42, 3)), Some((7, cookie))),
        Some((42, None))
    );
}

/// UDP bytes carry the start key of the process TCPIP saw bind their socket, when their
/// PID is that process's.
#[test]
fn udp_bytes_carry_the_start_key_of_their_socket_s_bind() {
    assert_eq!(bound_start_key(Some((42, 3)), 42), 3);
    assert_eq!(bound_start_key(Some((42, 3)), 7), 0);
    assert_eq!(bound_start_key(None, 42), 0);
}
