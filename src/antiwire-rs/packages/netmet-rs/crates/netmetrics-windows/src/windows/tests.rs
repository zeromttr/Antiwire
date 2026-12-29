use super::dns_trace::classify_dns_caller;
use super::fallback::{IP_HELPER_SOURCE, IpHelperFallback};
#[cfg(target_arch = "x86_64")]
use super::network::PreferredOwner;
use super::network::prefer_flow_owner;
use super::network::{
    CONNID_CACHE_CAPACITY, CONNID_RETENTION, ConnIdCache, EventOwner, NetworkAttribution,
    NetworkClass, RECENT_OWNERS, RecentOwners, bound_start_key, classify_network_opcode,
    tuple_is_reversed, udp_owner, udp_table_owner, unknown_cause, users_disagree,
};
use super::session::{
    EtwError, LossWatch, ProcessingWorker, SessionLosses, etw_trace_properties,
    failed_start_may_own_session, session_losses,
};
use super::*;
use crate::owner_module::tests::at;
use crate::owner_module::{OwnedSocket, UdpOwnerSnapshot};
use ferrisetw::native::EvntraceNativeError;
use ferrisetw::trace::{LoggingMode, TraceError};
use netmetrics_core::test_support::moment;
use netmetrics_core::{ClosedUdpSocket, DnsCallerIdentity, FlowKey, ProcessInfo};
use netmetrics_sys::BackendErrorKind;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::Mutex;
use std::sync::mpsc::Receiver;
use std::thread;
use windows::core::GUID;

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
fn the_flow_cache_supplies_the_pid_when_the_payload_names_none() {
    let cache = Mutex::new(crate::flow_owner::FlowOwnerCache::default());
    let key = network_key(443);
    cache.lock().expect("cache").insert(
        key,
        crate::flow_owner::FlowOwner {
            pid: 42,
            start_key: 0,
            logged_at: moment(0).at,
        },
        Instant::now(),
    );
    let snapshot = Some((7, None));
    let PreferredOwner { owner, .. } = prefer_flow_owner(0, &key, snapshot, &cache, Instant::now());
    assert_eq!(owner.map(|(pid, _)| pid), Some(42));
    let PreferredOwner {
        owner: payload_owner,
        ..
    } = prefer_flow_owner(11, &key, snapshot, &cache, Instant::now());
    assert_eq!(payload_owner.map(|(pid, _)| pid), Some(7));
}

/// The System process sends for others, so a payload naming it gives way to a user process
/// TCPIP recorded for the flow (#27).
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
        start_key: 0,
        logged_at: moment(0).at,
    };
    cache.lock().expect("cache").insert(key, browser, now);
    let PreferredOwner { owner, .. } = prefer_flow_owner(4, &key, Some((4, None)), &cache, now);
    assert_eq!(owner.map(|(pid, _)| pid), Some(42));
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
            start_key: 0,
            logged_at: moment(0).at,
        },
        now,
    );
    let PreferredOwner { owner, .. } =
        prefer_flow_owner(0, &key, Some((7, cookie(700))), &cache, now);
    assert_eq!(
        owner,
        Some((42, None)),
        "the recorded owner keeps no foreign cookie"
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
fn classifies_every_documented_network_opcode_of_a_flow() {
    // https://learn.microsoft.com/en-us/windows/win32/etw/tcpip
    for opcode in [10_u8, 11, 12, 13, 14, 15, 18, 26, 27, 28, 29, 30, 31, 34] {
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
        sharer: 0,
    }
}

fn test_cookie(key: FlowKey, pid: u32, created: i64) -> netmetrics_core::SocketCookie {
    OwnedSocket { key, pid, created }.cookie()
}

/// An owner looked up for `pid`.
fn looked_up(pid: u32) -> EventOwner {
    EventOwner {
        attribution: NetworkAttribution { pid, cookie: None },
        start_key: 7,
        unknown: None,
    }
}

/// A busy flow's owner answers for its events around the one it was looked up for, not for
/// those further away, however often it was used meanwhile, nor for those that carry another
/// PID, as another process's on a shared port do, nor for another flow's.
#[test]
fn an_owner_is_reused_only_for_the_same_events_of_a_moment() {
    let mut recent = RecentOwners::default();
    let key = network_key(443);
    recent.keep(key, 42, looked_up(42), moment(1_000).at);
    for ms in 990..=1_010 {
        assert_eq!(recent.find(&key, 42, moment(ms).at), Some(looked_up(42)));
    }
    assert_eq!(recent.find(&key, 42, moment(1_011).at), None);
    assert_eq!(recent.find(&key, 42, moment(989).at), None);
    assert_eq!(recent.find(&key, 0, moment(1_000).at), None);
    assert_eq!(recent.find(&network_key(80), 42, moment(1_000).at), None);

    recent.keep(key, 42, looked_up(42), moment(2_000).at);
    assert_eq!(recent.find(&key, 42, moment(2_000).at), Some(looked_up(42)));
    recent.forget();
    assert_eq!(recent.find(&key, 42, moment(2_000).at), None);
}

/// No owner, or the System process, gives way to a user process at the next event whose
/// lookup names one, so neither is reused.
#[test]
fn only_a_user_process_is_reused_as_an_owner() {
    let mut recent = RecentOwners::default();
    let key = network_key(443);
    for (payload_pid, pid) in [(0, 0), (0, 4), (4, 4)] {
        recent.keep(key, payload_pid, looked_up(pid), moment(1_000).at);
        assert_eq!(recent.find(&key, payload_pid, moment(1_000).at), None);
    }
    recent.keep(key, 4, looked_up(42), moment(1_000).at);
    assert_eq!(recent.find(&key, 4, moment(1_000).at), Some(looked_up(42)));
}

#[test]
fn the_owners_kept_for_reuse_are_bounded() {
    let mut recent = RecentOwners::default();
    let ports = 1..=u16::try_from(RECENT_OWNERS).expect("a port each");
    for port in ports.clone() {
        recent.keep(network_key(port), 42, looked_up(42), moment(1_000).at);
    }
    recent.keep(network_key(1), 42, looked_up(43), moment(1_000).at);
    for port in ports.clone() {
        assert!(
            recent
                .find(&network_key(port), 42, moment(1_000).at)
                .is_some()
        );
    }
    recent.keep(network_key(0), 42, looked_up(42), moment(1_000).at);
    assert!(recent.find(&network_key(0), 42, moment(1_000).at).is_some());
    for port in ports {
        assert_eq!(recent.find(&network_key(port), 42, moment(1_000).at), None);
    }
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

/// A System owner from the snapshot or TCPIP never replaces a user owner the connection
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

/// A user owner in the socket snapshot, with its cookie, wins over a System owner TCPIP
/// recorded when the payload names nobody (#27).
#[test]
#[cfg(target_arch = "x86_64")]
fn a_snapshot_user_owner_wins_over_a_recorded_system_owner() {
    let cache = Mutex::new(crate::flow_owner::FlowOwnerCache::default());
    let key = network_key(443);
    let now = Instant::now();
    let system = crate::flow_owner::FlowOwner {
        pid: 4,
        start_key: 0,
        logged_at: moment(0).at,
    };
    cache.lock().expect("cache").insert(key, system, now);
    let cookie = Some(test_cookie(key, 42, 100));
    let PreferredOwner { owner, .. } = prefer_flow_owner(0, &key, Some((42, cookie)), &cache, now);
    assert_eq!(owner, Some((42, cookie)));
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

/// Another try of a connection that failed to connect is no connection, over IPv4 or IPv6.
///
/// The regression this guards: it opened a flow, reported as a connection though none was
/// made.
#[test]
fn a_connect_attempt_made_again_opens_no_flow() {
    for opcode in [16, 32] {
        assert_eq!(classify_network_opcode(Protocol::Tcp, opcode), None);
    }
}

#[test]
fn copy_is_an_attribution_observation() {
    for (opcode, ipv6) in [(18, false), (34, true)] {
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
            sharer: 0,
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
            sharer: 0,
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
            sharer: 0,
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
        assert!(DNS_CLIENT.reads(event_id), "{event_id} is decoded");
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
            EtwError::Status(ERROR_ACCESS_DENIED),
            BackendErrorKind::PermissionDenied,
        ),
        (
            hresult(ERROR_NO_SYSTEM_RESOURCES),
            BackendErrorKind::SessionLost,
        ),
        (
            EtwError::Status(ERROR_NO_SYSTEM_RESOURCES),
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

/// The order of the session's events rests on its processors sharing one buffer.
#[test]
fn the_session_is_real_time_with_shared_buffers() {
    let properties = etw_trace_properties();
    assert_eq!(
        properties.log_file_mode,
        LoggingMode::EVENT_TRACE_REAL_TIME_MODE
            | LoggingMode::EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING
    );
    assert_eq!(
        (properties.min_buffer, properties.max_buffer),
        (512, 1_024),
        "32 MB of 64 KB buffers, and as much again"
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

/// Of a connection between two endpoints on this host, each end's record is under its own
/// addresses, and says nothing of who owns the other: the client of a local resolver does
/// not own the resolver's end.
#[test]
#[cfg(target_arch = "x86_64")]
fn the_other_ends_record_is_not_this_ends_owner_between_local_endpoints() {
    let loopback = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
    let lan = IpAddr::V4(Ipv4Addr::new(192, 168, 68, 50));
    let second = IpAddr::V4(Ipv4Addr::new(192, 168, 68, 51));
    let now = Instant::now();
    for (local_addr, remote_addr) in [(loopback, loopback), (lan, lan), (lan, second)] {
        let server_side = FlowKey {
            protocol: Protocol::Udp,
            local_addr,
            local_port: 53,
            remote_addr,
            remote_port: 59_702,
            sharer: 0,
        };
        // Only the client's flow was recorded.
        let cache = Mutex::new(crate::flow_owner::FlowOwnerCache::default());
        let client = crate::flow_owner::FlowOwner {
            pid: 3_128,
            start_key: 0,
            logged_at: moment(0).at,
        };
        cache
            .lock()
            .expect("cache")
            .insert(server_side.reverse(), client, now);
        let owner = |key: &FlowKey, table| prefer_flow_owner(0, key, table, &cache, now).owner;

        assert_eq!(owner(&server_side, None), None, "{server_side:?}");
        let table = Some((21_612, None));
        assert_eq!(
            owner(&server_side, table),
            table,
            "the socket table still answers"
        );
        assert_eq!(owner(&server_side.reverse(), None), Some((3_128, None)));
    }
}

/// Stands in for a session that providers are enabled in.
#[derive(Default)]
pub(super) struct FakeSession {
    /// Whether it refuses to enable any.
    pub(super) refuses: Cell<bool>,
    /// How often it was asked to enable one.
    pub(super) asked: Cell<usize>,
    /// Those enabled.
    pub(super) enabled: RefCell<Vec<GUID>>,
}

impl FakeSession {
    pub(super) fn refusing() -> Self {
        Self {
            refuses: Cell::new(true),
            ..Self::default()
        }
    }
}

impl Providers for FakeSession {
    fn enable(&self, label: &str, provider: &ManifestProvider) -> Result<(), BackendError> {
        self.asked.set(self.asked.get() + 1);
        if self.refuses.get() {
            return Err(BackendError::new(
                BackendErrorKind::SessionLost,
                label,
                "no slot",
            ));
        }
        self.enabled.borrow_mut().push(provider.guid());
        Ok(())
    }

    fn disable(&self, provider: &ManifestProvider) {
        self.enabled
            .borrow_mut()
            .retain(|enabled| *enabled != provider.guid());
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

/// A provider ETW refuses is asked for again after 1 s, then 2 s, then 4 s, then every 5 s,
/// until it is enabled. The refusal is reported under its backend, and those that follow only
/// for a provider that says so.
#[test]
fn a_refused_provider_is_enabled_again_on_a_schedule() {
    let lost = |backend: &str| DegradeReason::SessionLost {
        backend: backend.to_owned(),
        detail: "no slot".to_owned(),
    };
    let second = Duration::from_secs(1);
    for (kind, reports_retries) in [(&PROCESS_EVENTS, false), (&DNS_EVENTS, true)] {
        let (sink, receiver) = EventSink::channel(64);
        let session = FakeSession::refusing();
        let mut at = Instant::now();
        let mut slot = ProviderSlot::start(kind, &session, &sink, at);
        assert!(!slot.enabled);
        assert_eq!(degraded(&receiver), [lost(kind.backend)], "{}", kind.label);

        for (tried, wait) in [1, 2, 4, 5, 5].into_iter().enumerate() {
            let early = (second * wait).saturating_sub(Duration::from_millis(1));
            slot.poll(&session, &sink, at + early);
            assert_eq!(session.asked.get(), tried + 1, "{}: too early", kind.label);
            at += second * wait;
            slot.poll(&session, &sink, at);
            assert_eq!(session.asked.get(), tried + 2, "{}: due", kind.label);
            let expected = if reports_retries {
                vec![lost(kind.backend)]
            } else {
                Vec::new()
            };
            assert_eq!(degraded(&receiver), expected, "{}", kind.label);
        }

        session.refuses.set(false);
        slot.poll(&session, &sink, at + second * 5);
        assert!(slot.enabled);
        slot.poll(&session, &sink, at + second * 60);
        assert_eq!(*session.enabled.borrow(), [kind.provider.guid()], "once");
        assert_eq!(degraded(&receiver), []);
    }
}

/// A running session of this process's own, whose callbacks share `owners`, that records the
/// kernel's network events and those of `providers`.
pub(super) fn live_session(
    sink: &EventSink,
    owners: &SessionOwners,
    providers: &[&ManifestProvider],
) -> RunningTrace {
    let owner = SessionOwnerId::current().expect("this process");
    let session = start_session(&next_session_name(owner), sink, owners, false)
        .expect("the session starts: run this ignored test from an elevated shell");
    for provider in providers {
        session::enable(session.name(), provider).expect("ETW enables the provider");
    }
    session
}

/// Set in a child to the TCP and UDP addresses it is to use, separated by a comma.
const CHILD_PEERS: &str = "NETMETRICS_TEST_ORDER_PEERS";

/// What the child does: connects and sends, exchanges datagrams, and exits with its sockets
/// just closed and answers to it still on their way.
fn act_as_child(peers: &str) {
    let (tcp, udp) = peers.split_once(',').expect("two addresses");
    let mut stream = TcpStream::connect(tcp).expect("connect");
    std::io::Write::write_all(&mut stream, &[7; 64]).expect("send");
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    for _ in 0..3 {
        socket.send_to(&[7; 64], udp).expect("send a datagram");
    }
    socket.recv(&mut [0; 64]).expect("an answer");
}

/// Stops a backend when dropped, so that a failed assertion does not leave it running.
struct StopOnDrop(StopFlag);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Serves the connections and the datagrams of the child processes, on threads that run until the
/// test ends, and returns the two addresses for [`CHILD_PEERS`].
fn serve_children() -> String {
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let address = |of: std::io::Result<SocketAddr>| of.expect("its address").to_string();
    let peers = format!(
        "{},{}",
        address(tcp.local_addr()),
        address(udp.local_addr())
    );
    // Neither thread ends before the test does.
    thread::spawn(move || {
        for stream in tcp.incoming().flatten() {
            thread::spawn(move || std::io::copy(&mut &stream, &mut std::io::sink()));
        }
    });
    thread::spawn(move || {
        let mut received = [0; 64];
        loop {
            // An answer to a socket that closed makes the next receive fail.
            if let Ok((_, from)) = udp.recv_from(&mut received) {
                for _ in 0..8 {
                    let _ = udp.send_to(&received, from);
                }
            }
        }
    });
    peers
}

/// Receives into `events` until the close of a socket this binds and closes comes, which it does
/// once TCPIP is read, and after all that was logged before.
fn drain_to_a_close(receiver: &Receiver<BackendEvent>, events: &mut Vec<BackendEvent>) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let port = probe.local_addr().expect("its address").port();
        drop(probe);
        let next = Instant::now() + Duration::from_secs(2);
        while let Ok(event) = receiver.recv_timeout(next.saturating_duration_since(Instant::now()))
        {
            let done = matches!(&event, BackendEvent::UdpClosed(closed)
                if closed.local_port == port && closed.pid == std::process::id());
            events.push(event);
            if done {
                return;
            }
        }
    }
    panic!("TCPIP is not read: {:?}", events.last());
}

/// Runs this test as [`act_as_child`] in many short processes, several at once, and returns how
/// many.
fn run_children(peers: &str) -> usize {
    const THREADS: usize = 4;
    const PER_THREAD: usize = 25;

    let name = module_path!().split_once("::").expect("inside the crate").1;
    let name = format!(
        "{name}::a_session_delivers_what_names_a_flow_before_the_flow_and_its_close_after_it"
    );
    thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                for _ in 0..PER_THREAD {
                    let ran =
                        std::process::Command::new(std::env::current_exe().expect("this test"))
                            .args(["--exact", &name, "--ignored", "--test-threads=1"])
                            .env(CHILD_PEERS, peers)
                            .stdout(std::process::Stdio::null())
                            .status();
                    assert!(ran.expect("child").success());
                }
            });
        }
    });
    THREADS * PER_THREAD
}

/// What a collector's backend reports of many child processes ([`run_children`]), in the order it
/// does, and how many ran.
fn events_of_children() -> (Vec<BackendEvent>, usize) {
    let peers = serve_children();
    let (sink, receiver) = EventSink::channel(1 << 20);
    let stop = StopOnDrop(StopFlag::new());
    let backend = {
        let stop = stop.0.clone();
        let config = BackendConfig {
            poll_interval_ms: 1_000,
            dns_hints: true,
            ignore_loopback: false,
        };
        thread::spawn(move || WindowsBackend.run(&config, sink, stop))
    };
    let mut events = Vec::new();
    drain_to_a_close(&receiver, &mut events);
    events.clear();
    let ran = run_children(&peers);
    drain_to_a_close(&receiver, &mut events);
    drop(stop);
    backend
        .join()
        .expect("backend thread")
        .expect("the backend stops cleanly");
    (events, ran)
}

/// What a session has told of a child process so far.
struct Child {
    pid: u32,
    started: bool,
    connected: bool,
    datagrams: usize,
    /// When its UDP socket closed.
    closed_at: Option<Instant>,
    stopped: bool,
}

/// The children `events` tell the start of, none of them heard of yet, by their start keys: Windows
/// gives a PID to another process as soon as it is free.
fn children_in(events: &[BackendEvent]) -> HashMap<u64, Child> {
    let this_test = std::env::current_exe().expect("this test");
    let is_child = |process: &ProcessInfo| {
        process.pid != std::process::id()
            && Path::new(&process.identity.executable).file_name() == this_test.file_name()
    };
    events
        .iter()
        .filter_map(|event| match event {
            BackendEvent::ProcessStarted { process, .. } if is_child(process) => {
                let child = Child {
                    pid: process.pid,
                    started: false,
                    connected: false,
                    datagrams: 0,
                    closed_at: None,
                    stopped: false,
                };
                Some((process.identity.start_key, child))
            }
            _ => None,
        })
        .collect()
}

/// The child with `start_key` when it is one's, which must have started and be `pid`.
fn started_child(
    children: &mut HashMap<u64, Child>,
    pid: u32,
    start_key: u64,
) -> Option<&mut Child> {
    let child = children.get_mut(&start_key)?;
    assert!(child.started, "PID {pid} is heard of before its start");
    assert_eq!(child.pid, pid);
    Some(child)
}

/// What everything that names a flow's owner relies on: one session delivers the events of all
/// its providers in the order they were logged. Of many processes that start, connect, send,
/// close and exit within milliseconds, on several processors at once:
///
/// - each one's start comes before its connection and its datagrams, and its stop after them;
/// - the connection and every datagram carry its start key, so TCPIP's word of the connect and
///   the bind came first;
/// - no datagram is sent by its UDP socket after that socket's close, and one received is logged
///   within [`ClosedUdpSocket::LAST_DATAGRAM_WITHIN`] of it.
#[test]
#[ignore = "requires Administrator; starts a collector's ETW session"]
fn a_session_delivers_what_names_a_flow_before_the_flow_and_its_close_after_it() {
    /// Two events logged at once on two processors may swap.
    const AT_ONCE: Duration = Duration::from_millis(1);

    if let Ok(peers) = std::env::var(CHILD_PEERS) {
        act_as_child(&peers);
        return;
    }
    let (events, ran) = events_of_children();
    let mut children = children_in(&events);
    assert_eq!(children.len(), ran, "every child's start is told");
    let mut latest: Option<Instant> = None;
    let mut furthest_back = Duration::ZERO;
    let (mut late, mut latest_datagram) = (0, Duration::ZERO);
    for event in &events {
        let logged_at = match event {
            BackendEvent::Opened { timestamp, .. } | BackendEvent::Bytes { timestamp, .. } => {
                timestamp.at
            }
            BackendEvent::ProcessStarted { seen, .. } => seen.at,
            BackendEvent::ProcessStopped { stopped, .. } => stopped.at,
            BackendEvent::UdpClosed(closed) => closed.closed_at,
            BackendEvent::Degraded(reason) => panic!("{reason:?}"),
            _ => continue,
        };
        // Those the owner poll found itself come from another thread, and carry no key.
        let from_the_session = !matches!(event, BackendEvent::Opened { start_key: 0, .. });
        if from_the_session {
            if let Some(latest) = latest {
                furthest_back = furthest_back.max(latest.saturating_duration_since(logged_at));
            }
            latest = latest.max(Some(logged_at));
        }
        match event {
            BackendEvent::ProcessStarted { process, .. } => {
                if let Some(child) = children.get_mut(&process.identity.start_key) {
                    child.started = true;
                }
            }
            BackendEvent::Opened { pid, start_key, .. } => {
                if let Some(child) = started_child(&mut children, *pid, *start_key) {
                    child.connected = true;
                }
            }
            BackendEvent::Bytes {
                key,
                pid,
                delta,
                start_key,
                ..
            } if key.protocol == Protocol::Udp => {
                if let Some(child) = started_child(&mut children, *pid, *start_key) {
                    child.datagrams += 1;
                    if let Some(closed_at) = child.closed_at {
                        assert_eq!(delta.sent, 0, "PID {pid} sent after its socket's close");
                        late += 1;
                        latest_datagram = latest_datagram.max(logged_at - closed_at);
                    }
                } else {
                    let runs = |child: &Child| child.pid == *pid && child.started && !child.stopped;
                    assert!(
                        !children.values().any(runs),
                        "PID {pid}'s datagram has no start key"
                    );
                }
            }
            BackendEvent::UdpClosed(closed) => {
                if let Some(child) = started_child(&mut children, closed.pid, closed.start_key) {
                    child.closed_at = Some(closed.closed_at);
                }
            }
            BackendEvent::ProcessStopped {
                pid,
                identity: Some(identity),
                ..
            } => {
                if let Some(child) = started_child(&mut children, *pid, identity.start_key) {
                    child.stopped = true;
                    let did_all =
                        child.connected && child.datagrams >= 4 && child.closed_at.is_some();
                    assert!(did_all, "PID {pid} stopped before what it did");
                }
            }
            _ => {}
        }
    }
    println!(
        "{ran} processes in order among {} events, the furthest back by {furthest_back:?}; \
         {late} datagrams received after their socket's close, the latest by {latest_datagram:?}",
        events.len()
    );
    assert!(children.values().all(|child| child.stopped));
    assert!(furthest_back < AT_ONCE, "{furthest_back:?}");
    assert!(latest_datagram <= ClosedUdpSocket::LAST_DATAGRAM_WITHIN);
}

/// A flow no source names is in fallback mode while the TCPIP source is not read, and
/// otherwise has no source; one on a port that processes share is so whichever is read.
#[test]
fn a_flow_without_a_pid_says_why_it_has_none() {
    use netmetrics_core::UnknownCause::{FallbackMode, SharedPort};
    assert_eq!(unknown_cause(false, false), Some(FallbackMode));
    assert_eq!(unknown_cause(false, true), None);
    assert_eq!(unknown_cause(true, false), Some(SharedPort));
    assert_eq!(unknown_cause(true, true), Some(SharedPort));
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
        sharer: 0,
    };
    let keyed = |pid| crate::flow_owner::FlowOwner {
        pid,
        start_key: 7,
        logged_at: moment(1_000).at,
    };
    let start_key_at = |key: &FlowKey, pid, opened| {
        prefer_flow_owner(pid, key, None, &owners, now).start_key_of(pid, moment(opened).at)
    };
    let start_key = |key: &FlowKey, pid| start_key_at(key, pid, 1_500);
    assert_eq!(start_key(&key, 42), 0);
    owners.lock().unwrap().insert(key, keyed(42), now);
    assert_eq!(start_key(&key, 42), 7);
    assert_eq!(start_key(&key, 43), 0);
    assert_eq!(start_key(&key.reverse(), 42), 0);
    assert_eq!(start_key_at(&key, 42, 2_000), 7);
    assert_eq!(start_key_at(&key, 42, 2_001), 0);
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
    // Several processes' sockets share the port, as either source says: neither names whose
    // the datagram was, unless the event does.
    assert_eq!(udp_owner(0, Some((42, 3)), Some((0, None))), None);
    assert_eq!(udp_owner(0, Some((0, 0)), Some((7, cookie))), None);
    assert_eq!(udp_owner(0, None, Some((0, None))), None);
    assert_eq!(
        udp_owner(7, Some((0, 0)), Some((7, cookie))),
        Some((7, cookie))
    );
}

/// The socket table names a UDP flow's owner with its socket's cookie, without one when the
/// process has several sockets on the port, and as PID zero when several processes do.
#[test]
fn a_shared_udp_port_has_no_owner_in_the_socket_table() {
    let key = FlowKey {
        protocol: Protocol::Udp,
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        local_port: 5_353,
        remote_addr: IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
        remote_port: 5_353,
        sharer: 0,
    };
    let owner = |sockets: &[(u32, i64)]| {
        udp_table_owner(&UdpOwnerSnapshot::listing(key, sockets, 200), &key, at(150))
            .map(|(pid, cookie)| (pid, cookie.map(|cookie| cookie.value)))
    };
    assert_eq!(owner(&[]), None);
    assert_eq!(owner(&[(7, 10)]), Some((7, Some(10))));
    assert_eq!(owner(&[(7, 10), (7, 11)]), Some((7, None)));
    assert_eq!(owner(&[(7, 10), (8, 11)]), Some((0, None)));
}

/// UDP bytes carry the start key of the process TCPIP saw bind their socket, when their
/// PID is that process's.
#[test]
fn udp_bytes_carry_the_start_key_of_their_socket_s_bind() {
    assert_eq!(bound_start_key(Some((42, 3)), 42), 3);
    assert_eq!(bound_start_key(Some((42, 3)), 7), 0);
    assert_eq!(bound_start_key(None, 42), 0);
}
