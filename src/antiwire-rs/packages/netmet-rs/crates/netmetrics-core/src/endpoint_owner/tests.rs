use super::*;
use std::net::Ipv4Addr;

fn endpoint(port: u16) -> LocalEndpoint {
    LocalEndpoint {
        address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port,
    }
}

/// The PID `owners` names for `key` at `at`, its start key left out.
fn pid_at(owners: &mut Owners, key: EndpointKey, at: Instant, now: Instant) -> Option<u32> {
    owners.owner_at(key, None, at, now).map(|(pid, _)| pid)
}

/// The UDP socket on `port`, owned by `pid`.
fn claim(port: u16, pid: u32, cookie: Option<u64>) -> SocketClaim {
    SocketClaim {
        protocol: Protocol::Udp,
        endpoint: endpoint(port),
        pid,
        cookie,
        start_key: 0,
    }
}

fn key(port: u16) -> EndpointKey {
    EndpointKey::new(Protocol::Udp, endpoint(port))
}

fn ms(base: Instant, offset: u64) -> Instant {
    base + Duration::from_millis(offset)
}

/// The regression this guards: a port reused by another process made the
/// socket-table snapshot name the new owner for the old owner's query.
#[test]
fn a_reused_port_keeps_the_owner_from_when_the_query_arrived() {
    let base = Instant::now();
    let mut owners = Owners::default();
    owners.record(key(50_000), ms(base, 10), (1111, None, 0), base);
    owners.record(key(50_000), ms(base, 30), (2222, None, 0), base);
    assert_eq!(
        pid_at(&mut owners, key(50_000), ms(base, 20), base),
        Some(1111)
    );
    assert_eq!(
        pid_at(&mut owners, key(50_000), ms(base, 40), base),
        Some(2222)
    );
    assert_eq!(pid_at(&mut owners, key(50_000), ms(base, 5), base), None);
    assert_eq!(pid_at(&mut owners, key(50_001), ms(base, 40), base), None);
}

/// A close ends its socket's claim to the endpoint: a query after it resolves
/// to the port's next owner or to none, never to the owner that closed it.
#[test]
fn a_closed_owner_is_not_named_after_its_close() {
    let base = Instant::now();
    let mut owners = Owners::default();
    owners.record(key(50_000), ms(base, 10), (1111, None, 0), base);
    owners.end(key(50_000), ms(base, 20), (1111, None), base);
    owners.record(key(50_000), ms(base, 30), (2222, None, 0), base);
    assert_eq!(
        pid_at(&mut owners, key(50_000), ms(base, 15), base),
        Some(1111)
    );
    assert_eq!(pid_at(&mut owners, key(50_000), ms(base, 25), base), None);
    assert_eq!(
        pid_at(&mut owners, key(50_000), ms(base, 35), base),
        Some(2222)
    );
}

/// The kernel frees a port before it reports the close of the socket that
/// held it, so the port's next socket can record its owner first. That close
/// ends only its own socket's claim: by cookie, or by owner without one.
#[test]
fn a_close_reported_after_the_ports_next_owner_ends_only_its_own_claim() {
    let base = Instant::now();
    for (first, second) in [(Some(1), Some(2)), (None, None)] {
        let mut owners = Owners::default();
        owners.record(key(50_010), ms(base, 10), (1111, first, 0), base);
        owners.record(key(50_010), ms(base, 30), (2222, second, 0), base);
        owners.end(key(50_010), ms(base, 40), (1111, first), base);
        assert_eq!(
            pid_at(&mut owners, key(50_010), ms(base, 50), base),
            Some(2222),
            "cookies {first:?}, {second:?}"
        );
    }
}

/// Two sockets of one process on the port are told apart by their cookies:
/// the first one's close, reported after the second recorded its owner, ends
/// only the first.
#[test]
fn a_close_ends_only_its_own_socket_of_a_process_with_two() {
    let base = Instant::now();
    let mut owners = Owners::default();
    owners.record(key(50_014), ms(base, 10), (1111, Some(1), 0), base);
    owners.record(key(50_014), ms(base, 30), (1111, Some(2), 0), base);
    owners.end(key(50_014), ms(base, 40), (1111, Some(1)), base);
    assert_eq!(
        pid_at(&mut owners, key(50_014), ms(base, 50), base),
        Some(1111)
    );
    owners.end(key(50_014), ms(base, 60), (1111, Some(2)), base);
    assert_eq!(pid_at(&mut owners, key(50_014), ms(base, 70), base), None);
}

/// I/O on a socket can be reported after its close: an observation timed
/// before it, delivered out of order, or a read of what the socket had
/// queued, timed after it. Neither reopens the closed socket's claim, so the
/// port's next owner is still the one named after it.
#[test]
fn late_io_on_a_closed_socket_does_not_reopen_its_claim() {
    let base = Instant::now();
    for late in [12, 20, 25] {
        let mut owners = Owners::default();
        owners.record(key(50_015), ms(base, 10), (1111, Some(1), 0), base);
        owners.end(key(50_015), ms(base, 15), (1111, Some(1)), base);
        if late != 25 {
            owners.record(key(50_015), ms(base, late), (1111, Some(1), 0), base);
        }
        owners.record(key(50_015), ms(base, 18), (2222, Some(2), 0), base);
        if late == 25 {
            owners.record(key(50_015), ms(base, late), (1111, Some(1), 0), base);
        }
        assert_eq!(
            pid_at(&mut owners, key(50_015), ms(base, 13), base),
            Some(1111)
        );
        assert_eq!(
            pid_at(&mut owners, key(50_015), ms(base, 16), base),
            None,
            "{late}"
        );
        assert_eq!(
            pid_at(&mut owners, key(50_015), ms(base, 30), base),
            Some(2222),
            "{late}"
        );
    }
    // Without a cookie, only I/O timed before the close is known to be the
    // closed socket's.
    let mut owners = Owners::default();
    owners.record(key(50_016), ms(base, 10), (1111, None, 0), base);
    owners.end(key(50_016), ms(base, 15), (1111, None), base);
    owners.record(key(50_016), ms(base, 12), (1111, None, 0), base);
    assert_eq!(pid_at(&mut owners, key(50_016), ms(base, 16), base), None);
}

/// A close with a cookie and no owner names a socket, not every socket no
/// owner was recorded for.
#[test]
fn a_close_with_only_a_cookie_does_not_end_an_unknown_owners_claim() {
    let base = Instant::now();
    let mut owners = Owners::default();
    owners.record(key(50_017), ms(base, 10), (UNKNOWN_OWNER, None, 0), base);
    owners.end(key(50_017), ms(base, 20), (UNKNOWN_OWNER, Some(5)), base);
    assert_eq!(
        pid_at(&mut owners, key(50_017), ms(base, 30), base),
        Some(UNKNOWN_OWNER)
    );
}

/// A close with a cookie ends the claim with that cookie, before a newer one
/// of the same process that has no cookie.
#[test]
fn a_close_ends_the_claim_its_cookie_names_before_one_its_owner_does() {
    let base = Instant::now();
    let mut owners = Owners::default();
    owners.record(key(50_018), ms(base, 10), (1111, Some(1), 0), base);
    owners.record(key(50_018), ms(base, 15), (2222, None, 0), base);
    owners.record(key(50_018), ms(base, 20), (1111, None, 0), base);
    owners.end(key(50_018), ms(base, 30), (1111, Some(1)), base);
    assert_eq!(
        pid_at(&mut owners, key(50_018), ms(base, 35), base),
        Some(1111)
    );
}

/// A close that names neither an owner nor a cookie cannot say whose claim
/// it ends, so it ends none.
#[test]
fn a_close_naming_no_socket_ends_nothing() {
    let base = Instant::now();
    let mut owners = Owners::default();
    owners.record(key(50_011), ms(base, 10), (1111, None, 0), base);
    owners.end(key(50_011), ms(base, 20), (0, None), base);
    assert_eq!(
        pid_at(&mut owners, key(50_011), ms(base, 30), base),
        Some(1111)
    );
}

/// Each closed claim keeps its place in the history: closes take no slots of
/// their own, so the four owners before them are all still known.
#[test]
fn closes_take_no_history_slots() {
    let base = Instant::now();
    let mut owners = Owners::default();
    for (pid, opened) in [(1, 10), (2, 20), (3, 30), (4, 40)] {
        owners.record(key(50_012), ms(base, opened), (pid, None, 0), base);
        owners.end(key(50_012), ms(base, opened + 5), (pid, None), base);
    }
    assert_eq!(
        pid_at(&mut owners, key(50_012), ms(base, 12), base),
        Some(1)
    );
    assert_eq!(pid_at(&mut owners, key(50_012), ms(base, 47), base), None);
}

/// A process's next socket on the port is a claim of its own, not more I/O on
/// the one that closed.
#[test]
fn a_closed_claim_is_not_extended_by_its_owners_next_socket() {
    let base = Instant::now();
    let mut owners = Owners::default();
    owners.record(key(50_013), ms(base, 10), (1111, None, 0), base);
    owners.end(key(50_013), ms(base, 15), (1111, None), base);
    owners.record(key(50_013), ms(base, 20), (1111, None, 0), base);
    assert_eq!(pid_at(&mut owners, key(50_013), ms(base, 17), base), None);
    assert_eq!(
        pid_at(&mut owners, key(50_013), ms(base, 25), base),
        Some(1111)
    );
}

/// The query of a port's next owner, whose owner record is timed a little
/// after the query, finds no owner once the feed caught up, not the old one.
#[test]
fn a_reused_port_whose_new_owner_is_late_is_not_named_for_the_old_one() {
    let base = Instant::now();
    let feed = EndpointOwnerFeed::default();
    feed.received(
        ms(base, 10),
        Some(SocketClaim {
            protocol: Protocol::Udp,
            endpoint: endpoint(50_001),
            pid: 1111,
            cookie: None,
            start_key: 0,
        }),
        base,
    );
    feed.ended(
        ms(base, 20),
        SocketClaim {
            protocol: Protocol::Udp,
            endpoint: endpoint(50_001),
            pid: 1111,
            cookie: None,
            start_key: 0,
        },
        base,
    );
    feed.received(
        ms(base, 31),
        Some(SocketClaim {
            protocol: Protocol::Udp,
            endpoint: endpoint(50_001),
            pid: 2222,
            cookie: None,
            start_key: 0,
        }),
        base,
    );
    assert_eq!(
        feed.owner_at(Protocol::Udp, endpoint(50_001), ms(base, 30), ms(base, 30)),
        EndpointOwner::NotFound
    );
    assert_eq!(
        feed.owner_at(Protocol::Udp, endpoint(50_001), ms(base, 32), ms(base, 32)),
        EndpointOwner::Resolved(2222)
    );
}

/// An unconnected socket's records name the wildcard address it is bound to.
/// Once it closes, it no longer contests the owner of a concrete address on
/// the same port.
#[test]
fn a_closed_wildcard_owner_does_not_contest_a_concrete_one() {
    let base = Instant::now();
    let mut owners = Owners::default();
    let wildcard = EndpointKey::new(
        Protocol::Udp,
        LocalEndpoint {
            address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 50_002,
        },
    );
    owners.record(wildcard, ms(base, 10), (1111, None, 0), base);
    owners.end(wildcard, ms(base, 20), (1111, None), base);
    owners.record(key(50_002), ms(base, 30), (2222, None, 0), base);
    assert_eq!(
        pid_at(&mut owners, key(50_002), ms(base, 40), base),
        Some(2222)
    );
}

#[test]
fn an_event_without_an_owner_is_never_resolved_to_pid_zero() {
    let base = Instant::now();
    let feed = EndpointOwnerFeed::default();
    let adapter = LocalEndpoint {
        address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        port: 50_000,
    };
    feed.received(
        ms(base, 10),
        Some(SocketClaim {
            protocol: Protocol::Udp,
            endpoint: adapter,
            pid: 0,
            cookie: None,
            start_key: 0,
        }),
        base,
    );
    feed.received(ms(base, 20), None, base);
    assert_eq!(
        feed.owner_at(Protocol::Udp, adapter, ms(base, 15), ms(base, 15)),
        EndpointOwner::Untrusted
    );
}

#[test]
fn out_of_order_events_are_sorted_and_history_is_bounded() {
    let base = Instant::now();
    let mut owners = Owners::default();
    for (offset, pid) in [(50, 5), (10, 1), (30, 3), (20, 2), (40, 4)] {
        owners.record(key(1), ms(base, offset), (pid, None, 0), base);
    }
    let history: Vec<u32> = owners
        .entries
        .get(&key(1))
        .expect("history")
        .iter()
        .map(|claim| claim.pid)
        .collect();
    assert_eq!(history, vec![2, 3, 4, 5]);
    assert_eq!(pid_at(&mut owners, key(1), ms(base, 35), base), Some(3));
}

#[test]
fn ipv4_mapped_and_plain_addresses_are_one_endpoint() {
    let base = Instant::now();
    let mut owners = Owners::default();
    let mapped = LocalEndpoint {
        address: IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        port: 7,
    };
    owners.record(
        EndpointKey::new(Protocol::Udp, mapped),
        base,
        (9, None, 0),
        base,
    );
    assert_eq!(pid_at(&mut owners, key(7), base, base), Some(9));
    assert_eq!(
        pid_at(
            &mut owners,
            EndpointKey::new(Protocol::Tcp, endpoint(7)),
            base,
            base
        ),
        None,
        "protocols are separate endpoints"
    );
}

#[test]
fn a_lookup_hit_keeps_a_busy_endpoint_past_its_retention() {
    let base = Instant::now();
    let mut owners = Owners::default();
    owners.record(key(1), base, (42, None, 0), base);
    let later = (base + RETENTION)
        .checked_sub(Duration::from_secs(1))
        .expect("within retention");
    assert_eq!(pid_at(&mut owners, key(1), base, later), Some(42));
    let after_first_deadline = base + RETENTION + Duration::from_secs(1);
    assert_eq!(
        pid_at(&mut owners, key(1), base, after_first_deadline),
        Some(42)
    );
    let idle = after_first_deadline + RETENTION;
    assert_eq!(pid_at(&mut owners, key(1), base, idle), None);
}

#[test]
fn capacity_evicts_the_endpoint_closest_to_expiry() {
    let base = Instant::now();
    let mut owners = Owners::default();
    for port in 0..u16::try_from(CAPACITY).expect("capacity fits") {
        owners.record(
            key(port + 1),
            base,
            (1, None, 0),
            base + Duration::from_millis(u64::from(port)),
        );
    }
    owners.record(
        key(60_000),
        base,
        (2, None, 0),
        base + Duration::from_secs(10),
    );
    assert_eq!(owners.entries.len(), CAPACITY);
    assert!(!owners.entries.contains_key(&key(1)));
    assert!(owners.entries.contains_key(&key(60_000)));
}

#[test]
fn a_later_event_proves_the_feed_caught_up() {
    let feed = EndpointOwnerFeed::default();
    let base = Instant::now();
    feed.received(
        base,
        Some(SocketClaim {
            protocol: Protocol::Udp,
            endpoint: endpoint(53_000),
            pid: 77,
            cookie: None,
            start_key: 0,
        }),
        base,
    );
    let arrived = base + Duration::from_millis(1);
    feed.received(arrived + Duration::from_millis(1), None, base);
    let started = Instant::now();
    assert_eq!(
        feed.owner_at(
            Protocol::Udp,
            endpoint(53_000),
            arrived,
            started + Duration::from_secs(5)
        ),
        EndpointOwner::Resolved(77)
    );
    assert!(started.elapsed() < Duration::from_millis(500));
}

#[test]
fn a_lookup_waits_for_an_event_still_on_its_way() {
    let feed = Arc::new(EndpointOwnerFeed::default());
    let arrived = Instant::now();
    let listener = {
        let feed = Arc::clone(&feed);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            // The flow was established before the query arrived, but its
            // event is only processed now.
            feed.received(
                arrived
                    .checked_sub(Duration::from_millis(1))
                    .expect("representable"),
                Some(SocketClaim {
                    protocol: Protocol::Udp,
                    endpoint: endpoint(53_001),
                    pid: 88,
                    cookie: None,
                    start_key: 0,
                }),
                Instant::now(),
            );
            feed.receiving(Instant::now());
        })
    };
    let owner = feed.owner_at(
        Protocol::Udp,
        endpoint(53_001),
        arrived,
        Instant::now() + Duration::from_secs(5),
    );
    listener.join().expect("listener");
    assert_eq!(owner, EndpointOwner::Resolved(88));
}

#[test]
fn a_receive_that_returned_is_no_proof_while_its_event_is_handled() {
    let feed = EndpointOwnerFeed::default();
    let base = Instant::now();
    let arrived = base + Duration::from_millis(1);
    feed.receiving(arrived);
    // The receive returns an event for the port's owner; handling it takes longer
    // than the idle proof.
    feed.processing();
    std::thread::sleep(IDLE_PROOF * 5);
    let soon = Instant::now() + Duration::from_millis(20);
    assert_eq!(
        feed.owner_at(Protocol::Udp, endpoint(53_003), arrived, soon),
        EndpointOwner::Behind,
        "the port must not be found unowned while its owner is recorded"
    );
    feed.received(
        arrived,
        Some(SocketClaim {
            protocol: Protocol::Udp,
            endpoint: endpoint(53_003),
            pid: 2222,
            cookie: None,
            start_key: 0,
        }),
        base,
    );
    feed.receiving(Instant::now());
    let soon = Instant::now() + Duration::from_millis(20);
    assert_eq!(
        feed.owner_at(Protocol::Udp, endpoint(53_003), arrived, soon),
        EndpointOwner::Resolved(2222)
    );
}

#[test]
fn a_closed_feed_stays_closed() {
    let feed = EndpointOwnerFeed::default();
    let base = Instant::now();
    feed.received(
        base,
        Some(SocketClaim {
            protocol: Protocol::Udp,
            endpoint: endpoint(53_004),
            pid: 77,
            cookie: None,
            start_key: 0,
        }),
        base,
    );
    feed.close();
    feed.receiving(Instant::now());
    feed.processing();
    let arrived = base + Duration::from_millis(1);
    let soon = Instant::now() + Duration::from_millis(20);
    assert_eq!(
        feed.owner_at(Protocol::Udp, endpoint(53_005), arrived, Instant::now()),
        EndpointOwner::NotFound,
        "a closed feed has nothing more to wait for"
    );
    assert_eq!(
        feed.owner_at(Protocol::Udp, endpoint(53_004), arrived, soon),
        EndpointOwner::Resolved(77),
        "a closed feed still answers from what it recorded"
    );
}

#[test]
fn an_idle_listener_proves_the_feed_caught_up() {
    let feed = EndpointOwnerFeed::default();
    let base = Instant::now();
    feed.receiving(base);
    let started = Instant::now();
    assert_eq!(
        feed.owner_at(
            Protocol::Udp,
            endpoint(1),
            base,
            started + Duration::from_secs(5)
        ),
        EndpointOwner::NotFound
    );
    let waited = started.elapsed();
    assert!(waited < Duration::from_millis(500), "waited {waited:?}");
}

/// A reader waiting in its receive has not caught up while the buffer holds an
/// event it has yet to take, however long it is slow to wake: that event can
/// be the query's new owner.
#[test]
fn a_reader_that_wakes_late_for_a_queued_event_has_not_caught_up() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let unread = Arc::new(AtomicBool::new(false));
    let feed = Arc::new(EndpointOwnerFeed::default().with_backlog({
        let unread = Arc::clone(&unread);
        move || unread.load(Ordering::SeqCst)
    }));
    let base = Instant::now();
    feed.received(
        base,
        Some(SocketClaim {
            protocol: Protocol::Udp,
            endpoint: endpoint(53_005),
            pid: 1111,
            cookie: None,
            start_key: 0,
        }),
        base,
    );
    feed.receiving(base);
    // The port's new owner is queued just before the query arrives.
    let queued_at = Instant::now();
    unread.store(true, Ordering::SeqCst);
    let arrived = Instant::now();
    let reader = {
        let feed = Arc::clone(&feed);
        std::thread::spawn(move || {
            std::thread::sleep(IDLE_PROOF * 20);
            feed.processing();
            unread.store(false, Ordering::SeqCst);
            let owner = Some(SocketClaim {
                protocol: Protocol::Udp,
                endpoint: endpoint(53_005),
                pid: 2222,
                cookie: None,
                start_key: 0,
            });
            feed.received(queued_at, owner, Instant::now());
            feed.receiving(Instant::now());
        })
    };
    let owner = feed.owner_at(
        Protocol::Udp,
        endpoint(53_005),
        arrived,
        Instant::now() + Duration::from_secs(5),
    );
    reader.join().expect("reader");
    assert_eq!(owner, EndpointOwner::Resolved(2222));
}

/// With nothing left in the buffer, a reader waiting in its receive has
/// recorded everything from before the query, whenever it began to wait.
#[test]
fn an_empty_buffer_proves_a_waiting_reader_caught_up() {
    let feed = EndpointOwnerFeed::default().with_backlog(|| false);
    feed.receiving(Instant::now());
    let started = Instant::now();
    assert_eq!(
        feed.owner_at(
            Protocol::Udp,
            endpoint(1),
            started,
            started + Duration::from_secs(5)
        ),
        EndpointOwner::NotFound
    );
    let waited = started.elapsed();
    assert!(waited < Duration::from_millis(500), "waited {waited:?}");
}

#[test]
fn a_stalled_listener_is_bounded_by_the_deadline() {
    let feed = EndpointOwnerFeed::default();
    let arrived = Instant::now();
    let started = Instant::now();
    let owner = feed.owner_at(
        Protocol::Udp,
        endpoint(1),
        arrived,
        started + Duration::from_millis(30),
    );
    assert_eq!(owner, EndpointOwner::Behind);
    assert!(started.elapsed() >= Duration::from_millis(30));
}

#[test]
fn closing_wakes_waiting_lookups() {
    let feed = Arc::new(EndpointOwnerFeed::default());
    let arrived = Instant::now();
    let closer = {
        let feed = Arc::clone(&feed);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            feed.close();
        })
    };
    let started = Instant::now();
    let owner = feed.owner_at(
        Protocol::Udp,
        endpoint(1),
        arrived,
        started + Duration::from_secs(5),
    );
    closer.join().expect("closer");
    assert_eq!(owner, EndpointOwner::NotFound);
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn withdraw_leaves_a_newer_feed_published() {
    let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let old = Arc::new(EndpointOwnerFeed::default());
    let new = Arc::new(EndpointOwnerFeed::default());
    publish(&old);
    publish(&new);
    withdraw(&old);
    assert!(endpoint_owners_available());
    withdraw(&new);
    assert!(!endpoint_owners_available());
    assert_eq!(
        endpoint_owner_at(Protocol::Udp, endpoint(1), Instant::now(), Duration::ZERO),
        EndpointOwner::Unavailable
    );
}

/// Tests that publish share the process-wide feed.
pub(crate) static SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn repeated_packet_observations_preserve_previous_owners() {
    let base = Instant::now();
    let mut owners = Owners::default();
    owners.record(key(50_000), base, (11, None, 0), base);
    for offset in 1..100 {
        owners.record(key(50_000), ms(base, offset), (22, None, 0), base);
    }
    assert_eq!(owners.entries.get(&key(50_000)).unwrap().len(), 2);
    assert_eq!(pid_at(&mut owners, key(50_000), base, base), Some(11));
    assert_eq!(
        pid_at(&mut owners, key(50_000), ms(base, 50), base),
        Some(22)
    );
}

#[test]
fn default_policy_does_not_treat_unix_pid_four_as_windows_system() {
    let base = Instant::now();
    let feed = EndpointOwnerFeed::default();
    feed.received(
        base,
        Some(SocketClaim {
            protocol: Protocol::Udp,
            endpoint: endpoint(53_000),
            pid: 4,
            cookie: None,
            start_key: 0,
        }),
        base,
    );
    assert_eq!(
        feed.owner_at(Protocol::Udp, endpoint(53_000), base, base),
        EndpointOwner::Resolved(4)
    );
}

#[test]
fn wildcard_udp_owners_resolve_but_conflicting_exact_owners_are_untrusted() {
    let base = Instant::now();
    let mut owners = Owners::default();
    let exact = key(50_000);
    let wildcard = EndpointKey {
        address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ..exact
    };
    owners.record(wildcard, ms(base, 10), (11, None, 0), base);
    owners.record(exact, ms(base, 30), (22, None, 0), base);
    owners.record(wildcard, ms(base, 50), (33, None, 0), base);
    assert_eq!(pid_at(&mut owners, exact, ms(base, 20), base), Some(11));
    assert_eq!(
        pid_at(&mut owners, exact, ms(base, 40), base),
        Some(UNKNOWN_OWNER)
    );
    assert_eq!(
        pid_at(&mut owners, exact, ms(base, 60), base),
        Some(UNKNOWN_OWNER)
    );
    let ipv6 = EndpointKey {
        address: IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ..exact
    };
    assert_eq!(pid_at(&mut owners, ipv6, ms(base, 60), base), None);
}

/// Linux records a dual-stack UDP socket under `::`, and its query is looked up
/// under the IPv4 address it came from.
#[test]
fn an_ipv6_wildcard_owner_answers_for_ipv4_unless_an_ipv4_wildcard_does() {
    let base = Instant::now();
    let mut owners = Owners::default();
    let exact = key(50_000);
    let any_ipv6 = EndpointKey {
        address: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        ..exact
    };
    owners.record(any_ipv6, ms(base, 10), (11, None, 0), base);
    assert_eq!(pid_at(&mut owners, exact, ms(base, 20), base), Some(11));
    let any_ipv4 = EndpointKey {
        address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ..exact
    };
    owners.record(any_ipv4, ms(base, 30), (22, None, 0), base);
    assert_eq!(
        pid_at(&mut owners, exact, ms(base, 40), base),
        Some(22),
        "an IPv4 socket on the port is the likelier owner"
    );
    let ipv6 = EndpointKey {
        address: IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ..exact
    };
    assert_eq!(
        pid_at(&mut owners, ipv6, ms(base, 40), base),
        Some(11),
        "an IPv4 socket never owns an IPv6 endpoint"
    );
}

/// A closed wildcard socket must not keep a live exact owner untrusted for as
/// long as lookups keep asking.
#[test]
fn a_conflicting_wildcard_owner_ages_out_while_the_exact_owner_stays_live() {
    let base = Instant::now();
    let mut owners = Owners::default();
    let exact = key(50_000);
    let wildcard = EndpointKey {
        address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ..exact
    };
    owners.record(wildcard, ms(base, 10), (11, None, 0), base);
    owners.record(exact, ms(base, 30), (22, None, 0), base);
    let late = base + Duration::from_secs(60);
    for _ in 0..3 {
        assert_eq!(
            pid_at(&mut owners, exact, ms(base, 40), late),
            Some(UNKNOWN_OWNER)
        );
    }
    // The live socket keeps sending; the closed one does not.
    owners.record(exact, late, (22, None, 0), late);
    let after_retention = base + RETENTION + Duration::from_secs(1);
    assert_eq!(
        pid_at(&mut owners, exact, ms(base, 40), after_retention),
        Some(22)
    );
}

/// Byte records report a send when it returns, after the receiver may have
/// read it, so they must not count as progress past the query.
#[test]
fn an_out_of_order_observation_records_history_without_proving_progress() {
    let base = Instant::now();
    let feed = EndpointOwnerFeed::default();
    feed.observed(ms(base, 10), claim(50_000, 7, None), base);
    feed.observed(ms(base, 50), claim(50_001, 8, None), base);
    assert_eq!(
        feed.owner_at(
            Protocol::Udp,
            endpoint(50_000),
            ms(base, 20),
            Instant::now()
        ),
        EndpointOwner::Resolved(7)
    );
    assert_eq!(
        feed.owner_at(
            Protocol::Udp,
            endpoint(50_002),
            ms(base, 20),
            Instant::now()
        ),
        EndpointOwner::Behind,
        "the newer observation is no proof the reader caught up"
    );
    feed.received(ms(base, 60), None, base);
    assert_eq!(
        feed.owner_at(
            Protocol::Udp,
            endpoint(50_002),
            ms(base, 20),
            Instant::now()
        ),
        EndpointOwner::NotFound
    );
}

/// A claim keeps its process's start key, and a lookup that does not wait gives it with
/// the PID. Two claims of one PID with different keys are two processes, each kept.
#[test]
fn a_claim_names_its_process_by_start_key() {
    let base = Instant::now();
    let feed = EndpointOwnerFeed::default();
    let keyed = |start_key| SocketClaim {
        start_key,
        ..claim(50_020, 1111, None)
    };
    feed.observed(ms(base, 10), keyed(7), base);
    feed.observed(ms(base, 20), keyed(8), base);
    let at = |offset| feed.recorded_owner_at(Protocol::Udp, endpoint(50_020), ms(base, offset));
    assert_eq!(at(5), None);
    assert_eq!(at(15), Some((1111, 7)));
    assert_eq!(at(25), Some((1111, 8)));
}

/// Each bind is a socket of its own, though its cookie (an address the kernel reuses) may
/// be an earlier socket's on the endpoint: a bind after that socket's close is a new
/// claim, and a close delivered after a newer bind with its cookie ends only the claim
/// bound before it.
#[test]
fn a_bind_is_its_own_socket_whatever_its_cookie() {
    let base = Instant::now();
    let feed = EndpointOwnerFeed::default();
    let at = |port, offset| feed.recorded_owner_at(Protocol::Udp, endpoint(port), ms(base, offset));

    // In order: bind A, close A, bind B, all with cookie 9.
    feed.bound(ms(base, 10), claim(50_030, 1111, Some(9)), base);
    feed.unbound(ms(base, 20), claim(50_030, 0, Some(9)), base);
    feed.bound(ms(base, 30), claim(50_030, 2222, Some(9)), base);
    assert_eq!(at(50_030, 15), Some((1111, 0)));
    assert_eq!(at(50_030, 25), None);
    assert_eq!(at(50_030, 35), Some((2222, 0)));

    // B's bind delivered before A's close, one process rebinding its port.
    feed.bound(ms(base, 10), claim(50_031, 1111, Some(9)), base);
    feed.bound(ms(base, 30), claim(50_031, 1111, Some(9)), base);
    feed.unbound(ms(base, 20), claim(50_031, 0, Some(9)), base);
    assert_eq!(at(50_031, 25), None);
    assert_eq!(at(50_031, 35), Some((1111, 0)));
}

/// Sockets of two processes bound to one port (`SO_REUSEADDR`) share it, each until its own
/// close: an address cannot tell whose a datagram was while both were open, and the close
/// of the newer one leaves the port the older one's. Two sockets of one process name it.
#[test]
fn sockets_that_share_a_port_each_hold_it_until_their_own_close() {
    let base = Instant::now();
    let feed = EndpointOwnerFeed::default();
    let at = |port, offset| feed.recorded_owner_at(Protocol::Udp, endpoint(port), ms(base, offset));
    let shared = Some((UNKNOWN_OWNER, 0));

    feed.bound(ms(base, 10), claim(50_060, 1111, Some(1)), base);
    feed.bound(ms(base, 20), claim(50_060, 2222, Some(2)), base);
    assert_eq!([at(50_060, 15), at(50_060, 25)], [Some((1111, 0)), shared]);
    assert_eq!(
        feed.owner_now(Protocol::Udp, endpoint(50_060), ms(base, 25)),
        EndpointOwner::Untrusted
    );
    feed.unbound(ms(base, 30), claim(50_060, 0, Some(2)), base);
    assert_eq!(at(50_060, 35), Some((1111, 0)));
    feed.unbound(ms(base, 40), claim(50_060, 0, Some(1)), base);
    assert_eq!([at(50_060, 25), at(50_060, 45)], [shared, None]);

    feed.bound(ms(base, 10), claim(50_061, 1111, Some(1)), base);
    feed.bound(ms(base, 20), claim(50_061, 1111, Some(2)), base);
    assert_eq!(at(50_061, 25), Some((1111, 0)));
    feed.unbound(ms(base, 30), claim(50_061, 0, Some(2)), base);
    assert_eq!(at(50_061, 35), Some((1111, 0)));

    // The first socket's close was lost, but its cookie names the second process's now.
    feed.bound(ms(base, 10), claim(50_062, 1111, Some(1)), base);
    feed.bound(ms(base, 20), claim(50_062, 2222, Some(1)), base);
    assert_eq!(at(50_062, 25), Some((2222, 0)));
}

/// More sockets than an endpoint's history holds share a port: those that closed go first,
/// then those of a process with a newer one, so the port stays every process's.
#[test]
fn a_crowded_port_forgets_a_process_only_when_it_must() {
    let base = Instant::now();
    let feed = EndpointOwnerFeed::default();
    let at = |offset| feed.recorded_owner_at(Protocol::Udp, endpoint(50_063), ms(base, offset));
    feed.bound(ms(base, 1), claim(50_063, 1111, Some(1)), base);
    for socket in 2..10 {
        feed.bound(ms(base, socket), claim(50_063, 2222, Some(socket)), base);
    }
    assert_eq!(at(20), Some((UNKNOWN_OWNER, 0)));
    feed.unbound(ms(base, 30), claim(50_063, 0, Some(1)), base);
    assert_eq!(at(35), Some((2222, 0)));
    // The one that closed makes room for the next.
    feed.bound(ms(base, 40), claim(50_063, 3333, Some(20)), base);
    assert_eq!(at(45), Some((UNKNOWN_OWNER, 0)));
}

/// A shared port's history is not kept by lookups: a socket whose close was lost must age
/// out, so the port's one live socket answers again.
#[test]
fn lookups_do_not_keep_a_shared_ports_owners() {
    let base = Instant::now();
    let mut owners = Owners::default();
    owners.bind(key(50_064), ms(base, 10), None, (1111, Some(1), 0), base);
    owners.bind(key(50_064), ms(base, 20), None, (2222, Some(2), 0), base);
    let late = base + RETENTION / 2;
    assert_eq!(
        pid_at(&mut owners, key(50_064), late, late),
        Some(UNKNOWN_OWNER)
    );
    let expired = base + RETENTION + Duration::from_secs(1);
    assert_eq!(pid_at(&mut owners, key(50_064), expired, expired), None);
}

/// Two sockets bound in turn to one endpoint with one cookie, A from 10 ms to 20 ms and B
/// from 30 ms to 40 ms, are each ended by their own close in whatever order the four events
/// are delivered: a close is a socket's first after its bind, and a close recorded for a
/// socket that one bound after it began belongs to that later one.
#[test]
fn two_rebinds_of_one_cookie_pair_each_close_with_its_bind_in_any_order() {
    let base = Instant::now();
    let feed = EndpointOwnerFeed::default();
    let orders: [(u16, [(bool, u64); 4]); 4] = [
        (50_040, [(true, 10), (false, 40), (true, 30), (false, 20)]),
        (50_041, [(false, 40), (false, 20), (true, 10), (true, 30)]),
        (50_042, [(true, 10), (false, 40), (false, 20), (true, 30)]),
        (50_043, [(false, 20), (false, 40), (true, 30), (true, 10)]),
    ];
    for (port, events) in orders {
        for (bind, offset) in events {
            if bind {
                let pid = if offset == 10 { 1111 } else { 2222 };
                feed.bound(ms(base, offset), claim(port, pid, Some(9)), base);
            } else {
                feed.unbound(ms(base, offset), claim(port, 0, Some(9)), base);
            }
        }
        let at = |offset| feed.recorded_owner_at(Protocol::Udp, endpoint(port), ms(base, offset));
        assert_eq!(
            [at(15), at(25), at(35), at(45)],
            [Some((1111, 0)), None, Some((2222, 0)), None],
            "{events:?}"
        );
    }

    // B's bind is never recorded: A still takes its own close, the earlier.
    feed.unbound(ms(base, 40), claim(50_044, 0, Some(9)), base);
    feed.unbound(ms(base, 20), claim(50_044, 0, Some(9)), base);
    feed.bound(ms(base, 10), claim(50_044, 1111, Some(9)), base);
    let at = |offset| feed.recorded_owner_at(Protocol::Udp, endpoint(50_044), ms(base, offset));
    assert_eq!([at(15), at(25)], [Some((1111, 0)), None]);
}

/// A close delivered before its own bind ends that bind once it is recorded, within a few
/// seconds; a bind after the close is another socket's.
#[test]
fn a_close_delivered_before_its_bind_ends_it() {
    let base = Instant::now();
    let feed = EndpointOwnerFeed::default();
    let at = |port, offset| feed.recorded_owner_at(Protocol::Udp, endpoint(port), ms(base, offset));
    feed.unbound(ms(base, 20), claim(50_032, 0, Some(9)), base);
    feed.bound(ms(base, 10), claim(50_032, 1111, Some(9)), ms(base, 30));
    assert_eq!(at(50_032, 15), Some((1111, 0)));
    assert_eq!(at(50_032, 25), None);

    feed.unbound(ms(base, 20), claim(50_033, 0, Some(9)), base);
    feed.bound(ms(base, 30), claim(50_033, 1111, Some(9)), base);
    assert_eq!(at(50_033, 35), Some((1111, 0)), "a later socket's bind");

    feed.unbound(ms(base, 20), claim(50_034, 0, Some(9)), base);
    let late = base + UNMATCHED_CLOSE;
    feed.bound(ms(base, 10), claim(50_034, 1111, Some(9)), late);
    assert_eq!(
        feed.recorded_owner_at(Protocol::Udp, endpoint(50_034), ms(base, 25)),
        Some((1111, 0)),
        "the close is forgotten"
    );
}

/// A lookup that has to wait for the reader asks the source once to deliver what it has
/// logged; one the record already answers asks nothing.
#[test]
fn a_waiting_lookup_hurries_the_source_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    let feed = EndpointOwnerFeed::default().with_hurry(move || {
        counted.fetch_add(1, Ordering::SeqCst);
    });
    let arrived = Instant::now();
    let deadline = Instant::now() + Duration::from_millis(20);
    assert_eq!(
        feed.owner_at(Protocol::Udp, endpoint(50_041), arrived, deadline),
        EndpointOwner::Behind
    );
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "once, however long it waited"
    );

    feed.received(Instant::now(), None, Instant::now());
    assert_eq!(
        feed.owner_at(
            Protocol::Udp,
            endpoint(50_041),
            arrived,
            Instant::now() + Duration::from_secs(5)
        ),
        EndpointOwner::NotFound
    );
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "a caught-up feed asks nothing"
    );
}

/// After the source lost events, an owner it recorded may have closed or been replaced
/// unseen: forgetting leaves nothing to name, and the feed records afresh.
#[test]
fn a_forgotten_feed_names_no_owner_it_recorded_before() {
    let base = Instant::now();
    let feed = EndpointOwnerFeed::default();
    feed.bound(ms(base, 10), claim(50_042, 7, Some(1)), base);
    let at = |offset| feed.recorded_owner_at(Protocol::Udp, endpoint(50_042), ms(base, offset));
    assert_eq!(at(20), Some((7, 0)));
    feed.forget();
    assert_eq!(at(20), None);
    feed.bound(ms(base, 30), claim(50_042, 8, Some(2)), base);
    assert_eq!(at(40), Some((8, 0)));
}

/// The reply path reads the record without waiting: a bind already recorded names its
/// owner at once, though only provisionally, since the reader has not caught up; a miss
/// is `Behind`, not `NotFound`. Either asks the source to deliver what it logged, so the
/// lookup that waits later finds it sooner; a caught-up record asks nothing.
#[test]
fn a_lookup_without_waiting_answers_at_once_and_hurries_a_reader_behind() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    let feed = Arc::new(EndpointOwnerFeed::default().with_hurry(move || {
        counted.fetch_add(1, Ordering::SeqCst);
    }));
    let arrived = Instant::now();
    feed.bound(
        arrived.checked_sub(Duration::from_millis(5)).unwrap(),
        claim(50_043, 7, Some(1)),
        arrived,
    );
    publish(&feed);
    let started = Instant::now();
    assert_eq!(
        recorded_endpoint_owner_at(Protocol::Udp, endpoint(50_043), arrived),
        EndpointOwner::Resolved(7)
    );
    assert_eq!(
        recorded_endpoint_owner_at(Protocol::Udp, endpoint(50_044), arrived),
        EndpointOwner::Behind
    );
    assert!(started.elapsed() < Duration::from_millis(500), "it waited");
    assert_eq!(asked.load(Ordering::SeqCst), 2, "each asked for a delivery");

    feed.received(Instant::now(), None, Instant::now());
    assert_eq!(
        recorded_endpoint_owner_at(Protocol::Udp, endpoint(50_044), arrived),
        EndpointOwner::NotFound
    );
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "a caught-up record asks nothing"
    );
    withdraw(&feed);
    assert_eq!(
        recorded_endpoint_owner_at(Protocol::Udp, endpoint(50_043), arrived),
        EndpointOwner::Unavailable
    );
}

#[test]
fn tcp_cache_requires_confirmed_connect_on_this_stream_and_this_feed() {
    let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let feed = Arc::new(EndpointOwnerFeed::default());
    publish(&feed);
    let start = Instant::now();
    let client = "127.0.0.1:50044".parse().unwrap();
    let server = "127.0.0.1:53".parse().unwrap();
    let other = "127.0.0.1:443".parse().unwrap();
    let stream = TcpConnection::new(client, server);
    let opening = |pid, peer, offset| {
        feed.connected(
            ms(start, offset),
            SocketClaim {
                protocol: Protocol::Tcp,
                ..claim(50044, pid, None)
            },
            peer,
            start,
        );
    };
    let lookup = |stream: &TcpConnection, offset| {
        stream.owner_at(endpoint_of(client), ms(start, offset), Duration::ZERO)
    };
    opening(7, server, 1);
    assert_eq!(lookup(&stream, 3), EndpointOwner::Resolved(7));
    assert_eq!(stream.cached(), None, "deadline alone cannot confirm a PID");
    opening(8, server, 2);
    opening(9, other, 3);
    feed.received(ms(start, 4), None, start);
    assert_eq!(lookup(&stream, 4), EndpointOwner::Resolved(8));
    assert_eq!(stream.cached(), Some(8));
    opening(10, server, 5);
    let next = TcpConnection::new(client, server);
    assert_eq!(next.cached(), None);
    assert_eq!(lookup(&next, 6), EndpointOwner::Resolved(10));
    assert_eq!(
        next.cached(),
        None,
        "earlier progress cannot cover a later accept"
    );
    assert_eq!(lookup(&stream, 4), EndpointOwner::Resolved(8));
    feed.forget();
    assert_eq!(
        stream.cached(),
        None,
        "loss while the feed is still published"
    );
    opening(11, server, 7);
    feed.received(ms(start, 8), None, start);
    assert_eq!(lookup(&next, 8), EndpointOwner::Resolved(11));
    assert_eq!(next.cached(), Some(11));
    withdraw(&feed);
    assert_eq!(next.cached(), None);
}

#[test]
fn queued_lookups_complete_on_progress_but_a_lost_batch_cannot_confirm() {
    let feed = Arc::new(EndpointOwnerFeed::default());
    let start = Instant::now();
    let port = 50045;
    feed.bound(start, claim(port, 77, Some(1)), start);
    let at = ms(start, 1);
    let pending = Arc::clone(&feed);
    let worker = std::thread::spawn(move || {
        pending.owner_at(
            Protocol::Udp,
            endpoint(port),
            at,
            start + Duration::from_secs(3),
        )
    });
    feed.unbound(at, claim(port, 0, Some(1)), at);
    feed.bound(at, claim(port, 88, Some(2)), at);
    feed.received(at, None, at);
    assert_eq!(worker.join().unwrap(), EndpointOwner::Resolved(88));
    assert!(start.elapsed() < Duration::from_secs(2));
    feed.forget();
    assert_eq!(
        feed.owner_now(Protocol::Udp, endpoint(port), at),
        EndpointOwner::Behind
    );
}

/// A close says whose socket it was once that process has no other bound there: not while
/// another of its sockets is, nor for a close whose bind is not recorded. A socket of another
/// process on the port changes nothing, nor does an earlier socket whose close was lost and
/// whose cookie the closed one took.
#[test]
fn the_last_close_of_a_process_on_an_endpoint_names_it() {
    let base = Instant::now();
    let feed = EndpointOwnerFeed::default();
    let bind = |port, offset, pid, cookie| {
        feed.bound(ms(base, offset), claim(port, pid, Some(cookie)), base);
    };
    let close =
        |port, offset, cookie| feed.unbound(ms(base, offset), claim(port, 0, Some(cookie)), base);

    bind(50_070, 10, 1111, 1);
    bind(50_070, 11, 1111, 2);
    bind(50_070, 12, 2222, 3);
    assert_eq!(close(50_070, 20, 1), None, "another of its sockets is open");
    assert_eq!(close(50_070, 21, 2), Some((1111, 0)));
    assert_eq!(close(50_070, 22, 2), None, "closed already");
    assert_eq!(close(50_070, 23, 3), Some((2222, 0)));
    assert_eq!(close(50_071, 20, 1), None, "its bind is not recorded");

    bind(50_072, 10, 1111, 1);
    bind(50_072, 20, 1111, 1);
    assert_eq!(close(50_072, 30, 1), Some((1111, 0)), "one lost its close");

    bind(50_073, 10, 1111, 1);
    bind(50_073, 30, 1111, 1);
    assert_eq!(close(50_073, 20, 1), None, "bound again since");
    assert_eq!(close(50_073, 40, 1), Some((1111, 0)));
}
