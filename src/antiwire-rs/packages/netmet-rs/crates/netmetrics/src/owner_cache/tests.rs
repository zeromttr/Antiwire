use super::*;
use netmetrics_core::FlowKey;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

const REFRESH: Duration = Duration::from_millis(250);
const LONG: Duration = Duration::from_secs(5);

fn local(port: u16) -> LocalEndpoint {
    LocalEndpoint {
        address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port,
    }
}

/// Localhost UDP binds as `(port, pid)`.
fn udp(binds: &[(u16, u32)]) -> SocketOwnerSnapshot {
    let mut owners = SocketOwnerSnapshot::default();
    for &(port, pid) in binds {
        owners.insert_udp(local(port), pid);
    }
    owners
}

fn ago(age: Duration) -> Instant {
    Instant::now()
        .checked_sub(age)
        .expect("test instant remains representable")
}

fn in_(delay: Duration) -> Instant {
    Instant::now() + delay
}

fn no_scan(_: Protocol) -> SocketOwnerSnapshot {
    panic!("the cached snapshot answers")
}

impl<'a> SocketOwnerCache<'a> {
    /// A cache that reads one protocol's owners at a time with `scan`, which cannot fail.
    pub(crate) fn with_scanner(
        refresh: Duration,
        scan: impl Fn(Protocol) -> SocketOwnerSnapshot + Send + Sync + 'a,
    ) -> Self {
        let read = move |only: Option<Protocol>| SocketScan {
            owners: scan(only.expect("a scan of one protocol")),
            failed: Vec::new(),
        };
        SocketOwnerCache {
            refresh,
            reader: Box::new(read),
            #[cfg(windows)]
            recent: None,
            per_protocol: true,
            slots: [Slot::new(), Slot::new()],
        }
    }

    /// Stores `owners` as if a scan had started at `captured_at`, without
    /// using up a scan slot.
    fn seed(&self, protocol: Protocol, owners: SocketOwnerSnapshot, captured_at: Instant) {
        let mut latest = self
            .slot(protocol)
            .latest
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        latest[index(protocol)] = Some(Arc::new(CachedSnapshot {
            owners,
            captured_at,
        }));
    }

    /// Records a scan that started at `at`, so the refresh interval counts from it.
    fn started_scan_at(&self, protocol: Protocol, at: Instant) {
        self.slot(protocol).lock_state().last_started = Some(at);
    }

    /// The scans of `protocol`'s tables that have finished.
    fn scans(&self, protocol: Protocol) -> u64 {
        self.slot(protocol).lock_state().completed
    }

    fn latest(&self, protocol: Protocol) -> Arc<CachedSnapshot> {
        self.slot(protocol)
            .latest_if(protocol, |_| true)
            .expect("a snapshot was stored")
    }

    fn udp_owner(
        &self,
        port: u16,
        observed_at: Instant,
        deadline: Instant,
    ) -> Result<Ownership, Pending> {
        self.owner(Protocol::Udp, local(port), observed_at, deadline)
    }

    fn udp_without_scan(&self, port: u16, observed_at: Instant) -> WithoutScan {
        self.owner_without_scan(Protocol::Udp, local(port), observed_at)
    }
}

/// A cache that reads with `tables`, which can fail for a protocol, as the host's does.
fn reading<'a>(
    tables: impl Fn(Option<Protocol>) -> SocketScan + Send + Sync + 'a,
) -> SocketOwnerCache<'a> {
    SocketOwnerCache {
        reader: Box::new(tables),
        ..SocketOwnerCache::with_scanner(REFRESH, no_scan)
    }
}

/// A scanner that counts its calls and returns `owners`.
fn counting(
    calls: &AtomicUsize,
    owners: impl Fn() -> SocketOwnerSnapshot,
) -> impl Fn(Protocol) -> SocketOwnerSnapshot {
    move |_| {
        calls.fetch_add(1, Ordering::Relaxed);
        owners()
    }
}

/// A scanner that meets `entered` when it starts and `release` before it
/// returns `owners`, so a test can act while it runs.
fn gated<'a>(
    entered: &'a Barrier,
    release: &'a Barrier,
    owners: impl Fn() -> SocketOwnerSnapshot + 'a,
) -> impl Fn(Protocol) -> SocketOwnerSnapshot + 'a {
    move |_| {
        entered.wait();
        release.wait();
        owners()
    }
}

#[test]
fn a_fresh_snapshot_answers_hits_ambiguity_and_misses_without_scanning() {
    let cache = SocketOwnerCache::with_scanner(REFRESH, no_scan);
    let mut owners = udp(&[(50_000, 4242), (50_001, 100)]);
    owners.insert_udp(local(50_001), 200);
    cache.seed(Protocol::Udp, owners, Instant::now());
    // Events that arrived before the snapshot was taken.
    let before = ago(Duration::from_millis(50));
    assert_eq!(
        cache.udp_owner(50_000, before, in_(LONG)),
        Ok(Ownership::Resolved(4242))
    );
    assert_eq!(
        cache.udp_owner(50_001, before, in_(LONG)),
        Ok(Ownership::Ambiguous)
    );
    assert_eq!(
        cache.udp_owner(50_002, before, in_(LONG)),
        Ok(Ownership::NotFound)
    );
    assert_eq!(
        cache.udp_owner(0, Instant::now(), in_(LONG)),
        Ok(Ownership::NotFound),
        "port 0 is never bound"
    );
}

/// The regression this guards: a socket opened just after a scan sent its
/// query within the refresh interval and was recorded as unknown.
#[test]
fn a_miss_on_a_snapshot_older_than_the_event_rescans() {
    let calls = AtomicUsize::new(0);
    let cache =
        SocketOwnerCache::with_scanner(REFRESH, counting(&calls, || udp(&[(50_000, 4242)])));
    cache.seed(
        Protocol::Udp,
        SocketOwnerSnapshot::default(),
        ago(Duration::from_millis(20)),
    );
    assert_eq!(
        cache.udp_owner(50_000, Instant::now(), in_(LONG)),
        Ok(Ownership::Resolved(4242))
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn a_hit_on_a_snapshot_older_than_the_event_is_trusted_within_the_refresh_interval() {
    let cache = SocketOwnerCache::with_scanner(REFRESH, no_scan);
    cache.seed(
        Protocol::Udp,
        udp(&[(50_000, 4242)]),
        ago(Duration::from_millis(20)),
    );
    assert_eq!(
        cache.udp_owner(50_000, Instant::now(), in_(LONG)),
        Ok(Ownership::Resolved(4242))
    );
}

#[test]
fn a_stale_snapshot_is_rescanned_for_hits_and_misses() {
    for previous in [SocketOwnerSnapshot::default(), udp(&[(50_000, 4242)])] {
        let calls = AtomicUsize::new(0);
        let cache =
            SocketOwnerCache::with_scanner(REFRESH, counting(&calls, || udp(&[(50_000, 8484)])));
        cache.seed(Protocol::Udp, previous, ago(REFRESH));
        assert_eq!(
            cache.udp_owner(50_000, Instant::now(), in_(LONG)),
            Ok(Ownership::Resolved(8484))
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn a_snapshot_taken_after_the_event_answers_whatever_its_age() {
    let cache = SocketOwnerCache::with_scanner(REFRESH, no_scan);
    let observed = ago(Duration::from_secs(2));
    cache.seed(
        Protocol::Udp,
        udp(&[(50_000, 4242)]),
        ago(Duration::from_secs(1)),
    );
    assert_eq!(
        cache.udp_owner(50_000, observed, in_(LONG)),
        Ok(Ownership::Resolved(4242))
    );
    assert_eq!(
        cache.udp_owner(50_001, observed, in_(LONG)),
        Ok(Ownership::NotFound),
        "the socket had closed by the time of the scan"
    );
}

#[test]
fn missing_ports_share_one_snapshot_during_a_burst() {
    let calls = AtomicUsize::new(0);
    let cache =
        SocketOwnerCache::with_scanner(REFRESH, counting(&calls, SocketOwnerSnapshot::default));
    // The burst arrived together, before the scan its first lookup runs.
    let arrived = ago(Duration::from_millis(50));
    for port in 10_000..11_000 {
        assert_eq!(
            cache.udp_owner(port, arrived, in_(LONG)),
            Ok(Ownership::NotFound)
        );
    }
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "missing ports must not each scan every socket"
    );
}

#[test]
fn a_burst_of_waiting_lookups_shares_one_scan() {
    let calls = AtomicUsize::new(0);
    let cache =
        SocketOwnerCache::with_scanner(REFRESH, counting(&calls, SocketOwnerSnapshot::default));
    cache.started_scan_at(Protocol::Udp, Instant::now());
    let arrived = Instant::now();
    for port in 10_000..11_000 {
        assert_eq!(
            cache.udp_owner(port, arrived, in_(LONG)),
            Ok(Ownership::NotFound)
        );
    }
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "one scan covers lookups for events before it"
    );
}

#[test]
fn reply_and_worker_scans_share_the_refresh_limit() {
    let calls = AtomicUsize::new(0);
    let cache =
        SocketOwnerCache::with_scanner(REFRESH, counting(&calls, SocketOwnerSnapshot::default));
    assert_eq!(
        cache.udp_owner(50_000, Instant::now(), in_(LONG)),
        Ok(Ownership::NotFound)
    );
    let first = cache.latest(Protocol::Udp).captured_at;
    // A socket opened after that scan needs another. None is due yet, and a
    // lookup waits for the next slot.
    assert_eq!(
        cache.udp_without_scan(50_001, Instant::now()),
        WithoutScan::ScanNotDue
    );
    assert_eq!(
        cache.udp_owner(50_002, Instant::now(), in_(LONG)),
        Ok(Ownership::NotFound)
    );
    let second = cache.latest(Protocol::Udp).captured_at;
    assert!(second.duration_since(first) >= REFRESH);
    assert_eq!(
        cache.udp_owner(50_003, Instant::now(), in_(LONG)),
        Ok(Ownership::NotFound)
    );
    let third = cache.latest(Protocol::Udp).captured_at;
    assert!(third.duration_since(second) >= REFRESH);
    assert_eq!(calls.load(Ordering::Relaxed), 3);
}

#[test]
fn a_lookup_does_not_wait_for_a_slot_past_its_deadline() {
    let cache = SocketOwnerCache::with_scanner(REFRESH, no_scan);
    cache.started_scan_at(Protocol::Udp, Instant::now());
    let started = Instant::now();
    assert_eq!(
        cache.udp_owner(50_000, Instant::now(), in_(Duration::from_millis(10))),
        Err(Pending::DeadlinePassed)
    );
    assert!(
        started.elapsed() < REFRESH,
        "it gives up at once rather than sleep"
    );
}

#[test]
fn a_lookup_past_its_deadline_starts_no_scan() {
    let cache = SocketOwnerCache::with_scanner(REFRESH, no_scan);
    let deadline = Instant::now();
    assert_eq!(
        cache.udp_owner(50_000, Instant::now(), deadline),
        Err(Pending::DeadlinePassed)
    );
    assert_eq!(
        cache
            .snapshot_since(Protocol::Udp, Instant::now(), deadline)
            .map(|_| ()),
        Err(Pending::DeadlinePassed)
    );
}

#[test]
fn a_slow_scan_holds_no_lock_and_others_are_told_of_it() {
    let (entered, release) = (Barrier::new(2), Barrier::new(2));
    let cache =
        SocketOwnerCache::with_scanner(REFRESH, gated(&entered, &release, || udp(&[(50_000, 42)])));
    let arrived = Instant::now();
    thread::scope(|scope| {
        let scanning = scope.spawn(|| cache.udp_owner(50_000, arrived, in_(LONG)));
        entered.wait();
        assert!(cache.slot(Protocol::Udp).latest.try_write().is_ok());
        assert_eq!(
            cache.udp_without_scan(50_001, arrived),
            WithoutScan::ScanNotDue,
            "a caller that may not block is told so rather than queued behind the scan"
        );
        release.wait();
        assert_eq!(scanning.join().unwrap(), Ok(Ownership::Resolved(42)));
    });
    assert_eq!(
        cache.udp_owner(50_000, arrived, in_(LONG)),
        Ok(Ownership::Resolved(42)),
        "the scan's snapshot answers later lookups"
    );
}

#[test]
fn a_waiting_lookup_reuses_the_scan_it_waited_for() {
    let (entered, release) = (Barrier::new(2), Barrier::new(2));
    let cache =
        SocketOwnerCache::with_scanner(REFRESH, gated(&entered, &release, || udp(&[(50_001, 77)])));
    let arrived = Instant::now();
    thread::scope(|scope| {
        let scanning = scope.spawn(|| cache.udp_owner(50_000, arrived, in_(LONG)));
        entered.wait();
        let waiting = scope.spawn(|| cache.udp_owner(50_001, arrived, in_(LONG)));
        thread::sleep(Duration::from_millis(50));
        assert!(!waiting.is_finished(), "a waiting lookup must not give up");
        release.wait();
        assert_eq!(scanning.join().unwrap(), Ok(Ownership::NotFound));
        assert_eq!(waiting.join().unwrap(), Ok(Ownership::Resolved(77)));
    });
    assert_eq!(cache.scans(Protocol::Udp), 1);
}

#[test]
fn a_waiting_lookup_gives_up_at_its_deadline_behind_a_hung_scan() {
    let (entered, release) = (Barrier::new(2), Barrier::new(2));
    let cache = SocketOwnerCache::with_scanner(
        REFRESH,
        gated(&entered, &release, SocketOwnerSnapshot::default),
    );
    thread::scope(|scope| {
        let scanning = scope.spawn(|| cache.udp_owner(50_000, Instant::now(), in_(LONG)));
        entered.wait();
        let started = Instant::now();
        assert_eq!(
            cache.udp_owner(50_001, Instant::now(), in_(Duration::from_millis(50))),
            Err(Pending::DeadlinePassed)
        );
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(started.elapsed() < LONG);
        release.wait();
        scanning.join().unwrap().unwrap();
    });
}

#[test]
fn a_panicking_scan_uses_its_slot_and_wakes_waiters() {
    let (entered, release) = (Barrier::new(2), Barrier::new(2));
    let calls = AtomicUsize::new(0);
    let cache = SocketOwnerCache::with_scanner(REFRESH, |_| {
        if calls.fetch_add(1, Ordering::Relaxed) == 0 {
            entered.wait();
            release.wait();
            panic!("scan failed");
        }
        udp(&[(50_000, 9)])
    });
    let arrived = Instant::now();
    thread::scope(|scope| {
        let panicking = scope.spawn(|| cache.udp_owner(50_000, arrived, in_(LONG)));
        entered.wait();
        let waiting = scope.spawn(|| cache.udp_owner(50_000, arrived, in_(LONG)));
        thread::sleep(Duration::from_millis(20));
        release.wait();
        assert!(panicking.join().is_err());
        assert_eq!(
            cache.udp_without_scan(50_000, arrived),
            WithoutScan::ScanNotDue,
            "a failed scan must not be retried at once"
        );
        assert_eq!(
            waiting.join().unwrap(),
            Ok(Ownership::Resolved(9)),
            "a waiter is woken and scans in the next slot"
        );
    });
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[test]
fn a_failed_scan_fails_its_lookup_and_keeps_the_last_good_snapshot() {
    let cache = reading(SocketScan::failed);
    let good = ago(LONG);
    cache.seed(Protocol::Udp, udp(&[(50_000, 1)]), good);
    let arrived = Instant::now();
    assert_eq!(
        cache.udp_owner(50_001, arrived, in_(LONG)),
        Err(Pending::ScanFailed)
    );
    assert_eq!(
        cache.latest(Protocol::Udp).captured_at,
        good,
        "the last good snapshot is kept at its own time"
    );
    assert_eq!(
        cache.udp_owner(50_000, good, in_(LONG)),
        Ok(Ownership::Resolved(1))
    );
    assert_eq!(
        cache.udp_without_scan(50_001, arrived),
        WithoutScan::ScanNotDue,
        "a failed scan counts against the refresh interval"
    );
}

/// Starts a scan of `cache` that waits on `gate` (entered, then release), and a
/// lookup that waits for it, as [`SocketOwnerCache::owner`] does when
/// `rate_limited` and [`SocketOwnerCache::snapshot_since`] does otherwise,
/// needing a scan no older than `need` (given an instant the scan had started
/// by). The lookup tells the test, under the slot's lock, once it has seen the
/// running scan, so the scan cannot finish before the lookup waits for it.
/// Returns how the scan's own lookup ended, which may be a panic, and how the
/// waiting lookup ended.
fn wait_behind_a_gated_scan(
    cache: &SocketOwnerCache<'_>,
    gate: &(Arc<Barrier>, Arc<Barrier>),
    rate_limited: bool,
    need: impl FnOnce(Instant) -> Instant,
) -> (thread::Result<Result<(), Pending>>, Result<(), Pending>) {
    let joined = Barrier::new(2);
    let looks = AtomicUsize::new(0);
    thread::scope(|scope| {
        let scanning = scope.spawn(|| {
            cache
                .snapshot_since(Protocol::Udp, Instant::now(), in_(LONG))
                .map(|_| ())
        });
        gate.0.wait();
        let need = need(Instant::now());
        let (joined, looks) = (&joined, &looks);
        let waiting = scope.spawn(move || {
            cache
                .answer_or_scan(
                    Protocol::Udp,
                    in_(LONG),
                    rate_limited,
                    need,
                    |slot| {
                        // The second look is the first under the lock, before any wait.
                        if looks.fetch_add(1, Ordering::Relaxed) == 1 {
                            joined.wait();
                        }
                        slot.latest_if(Protocol::Udp, |snapshot| snapshot.captured_at >= need)
                    },
                    |snapshot| snapshot,
                )
                .map(|_| ())
        });
        joined.wait();
        gate.1.wait();
        (scanning.join(), waiting.join().unwrap())
    })
}

/// [`wait_behind_a_gated_scan`] for a scan that fails. Only that first scan
/// fails; any later one finds port 50,000.
fn wait_for_a_failing_scan(
    rate_limited: bool,
    need: impl FnOnce(Instant) -> Instant,
) -> Result<(), Pending> {
    let gate = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let scan_gate = gate.clone();
    let scans = AtomicUsize::new(0);
    let cache = reading(move |only| {
        if scans.fetch_add(1, Ordering::Relaxed) > 0 {
            return SocketScan {
                owners: udp(&[(50_000, 1)]),
                failed: Vec::new(),
            };
        }
        scan_gate.0.wait();
        scan_gate.1.wait();
        SocketScan::failed(only)
    });
    let (scanning, waiting) = wait_behind_a_gated_scan(&cache, &gate, rate_limited, need);
    assert_eq!(scanning.unwrap(), Err(Pending::ScanFailed));
    waiting
}

/// A failure that had finished before a lookup first looked is not what the
/// lookup waited for, though a scan that ends later, here by panicking, wakes
/// it: it scans again.
#[test]
fn a_failure_that_finished_before_a_lookup_looked_is_not_its_answer() {
    let gate = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let scan_gate = gate.clone();
    let scans = AtomicUsize::new(0);
    let cache = reading(move |only| match scans.fetch_add(1, Ordering::Relaxed) {
        0 => SocketScan::failed(only),
        1 => {
            scan_gate.0.wait();
            scan_gate.1.wait();
            panic!("scan failed");
        }
        _ => SocketScan {
            owners: udp(&[(50_000, 1)]),
            failed: Vec::new(),
        },
    });
    let before = Instant::now();
    assert_eq!(
        cache
            .snapshot_since(Protocol::Udp, before, in_(LONG))
            .map(|_| ()),
        Err(Pending::ScanFailed)
    );
    let (scanning, waiting) = wait_behind_a_gated_scan(&cache, &gate, false, |_| before);
    assert!(scanning.is_err(), "the second scan panics");
    assert_eq!(waiting, Ok(()));
}

#[test]
fn a_lookup_that_waited_for_a_failed_scan_it_needed_gets_the_failure() {
    for rate_limited in [true, false] {
        assert_eq!(
            wait_for_a_failing_scan(rate_limited, |started_by| {
                started_by.checked_sub(LONG).expect("representable")
            }),
            Err(Pending::ScanFailed),
            "rate limited: {rate_limited}"
        );
    }
}

#[test]
fn a_lookup_that_waited_for_a_failed_scan_too_old_for_it_scans_again() {
    for rate_limited in [true, false] {
        assert_eq!(
            wait_for_a_failing_scan(rate_limited, |started_by| {
                started_by + Duration::from_millis(1)
            }),
            Ok(()),
            "rate limited: {rate_limited}"
        );
    }
}

#[test]
fn a_protocol_that_fails_leaves_the_other_its_snapshot_where_they_share_one() {
    let mut cache = reading(|only| {
        assert_eq!(only, None, "a shared slot reads every table");
        SocketScan {
            owners: udp(&[(50_000, 1)]),
            failed: vec![Protocol::Tcp],
        }
    });
    cache.per_protocol = false;
    let arrived = ago(Duration::from_millis(1));
    assert_eq!(
        cache.owner(Protocol::Udp, local(50_000), arrived, in_(LONG)),
        Ok(Ownership::Resolved(1))
    );
    assert_eq!(
        cache
            .snapshot_since(Protocol::Tcp, arrived, in_(LONG))
            .map(|_| ()),
        Err(Pending::ScanFailed)
    );
    assert!(
        cache
            .slot(Protocol::Tcp)
            .latest_if(Protocol::Tcp, |_| true)
            .is_none()
    );
    assert_eq!(cache.latest(Protocol::Udp).owners, udp(&[(50_000, 1)]));
}

#[test]
fn live_udp_and_tcp_clients_resolve_to_this_process() {
    let udp_socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP");
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind listener");
    let tcp = std::net::TcpStream::connect(listener.local_addr().expect("listener addr"))
        .expect("connect");
    let _accepted = listener.accept().expect("accept");
    let cache = SocketOwnerCache::new(REFRESH);
    for (protocol, addr) in [
        (Protocol::Udp, udp_socket.local_addr().expect("udp addr")),
        (Protocol::Tcp, tcp.local_addr().expect("tcp addr")),
    ] {
        let endpoint = LocalEndpoint {
            address: addr.ip(),
            port: addr.port(),
        };
        assert_eq!(
            cache.owner(protocol, endpoint, Instant::now(), in_(LONG)),
            Ok(Ownership::Resolved(std::process::id())),
            "{protocol:?} client {addr}"
        );
    }
}

/// The host's own cache, with real sockets. Whichever protocol it scanned for
/// last, a lookup for the other must not be answered "not found" from that
/// scan: where the two share a snapshot, the scan has to read both.
#[test]
fn the_host_cache_answers_each_protocol_after_a_scan_for_the_other() {
    let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP socket");
    let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind TCP listener");
    let endpoint = |address: std::net::SocketAddr| LocalEndpoint {
        address: address.ip(),
        port: address.port(),
    };
    let sockets = [
        (
            Protocol::Udp,
            endpoint(udp.local_addr().expect("UDP address")),
        ),
        (
            Protocol::Tcp,
            endpoint(tcp.local_addr().expect("TCP address")),
        ),
    ];
    let bound = Instant::now();
    for [(scanned, _), (asked, endpoint)] in [sockets, [sockets[1], sockets[0]]] {
        let cache = SocketOwnerCache::new(REFRESH);
        cache
            .snapshot_since(scanned, Instant::now(), in_(LONG))
            .expect("an idle cache scans at once");
        assert_eq!(
            cache.owner(asked, endpoint, bound, in_(LONG)),
            Ok(Ownership::Resolved(std::process::id())),
            "{asked:?} lookup after a scan for {scanned:?}"
        );
    }
}

#[test]
fn each_protocol_has_its_own_snapshot_where_scans_are_per_protocol() {
    let calls = AtomicUsize::new(0);
    let cache =
        SocketOwnerCache::with_scanner(REFRESH, counting(&calls, SocketOwnerSnapshot::default));
    cache.seed(Protocol::Udp, udp(&[(50_000, 1)]), Instant::now());
    assert_eq!(
        cache.owner(Protocol::Tcp, local(50_000), Instant::now(), in_(LONG)),
        Ok(Ownership::NotFound)
    );
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "a UDP snapshot says nothing about TCP"
    );
}

#[test]
fn one_snapshot_serves_both_protocols_where_a_scan_reads_every_table() {
    let calls = AtomicUsize::new(0);
    let mut cache = reading(|only| {
        assert_eq!(only, None);
        calls.fetch_add(1, Ordering::Relaxed);
        let mut owners = udp(&[(50_000, 1)]);
        owners.insert_tcp_listener(local(50_001), 2);
        SocketScan {
            owners,
            failed: Vec::new(),
        }
    });
    cache.per_protocol = false;
    let arrived = ago(Duration::from_millis(1));
    assert_eq!(
        cache.owner(Protocol::Udp, local(50_000), arrived, in_(LONG)),
        Ok(Ownership::Resolved(1))
    );
    assert_eq!(
        cache.owner(Protocol::Tcp, local(50_001), arrived, in_(LONG)),
        Ok(Ownership::Resolved(2))
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn snapshot_since_reuses_a_snapshot_taken_after_since() {
    let cache = SocketOwnerCache::with_scanner(REFRESH, no_scan);
    cache.seed(
        Protocol::Tcp,
        SocketOwnerSnapshot::default(),
        Instant::now(),
    );
    let first = cache
        .snapshot_since(Protocol::Tcp, ago(Duration::from_millis(10)), in_(LONG))
        .unwrap();
    assert!(Arc::ptr_eq(&first, &cache.latest(Protocol::Tcp)));
}

#[test]
fn snapshot_since_scans_when_the_newest_is_older_and_ignores_the_refresh_interval() {
    let calls = AtomicUsize::new(0);
    let cache =
        SocketOwnerCache::with_scanner(REFRESH, counting(&calls, SocketOwnerSnapshot::default));
    for _ in 0..3 {
        let since = Instant::now();
        let snapshot = cache
            .snapshot_since(Protocol::Tcp, since, in_(LONG))
            .unwrap();
        assert!(snapshot.captured_at >= since);
    }
    assert_eq!(calls.load(Ordering::Relaxed), 3);
}

#[test]
fn snapshot_since_clamps_a_future_instant_to_now() {
    let calls = AtomicUsize::new(0);
    let cache =
        SocketOwnerCache::with_scanner(REFRESH, counting(&calls, SocketOwnerSnapshot::default));
    cache
        .snapshot_since(Protocol::Udp, in_(Duration::from_secs(3_600)), in_(LONG))
        .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn snapshot_since_joins_a_running_scan_that_started_after_since() {
    let (entered, release) = (Barrier::new(2), Barrier::new(2));
    let cache = SocketOwnerCache::with_scanner(
        REFRESH,
        gated(&entered, &release, SocketOwnerSnapshot::default),
    );
    let since = Instant::now();
    thread::scope(|scope| {
        let scanning = scope.spawn(|| cache.snapshot_since(Protocol::Tcp, since, in_(LONG)));
        entered.wait();
        let joining = scope.spawn(|| cache.snapshot_since(Protocol::Tcp, since, in_(LONG)));
        thread::sleep(Duration::from_millis(20));
        release.wait();
        let scanned = scanning.join().unwrap().unwrap();
        let joined = joining.join().unwrap().unwrap();
        assert!(Arc::ptr_eq(&scanned, &joined));
    });
    assert_eq!(cache.scans(Protocol::Tcp), 1);
}

#[test]
fn snapshot_since_waits_out_an_older_running_scan_then_scans() {
    let (entered, release) = (Barrier::new(2), Barrier::new(2));
    let calls = AtomicUsize::new(0);
    let cache = SocketOwnerCache::with_scanner(REFRESH, |_| {
        if calls.fetch_add(1, Ordering::Relaxed) == 0 {
            entered.wait();
            release.wait();
        }
        SocketOwnerSnapshot::default()
    });
    let cache = &cache;
    thread::scope(|scope| {
        let scanning =
            scope.spawn(|| cache.snapshot_since(Protocol::Tcp, Instant::now(), in_(LONG)));
        entered.wait();
        let since = Instant::now();
        let later = scope.spawn(move || cache.snapshot_since(Protocol::Tcp, since, in_(LONG)));
        thread::sleep(Duration::from_millis(20));
        release.wait();
        scanning.join().unwrap().unwrap();
        assert!(later.join().unwrap().unwrap().captured_at >= since);
    });
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

/// Eight threads hammer one slot, with sockets opening throughout so lookups
/// keep needing new scans.
fn hammer(cache: &SocketOwnerCache<'_>, with_snapshots: bool) {
    thread::scope(|scope| {
        for worker in 0..8_u16 {
            scope.spawn(move || {
                for round in 0..300_u16 {
                    let patience = Duration::from_millis(if round % 2 == 0 { 0 } else { 20 });
                    let deadline = in_(patience);
                    if with_snapshots && round % 5 == 0 {
                        let _ = cache.snapshot_since(Protocol::Udp, Instant::now(), deadline);
                    } else {
                        let port = 50_000 + (worker * 7 + round) % 3;
                        let _ = cache.udp_owner(port, Instant::now(), deadline);
                    }
                }
            });
        }
    });
}

#[test]
fn concurrent_lookups_stay_within_the_refresh_limit() {
    const REFRESH: Duration = Duration::from_millis(5);
    let cache = SocketOwnerCache::with_scanner(REFRESH, |_| {
        thread::sleep(Duration::from_micros(200));
        SocketOwnerSnapshot::default()
    });
    let started = Instant::now();
    hammer(&cache, false);
    let allowed = started.elapsed().as_millis() / REFRESH.as_millis() + 1;
    assert!(cache.scans(Protocol::Udp) > 0);
    assert!(
        u128::from(cache.scans(Protocol::Udp)) <= allowed,
        "{} scans in {:?}",
        cache.scans(Protocol::Udp),
        started.elapsed()
    );
}

#[test]
fn concurrent_lookups_and_snapshots_do_not_deadlock() {
    let cache = SocketOwnerCache::with_scanner(Duration::from_millis(5), |_| {
        thread::sleep(Duration::from_micros(200));
        udp(&[(50_000, 1)])
    });
    let started = Instant::now();
    hammer(&cache, true);
    assert!(started.elapsed() < Duration::from_secs(30));
}

#[test]
fn a_lookup_the_snapshot_answers_needs_no_scan() {
    let cache = SocketOwnerCache::with_scanner(REFRESH, no_scan);
    cache.seed(Protocol::Udp, udp(&[(50_000, 4242)]), Instant::now());
    let before = ago(Duration::from_millis(50));
    assert_eq!(
        cache.udp_without_scan(50_000, before),
        WithoutScan::Owner(Ownership::Resolved(4242))
    );
    assert_eq!(
        cache.udp_without_scan(50_001, before),
        WithoutScan::Owner(Ownership::NotFound),
        "a snapshot taken after the event proves the socket absent"
    );
    assert_eq!(
        cache.udp_without_scan(0, Instant::now()),
        WithoutScan::Owner(Ownership::NotFound),
        "port 0 is never bound"
    );
}

/// `owner_without_scan` says in advance what `owner` then does: scan when a
/// slot is free, and wait when one is not.
#[test]
fn a_lookup_that_needs_a_scan_is_told_whether_one_would_start() {
    let calls = AtomicUsize::new(0);
    let cache =
        SocketOwnerCache::with_scanner(REFRESH, counting(&calls, SocketOwnerSnapshot::default));
    let lookup = |port| cache.udp_without_scan(port, Instant::now());

    assert_eq!(
        lookup(50_000),
        WithoutScan::ScanDue,
        "no scan has run, so one would start"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0, "asking starts nothing");
    assert_eq!(
        cache.udp_owner(50_000, Instant::now(), in_(LONG)),
        Ok(Ownership::NotFound)
    );

    // A socket opened after that scan needs another, which is not due yet.
    assert_eq!(lookup(50_001), WithoutScan::ScanNotDue);

    cache.started_scan_at(Protocol::Udp, ago(REFRESH));
    assert_eq!(
        lookup(50_002),
        WithoutScan::ScanDue,
        "the refresh interval has passed"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn no_scan_is_due_while_one_runs() {
    let entered = Barrier::new(2);
    let release = Barrier::new(2);
    let cache = SocketOwnerCache::with_scanner(
        Duration::ZERO,
        gated(&entered, &release, SocketOwnerSnapshot::default),
    );
    thread::scope(|scope| {
        let scanning = scope.spawn(|| cache.udp_owner(50_000, Instant::now(), in_(LONG)));
        entered.wait();
        assert_eq!(
            cache.udp_without_scan(50_001, Instant::now()),
            WithoutScan::ScanNotDue,
            "a refresh interval of zero would otherwise allow a scan at once"
        );
        release.wait();
        assert_eq!(scanning.join().expect("scan"), Ok(Ownership::NotFound));
    });
}

#[cfg(windows)]
#[test]
fn collector_rows_keep_their_timestamp_and_do_not_spend_a_scan_slot() {
    let calls = AtomicUsize::new(0);
    let mut cache =
        SocketOwnerCache::with_scanner(REFRESH, counting(&calls, || udp(&[(51_100, 73)])));
    cache.recent = Some(|protocol, since| {
        assert_eq!(protocol, Protocol::Udp);
        let at = ago(Duration::from_secs(1));
        (at >= since).then(|| (at, udp(&[(51_100, 42)])))
    });
    let snapshot = cache
        .snapshot_since(Protocol::Udp, ago(LONG), in_(LONG))
        .unwrap();
    assert!(snapshot.captured_at.elapsed() >= Duration::from_secs(1));
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        cache.udp_owner(51_100, ago(LONG), in_(LONG)),
        Ok(Ownership::Resolved(42))
    );
    assert_eq!(
        cache.udp_owner(51_100, Instant::now(), in_(LONG)),
        Ok(Ownership::Resolved(73))
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn captured_udp_socket_resolves_current_process() {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP socket");
    let endpoint = socket.local_addr().expect("read UDP socket address");
    let key = FlowKey {
        protocol: Protocol::Udp,
        local_addr: endpoint.ip(),
        local_port: endpoint.port(),
        remote_addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        remote_port: 53,
        sharer: 0,
    };
    assert_eq!(
        crate::platform::socket_owner_scan(None)
            .owners
            .lookup_owner_pid(&key),
        Some(std::process::id())
    );
}

#[test]
fn a_protocol_snapshot_holds_only_that_protocols_sockets() {
    let pid = std::process::id();
    // On Windows the second scan reuses the first one's table buffers.
    for _ in 0..2 {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP socket");
        let bound = socket.local_addr().expect("read UDP socket address");
        let endpoint = LocalEndpoint {
            address: bound.ip(),
            port: bound.port(),
        };
        assert_eq!(
            crate::platform::socket_owner_scan(Some(Protocol::Udp))
                .owners
                .local_endpoint_owner(Protocol::Udp, endpoint),
            Ownership::Resolved(pid)
        );
        assert_eq!(
            crate::platform::socket_owner_scan(Some(Protocol::Tcp))
                .owners
                .local_endpoint_owner(Protocol::Udp, endpoint),
            Ownership::NotFound,
            "a TCP scan reads no UDP table"
        );
    }
}

/// A connection that has already left the socket table still belongs to whoever
/// listens on its local port.
#[test]
fn a_listener_owns_an_inbound_connection_that_left_the_table() {
    let listener =
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind TCP listener");
    let bound = listener.local_addr().expect("read listener address");
    let departed = FlowKey {
        protocol: Protocol::Tcp,
        local_addr: bound.ip(),
        local_port: bound.port(),
        remote_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        remote_port: 9,
        sharer: 0,
    };
    assert_eq!(
        crate::platform::socket_owner_scan(Some(Protocol::Tcp))
            .owners
            .lookup_owner_pid(&departed),
        Some(std::process::id())
    );
}
