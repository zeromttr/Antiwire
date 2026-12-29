use super::*;
use netmetrics_core::SocketOwnerSnapshot;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The refresh interval of the caches under test, which is the shared cache's.
const REFRESH: Duration = Duration::from_millis(250);
/// How long a client under test waits for its answer.
const PATIENCE: Duration = Duration::from_secs(5);

/// A UDP client at `port` that asked at `asked_at`.
fn client(port: u16, asked_at: Instant) -> Client {
    Client {
        protocol: Protocol::Udp,
        endpoint: LocalEndpoint {
            address: Ipv4Addr::LOCALHOST.into(),
            port,
        },
        asked_at,
        answer_by: asked_at + PATIENCE,
        tables: TableUse::Everywhere,
    }
}

/// Tables in which `pid` owns `port`, counting the reads of them in `reads`.
fn tables(port: u16, pid: u32, reads: &AtomicUsize) -> SocketOwnerCache<'_> {
    SocketOwnerCache::with_scanner(REFRESH, move |_| {
        reads.fetch_add(1, Ordering::Relaxed);
        let mut owners = SocketOwnerSnapshot::default();
        owners.insert_udp(client(port, Instant::now()).endpoint, pid);
        owners
    })
}

/// A record that says `owner` whenever it is asked, without waiting.
fn says(owner: EndpointOwner) -> impl Fn(Instant, Duration) -> EndpointOwner {
    move |_, _| owner
}

const MISSES: [EndpointOwner; 4] = [
    EndpointOwner::NotFound,
    EndpointOwner::Untrusted,
    EndpointOwner::Behind,
    EndpointOwner::Unavailable,
];

fn known(lookup: &OwnerLookup) -> Option<Ownership> {
    match lookup.0 {
        Progress::Known(owner) => Some(owner),
        Progress::Open(_) => None,
    }
}

fn opened(lookup: OwnerLookup) -> Open {
    match lookup.0 {
        Progress::Open(open) => open,
        Progress::Known(owner) => panic!("already known to be {owner:?}"),
    }
}

/// While a reader keeps the record, beginning a lookup never turns to the tables, whatever
/// the record says so far. What it says is provisional: the record as it stands once the
/// reader has caught up is the answer, as when the first owner's socket had closed and the
/// port gone to another process before the request, both delivered late.
#[test]
fn the_record_is_not_final_until_its_reader_has_caught_up() {
    let reads = AtomicUsize::new(0);
    let tables = tables(50_000, 9, &reads);
    for (recorded, provisional) in [
        (EndpointOwner::Resolved(7), Some(7)),
        (EndpointOwner::Behind, None),
        (EndpointOwner::NotFound, None),
        (EndpointOwner::Untrusted, None),
    ] {
        let (lookup, read) = client(50_000, Instant::now()).begin(recorded, None, &tables);
        assert!(read.is_none(), "{recorded:?}");
        let open = opened(lookup);
        assert_eq!(open.provisional, provisional, "{recorded:?}");
        assert_eq!(
            open.finish(says(EndpointOwner::Resolved(8)), &tables),
            Ownership::Resolved(8)
        );
    }
    assert_eq!(
        reads.load(Ordering::Relaxed),
        0,
        "the record needs no table"
    );
}

/// Without a reader the tables are read before the answer: the lookup hands that read out,
/// and takes what it finds. The regression this guards: the read waited, as a lookup does,
/// for the refresh interval to allow one, when the read that took the slot left nothing
/// newer than the request.
#[test]
fn a_table_read_handed_out_names_the_owner_without_waiting_for_the_interval() {
    let reads = AtomicUsize::new(0);
    let tables = tables(50_000, 7, &reads);
    let (lookup, read) =
        client(50_000, Instant::now()).begin(EndpointOwner::Unavailable, None, &tables);
    let read = read.expect("nothing is read yet, so the lookup needs a read");

    // This one takes the slot, but predates the next request.
    let _ = tables.owner(
        Protocol::Udp,
        client(50_001, Instant::now()).endpoint,
        Instant::now(),
        Instant::now() + PATIENCE,
    );
    std::thread::sleep(Duration::from_millis(5));
    let late = TableRead {
        client: client(50_000, Instant::now()),
        found: read.found.clone(),
    };
    let started = Instant::now();
    late.run_in(&tables);
    assert!(started.elapsed() < REFRESH / 2, "{:?}", started.elapsed());
    assert_eq!(reads.load(Ordering::Relaxed), 2);
    assert_eq!(
        opened(lookup).finish(|_, _| panic!("the tables said"), &tables),
        Ownership::Resolved(7)
    );
}

/// A read that was dropped, or that could not read the tables, does not say that the client
/// has no owner: the lookup is told nothing, at once, and looks itself.
#[test]
fn a_lookup_whose_table_read_said_nothing_looks_itself() {
    let reads = AtomicUsize::new(0);
    let tables = tables(50_000, 7, &reads);
    let (lookup, read) =
        client(50_000, Instant::now()).begin(EndpointOwner::Unavailable, None, &tables);
    drop(read.expect("a read"));
    let started = Instant::now();
    assert_eq!(
        opened(lookup).finish(says(EndpointOwner::Unavailable), &tables),
        Ownership::Resolved(7)
    );
    assert!(started.elapsed() < PATIENCE / 2);

    assert_eq!(found(Err(Pending::ScanFailed)), None);
    assert_eq!(
        found(Err(Pending::DeadlinePassed)),
        Some(Ownership::NotFound)
    );
}

/// A read is handed out only when one will start. The newest read answers what it can, and
/// a client it cannot answer for is not made to wait for the next.
#[test]
fn only_a_read_that_is_due_is_handed_out() {
    let reads = AtomicUsize::new(0);
    let tables = tables(50_000, 7, &reads);
    let begin =
        |port| client(port, Instant::now()).begin(EndpointOwner::Unavailable, None, &tables);
    let (_, read) = begin(50_000);
    read.expect("the first read is due").run_in(&tables);

    let (lookup, read) = begin(50_000);
    assert!(read.is_none());
    assert_eq!(known(&lookup), Some(Ownership::Resolved(7)));
    let (lookup, read) = begin(50_001);
    assert!(read.is_none(), "the next read is not due");
    assert_eq!(known(&lookup), None);
    assert_eq!(reads.load(Ordering::Relaxed), 1, "beginning reads nothing");
}

/// Off Windows a read walks every process's files, so a client whose owner is not worth
/// that gets none, before the answer or after it.
#[test]
fn an_owner_that_is_not_worth_a_costly_read_is_not_looked_for() {
    let reads = AtomicUsize::new(0);
    let tables = tables(50_000, 7, &reads);
    let asked = Client {
        tables: TableUse::WhereCheap,
        ..client(50_000, Instant::now())
    };
    let cheap = cfg!(windows);
    let (lookup, read) = asked.begin(EndpointOwner::Unavailable, None, &tables);
    assert_eq!(read.is_some(), cheap);
    assert_eq!(known(&lookup), (!cheap).then_some(Ownership::NotFound));
    let settled = asked.settle(says(EndpointOwner::Behind), &tables);
    assert_eq!(settled.resolved_pid().ok(), cheap.then_some(7));
    assert_eq!(reads.load(Ordering::Relaxed), usize::from(cheap));
}

#[test]
fn the_tables_are_read_only_for_what_the_record_missed() {
    let reads = AtomicUsize::new(0);
    let found = tables(50_000, 7, &reads);
    let asked = client(50_000, Instant::now());
    assert_eq!(
        asked.settle(says(EndpointOwner::Resolved(8)), &found),
        Ownership::Resolved(8)
    );
    assert_eq!(reads.load(Ordering::Relaxed), 0);
    for miss in MISSES {
        assert_eq!(
            asked.settle(says(miss), &found),
            Ownership::Resolved(7),
            "{miss:?}"
        );
    }
}

/// The regression this guards: a lookup the record could not answer went on to the tables,
/// which name whoever holds the port when they are read. The record knows a socket bound
/// there since the request, so the tables are not asked.
#[test]
fn a_socket_bound_after_the_request_keeps_the_tables_out() {
    let reads = AtomicUsize::new(0);
    let tables = tables(50_000, 9, &reads);
    let asked_at = Instant::now();
    let rebound = |at, _| {
        if at > asked_at {
            EndpointOwner::Resolved(9)
        } else {
            EndpointOwner::Behind
        }
    };
    std::thread::sleep(Duration::from_millis(1));
    assert_eq!(
        client(50_000, asked_at).settle(rebound, &tables),
        Ownership::NotFound
    );
    assert_eq!(reads.load(Ordering::Relaxed), 0);
}

/// The regression this guards: lookups are finished one after another, and each gave the
/// reader a fresh [`RECORD_WAIT`] to catch up, so a queue behind a stalled reader grew by
/// that much a lookup. A request is owed the wait once, counted from when it came. Past the
/// time its client waits, the tables are not read for it either.
#[test]
fn a_stalled_reader_holds_queued_lookups_up_once() {
    let reads = AtomicUsize::new(0);
    let tables = tables(50_000, 7, &reads);
    let asked_at = Instant::now()
        .checked_sub(PATIENCE + Duration::from_secs(1))
        .expect("instant supports subtraction");
    let stalled = |_, wait| {
        std::thread::sleep(wait);
        EndpointOwner::Behind
    };
    let started = Instant::now();
    for _ in 0..10 {
        assert_eq!(
            client(50_000, asked_at).settle(stalled, &tables),
            Ownership::NotFound
        );
    }
    assert!(started.elapsed() < RECORD_WAIT, "{:?}", started.elapsed());
    assert_eq!(reads.load(Ordering::Relaxed), 0);
}

/// End to end on the host's own tables, as no reader runs in this process: the owner taken
/// before the answer stands though the client closes its socket when it has it.
#[test]
fn a_client_that_closed_its_socket_keeps_its_owner() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client socket");
    let address = socket.local_addr().expect("client address");
    // Another test may have just read the tables, and the next read is then not due.
    let lookup = loop {
        let asked_at = Instant::now();
        let (lookup, read) =
            ClientSocket::new(Protocol::Udp, address, asked_at, asked_at + PATIENCE)
                .owner(TableUse::Everywhere);
        let read_due = read.is_some();
        if let Some(read) = read {
            read.run();
        }
        if read_due || known(&lookup).is_some() {
            break lookup;
        }
        std::thread::sleep(REFRESH);
    };
    drop(socket);
    assert_eq!(lookup.finish(), Ownership::Resolved(std::process::id()));
}
