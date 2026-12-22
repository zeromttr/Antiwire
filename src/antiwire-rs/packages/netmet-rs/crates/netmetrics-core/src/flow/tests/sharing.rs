use super::*;

/// What a listener on the group port 5353 was sent by a peer.
fn from_group() -> FlowKey {
    FlowKey {
        protocol: Protocol::Udp,
        local_addr: IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
        local_port: 5353,
        remote_port: 5353,
        ..key(0)
    }
}

fn of(pid: u32, key: FlowKey) -> FlowKey {
    FlowKey { sharer: pid, ..key }
}

/// Counts a datagram `pid` moved on `key` through the socket with `cookie`, and returns the
/// flow it was counted on.
fn moved(table: &mut FlowTable, key: FlowKey, pid: u32, cookie: Option<SocketCookie>) -> FlowKey {
    let key = table.key_for(key, pid, cookie);
    let outcome =
        table.add_attributed_bytes_ref(key, pid, |_| None, UnknownCause::NoSource, 10, cookie);
    outcome.key
}

fn owner(table: &FlowTable, key: FlowKey) -> Option<u32> {
    table.get(&key).and_then(|flow| flow.meta.owner.pid())
}

#[test]
fn each_process_on_a_shared_udp_port_has_a_flow_of_its_own() {
    let mut table = FlowTable::new(8);
    let shared = from_group();
    for _ in 0..2 {
        assert_eq!(moved(&mut table, shared, 41, None), shared);
        assert_eq!(moved(&mut table, shared, 42, None), of(42, shared));
        assert_eq!(moved(&mut table, shared, 43, None), of(43, shared));
    }
    assert_eq!(table.entries.len(), 3);
    assert_eq!(owner(&table, shared), Some(41));
    assert_eq!(owner(&table, of(42, shared)), Some(42));
    assert_eq!(table.sharing(shared), [of(42, shared), of(43, shared)]);

    // The first flow ends: the others keep theirs, and the next process takes its place.
    table.close(&shared);
    assert_eq!(moved(&mut table, shared, 42, None), of(42, shared));
    assert_eq!(moved(&mut table, shared, 44, None), shared);
    assert_eq!(moved(&mut table, shared, 41, None), of(41, shared));
}

#[test]
fn an_event_that_tells_no_process_apart_is_the_first_flows() {
    let mut table = FlowTable::new(8);
    let shared = from_group();
    // The first process named takes a flow that had none.
    assert_eq!(moved(&mut table, shared, 0, None), shared);
    assert_eq!(moved(&mut table, shared, 41, None), shared);
    assert_eq!(moved(&mut table, shared, 0, None), shared);
    if cfg!(windows) {
        assert_eq!(moved(&mut table, shared, WINDOWS_SYSTEM_PID, None), shared);
    }
    assert_eq!(owner(&table, shared), Some(41));

    // One TCP connection has one socket at each end, whoever uses it.
    table.open(key(1), 41, |_| None, UnknownCause::NoSource, None, 10);
    assert_eq!(moved(&mut table, key(1), 42, None), key(1));
    assert_eq!(table.sharing(key(1)), []);
    assert_eq!(table.entries.len(), 2);
}

/// Two processes use one socket after a `fork`, and its cookie says that it is one.
#[test]
fn processes_that_share_a_socket_share_its_flow() {
    let mut table = FlowTable::new(8);
    let shared = from_group();
    assert_eq!(moved(&mut table, shared, 41, Some(cookie(1))), shared);
    assert_eq!(moved(&mut table, shared, 42, Some(cookie(1))), shared);
    let apart = of(43, shared);
    assert_eq!(moved(&mut table, shared, 43, Some(cookie(2))), apart);
    assert_eq!(table.entries.len(), 2, "neither socket ended the other's");
}

/// A source that gives a datagram's addresses from its sender's side finds the flows of
/// both processes, whichever is left. Each keeps the direction it was first seen in.
#[test]
fn flows_on_a_shared_port_are_found_reversed() {
    let mut table = FlowTable::new(8);
    let sent = FlowKey {
        protocol: Protocol::Udp,
        ..key(5353)
    };
    let received = of(43, sent.reverse());
    assert_eq!(moved(&mut table, sent, 41, None), sent);
    assert_eq!(moved(&mut table, sent, 42, None), of(42, sent));
    assert_eq!(moved(&mut table, sent.reverse(), 43, None), received);
    for _ in 0..2 {
        assert_eq!(moved(&mut table, sent.reverse(), 42, None), of(42, sent));
        assert_eq!(moved(&mut table, sent, 43, None), received);
        assert_eq!(table.sharing(sent), [of(42, sent), received]);
        assert_eq!(table.sharing(sent.reverse()), [received, of(42, sent)]);
        table.close(&sent);
    }
}

/// A flow that is closed, evicted or replaced shares its addresses no more.
#[test]
fn only_tracked_flows_share_a_port() {
    let mut table = FlowTable::new(2);
    let shared = from_group();
    moved(&mut table, shared, 41, None);
    moved(&mut table, shared, 42, Some(cookie(1)));
    table.open(
        of(42, shared),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(2)),
        11,
    );
    assert_eq!(table.sharing(shared), [of(42, shared)]);
    table.close(&of(42, shared));
    assert_eq!(table.sharing(shared), []);

    moved(&mut table, shared, 42, None);
    moved(&mut table, key(1), 7, None);
    moved(&mut table, key(2), 7, None);
    assert_eq!(table.entries.len(), 2);
    assert_eq!(table.sharing(shared), []);
}
