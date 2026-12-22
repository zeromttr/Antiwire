use super::*;

#[test]
fn evicts_oldest_and_never_exceeds_capacity() {
    let mut table = FlowTable::new(2);
    table.open(key(1), 1, |_| None, UnknownCause::NoSource, None, 10);
    table.open(key(2), 2, |_| None, UnknownCause::NoSource, None, 20);
    let outcome = table.open(key(3), 3, |_| None, UnknownCause::NoSource, None, 30);

    assert_eq!(table.entries.len(), 2);
    assert_eq!(outcome.evicted.map(|row| row.key), Some(key(1)));
    assert!(table.get(&key(1)).is_none());
    assert_eq!(table.evicted(), 1);
}

#[test]
fn out_of_order_byte_events_create_the_flow_once() {
    let mut table = FlowTable::new(1);
    let outcome = table.add_bytes(key(1), 10);
    assert!(outcome.inserted);
    let outcome = table.add_bytes(key(1), 11);
    assert!(!outcome.inserted);
    let row = table.get(&key(1)).expect("flow should exist");
    assert_eq!(row.meta.open_ts, 10);
}

#[test]
fn close_returns_the_terminal_record() {
    let mut table = FlowTable::new(2);
    table.open(key(1), 42, |_| None, UnknownCause::NoSource, None, 10);
    table.add_bytes(key(1), 12);
    let closed = table.close(&key(1)).expect("close record");
    assert_eq!(closed.key, key(1));
    assert_eq!(closed.meta.owner.pid(), Some(42));
    assert_eq!(closed.meta.open_ts, 10);
    assert!(table.entries.is_empty());
}

#[test]
fn byte_events_merge_when_tuple_orientation_is_reversed() {
    let mut table = FlowTable::new(4);
    table.open(key(1), 42, |_| None, UnknownCause::NoSource, None, 10);
    table.add_bytes(key(1), 11);
    let reversed = key(1).reverse();
    let outcome = table.add_bytes(reversed, 12);
    assert_eq!(outcome.key, key(1));
    assert!(!outcome.inserted);
    assert_eq!(table.entries.len(), 1);
    assert!(table.get(&reversed).is_none());
}

/// A datagram sent to a group reaches the sockets that joined it, not its sender: neither
/// what they receive nor their close is the sender's.
#[test]
fn events_for_the_reverse_of_a_flow_to_a_group_are_another_flows() {
    let mut table = FlowTable::new(4);
    let to_group = FlowKey {
        protocol: Protocol::Udp,
        remote_addr: IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)),
        remote_port: 1_900,
        ..key(1)
    };
    table.open(to_group, 42, |_| None, UnknownCause::NoSource, None, 10);
    assert!(table.close(&to_group.reverse()).is_none());
    let outcome = table.add_bytes(to_group.reverse(), 12);
    assert!(outcome.inserted);
    assert_eq!(outcome.key, to_group.reverse());
    let sender = table.get(&to_group).expect("the sender's flow");
    assert_eq!(sender.meta.owner.pid(), Some(42));
}

#[test]
fn byte_events_for_the_reversed_tuple_keep_the_flow_from_eviction() {
    let mut table = FlowTable::new(2);
    table.open(key(1), 1, |_| None, UnknownCause::NoSource, None, 1);
    table.open(key(2), 2, |_| None, UnknownCause::NoSource, None, 2);
    table.add_bytes(key(1).reverse(), 3);
    let outcome = table.open(key(3), 3, |_| None, UnknownCause::NoSource, None, 4);
    assert_eq!(outcome.evicted.map(|row| row.key), Some(key(2)));
}

#[test]
fn byte_events_leave_the_time_the_flow_opened_alone() {
    let mut table = FlowTable::new(2);
    table.open(key(1), 1, |_| None, UnknownCause::NoSource, None, 10);
    table.add_bytes(key(1), 5);
    assert_eq!(table.get(&key(1)).expect("flow").meta.open_ts, 10);
}

#[test]
fn close_all_returns_flows_in_key_order_after_closes_and_evictions() {
    let mut table = FlowTable::new(4);
    table.open(key(4), 4, |_| None, UnknownCause::NoSource, None, 1);
    table.open(key(2), 2, |_| None, UnknownCause::NoSource, None, 2);
    table.open(key(5), 5, |_| None, UnknownCause::NoSource, None, 3);
    table.open(key(1), 1, |_| None, UnknownCause::NoSource, None, 4);
    table.close(&key(2));
    table.open(key(3), 3, |_| None, UnknownCause::NoSource, None, 5);
    let outcome = table.open(key(2), 2, |_| None, UnknownCause::NoSource, None, 6);
    assert_eq!(outcome.evicted.map(|row| row.key), Some(key(4)));

    let closed: Vec<_> = table.close_all().into_iter().map(|flow| flow.key).collect();
    assert_eq!(closed, vec![key(1), key(2), key(3), key(5)]);
    assert!(table.entries.is_empty());
}

#[test]
fn close_resolves_reversed_tuple() {
    let mut table = FlowTable::new(2);
    table.open(key(1), 42, |_| None, UnknownCause::NoSource, None, 10);
    let closed = table.close(&key(1).reverse()).expect("closed");
    assert_eq!(closed.key, key(1));
    assert!(table.entries.is_empty());
}

#[test]
fn recent_activity_updates_lru_order() {
    let mut table = FlowTable::new(2);
    table.open(key(1), 1, |_| None, UnknownCause::NoSource, None, 1);
    table.open(key(2), 2, |_| None, UnknownCause::NoSource, None, 2);
    table.add_bytes(key(1), 3);
    let outcome = table.open(key(3), 3, |_| None, UnknownCause::NoSource, None, 4);
    assert_eq!(outcome.evicted.map(|row| row.key), Some(key(2)));
}
