use super::*;

#[test]
fn evicts_oldest_and_never_exceeds_capacity() {
    let mut table = FlowTable::new(2);
    table.open(
        key(1),
        1,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(10),
    );
    table.open(
        key(2),
        2,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(20),
    );
    let outcome = table.open(
        key(3),
        3,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(30),
    );

    assert_eq!(table.entries.len(), 2);
    assert_eq!(outcome.evicted.map(|row| row.key), Some(key(1)));
    assert!(table.get(&key(1)).is_none());
    assert_eq!(table.evicted(), 1);
}

#[test]
fn out_of_order_byte_events_create_the_flow_once() {
    let mut table = FlowTable::new(1);
    let outcome = table.add_bytes(key(1), moment(10));
    assert!(outcome.inserted);
    let outcome = table.add_bytes(key(1), moment(11));
    assert!(!outcome.inserted);
    let row = table.get(&key(1)).expect("flow should exist");
    assert_eq!(row.meta.opened, moment(10));
}

#[test]
fn close_returns_the_terminal_record() {
    let mut table = FlowTable::new(2);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(10),
    );
    table.add_bytes(key(1), moment(12));
    let closed = table.close(&key(1)).expect("close record");
    assert_eq!(closed.key, key(1));
    assert_eq!(closed.meta.owner.pid(), Some(42));
    assert_eq!(closed.meta.opened, moment(10));
    assert!(table.entries.is_empty());
}

#[test]
fn byte_events_keep_the_flow_from_eviction() {
    let mut table = FlowTable::new(2);
    table.open(key(1), 1, |_| None, UnknownCause::NoSource, None, moment(1));
    table.open(key(2), 2, |_| None, UnknownCause::NoSource, None, moment(2));
    table.add_bytes(key(1), moment(3));
    let outcome = table.open(key(3), 3, |_| None, UnknownCause::NoSource, None, moment(4));
    assert_eq!(outcome.evicted.map(|row| row.key), Some(key(2)));
}

#[test]
fn byte_events_leave_the_time_the_flow_opened_alone() {
    let mut table = FlowTable::new(2);
    table.open(
        key(1),
        1,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(10),
    );
    table.add_bytes(key(1), moment(5));
    assert_eq!(table.get(&key(1)).expect("flow").meta.opened, moment(10));
}

#[test]
fn close_all_returns_flows_in_key_order_after_closes_and_evictions() {
    let mut table = FlowTable::new(4);
    table.open(key(4), 4, |_| None, UnknownCause::NoSource, None, moment(1));
    table.open(key(2), 2, |_| None, UnknownCause::NoSource, None, moment(2));
    table.open(key(5), 5, |_| None, UnknownCause::NoSource, None, moment(3));
    table.open(key(1), 1, |_| None, UnknownCause::NoSource, None, moment(4));
    table.close(&key(2));
    table.open(key(3), 3, |_| None, UnknownCause::NoSource, None, moment(5));
    let outcome = table.open(key(2), 2, |_| None, UnknownCause::NoSource, None, moment(6));
    assert_eq!(outcome.evicted.map(|row| row.key), Some(key(4)));

    let closed: Vec<_> = table.close_all().into_iter().map(|flow| flow.key).collect();
    assert_eq!(closed, vec![key(1), key(2), key(3), key(5)]);
    assert!(table.entries.is_empty());
}
