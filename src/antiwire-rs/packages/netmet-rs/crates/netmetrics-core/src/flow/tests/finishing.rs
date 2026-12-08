use super::*;

/// A finishing flow stays in the table under its new state, takes the bytes that follow,
/// and stays finishing until it closes.
#[test]
fn a_finishing_flow_keeps_taking_bytes_until_it_closes() {
    let mut table = FlowTable::new(4);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(7)),
        1,
    );
    assert!(!table.is_finishing(&key(1)));

    assert_eq!(table.finish(&key(1)), Some(key(1)));
    assert!(table.is_finishing(&key(1)));
    let outcome = table.add_bytes(key(1), 3);
    assert!(!outcome.inserted, "the bytes belong to the finishing flow");
    assert!(table.is_finishing(&key(1)));
    assert_eq!(table.get(&key(1)).expect("finishing flow").meta.open_ts, 1);

    let closed = table.close(&key(1)).expect("closed flow");
    assert_eq!(closed.meta.cookie, Some(cookie(7)));
    assert!(!table.is_finishing(&key(1)));
    assert!(table.entries.is_empty());
}

#[test]
fn a_flow_is_reported_finishing_once() {
    let mut table = FlowTable::new(4);
    table.open(key(1), 42, |_| None, UnknownCause::NoSource, None, 1);
    assert_eq!(table.finish(&key(1)), Some(key(1)));
    assert_eq!(table.finish(&key(1)), None);
    assert_eq!(table.finish(&key(2)), None, "an untracked flow");
}

/// A backend may name the flow from its peer's side, as for a close.
#[test]
fn a_reversed_key_finishes_the_flow_it_names() {
    let mut table = FlowTable::new(4);
    table.open(key(1), 42, |_| None, UnknownCause::NoSource, None, 1);
    assert_eq!(table.finish(&key(1).reverse()), Some(key(1)));
    assert!(table.is_finishing(&key(1)));
}

/// An open for a tracked flow refreshes it and leaves its state alone: only the collector,
/// which sees the backend's own open, takes one for a new connection.
#[test]
fn refreshing_a_finishing_flow_leaves_it_finishing() {
    let mut table = FlowTable::new(4);
    table.open(key(1), 0, |_| None, UnknownCause::NoSource, None, 1);
    table.finish(&key(1));
    let outcome = table.open(key(1), 42, |_| None, UnknownCause::NoSource, None, 3);
    assert!(!outcome.inserted);
    assert!(table.is_finishing(&key(1)));
}
