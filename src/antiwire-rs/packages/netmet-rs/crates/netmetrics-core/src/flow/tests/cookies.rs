use super::*;

#[test]
fn contradicting_cookie_supersedes_flow_with_a_new_one() {
    let mut table = FlowTable::new(4);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(7)),
        10,
    );
    table.add_bytes(key(1), 11);

    let outcome = table.open(
        key(1),
        43,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(8)),
        20,
    );

    let superseded = outcome
        .superseded
        .expect("recycled tuple must close the old row");
    assert_eq!(superseded.meta.cookie, Some(cookie(7)));
    assert_eq!(superseded.meta.owner.pid(), Some(42));
    assert_eq!(superseded.meta.open_ts, 10);
    assert!(outcome.inserted);

    let row = table.get(&key(1)).expect("replacement flow");
    assert_eq!(row.meta.cookie, Some(cookie(8)));
    assert_eq!(row.meta.owner.pid(), Some(43));
    assert_eq!(row.meta.open_ts, 20);
    assert_eq!(table.entries.len(), 1);
}

#[test]
fn matching_cookie_refreshes_flow_in_place() {
    let mut table = FlowTable::new(4);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(7)),
        10,
    );
    table.add_bytes(key(1), 11);

    let outcome = table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(7)),
        12,
    );

    assert!(outcome.superseded.is_none());
    assert!(!outcome.inserted);
    assert!(!outcome.cookie_learned);
    assert_eq!(table.get(&key(1)).expect("flow").meta.open_ts, 10);
}

#[test]
fn absent_cookie_never_supersedes_a_flow() {
    let mut table = FlowTable::new(4);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(7)),
        10,
    );
    table.add_bytes(key(1), 11);

    // A backend that cannot resolve a cookie must never look like a new socket.
    let outcome = table.open(key(1), 42, |_| None, UnknownCause::NoSource, None, 12);

    assert!(outcome.superseded.is_none());
    assert!(!outcome.inserted);
    let row = table.get(&key(1)).expect("flow survives");
    assert_eq!(row.meta.open_ts, 10);
    assert_eq!(
        row.meta.cookie,
        Some(cookie(7)),
        "a known cookie is never cleared"
    );
}

#[test]
fn absent_stored_cookie_is_adopted_and_reported_once() {
    let mut table = FlowTable::new(4);
    table.open(key(1), 42, |_| None, UnknownCause::NoSource, None, 10);

    let outcome = table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(9)),
        11,
    );
    assert!(
        outcome.cookie_learned,
        "adoption must be republished downstream"
    );
    assert!(!outcome.inserted);
    assert!(outcome.superseded.is_none());
    assert_eq!(
        table.get(&key(1)).expect("flow").meta.cookie,
        Some(cookie(9))
    );

    let outcome = table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(9)),
        12,
    );
    assert!(
        !outcome.cookie_learned,
        "re-observing a cookie is not a fresh learn"
    );
}

#[test]
fn learning_a_cookie_never_creates_an_untracked_flow() {
    let mut table = FlowTable::new(4);
    // The Windows owner-module poller sees every socket on the machine, including ones
    // ETW never reported. Those must not become flows.
    assert!(
        table
            .learn_cookie(
                key(1),
                42,
                |_| None,
                UnknownCause::NoSource,
                Some(cookie(5)),
                10
            )
            .is_none()
    );
    assert_eq!(table.entries.len(), 0);
}

#[test]
fn learning_a_cookie_enriches_a_tracked_flow_without_reopening_it() {
    let mut table = FlowTable::new(4);
    table.open(key(1), 42, |_| None, UnknownCause::NoSource, None, 10);
    table.add_bytes(key(1), 11);

    let outcome = table
        .learn_cookie(
            key(1),
            42,
            |_| None,
            UnknownCause::NoSource,
            Some(cookie(5)),
            12,
        )
        .expect("tracked");
    assert!(outcome.cookie_learned);
    assert!(!outcome.inserted);
    let row = table.get(&key(1)).expect("flow");
    assert_eq!(row.meta.cookie, Some(cookie(5)));
    assert_eq!(row.meta.open_ts, 10, "enrichment must not reopen the flow");
    assert_eq!(
        row.meta.owner.pid(),
        Some(42),
        "enrichment must not clear attribution"
    );
}

#[test]
fn learning_a_contradicting_cookie_still_splits_a_tracked_flow() {
    let mut table = FlowTable::new(4);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(5)),
        10,
    );
    table.add_bytes(key(1), 11);

    let outcome = table
        .learn_cookie(
            key(1),
            42,
            |_| None,
            UnknownCause::NoSource,
            Some(cookie(6)),
            12,
        )
        .expect("tracked");
    let superseded = outcome
        .superseded
        .expect("recycled tuple closes the old row");
    assert_eq!(superseded.meta.cookie, Some(cookie(5)));
    assert_eq!(superseded.meta.open_ts, 10);
    let replacement = table.get(&key(1)).expect("replacement");
    assert_eq!(replacement.meta.cookie, Some(cookie(6)));
    assert_eq!(replacement.meta.open_ts, 12);
}

#[test]
fn cookie_from_a_differing_source_neither_splits_nor_displaces() {
    let mut table = FlowTable::new(4);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(7)),
        10,
    );

    let foreign = Some(SocketCookie {
        value: 999,
        source: CookieSource::Synthetic,
    });
    let outcome = table.open(key(1), 42, |_| None, UnknownCause::NoSource, foreign, 11);

    assert!(
        outcome.superseded.is_none(),
        "differing sources are not comparable"
    );
    assert!(!outcome.cookie_learned);
    assert_eq!(
        table.get(&key(1)).expect("flow").meta.cookie,
        Some(cookie(7))
    );
}

#[test]
fn kernel_cookie_upgrades_provisional_linux_inode_in_place() {
    let mut table = FlowTable::new(4);
    let inode = SocketCookie {
        value: 88,
        source: CookieSource::LinuxInode,
    };
    let kernel = SocketCookie {
        value: 999,
        source: CookieSource::LinuxSockCookie,
    };
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(inode),
        10,
    );
    table.add_bytes(key(1), 11);
    let outcome = table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(kernel),
        12,
    );
    assert!(outcome.cookie_learned);
    assert!(outcome.superseded.is_none());
    let flow = table.get(&key(1)).expect("flow");
    assert_eq!(flow.meta.cookie, Some(kernel));
    assert_eq!(flow.meta.open_ts, 10);
}

/// Bytes on the reversed tuple with a cookie that contradicts the flow's are another socket:
/// the other end of a connection between two addresses of this host. They open a row of
/// their own and leave the flow alone.
#[test]
fn a_contradicting_byte_cookie_on_the_reversed_tuple_opens_its_own_row() {
    let mut table = FlowTable::new(4);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(1)),
        10,
    );
    let outcome = table.add_attributed_bytes_ref(
        key(1).reverse(),
        43,
        |_| None,
        UnknownCause::NoSource,
        12,
        Some(cookie(2)),
    );
    assert_eq!(outcome.key, key(1).reverse());
    assert!(outcome.inserted);
    assert!(outcome.superseded.is_none());
    assert_eq!(table.entries.len(), 2);
    let flow = table.get(&key(1)).expect("the flow");
    assert_eq!(
        (flow.meta.owner.pid(), flow.meta.cookie),
        (Some(42), Some(cookie(1)))
    );
}

/// A cookie learned for the reversed tuple that contradicts the flow's names another socket,
/// which is not tracked: it is ignored, as for any untracked key.
#[test]
fn a_contradicting_cookie_learned_for_the_reversed_tuple_is_ignored() {
    let mut table = FlowTable::new(4);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(1)),
        10,
    );
    assert!(
        table
            .learn_cookie(
                key(1).reverse(),
                43,
                |_| None,
                UnknownCause::NoSource,
                Some(cookie(2)),
                12
            )
            .is_none()
    );
    let flow = table.get(&key(1)).expect("the flow");
    assert_eq!(
        (flow.meta.owner.pid(), flow.meta.cookie),
        (Some(42), Some(cookie(1)))
    );
    assert_eq!(table.entries.len(), 1);
}

/// On a connection that never leaves this host both ends are here, each its own socket, and
/// every backend reports each end the right way round. A record for the reversed tuple is
/// the other end's, whatever its cookie, and never touches this one.
#[test]
fn the_other_end_of_a_connection_on_this_host_never_touches_this_end() {
    let local = FlowKey {
        local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        remote_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ..key(59_314)
    };
    let inode = SocketCookie {
        value: 9,
        source: CookieSource::LinuxInode,
    };
    for stored in [None, Some(inode)] {
        let mut table = FlowTable::new(4);
        table.open(local, 42, |_| None, UnknownCause::NoSource, stored, 10);
        let other = local.reverse();
        assert!(
            table
                .learn_cookie(
                    other,
                    43,
                    |_| None,
                    UnknownCause::NoSource,
                    Some(cookie(2)),
                    11
                )
                .is_none()
        );
        assert!(!table.adopt_pid_if_present(other, 43, None));
        assert!(table.open_ts(&other).is_none());
        assert!(table.finish(&other).is_none());
        assert!(table.close(&other).is_none());
        let outcome =
            table.add_attributed_bytes_ref(other, 43, |_| None, UnknownCause::NoSource, 12, None);
        assert_eq!(outcome.key, other);
        let flow = table.get(&local).expect("this end");
        assert_eq!(
            (flow.meta.owner.pid(), flow.meta.cookie),
            (Some(42), stored),
            "{stored:?}"
        );
    }
}

#[test]
fn a_contradicting_byte_cookie_splits_the_flow() {
    let mut table = FlowTable::new(4);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(1)),
        10,
    );
    table.add_bytes(key(1), 11);
    let outcome = table.add_attributed_bytes_ref(
        key(1),
        43,
        |_| None,
        UnknownCause::NoSource,
        12,
        Some(cookie(2)),
    );
    let old = outcome.superseded.as_ref().expect("old");
    assert_eq!(old.meta.cookie, Some(cookie(1)));
    assert_eq!(old.meta.owner.pid(), Some(42));
    let new = table.get(&key(1)).expect("new");
    assert_eq!(new.meta.cookie, Some(cookie(2)));
    assert_eq!(new.meta.owner.pid(), Some(43));
    assert_eq!(new.meta.open_ts, 12);
}
