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
        moment(10),
    );
    table.add_bytes(key(1), moment(11));

    let outcome = table.open(
        key(1),
        43,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(8)),
        moment(20),
    );

    let superseded = outcome
        .superseded
        .expect("recycled tuple must close the old row");
    assert_eq!(superseded.meta.cookie, Some(cookie(7)));
    assert_eq!(superseded.meta.owner.pid(), Some(42));
    assert_eq!(superseded.meta.opened, moment(10));
    assert!(outcome.inserted);

    let row = table.get(&key(1)).expect("replacement flow");
    assert_eq!(row.meta.cookie, Some(cookie(8)));
    assert_eq!(row.meta.owner.pid(), Some(43));
    assert_eq!(row.meta.opened, moment(20));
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
        moment(10),
    );
    table.add_bytes(key(1), moment(11));

    let outcome = table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(7)),
        moment(12),
    );

    assert!(outcome.superseded.is_none());
    assert!(!outcome.inserted);
    assert!(!outcome.cookie_learned);
    assert_eq!(table.get(&key(1)).expect("flow").meta.opened, moment(10));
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
        moment(10),
    );
    table.add_bytes(key(1), moment(11));

    // A backend that cannot resolve a cookie must never look like a new socket.
    let outcome = table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(12),
    );

    assert!(outcome.superseded.is_none());
    assert!(!outcome.inserted);
    let row = table.get(&key(1)).expect("flow survives");
    assert_eq!(row.meta.opened, moment(10));
    assert_eq!(
        row.meta.cookie,
        Some(cookie(7)),
        "a known cookie is never cleared"
    );
}

#[test]
fn absent_stored_cookie_is_adopted_and_reported_once() {
    let mut table = FlowTable::new(4);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(10),
    );

    let outcome = table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(9)),
        moment(11),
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
        moment(12),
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
                moment(10)
            )
            .is_none()
    );
    assert_eq!(table.entries.len(), 0);
}

#[test]
fn learning_a_cookie_enriches_a_tracked_flow_without_reopening_it() {
    let mut table = FlowTable::new(4);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(10),
    );
    table.add_bytes(key(1), moment(11));

    let outcome = table
        .learn_cookie(
            key(1),
            42,
            |_| None,
            UnknownCause::NoSource,
            Some(cookie(5)),
            moment(12),
        )
        .expect("tracked");
    assert!(outcome.cookie_learned);
    assert!(!outcome.inserted);
    let row = table.get(&key(1)).expect("flow");
    assert_eq!(row.meta.cookie, Some(cookie(5)));
    assert_eq!(
        row.meta.opened,
        moment(10),
        "enrichment must not reopen the flow"
    );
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
        moment(10),
    );
    table.add_bytes(key(1), moment(11));

    let outcome = table
        .learn_cookie(
            key(1),
            42,
            |_| None,
            UnknownCause::NoSource,
            Some(cookie(6)),
            moment(12),
        )
        .expect("tracked");
    let superseded = outcome
        .superseded
        .expect("recycled tuple closes the old row");
    assert_eq!(superseded.meta.cookie, Some(cookie(5)));
    assert_eq!(superseded.meta.opened, moment(10));
    let replacement = table.get(&key(1)).expect("replacement");
    assert_eq!(replacement.meta.cookie, Some(cookie(6)));
    assert_eq!(replacement.meta.opened, moment(12));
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
        moment(10),
    );

    let foreign = Some(SocketCookie {
        value: 999,
        source: CookieSource::Synthetic,
    });
    let outcome = table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        foreign,
        moment(11),
    );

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
        moment(10),
    );
    table.add_bytes(key(1), moment(11));
    let outcome = table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(kernel),
        moment(12),
    );
    assert!(outcome.cookie_learned);
    assert!(outcome.superseded.is_none());
    let flow = table.get(&key(1)).expect("flow");
    assert_eq!(flow.meta.cookie, Some(kernel));
    assert_eq!(flow.meta.opened, moment(10));
}

/// Every backend gives an event the key of the end it happened at, so an event on the reverse
/// of a tracked key is another socket's, whatever the cookies say: the other end of a
/// connection between two addresses of this host, or a listener of the group a datagram was
/// sent to. It never touches this end.
#[test]
fn an_event_on_the_reverse_of_a_flow_never_touches_the_flow() {
    let loopback = FlowKey {
        local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        remote_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ..key(59_314)
    };
    let to_group = FlowKey {
        protocol: Protocol::Udp,
        remote_addr: IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)),
        remote_port: 1_900,
        ..key(59_314)
    };
    let inode = SocketCookie {
        value: 9,
        source: CookieSource::LinuxInode,
    };
    let none = UnknownCause::NoSource;
    for this in [key(59_314), loopback, to_group] {
        for stored in [None, Some(inode), Some(cookie(1))] {
            let mut table = FlowTable::new(4);
            table.open(this, 42, |_| None, none, stored, moment(10));
            let other = this.reverse();
            let learned =
                table.learn_cookie(other, 43, |_| None, none, Some(cookie(2)), moment(11));
            assert!(learned.is_none());
            assert!(!table.adopt_pid_if_present(other, 43, None));
            assert_eq!(table.opened(&other), None);
            assert!(!table.finish(&other));
            assert!(table.close(&other).is_none());
            let outcome =
                table.add_attributed_bytes_ref(other, 43, |_| None, none, moment(12), None);
            assert_eq!((outcome.key, outcome.inserted), (other, true));
            table.name_by_start_key(other, 43, 7, &ProcessTable::new(1));
            assert_eq!((table.start_key(&other), table.start_key(&this)), (7, 0));
            let flow = table.get(&this).expect("this end");
            assert_eq!(
                (flow.meta.owner.pid(), flow.meta.cookie),
                (Some(42), stored),
                "{this:?}"
            );
        }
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
        moment(10),
    );
    table.add_bytes(key(1), moment(11));
    let outcome = table.add_attributed_bytes_ref(
        key(1),
        43,
        |_| None,
        UnknownCause::NoSource,
        moment(12),
        Some(cookie(2)),
    );
    let old = outcome.superseded.as_ref().expect("old");
    assert_eq!(old.meta.cookie, Some(cookie(1)));
    assert_eq!(old.meta.owner.pid(), Some(42));
    let new = table.get(&key(1)).expect("new");
    assert_eq!(new.meta.cookie, Some(cookie(2)));
    assert_eq!(new.meta.owner.pid(), Some(43));
    assert_eq!(new.meta.opened, moment(12));
}
