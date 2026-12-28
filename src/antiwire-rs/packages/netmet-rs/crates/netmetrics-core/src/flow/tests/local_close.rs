use super::*;

#[test]
fn local_close_drains_matching_udp() {
    let mut table = FlowTable::new(4);
    table.open(
        key(1),
        42,
        |_| None,
        UnknownCause::NoSource,
        None,
        moment(10),
    );

    let udp = FlowKey {
        protocol: Protocol::Udp,
        local_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10)),
        local_port: 50_000,
        remote_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
        remote_port: 53,
        sharer: 0,
    };
    table.open(udp, 42, |_| None, UnknownCause::NoSource, None, moment(10));
    let closed = table.close_local_endpoint(
        Protocol::Udp,
        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        50_000,
        None,
    );
    assert_eq!(closed.len(), 1);
    assert_eq!(table.entries.len(), 1);
}

/// A dual-stack UDP socket bound to `::` carries IPv4 flows, whose canonical local
/// address is IPv4. Its disappearance ends them too; an IPv4 wildcard's ends no IPv6 flow.
#[test]
fn an_ipv6_wildcard_close_drains_ipv4_flows_and_an_ipv4_one_spares_ipv6() {
    let mut table = FlowTable::new(4);
    let ipv4 = FlowKey {
        protocol: Protocol::Udp,
        local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        local_port: 50_000,
        remote_addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        remote_port: 53,
        sharer: 0,
    };
    let ipv6 = FlowKey {
        local_addr: "2001:db8::10".parse().expect("local address"),
        remote_addr: "2606:4700:4700::1111".parse().expect("remote address"),
        ..ipv4
    };
    table.open(ipv4, 42, |_| None, UnknownCause::NoSource, None, moment(10));
    table.open(ipv6, 42, |_| None, UnknownCause::NoSource, None, moment(10));
    let closed = table.close_local_endpoint(
        Protocol::Udp,
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        50_000,
        None,
    );
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].key, ipv4);

    table.open(ipv4, 42, |_| None, UnknownCause::NoSource, None, moment(12));
    let closed = table.close_local_endpoint(
        Protocol::Udp,
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        50_000,
        None,
    );
    assert_eq!(closed.len(), 2);
    assert!(table.entries.is_empty());
}

#[test]
fn delayed_local_close_does_not_drain_a_newer_bind_cookie() {
    let mut table = FlowTable::new(4);
    let udp = FlowKey {
        protocol: Protocol::Udp,
        local_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10)),
        local_port: 50_000,
        remote_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
        remote_port: 53,
        sharer: 0,
    };
    table.open(
        udp,
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(1)),
        moment(10),
    );
    table.open(
        udp,
        43,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(2)),
        moment(20),
    );
    let closed = table.close_local_endpoint(
        Protocol::Udp,
        udp.local_addr,
        udp.local_port,
        Some(cookie(1)),
    );
    assert!(closed.is_empty());
    assert_eq!(
        table.get(&udp).expect("newer bind").meta.cookie,
        Some(cookie(2))
    );
}

/// A closed UDP socket ends the flows on its endpoint of its own process that no event came
/// for after it closed, and those no process was named for. A flow with a later event is a
/// later socket's; one of another process, or on a port processes share, may be another's.
#[test]
fn a_closed_udp_socket_ends_only_its_own_flows() {
    let udp = |local_port, remote_port| FlowKey {
        protocol: Protocol::Udp,
        remote_port,
        ..key(local_port)
    };
    let mut table = FlowTable::new(16);
    let open = |table: &mut FlowTable, key, pid, unknown, start_key| {
        table.add_attributed_bytes_ref(key, pid, |_| None, unknown, moment(1_000), None);
        table.name_by_start_key(key, pid, start_key, &ProcessTable::new(1));
    };
    let no_source = UnknownCause::NoSource;
    let its_own = [udp(50_000, 1), udp(50_000, 2), udp(50_000, 3)];
    open(&mut table, its_own[0], 42, no_source, 7);
    open(&mut table, its_own[1], 42, no_source, 0);
    open(&mut table, its_own[2], 0, no_source, 0);
    let used_late = udp(50_000, 4);
    open(&mut table, used_late, 42, no_source, 7);
    table.add_bytes(used_late, moment(2_051));
    let others = [
        used_late,
        udp(50_000, 5),
        udp(50_000, 6),
        udp(50_000, 7),
        udp(50_001, 1),
        key(50_000),
    ];
    open(&mut table, others[1], 43, no_source, 0);
    open(&mut table, others[2], 42, no_source, 8);
    open(&mut table, others[3], 0, UnknownCause::SharedPort, 0);
    open(&mut table, others[4], 42, no_source, 7);
    open(&mut table, others[5], 42, no_source, 7);

    // The last event of a flow can be timed just after the close, on another clock.
    table.add_bytes(its_own[0], moment(2_050));
    let closed = ClosedUdpSocket {
        local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        local_port: 50_000,
        pid: 42,
        start_key: 7,
        closed_at: moment(2_000).at,
    };
    let elsewhere = ClosedUdpSocket {
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
        local_port: 50_001,
        ..closed
    };
    let ended: Vec<_> = table
        .close_udp_sockets(&[closed, elsewhere], Duration::from_millis(50))
        .into_iter()
        .map(|record| record.key)
        .collect();
    assert_eq!(ended, its_own);
    for key in others {
        assert!(table.get(&key).is_some(), "{key:?}");
    }
}
