use super::*;

#[test]
fn local_close_drains_matching_udp() {
    let mut table = FlowTable::new(4);
    table.open(key(1), 42, |_| None, UnknownCause::NoSource, None, 10);

    let udp = FlowKey {
        protocol: Protocol::Udp,
        local_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10)),
        local_port: 50_000,
        remote_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
        remote_port: 53,
    };
    table.open(udp, 42, |_| None, UnknownCause::NoSource, None, 10);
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
    };
    let ipv6 = FlowKey {
        local_addr: "2001:db8::10".parse().expect("local address"),
        remote_addr: "2606:4700:4700::1111".parse().expect("remote address"),
        ..ipv4
    };
    table.open(ipv4, 42, |_| None, UnknownCause::NoSource, None, 10);
    table.open(ipv6, 42, |_| None, UnknownCause::NoSource, None, 10);
    let closed = table.close_local_endpoint(
        Protocol::Udp,
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        50_000,
        None,
    );
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].key, ipv4);

    table.open(ipv4, 42, |_| None, UnknownCause::NoSource, None, 12);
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
    };
    table.open(
        udp,
        42,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(1)),
        10,
    );
    table.open(
        udp,
        43,
        |_| None,
        UnknownCause::NoSource,
        Some(cookie(2)),
        20,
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
