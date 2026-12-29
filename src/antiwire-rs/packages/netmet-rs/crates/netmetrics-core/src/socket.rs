use crate::{FlowKey, Protocol, UnknownCause, canonicalize_ip};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Local bind used to attribute unconnected UDP sockets.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct LocalEndpoint {
    /// Bound address, which may be unspecified.
    pub address: IpAddr,
    /// Bound port.
    pub port: u16,
}

/// Owner of a local socket endpoint, as one socket-table snapshot saw it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Ownership {
    /// Exactly one process owns the endpoint. The pid is never zero: tables
    /// report zero for sockets without an owner, and snapshots drop those rows.
    Resolved(u32),
    /// Several processes own the endpoint, so no single one can be named.
    Ambiguous,
    /// No socket matched the endpoint.
    NotFound,
}

impl Ownership {
    /// The owning pid when exactly one process owns the endpoint.
    ///
    /// # Errors
    ///
    /// Why no single process can be named: [`UnknownCause::SharedPort`] when several own the
    /// endpoint, and [`UnknownCause::NoSource`] when none is known to.
    pub const fn resolved_pid(self) -> Result<u32, UnknownCause> {
        match self {
            Self::Resolved(pid) if pid > 0 => Ok(pid),
            Self::Resolved(_) | Self::NotFound => Err(UnknownCause::NoSource),
            Self::Ambiguous => Err(UnknownCause::SharedPort),
        }
    }
}

/// Point-in-time TCP and UDP owner maps.
///
/// TCP rows are keyed by the full 5-tuple. UDP rows are keyed by local bind because the
/// platform tables often have no peer. TCP listeners are kept separately: an inbound
/// connection whose transient 5-tuple has already left the table can still be attributed
/// to the process that owns the local listening port.
///
/// Every key and endpoint is made canonical ([`FlowKey::canonical`]) on the way in and on
/// every lookup, so a table that lists a dual-stack socket's IPv4 connection under
/// IPv4-mapped addresses answers for the plain IPv4 ones, and the other way round.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SocketOwnerSnapshot {
    tcp: HashMap<FlowKey, u32>,
    /// The process behind the `tcp` rows on each local endpoint. `None` means several.
    tcp_local: HashMap<LocalEndpoint, Option<u32>>,
    /// `None` means multiple PIDs own this local UDP endpoint.
    udp: HashMap<LocalEndpoint, Option<u32>>,
    /// `None` means multiple PIDs own this local TCP listening endpoint.
    tcp_listeners: HashMap<LocalEndpoint, Option<u32>>,
}

impl SocketOwnerSnapshot {
    /// Records an established TCP socket owner.
    #[doc(hidden)]
    pub fn insert_tcp(&mut self, key: FlowKey, pid: u32) {
        if pid == 0 || key.protocol != Protocol::Tcp {
            return;
        }
        let key = key.canonical();
        let local = LocalEndpoint {
            address: key.local_addr,
            port: key.local_port,
        };
        if self
            .tcp
            .insert(key, pid)
            .is_some_and(|previous| previous != pid)
        {
            // The row changed hands, so the rows left on its endpoint are read again.
            let on_endpoint =
                |row: &FlowKey| row.local_addr == local.address && row.local_port == local.port;
            let agree = self
                .tcp
                .iter()
                .all(|(row, owner)| !on_endpoint(row) || *owner == pid);
            self.tcp_local.insert(local, agree.then_some(pid));
        } else {
            add_owner(&mut self.tcp_local, local, pid);
        }
    }

    /// Records a TCP listener owner, marking the endpoint ambiguous when PIDs disagree.
    pub fn insert_tcp_listener(&mut self, endpoint: LocalEndpoint, pid: u32) {
        insert_local_bind(&mut self.tcp_listeners, endpoint, pid);
    }

    /// Records a UDP bind owner, marking the endpoint ambiguous when PIDs disagree.
    pub fn insert_udp(&mut self, endpoint: LocalEndpoint, pid: u32) {
        insert_local_bind(&mut self.udp, endpoint, pid);
    }

    /// Whether `key` is an established TCP row.
    ///
    /// A listening socket on the same local port is not a connection. Idle eviction uses
    /// this so a quiet TCP session stays open, without keeping every flow to a server
    /// that merely has a listener.
    #[must_use]
    pub fn contains_established_tcp(&self, key: &FlowKey) -> bool {
        key.protocol == Protocol::Tcp && self.tcp.contains_key(&key.canonical())
    }

    /// Returns the owning PID for a flow when the socket row is still present.
    #[must_use]
    pub fn lookup_owner_pid(&self, key: &FlowKey) -> Option<u32> {
        let key = &key.canonical();
        let local = LocalEndpoint {
            address: key.local_addr,
            port: key.local_port,
        };
        match key.protocol {
            Protocol::Tcp => self
                .tcp
                .get(key)
                .copied()
                .or_else(|| lookup_exact_or_wildcard(&self.tcp_listeners, local).copied()?),
            Protocol::Udp => {
                if let Some(owner) = lookup_exact_or_wildcard(&self.udp, local) {
                    return *owner;
                }
                let mut candidate = None;
                for (endpoint, owner) in &self.udp {
                    if endpoint.port != local.port
                        || endpoint.address.is_ipv4() != local.address.is_ipv4()
                    {
                        continue;
                    }
                    let pid = (*owner)?;
                    if candidate.is_some_and(|existing| existing != pid) {
                        return None;
                    }
                    candidate = Some(pid);
                }
                candidate
            }
        }
    }

    /// Owner of the socket bound to `endpoint`, keeping ambiguity visible.
    ///
    /// Unlike [`Self::lookup_owner_pid`], this needs no peer address. TCP matches established
    /// rows by their local side, then a listener; UDP matches the exact bind, then a
    /// wildcard bind, but never another address on the same port.
    #[must_use]
    pub fn local_endpoint_owner(&self, protocol: Protocol, endpoint: LocalEndpoint) -> Ownership {
        let endpoint = canonical_endpoint(endpoint);
        let owner = match protocol {
            Protocol::Tcp => self
                .tcp_local
                .get(&endpoint)
                .or_else(|| lookup_exact_or_wildcard(&self.tcp_listeners, endpoint)),
            Protocol::Udp => lookup_exact_or_wildcard(&self.udp, endpoint),
        };
        // The tables store no zero pid, and `None` for an endpoint several processes own.
        match owner {
            Some(Some(pid)) => Ownership::Resolved(*pid),
            Some(None) => Ownership::Ambiguous,
            None => Ownership::NotFound,
        }
    }
}

fn insert_local_bind(
    table: &mut HashMap<LocalEndpoint, Option<u32>>,
    endpoint: LocalEndpoint,
    pid: u32,
) {
    if pid == 0 || endpoint.port == 0 {
        return;
    }
    add_owner(table, canonical_endpoint(endpoint), pid);
}

/// Adds `pid` to the owners of `endpoint`, which name a process only while they agree.
fn add_owner(table: &mut HashMap<LocalEndpoint, Option<u32>>, endpoint: LocalEndpoint, pid: u32) {
    table
        .entry(endpoint)
        .and_modify(|existing| {
            if *existing != Some(pid) {
                *existing = None;
            }
        })
        .or_insert(Some(pid));
}

/// The entry for the bind at `endpoint`, or else for a wildcard bind that covers it.
fn lookup_exact_or_wildcard(
    table: &HashMap<LocalEndpoint, Option<u32>>,
    endpoint: LocalEndpoint,
) -> Option<&Option<u32>> {
    table.get(&endpoint).or_else(|| {
        wildcards_covering(endpoint.address)
            .iter()
            .filter(|address| **address != endpoint.address)
            .find_map(|&address| {
                table.get(&LocalEndpoint {
                    address,
                    ..endpoint
                })
            })
    })
}

/// The unspecified (wildcard) address of `address`'s family.
#[must_use]
pub const fn unspecified_address(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    }
}

/// The wildcard binds that receive traffic for `address`, the likelier owner first.
///
/// IPv4 is also received by a socket bound to `::` unless it set `IPV6_V6ONLY`, which is
/// off by default on Linux (`IPV6_V6ONLY(2const)`). On Windows it is on by default, and a
/// dual-stack socket clears it ("Dual-Stack Sockets for IPv6 Winsock Applications",
/// Microsoft Learn). No platform's socket tables say which sockets set it. An IPv4 socket
/// on the port is the better owner, so `::` comes after `0.0.0.0`. An IPv6 address is never
/// received by an IPv4 socket.
#[doc(hidden)]
#[must_use]
pub const fn wildcards_covering(address: IpAddr) -> &'static [IpAddr] {
    const IPV4: [IpAddr; 2] = [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    ];
    const IPV6: [IpAddr; 1] = [IpAddr::V6(Ipv6Addr::UNSPECIFIED)];
    match address {
        IpAddr::V4(_) => &IPV4,
        IpAddr::V6(_) => &IPV6,
    }
}

/// `endpoint` with its address in canonical form (see [`FlowKey::canonical`]).
fn canonical_endpoint(endpoint: LocalEndpoint) -> LocalEndpoint {
    LocalEndpoint {
        address: canonicalize_ip(endpoint.address),
        ..endpoint
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn udp_key(address: IpAddr, port: u16) -> FlowKey {
        FlowKey {
            protocol: Protocol::Udp,
            local_addr: address,
            local_port: port,
            remote_addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            remote_port: 53,
            sharer: 0,
        }
    }

    fn endpoint(address: Ipv4Addr, port: u16) -> LocalEndpoint {
        LocalEndpoint {
            address: IpAddr::V4(address),
            port,
        }
    }

    #[test]
    fn local_endpoint_owner_finds_a_tcp_client_by_its_local_side() {
        let client = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 50_000,
            remote_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            remote_port: 53,
            sharer: 0,
        };
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_tcp(client, 4242);
        snapshot.insert_tcp(client.reverse(), 7);
        assert_eq!(
            snapshot.local_endpoint_owner(Protocol::Tcp, endpoint(Ipv4Addr::LOCALHOST, 50_000)),
            Ownership::Resolved(4242)
        );
        assert_eq!(
            snapshot.local_endpoint_owner(Protocol::Udp, endpoint(Ipv4Addr::LOCALHOST, 50_000)),
            Ownership::NotFound,
            "the protocol must match"
        );
    }

    /// A connection from `10.0.0.2:50000` to `port` on a remote host.
    fn tcp_from_50000(port: u16) -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            local_port: 50_000,
            remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            remote_port: port,
            sharer: 0,
        }
    }

    fn owner_of_50000(snapshot: &SocketOwnerSnapshot) -> Ownership {
        snapshot.local_endpoint_owner(Protocol::Tcp, endpoint(Ipv4Addr::new(10, 0, 0, 2), 50_000))
    }

    #[test]
    fn tcp_connections_from_one_endpoint_name_their_process_only_when_it_is_the_same() {
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_tcp(tcp_from_50000(443), 4242);
        snapshot.insert_tcp(tcp_from_50000(80), 4242);
        assert_eq!(owner_of_50000(&snapshot), Ownership::Resolved(4242));
        snapshot.insert_tcp(tcp_from_50000(22), 8484);
        assert_eq!(owner_of_50000(&snapshot), Ownership::Ambiguous);
    }

    #[test]
    fn a_tcp_connection_answers_for_its_endpoint_before_a_listener_does() {
        let listener = endpoint(Ipv4Addr::new(10, 0, 0, 2), 50_000);
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_tcp_listener(listener, 7);
        assert_eq!(owner_of_50000(&snapshot), Ownership::Resolved(7));
        snapshot.insert_tcp(tcp_from_50000(443), 4242);
        assert_eq!(owner_of_50000(&snapshot), Ownership::Resolved(4242));
        // Two processes listening do not make the connection's owner ambiguous.
        snapshot.insert_tcp_listener(listener, 8);
        assert_eq!(owner_of_50000(&snapshot), Ownership::Resolved(4242));
    }

    #[test]
    fn a_tcp_row_recorded_again_for_another_process_answers_with_the_later_one() {
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_tcp(tcp_from_50000(443), 4242);
        snapshot.insert_tcp(tcp_from_50000(443), 8484);
        assert_eq!(owner_of_50000(&snapshot), Ownership::Resolved(8484));
        assert_eq!(snapshot.lookup_owner_pid(&tcp_from_50000(443)), Some(8484));
        // A second connection of the first process then disagrees with it.
        snapshot.insert_tcp(tcp_from_50000(80), 4242);
        assert_eq!(owner_of_50000(&snapshot), Ownership::Ambiguous);
    }

    proptest::proptest! {
        /// The index answers as reading every row did, whatever was recorded and in
        /// whatever order: rows that share an endpoint, rows recorded again for another
        /// process, and rows without an owner.
        #[test]
        fn the_tcp_endpoint_index_answers_as_a_scan_of_every_row_does(
            rows in proptest::collection::vec((0_u16..3, 0_u16..3, 0_u32..3), 0..24),
        ) {
            let key = |local: u16, remote: u16| FlowKey {
                local_port: 50_000 + local,
                ..tcp_from_50000(443 + remote)
            };
            let mut snapshot = SocketOwnerSnapshot::default();
            for (local, remote, pid) in rows {
                snapshot.insert_tcp(key(local, remote), pid);
            }
            for local in 0..3 {
                let mut owners = (0..3).filter_map(|remote| snapshot.tcp.get(&key(local, remote)));
                let scanned = match owners.next() {
                    None => Ownership::NotFound,
                    Some(first) if owners.all(|owner| owner == first) => Ownership::Resolved(*first),
                    Some(_) => Ownership::Ambiguous,
                };
                let asked = endpoint(Ipv4Addr::new(10, 0, 0, 2), 50_000 + local);
                proptest::prop_assert_eq!(
                    snapshot.local_endpoint_owner(Protocol::Tcp, asked),
                    scanned
                );
            }
        }
    }

    #[test]
    fn local_endpoint_owner_keeps_ambiguity_and_exact_addresses() {
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_udp(endpoint(Ipv4Addr::UNSPECIFIED, 50_000), 4242);
        snapshot.insert_udp(endpoint(Ipv4Addr::UNSPECIFIED, 50_000), 8484);
        snapshot.insert_udp(endpoint(Ipv4Addr::new(10, 0, 0, 3), 50_001), 4242);
        assert_eq!(
            snapshot.local_endpoint_owner(Protocol::Udp, endpoint(Ipv4Addr::LOCALHOST, 50_000)),
            Ownership::Ambiguous,
            "a wildcard bind shared by two processes is ambiguous"
        );
        assert_eq!(
            snapshot.local_endpoint_owner(Protocol::Udp, endpoint(Ipv4Addr::LOCALHOST, 50_001)),
            Ownership::NotFound,
            "a bind on another address is a different socket"
        );
    }

    #[test]
    fn ownership_never_resolves_to_pid_zero() {
        for (owner, pid) in [
            (Ownership::Resolved(7), Ok(7)),
            (Ownership::Resolved(0), Err(UnknownCause::NoSource)),
            (Ownership::NotFound, Err(UnknownCause::NoSource)),
            (Ownership::Ambiguous, Err(UnknownCause::SharedPort)),
        ] {
            assert_eq!(owner.resolved_pid(), pid, "{owner:?}");
        }

        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_udp(endpoint(Ipv4Addr::LOCALHOST, 50_000), 0);
        assert_eq!(
            snapshot.local_endpoint_owner(Protocol::Udp, endpoint(Ipv4Addr::LOCALHOST, 50_000)),
            Ownership::NotFound
        );
    }

    #[test]
    fn local_endpoint_owner_ignores_a_zero_pid_beside_a_real_owner() {
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_udp(endpoint(Ipv4Addr::LOCALHOST, 50_000), 0);
        snapshot.insert_udp(endpoint(Ipv4Addr::LOCALHOST, 50_000), 4242);
        assert_eq!(
            snapshot.local_endpoint_owner(Protocol::Udp, endpoint(Ipv4Addr::LOCALHOST, 50_000)),
            Ownership::Resolved(4242)
        );
    }

    #[test]
    fn local_endpoint_owner_does_not_borrow_an_owner_from_other_addresses() {
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_udp(endpoint(Ipv4Addr::new(192, 168, 1, 10), 50_000), 4242);
        snapshot.insert_udp(endpoint(Ipv4Addr::new(10, 0, 0, 1), 50_000), 4242);
        assert_eq!(
            snapshot.local_endpoint_owner(Protocol::Udp, endpoint(Ipv4Addr::LOCALHOST, 50_000)),
            Ownership::NotFound,
            "the same owner on other addresses is still another socket"
        );
        assert_eq!(
            snapshot.local_endpoint_owner(
                Protocol::Udp,
                endpoint(Ipv4Addr::new(192, 168, 1, 10), 50_000)
            ),
            Ownership::Resolved(4242)
        );
    }

    #[test]
    fn empty_snapshot_returns_no_pid() {
        let snapshot = SocketOwnerSnapshot::default();
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            local_port: 44_321,
            remote_addr: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            remote_port: 443,
            sharer: 0,
        };
        assert_eq!(snapshot.lookup_owner_pid(&key), None);
    }

    /// Of a connection between two addresses of this host, each end has a row, and one is no
    /// evidence of who owns the other.
    #[test]
    fn a_tcp_row_is_of_one_end_of_its_connection() {
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: "2001:db8::1".parse().expect("local address"),
            local_port: 50_000,
            remote_addr: "2606:4700:4700::1111".parse().expect("remote address"),
            remote_port: 443,
            sharer: 0,
        };
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_tcp(key, 4242);
        assert_eq!(snapshot.lookup_owner_pid(&key), Some(4242));
        assert_eq!(snapshot.lookup_owner_pid(&key.reverse()), None);
        assert!(snapshot.contains_established_tcp(&key));
        assert!(!snapshot.contains_established_tcp(&key.reverse()));
    }

    #[test]
    fn tcp_listener_attributes_an_inbound_connection_without_a_tuple() {
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_tcp_listener(
            LocalEndpoint {
                address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                port: 51_413,
            },
            4242,
        );
        let inbound = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            local_port: 51_413,
            remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            remote_port: 51_000,
            sharer: 0,
        };
        assert_eq!(snapshot.lookup_owner_pid(&inbound), Some(4242));

        let outbound = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            local_port: 51_000,
            remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            remote_port: 51_413,
            sharer: 0,
        };
        assert_eq!(
            snapshot.lookup_owner_pid(&outbound),
            None,
            "a listener must not claim an outbound flow on the peer side"
        );
    }

    #[test]
    fn tcp_listener_matches_the_exact_local_address() {
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_tcp_listener(
            LocalEndpoint {
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                port: 8080,
            },
            4242,
        );
        let inbound = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            local_port: 8080,
            remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            remote_port: 51_000,
            sharer: 0,
        };
        assert_eq!(snapshot.lookup_owner_pid(&inbound), Some(4242));
    }

    #[test]
    fn outbound_dns_tcp_does_not_inherit_a_loopback_dns_listener() {
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_tcp_listener(
            LocalEndpoint {
                address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 53,
            },
            7,
        );
        let outbound = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 68, 50)),
            local_port: 52_946,
            remote_addr: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
            remote_port: 53,
            sharer: 0,
        };
        assert_eq!(
            snapshot.lookup_owner_pid(&outbound),
            None,
            "an unattributed outbound resolver flow must stay ownerless"
        );
    }

    #[test]
    fn inbound_tcp_to_a_loopback_dns_listener_is_attributed() {
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_tcp_listener(
            LocalEndpoint {
                address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 53,
            },
            7,
        );
        let inbound = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 53,
            remote_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            remote_port: 50_000,
            sharer: 0,
        };
        assert_eq!(snapshot.lookup_owner_pid(&inbound), Some(7));
    }

    #[test]
    fn tcp_listener_does_not_match_a_different_interface_on_the_same_port() {
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_tcp_listener(
            LocalEndpoint {
                address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 8080,
            },
            4242,
        );
        let flow = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            local_port: 8080,
            remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            remote_port: 51_000,
            sharer: 0,
        };
        assert_eq!(
            snapshot.lookup_owner_pid(&flow),
            None,
            "a loopback listener must not own a flow on another interface"
        );
    }

    #[test]
    fn ambiguous_tcp_listener_is_not_attributed() {
        let endpoint = LocalEndpoint {
            address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 51_413,
        };
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_tcp_listener(endpoint, 4242);
        snapshot.insert_tcp_listener(endpoint, 8484);
        let inbound = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            local_port: 51_413,
            remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            remote_port: 51_000,
            sharer: 0,
        };
        assert_eq!(snapshot.lookup_owner_pid(&inbound), None);
    }

    #[test]
    fn udp_wildcard_binding_matches_specific_local_address() {
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_udp(
            LocalEndpoint {
                address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                port: 50_000,
            },
            4242,
        );
        assert_eq!(
            snapshot.lookup_owner_pid(&udp_key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 50_000)),
            Some(4242)
        );
    }

    #[test]
    fn udp_shared_endpoint_with_different_pids_is_ambiguous() {
        let endpoint = LocalEndpoint {
            address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 50_000,
        };
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_udp(endpoint, 4242);
        snapshot.insert_udp(endpoint, 8484);
        assert_eq!(
            snapshot.lookup_owner_pid(&udp_key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 50_000)),
            None
        );
    }

    #[test]
    fn udp_port_fallback_refuses_disagreeing_addresses() {
        let mut snapshot = SocketOwnerSnapshot::default();
        for (address, pid) in [
            (Ipv4Addr::new(10, 0, 0, 3), 4242),
            (Ipv4Addr::new(10, 0, 0, 4), 8484),
        ] {
            snapshot.insert_udp(
                LocalEndpoint {
                    address: IpAddr::V4(address),
                    port: 50_000,
                },
                pid,
            );
        }
        assert_eq!(
            snapshot.lookup_owner_pid(&udp_key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 50_000)),
            None
        );
    }

    fn mapped(address: Ipv4Addr) -> IpAddr {
        IpAddr::V6(address.to_ipv6_mapped())
    }

    /// A dual-stack socket bound to `::` receives IPv4 too, so it owns IPv4 endpoints
    /// on its port that no IPv4 socket does.
    #[test]
    fn ipv6_udp_wildcard_owns_ipv4_only_when_no_ipv4_bind_does() {
        let any_ipv6 = LocalEndpoint {
            address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            port: 53,
        };
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_udp(any_ipv6, 7);
        assert_eq!(
            snapshot.lookup_owner_pid(&udp_key(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)),
            Some(7)
        );
        snapshot.insert_udp(endpoint(Ipv4Addr::UNSPECIFIED, 53), 8);
        assert_eq!(
            snapshot.lookup_owner_pid(&udp_key(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)),
            Some(8),
            "an IPv4 wildcard on the port is the likelier owner"
        );
        snapshot.insert_udp(endpoint(Ipv4Addr::LOCALHOST, 53), 9);
        assert_eq!(
            snapshot.local_endpoint_owner(Protocol::Udp, endpoint(Ipv4Addr::LOCALHOST, 53)),
            Ownership::Resolved(9),
            "the exact bind is the likeliest"
        );
        assert_eq!(
            snapshot.lookup_owner_pid(&udp_key("2001:db8::1".parse().expect("address"), 53)),
            Some(7),
            "an IPv6 endpoint is never owned by an IPv4 socket"
        );
    }

    #[test]
    fn ipv4_wildcard_does_not_own_ipv6() {
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_udp(endpoint(Ipv4Addr::UNSPECIFIED, 53), 7);
        snapshot.insert_tcp_listener(endpoint(Ipv4Addr::UNSPECIFIED, 443), 7);
        assert_eq!(
            snapshot.lookup_owner_pid(&udp_key(IpAddr::V6(Ipv6Addr::LOCALHOST), 53)),
            None
        );
        assert_eq!(
            snapshot.local_endpoint_owner(
                Protocol::Tcp,
                LocalEndpoint {
                    address: IpAddr::V6(Ipv6Addr::LOCALHOST),
                    port: 443,
                }
            ),
            Ownership::NotFound
        );
    }

    /// An inbound IPv4 connection to a listener on `[::]` is reported with IPv4 addresses
    /// once canonical. It must still find the listener.
    #[test]
    fn a_dual_stack_listener_owns_an_inbound_ipv4_connection() {
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_tcp_listener(
            LocalEndpoint {
                address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                port: 8080,
            },
            4242,
        );
        let inbound = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            local_port: 8080,
            remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            remote_port: 51_000,
            sharer: 0,
        };
        assert_eq!(snapshot.lookup_owner_pid(&inbound), Some(4242));
        let reported = FlowKey {
            local_addr: mapped(Ipv4Addr::new(10, 0, 0, 2)),
            remote_addr: mapped(Ipv4Addr::new(198, 51, 100, 7)),
            ..inbound
        };
        assert_eq!(snapshot.lookup_owner_pid(&reported), Some(4242));
        assert_eq!(
            snapshot
                .local_endpoint_owner(Protocol::Tcp, endpoint(Ipv4Addr::new(10, 0, 0, 2), 8080)),
            Ownership::Resolved(4242)
        );
    }

    /// Linux lists a dual-stack socket's IPv4 connection under IPv4-mapped addresses; the
    /// packets and the flow events carry plain IPv4. Either form finds the other.
    #[test]
    fn a_lookup_finds_the_row_whichever_form_either_side_uses() {
        let plain = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 50_000,
            remote_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            remote_port: 8080,
            sharer: 0,
        };
        let reported = FlowKey {
            local_addr: mapped(Ipv4Addr::LOCALHOST),
            remote_addr: mapped(Ipv4Addr::LOCALHOST),
            ..plain
        };
        for (inserted, asked) in [(reported, plain), (plain, reported), (reported, reported)] {
            let mut snapshot = SocketOwnerSnapshot::default();
            snapshot.insert_tcp(inserted, 4242);
            assert_eq!(snapshot.lookup_owner_pid(&asked), Some(4242));
            assert!(snapshot.contains_established_tcp(&asked));
            assert_eq!(
                snapshot.local_endpoint_owner(
                    Protocol::Tcp,
                    LocalEndpoint {
                        address: asked.local_addr,
                        port: asked.local_port,
                    }
                ),
                Ownership::Resolved(4242)
            );
        }

        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_udp(
            LocalEndpoint {
                address: mapped(Ipv4Addr::LOCALHOST),
                port: 50_001,
            },
            4343,
        );
        assert_eq!(
            snapshot.local_endpoint_owner(Protocol::Udp, endpoint(Ipv4Addr::LOCALHOST, 50_001)),
            Ownership::Resolved(4343)
        );
        assert_eq!(
            snapshot.lookup_owner_pid(&udp_key(mapped(Ipv4Addr::LOCALHOST), 50_001)),
            Some(4343)
        );
    }

    #[test]
    fn a_real_ipv6_row_is_not_taken_for_ipv4() {
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_addr: "::c000:20a".parse().expect("IPv4-compatible address"),
            local_port: 50_000,
            remote_addr: "2001:db8::1".parse().expect("remote address"),
            remote_port: 443,
            sharer: 0,
        };
        let mut snapshot = SocketOwnerSnapshot::default();
        snapshot.insert_tcp(key, 4242);
        assert_eq!(snapshot.lookup_owner_pid(&key), Some(4242));
        let ipv4 = FlowKey {
            local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            ..key
        };
        assert_eq!(snapshot.lookup_owner_pid(&ipv4), None);
    }
}

/// Live, last-known, or missing count of host sockets.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SocketCount {
    /// Present when a count has been sampled. `None` is unavailable, not zero.
    pub count: Option<u32>,
    /// True when `count` is last-known after a failed refresh.
    pub stale: bool,
}

impl SocketCount {
    /// A live sample that should be shown as current.
    #[doc(hidden)]
    #[must_use]
    pub const fn fresh(count: u32) -> Self {
        Self {
            count: Some(count),
            stale: false,
        }
    }

    /// Last-known value after a refresh failed.
    #[doc(hidden)]
    #[must_use]
    pub const fn stale(count: u32) -> Self {
        Self {
            count: Some(count),
            stale: true,
        }
    }

    /// No sample has ever been acquired.
    #[doc(hidden)]
    pub const UNAVAILABLE: Self = Self {
        count: None,
        stale: false,
    };
}

/// Owner of a local endpoint at the moment a query arrived.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointOwner {
    /// The process that established the endpoint's flow. Never zero: an event
    /// without an owner is [`EndpointOwner::Untrusted`].
    Resolved(u32),
    /// The event source is running but saw no flow for the endpoint before then.
    NotFound,
    /// The newest flow before then came with an owner the source cannot be
    /// trusted for, such as `System` on a loopback flow.
    Untrusted,
    /// The source had not caught up with the query by the deadline, and what
    /// it had recorded so far names no owner.
    Behind,
    /// No event source is running, so the caller needs another one.
    Unavailable,
}
