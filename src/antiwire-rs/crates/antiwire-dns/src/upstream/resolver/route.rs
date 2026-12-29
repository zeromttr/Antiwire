//! Whether this host can reach an address at all.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

/// Whether this host has a route to `address`.
///
/// Connecting a UDP socket picks the route and sends nothing. A failure of any
/// other kind, such as a firewall refusing the address, is not about routes.
pub(super) fn has_route(address: SocketAddr) -> bool {
    let local = match address {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let Ok(socket) = UdpSocket::bind(local) else {
        // The host has no such address family.
        return false;
    };
    !socket.connect(address).is_err_and(|error| {
        matches!(
            error.kind(),
            ErrorKind::NetworkUnreachable
                | ErrorKind::HostUnreachable
                | ErrorKind::NetworkDown
                | ErrorKind::AddrNotAvailable
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_is_always_reachable() {
        assert!(has_route(SocketAddr::from((Ipv4Addr::LOCALHOST, 53))));
    }
}
