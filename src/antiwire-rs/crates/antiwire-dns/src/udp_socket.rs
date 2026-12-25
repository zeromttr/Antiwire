//! Windows UDP socket setup for the loopback DNS listener.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::windows::io::AsRawSocket;

use tracing::warn;
use windows::Win32::Foundation::FALSE;
use windows::Win32::Networking::WinSock::{SIO_UDP_CONNRESET, SOCKET, WSAIoctl};

/// Binds a UDP socket for the DNS listener and applies Windows-specific tuning.
pub(crate) fn bind_dns_udp_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(addr)?;
    if let Err(error) = disable_udp_connreset_reporting(&socket) {
        warn!(%error, "could not disable UDP conn-reset reporting on dns socket");
    }
    Ok(socket)
}

/// Stops Windows reporting ICMP port-unreachable messages on `socket`.
///
/// Without this, an answer sent to a client that has closed its socket makes
/// the next receive fail with `WSAECONNRESET`, although nothing is wrong with
/// this socket.
///
/// `SIO_UDP_CONNRESET` takes a `BOOL`, `FALSE` to turn reporting off
/// (<https://learn.microsoft.com/en-us/windows/win32/winsock/winsock-ioctls>).
#[expect(unsafe_code, reason = "std has no API for SIO_UDP_CONNRESET")]
fn disable_udp_connreset_reporting(socket: &UdpSocket) -> io::Result<()> {
    let handle = SOCKET(usize::try_from(socket.as_raw_socket()).map_err(io::Error::other)?);
    let report = FALSE;
    let report_size = u32::try_from(size_of_val(&report)).map_err(io::Error::other)?;
    let mut bytes_returned = 0u32;

    // SAFETY: the requirements are those of
    // <https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsaioctl>.
    // `handle` is an open socket, because the borrowed `socket` owns it until
    // this function returns. The input pointer and size describe `report`, and
    // `bytes_returned` is writable; both are locals that outlive the call. There
    // is no output buffer, which its size of 0 says. With no overlapped structure
    // and no completion routine the call finishes before it returns, so Windows
    // keeps none of these pointers.
    let status = unsafe {
        WSAIoctl(
            handle,
            SIO_UDP_CONNRESET,
            Some(std::ptr::from_ref(&report).cast()),
            report_size,
            None,
            0,
            &raw mut bytes_returned,
            None,
            None,
        )
    };

    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::time::Duration;

    use super::*;

    /// What a receive reports after `socket` sent to a port nobody listens on.
    fn receive_after_an_unreachable_send(socket: &UdpSocket) -> ErrorKind {
        socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("read timeout");
        socket
            .send_to(b"answer", "127.0.0.1:1")
            .expect("send to a closed port");
        socket
            .recv_from(&mut [0u8; 16])
            .expect_err("nobody sends to this socket")
            .kind()
    }

    #[test]
    fn a_client_that_went_away_does_not_fail_the_next_receive() {
        let loopback = "127.0.0.1:0".parse().expect("addr");

        // Windows' default, which shows that the send below draws the message.
        let default = UdpSocket::bind(loopback).expect("default socket");
        assert_eq!(
            receive_after_an_unreachable_send(&default),
            ErrorKind::ConnectionReset
        );

        let tuned = bind_dns_udp_socket(loopback).expect("dns socket");
        assert_eq!(
            receive_after_an_unreachable_send(&tuned),
            ErrorKind::TimedOut
        );
    }
}
