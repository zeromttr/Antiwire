//! Socket-table rows, decoded from what the kernel reports for one socket.
//!
//! `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` fills a `struct socket_fdinfo` for one descriptor
//! of one process. The structure and every constant named here are in `bsd/sys/proc_info.h`
//! of Apple's XNU source, which the macOS SDK ships as `sys/proc_info.h`, and
//! `fill_socketinfo` in `bsd/kern/socket_info.c` is what writes it. `socket_list` makes the
//! call and hands over the bytes the kernel wrote; [`socket_fields`] copies the fields a
//! row needs out of them, and [`socket_row`] decodes those. [`read_table`] is how
//! `socket_list` sizes the process and descriptor tables it reads. Nothing here makes a
//! system call, so all of it is tested on every host.

use netmetrics_core::{FlowKey, Protocol, TcpState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// `SOCKINFO_IN`: the socket is in the IPv4 or IPv6 domain, and `soi_proto` holds an
/// `in_sockinfo`.
const SOCKINFO_IN: i32 = 1;
/// `SOCKINFO_TCP`: the socket is also a TCP socket with a control block, and `soi_proto`
/// holds a `tcp_sockinfo`, which begins with the `in_sockinfo`.
const SOCKINFO_TCP: i32 = 2;
/// `INI_IPV4`, a bit of `insi_vflag`: the socket speaks IPv4.
const INI_IPV4: u8 = 0x1;
/// `INI_IPV6`, a bit of `insi_vflag`: the socket speaks IPv6.
const INI_IPV6: u8 = 0x2;
/// `IPPROTO_TCP` as `soi_protocol` holds it. `socket_list` checks it against libc's.
pub(crate) const IPPROTO_TCP: i32 = 6;
/// `IPPROTO_UDP` as `soi_protocol` holds it. `socket_list` checks it against libc's.
pub(crate) const IPPROTO_UDP: i32 = 17;
/// Where the IPv4 address is in the 16 bytes of an `insi_laddr` or `insi_faddr`: the
/// offset of `i46a_addr4` in `struct in4in6_addr`, which three `u_int32_t` of padding
/// precede. `socket_list` checks it against its declaration of the structure.
pub(crate) const IPV4_ADDRESS_OFFSET: usize = 12;

// The length of a `struct socket_fdinfo`, and where in it the members a row is made from
// are, in bytes from its start. The header gives the same layout on x86-64 and ARM64.
// `socket_list` declares the structure from the header and checks every number here
// against that declaration when it is compiled, so a wrong one fails the macOS build.

/// `PROC_PIDFDSOCKETINFO_SIZE`: the bytes of a `socket_fdinfo`.
pub(crate) const SOCKET_FDINFO_LEN: usize = 792;
/// Where `soi_protocol` of its `socket_info` is.
pub(crate) const SOI_PROTOCOL: usize = 180;
/// Where `soi_kind` of its `socket_info` is.
pub(crate) const SOI_KIND: usize = 256;
/// Where `insi_fport` is. It is the first member of the `in_sockinfo`, which is where
/// `soi_proto` begins for both kinds read here: `pri_in` is one, and `pri_tcp` begins
/// with one.
pub(crate) const INSI_FPORT: usize = 264;
/// Where `insi_lport` of that `in_sockinfo` is.
pub(crate) const INSI_LPORT: usize = 268;
/// Where `insi_vflag` of that `in_sockinfo` is.
pub(crate) const INSI_VFLAG: usize = 288;
/// Where `insi_faddr` of that `in_sockinfo` is.
pub(crate) const INSI_FADDR: usize = 296;
/// Where `insi_laddr` of that `in_sockinfo` is.
pub(crate) const INSI_LADDR: usize = 312;
/// Where `tcpsi_state` of `pri_tcp` is.
pub(crate) const TCPSI_STATE: usize = 344;

/// How often [`read_table`] reads a table that keeps outgrowing the room made for it.
const TABLE_ATTEMPTS: usize = 4;
/// The entries of room [`read_table`] adds to the length a table reports, for what is
/// added to it before it is read.
const TABLE_HEADROOM: usize = 32;
/// The most entries [`read_table`] reads of one table: more than a process table can hold
/// (`PID_MAX` is 99,999 in XNU's `bsd/sys/proc_internal.h`) and more descriptors than a
/// process has unless its limit was raised far above the default.
const MAX_TABLE_ENTRIES: usize = 1 << 20;

/// Reads a table whose length the kernel decides into `table`, sizing it twice.
///
/// `read` is a libproc list call. Given an empty slice it returns how many entries the
/// table holds; given room it writes entries to the front and returns how many. Zero is a
/// failure either way.
///
/// The table is asked for its length and read into room for that many entries and
/// [`TABLE_HEADROOM`] more. When it fills the room it has grown in between and may hold
/// more than was read, so it is asked again, up to [`TABLE_ATTEMPTS`] times. Only entries
/// that fit the room are kept, whatever number `read` returns, and never more than
/// [`MAX_TABLE_ENTRIES`]. A table that outgrows every attempt, or that bound, is kept as
/// far as it was read.
///
/// `table` ends up holding the entries read and nothing it held before, so a caller that
/// reads many tables can give the same one each time and keep its allocation. It is left
/// empty when a call fails.
pub(crate) fn read_table<T: Copy>(table: &mut Vec<T>, blank: T, read: impl Fn(&mut [T]) -> usize) {
    for _ in 0..TABLE_ATTEMPTS {
        table.clear();
        let held = read(&mut []);
        if held == 0 {
            return;
        }
        let room = held.saturating_add(TABLE_HEADROOM).min(MAX_TABLE_ENTRIES);
        table.resize(room, blank);
        let written = read(table).min(room);
        table.truncate(written);
        if written < room || room == MAX_TABLE_ENTRIES {
            return;
        }
    }
}

/// The fields of one socket's `socket_fdinfo` that its row is made from, each as the
/// kernel wrote it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SocketFields {
    /// `soi_kind`: which member of `soi_proto` the kernel filled.
    kind: i32,
    /// `soi_protocol`: the socket's IP protocol number.
    protocol: i32,
    /// `insi_vflag`: the IP versions the socket speaks, [`INI_IPV4`] and [`INI_IPV6`].
    vflag: u8,
    /// `insi_lport`: the local port, a 16-bit value in network byte order that the kernel
    /// widened to an `int`.
    local_port: i32,
    /// `insi_fport`: the remote port, encoded like the local one.
    remote_port: i32,
    /// `insi_laddr`: a union of an `in6_addr` and an `in4in6_addr`, both 16 bytes.
    local_addr: [u8; 16],
    /// `insi_faddr`: the remote address, encoded like the local one.
    remote_addr: [u8; 16],
    /// `tcpsi_state`: a `TSI_S_*` value. The kernel fills it only for [`SOCKINFO_TCP`].
    tcp_state: i32,
}

/// Copies the fields a row is made from out of `info`, the bytes of a `socket_fdinfo` the
/// kernel filled. Each number is read in the host's byte order, as the kernel wrote it.
///
/// `None` unless `info` is exactly as long as the structure: a shorter or longer answer is
/// not the layout the offsets are for.
pub(crate) fn socket_fields(info: &[u8]) -> Option<SocketFields> {
    if info.len() != SOCKET_FDINFO_LEN {
        return None;
    }
    Some(SocketFields {
        kind: i32::from_ne_bytes(bytes_at(info, SOI_KIND)?),
        protocol: i32::from_ne_bytes(bytes_at(info, SOI_PROTOCOL)?),
        vflag: u8::from_ne_bytes(bytes_at(info, INSI_VFLAG)?),
        local_port: i32::from_ne_bytes(bytes_at(info, INSI_LPORT)?),
        remote_port: i32::from_ne_bytes(bytes_at(info, INSI_FPORT)?),
        local_addr: bytes_at(info, INSI_LADDR)?,
        remote_addr: bytes_at(info, INSI_FADDR)?,
        tcp_state: i32::from_ne_bytes(bytes_at(info, TCPSI_STATE)?),
    })
}

/// The `N` bytes at `offset` of `info`, when it holds that many there.
fn bytes_at<const N: usize>(info: &[u8], offset: usize) -> Option<[u8; N]> {
    info.get(offset..)?.first_chunk().copied()
}

/// One TCP or UDP socket that a descriptor of a process refers to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SocketRow {
    /// The process whose descriptor the socket was read through.
    pub(crate) pid: u32,
    /// The socket's protocol, addresses and ports. An end that is not bound or not
    /// connected has the unspecified address and port zero.
    pub(crate) key: FlowKey,
    /// The state of a TCP socket, and `None` for a UDP socket.
    pub(crate) tcp_state: Option<TcpState>,
}

/// The row of the socket `fields` describes, which a descriptor of `pid` refers to.
///
/// `None` when the socket is neither TCP nor UDP, when it is a TCP socket without a
/// control block or in a state this does not know, and when a field holds what the kernel
/// does not write: no IP version, or a port wider than 16 bits.
pub(crate) fn socket_row(pid: u32, fields: &SocketFields) -> Option<SocketRow> {
    let (protocol, tcp_state) = match (fields.protocol, fields.kind) {
        (IPPROTO_TCP, SOCKINFO_TCP) => (Protocol::Tcp, Some(tcp_state(fields.tcp_state)?)),
        (IPPROTO_UDP, SOCKINFO_IN) => (Protocol::Udp, None),
        _ => return None,
    };
    Some(SocketRow {
        pid,
        key: FlowKey {
            protocol,
            local_addr: address(fields.vflag, fields.local_addr)?,
            local_port: port(fields.local_port)?,
            remote_addr: address(fields.vflag, fields.remote_addr)?,
            remote_port: port(fields.remote_port)?,
            sharer: 0,
        },
        tcp_state,
    })
}

/// The address in `bytes`, an `insi_laddr` or `insi_faddr`, in the form `vflag` names.
///
/// With [`INI_IPV6`] the bytes are an `in6_addr`. With [`INI_IPV4`] alone they are an
/// `in4in6_addr`, and the address is IPv4: a socket of the IPv6 domain that is bound or
/// connected to an IPv4-mapped address, or was accepted from an IPv4 peer, is such a socket
/// (`tcp6_usr_bind` and `tcp_usr_connect_common` in `bsd/netinet/tcp_usrreq.c`,
/// `tcp_create_server_socket` in `bsd/netinet/tcp_input.c`, `udp6_bind` and `udp6_connect`
/// in `bsd/netinet6/udp6_usrreq.c`).
///
/// A socket has both bits while it can still become either: one of the IPv6 domain without
/// `IPV6_V6ONLY` that is bound to the unspecified address, or to none, and is not
/// connected. Its address is the IPv6 one, `::`, as the kernel's own readers of `inp_vflag`
/// take it (`INP_IPV6` first: `tcp_lookup_peer_pid_locked` in `tcp_usrreq.c`). Its IPv4
/// form would be the same wildcard, `0.0.0.0`, and is not listed as a second row:
/// `SocketOwnerSnapshot` already answers for an IPv4 address from a `::` bind.
fn address(vflag: u8, bytes: [u8; 16]) -> Option<IpAddr> {
    if vflag & INI_IPV6 != 0 {
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else if vflag & INI_IPV4 != 0 {
        let ipv4 = bytes.get(IPV4_ADDRESS_OFFSET..)?.first_chunk::<4>()?;
        Some(IpAddr::V4(Ipv4Addr::from(*ipv4)))
    } else {
        None
    }
}

/// The port in an `insi_lport` or `insi_fport`. `fill_socketinfo` assigns the control
/// block's port, an unsigned 16-bit value in network byte order, to the `int`.
fn port(field: i32) -> Option<u16> {
    u16::try_from(field).ok().map(u16::from_be)
}

/// The state a `TSI_S_*` value names. Each is the kernel's own `TCPS_*` state of the same
/// number (`bsd/netinet/tcp_fsm.h`), which `fill_socketinfo` copies from `t_state`. `None`
/// for any other value, `TSI_S_RESERVED` among them.
const fn tcp_state(state: i32) -> Option<TcpState> {
    Some(match state {
        0 => TcpState::Closed,
        1 => TcpState::Listen,
        2 => TcpState::SynSent,
        3 => TcpState::SynReceived,
        4 => TcpState::Established,
        5 => TcpState::CloseWait,
        6 => TcpState::FinWait1,
        7 => TcpState::Closing,
        8 => TcpState::LastAck,
        9 => TcpState::FinWait2,
        10 => TcpState::TimeWait,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const PID: u32 = 4242;

    /// A list call over a table of `len` entries, each its own index: for an empty slice
    /// the length, and otherwise the entries that fit, written to the front. `len` is
    /// read at every call, so a test can change it between the sizing and the reading.
    fn list_call(len: &Cell<usize>, calls: &Cell<usize>) -> impl Fn(&mut [usize]) -> usize {
        move |room: &mut [usize]| {
            calls.set(calls.get() + 1);
            let held = len.get();
            if room.is_empty() {
                return held;
            }
            let written = held.min(room.len());
            for (index, entry) in room.iter_mut().enumerate().take(written) {
                *entry = index;
            }
            written
        }
    }

    #[test]
    fn a_table_that_fits_is_read_once() {
        let (len, calls) = (Cell::new(5), Cell::new(0));
        let mut table = Vec::new();

        read_table(&mut table, usize::MAX, list_call(&len, &calls));

        assert_eq!(table, [0, 1, 2, 3, 4]);
        assert_eq!(calls.get(), 2, "one sizing call and one reading call");
    }

    /// The walk reads the descriptors of every process into one buffer. Whatever the
    /// buffer held, a longer table or a shorter one, it then holds the table just read.
    #[test]
    fn a_buffer_that_held_another_table_holds_only_the_one_read_into_it() {
        let (len, calls) = (Cell::new(5), Cell::new(0));
        let mut table = vec![usize::MAX; 5 + TABLE_HEADROOM + 100];

        read_table(&mut table, usize::MAX, list_call(&len, &calls));
        assert_eq!(table, [0, 1, 2, 3, 4]);

        len.set(7);
        read_table(&mut table, usize::MAX, list_call(&len, &calls));
        assert_eq!(table, [0, 1, 2, 3, 4, 5, 6]);

        len.set(2);
        read_table(&mut table, usize::MAX, list_call(&len, &calls));
        assert_eq!(table, [0, 1]);
    }

    #[test]
    fn a_table_that_grew_past_the_room_is_sized_and_read_again() {
        let (len, calls) = (Cell::new(5), Cell::new(0));
        let grown = 5 + TABLE_HEADROOM + 10;
        let list = list_call(&len, &calls);
        let mut table = Vec::new();

        read_table(&mut table, usize::MAX, |room: &mut [usize]| {
            let result = list(room);
            // After the first sizing call the table grows past the room made for it.
            len.set(grown);
            result
        });

        assert_eq!(table, (0..grown).collect::<Vec<_>>());
        assert_eq!(calls.get(), 4, "sized and read twice");
    }

    #[test]
    fn a_table_that_grew_within_the_headroom_is_read_once() {
        let (len, calls) = (Cell::new(5), Cell::new(0));
        let grown = 5 + TABLE_HEADROOM - 1;
        let list = list_call(&len, &calls);
        let mut table = Vec::new();

        read_table(&mut table, usize::MAX, |room: &mut [usize]| {
            let result = list(room);
            len.set(grown);
            result
        });

        assert_eq!(table, (0..grown).collect::<Vec<_>>());
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn a_table_that_outgrows_every_attempt_is_returned_as_far_as_it_was_read() {
        let (len, calls) = (Cell::new(1), Cell::new(0));
        let list = list_call(&len, &calls);
        let mut table = Vec::new();

        read_table(&mut table, usize::MAX, |room: &mut [usize]| {
            let result = list(room);
            // Each sizing call is followed by growth past the room it leads to.
            if room.is_empty() {
                len.set(len.get() + TABLE_HEADROOM + 1);
            }
            result
        });

        let last_room = 1 + (TABLE_ATTEMPTS - 1) * (TABLE_HEADROOM + 1) + TABLE_HEADROOM;
        assert_eq!(table, (0..last_room).collect::<Vec<_>>());
        assert_eq!(calls.get(), 2 * TABLE_ATTEMPTS);
    }

    /// The count a call returns is not trusted: only entries inside the room are kept.
    #[test]
    fn a_count_beyond_the_room_keeps_only_the_entries_that_fit() {
        let mut table = Vec::new();

        read_table(&mut table, 7_u8, |room: &mut [u8]| {
            if room.is_empty() { 3 } else { usize::MAX }
        });

        assert_eq!(table, [7; 3 + TABLE_HEADROOM]);
    }

    #[test]
    fn a_table_longer_than_the_bound_is_read_up_to_it() {
        let calls = Cell::new(0);
        let mut table = Vec::new();

        read_table(&mut table, 0_u8, |room: &mut [u8]| {
            calls.set(calls.get() + 1);
            if room.is_empty() {
                usize::MAX
            } else {
                room.len()
            }
        });

        assert_eq!(table.len(), MAX_TABLE_ENTRIES);
        assert_eq!(calls.get(), 2, "the bound is not tried again");
    }

    /// A failed call leaves the buffer empty, and not with the table it held before:
    /// that one was another process's.
    #[test]
    fn a_failed_call_reads_nothing() {
        let mut sizing_fails = vec![5_u8; 3];
        read_table(&mut sizing_fails, 0_u8, |_: &mut [u8]| 0);
        assert_eq!(sizing_fails, []);

        let calls = Cell::new(0);
        let mut reading_fails = vec![5_u8; 3];
        read_table(&mut reading_fails, 0_u8, |room: &mut [u8]| {
            calls.set(calls.get() + 1);
            if room.is_empty() { 9 } else { 0 }
        });
        assert_eq!(reading_fails, []);
        assert_eq!(calls.get(), 2, "a failed reading is not tried again");
    }

    /// A table that grew past its room is read again. When the second sizing fails,
    /// because the process has exited meanwhile, what the first reading left is not kept.
    #[test]
    fn a_call_that_fails_after_a_reading_leaves_nothing_of_that_reading() {
        let calls = Cell::new(0);
        let mut table = Vec::new();

        read_table(&mut table, 0_u8, |room: &mut [u8]| {
            calls.set(calls.get() + 1);
            match calls.get() {
                1 => 1,
                2 => room.len(),
                _ => 0,
            }
        });

        assert_eq!(table, []);
        assert_eq!(
            calls.get(),
            3,
            "sized, read to the full room, and sized again"
        );
    }
    const ALL_STATES: [(i32, TcpState); 11] = [
        (0, TcpState::Closed),
        (1, TcpState::Listen),
        (2, TcpState::SynSent),
        (3, TcpState::SynReceived),
        (4, TcpState::Established),
        (5, TcpState::CloseWait),
        (6, TcpState::FinWait1),
        (7, TcpState::Closing),
        (8, TcpState::LastAck),
        (9, TcpState::FinWait2),
        (10, TcpState::TimeWait),
    ];

    /// A port as `fill_socketinfo` stores it. The control block keeps a port as a
    /// `u_short` whose two bytes are in network order, and the kernel assigns that
    /// `u_short` to the `int`: the number those two bytes are on this host, widened.
    fn stored_port(port: u16) -> i32 {
        i32::from(u16::from_ne_bytes(port.to_be_bytes()))
    }

    /// An IPv4 address as an `in4in6_addr` holds it.
    fn stored_ipv4(address: [u8; 4]) -> [u8; 16] {
        let mut bytes = [0; 16];
        bytes[12..].copy_from_slice(&address);
        bytes
    }

    /// An established IPv4 TCP connection from 192.0.2.1:50000 to 198.51.100.2:443.
    fn tcp_ipv4() -> SocketFields {
        SocketFields {
            kind: SOCKINFO_TCP,
            protocol: IPPROTO_TCP,
            vflag: INI_IPV4,
            local_port: stored_port(50_000),
            remote_port: stored_port(443),
            local_addr: stored_ipv4([192, 0, 2, 1]),
            remote_addr: stored_ipv4([198, 51, 100, 2]),
            tcp_state: 4,
        }
    }

    /// A UDP socket of the IPv6 domain bound to port 5353 of the unspecified address.
    fn udp_wildcard(vflag: u8) -> SocketFields {
        SocketFields {
            kind: SOCKINFO_IN,
            protocol: IPPROTO_UDP,
            vflag,
            local_port: stored_port(5353),
            remote_port: 0,
            local_addr: [0; 16],
            remote_addr: [0; 16],
            tcp_state: 0,
        }
    }

    /// The byte a test's `socket_fdinfo` holds wherever no member was written, so that
    /// a field read beside its member does not come out as the member's value.
    const FILLER: u8 = 0xee;
    /// Where `soi_family` is: it follows `soi_protocol`, an `int`, in `struct socket_info`.
    const SOI_FAMILY: usize = SOI_PROTOCOL + 4;
    /// `AF_INET6` on macOS (`bsd/sys/socket.h`).
    const AF_INET6: i32 = 30;

    /// The bytes of a `socket_fdinfo` as the kernel fills it for `fields`: each member
    /// at its place, in the host's byte order.
    fn socket_fdinfo(fields: &SocketFields) -> [u8; SOCKET_FDINFO_LEN] {
        let mut info = [FILLER; SOCKET_FDINFO_LEN];
        let mut put = |offset: usize, bytes: &[u8]| {
            info[offset..offset + bytes.len()].copy_from_slice(bytes);
        };
        put(SOI_KIND, &fields.kind.to_ne_bytes());
        put(SOI_PROTOCOL, &fields.protocol.to_ne_bytes());
        put(INSI_VFLAG, &[fields.vflag]);
        put(INSI_LPORT, &fields.local_port.to_ne_bytes());
        put(INSI_FPORT, &fields.remote_port.to_ne_bytes());
        put(INSI_LADDR, &fields.local_addr);
        put(INSI_FADDR, &fields.remote_addr);
        put(TCPSI_STATE, &fields.tcp_state.to_ne_bytes());
        info
    }

    /// Bytes that mean nothing: a fixed sequence (xorshift) that differs with `seed`.
    fn arbitrary_bytes(seed: u32) -> [u8; SOCKET_FDINFO_LEN] {
        let mut state = seed | 1;
        std::array::from_fn(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
    }

    /// The row read from `info`, the bytes of a `socket_fdinfo`, as the walk reads it.
    fn row_of(info: &[u8]) -> Option<SocketRow> {
        socket_fields(info).and_then(|fields| socket_row(PID, &fields))
    }

    fn key(protocol: Protocol, local: (&str, u16), remote: (&str, u16)) -> FlowKey {
        FlowKey {
            protocol,
            local_addr: local.0.parse().expect("local address"),
            local_port: local.1,
            remote_addr: remote.0.parse().expect("remote address"),
            remote_port: remote.1,
            sharer: 0,
        }
    }

    /// Every field has a value of its own here and every other byte is the filler, so
    /// a field read at another member's place, or at none, comes out wrong.
    #[test]
    fn each_field_is_read_from_its_own_place_in_the_bytes() {
        let fields = SocketFields {
            kind: 0x0102_0304,
            protocol: 0x1112_1314,
            vflag: 0x21,
            local_port: 0x3132_3334,
            remote_port: 0x4142_4344,
            local_addr: [
                0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d,
                0x5e, 0x5f,
            ],
            remote_addr: [
                0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
                0x6e, 0x6f,
            ],
            tcp_state: 0x7172_7374,
        };

        assert_eq!(socket_fields(&socket_fdinfo(&fields)), Some(fields));
    }

    #[test]
    fn the_bytes_of_a_tcp_and_a_udp_socket_of_each_ip_version_decode_to_their_rows() {
        let local: Ipv6Addr = "2001:db8::1".parse().expect("local address");
        let remote: Ipv6Addr = "2001:db8:ffff::c633:6402".parse().expect("remote address");
        let tcp_ipv6 = SocketFields {
            vflag: INI_IPV6,
            local_addr: local.octets(),
            remote_addr: remote.octets(),
            ..tcp_ipv4()
        };
        let udp = |fields: SocketFields| SocketFields {
            kind: SOCKINFO_IN,
            protocol: IPPROTO_UDP,
            ..fields
        };
        let ipv4 = (("192.0.2.1", 50_000), ("198.51.100.2", 443));
        let ipv6 = (("2001:db8::1", 50_000), ("2001:db8:ffff::c633:6402", 443));

        for (fields, protocol, (local, remote), tcp_state) in [
            (tcp_ipv4(), Protocol::Tcp, ipv4, Some(TcpState::Established)),
            (tcp_ipv6, Protocol::Tcp, ipv6, Some(TcpState::Established)),
            (udp(tcp_ipv4()), Protocol::Udp, ipv4, None),
            (udp(tcp_ipv6), Protocol::Udp, ipv6, None),
        ] {
            assert_eq!(
                row_of(&socket_fdinfo(&fields)),
                Some(SocketRow {
                    pid: PID,
                    key: key(protocol, local, remote),
                    tcp_state,
                }),
                "{protocol:?} {local:?}"
            );
        }
    }

    /// The flags choose the form, not the socket's domain: a socket of the IPv6 domain that
    /// carries IPv4 is `192.0.2.1`, as its packets are, and not `::192.0.2.1`.
    #[test]
    fn a_socket_of_the_ipv6_domain_that_carries_ipv4_is_listed_with_ipv4_addresses() {
        let mut info = socket_fdinfo(&tcp_ipv4());
        info[SOI_FAMILY..SOI_FAMILY + 4].copy_from_slice(&AF_INET6.to_ne_bytes());

        assert_eq!(
            row_of(&info),
            Some(SocketRow {
                pid: PID,
                key: key(Protocol::Tcp, ("192.0.2.1", 50_000), ("198.51.100.2", 443)),
                tcp_state: Some(TcpState::Established),
            })
        );
    }

    #[test]
    fn bytes_of_another_length_than_the_structure_are_not_decoded() {
        let info = socket_fdinfo(&tcp_ipv4());
        assert_eq!(socket_fields(&info), Some(tcp_ipv4()));
        let one_more = [info.as_slice(), &[FILLER]].concat();
        let twice = info.repeat(2);

        for bytes in [
            &[][..],
            &info[..1],
            // Long enough to hold every field that is read, and still not the structure.
            &info[..TCPSI_STATE + 4],
            &info[..SOCKET_FDINFO_LEN - 1],
            &one_more,
            &twice,
        ] {
            assert_eq!(socket_fields(bytes), None, "{} bytes", bytes.len());
        }
    }

    /// Whatever the bytes hold, they are read without a panic. They make no row unless
    /// they name a kind and protocol read here, and then none of another protocol.
    #[test]
    fn bytes_that_mean_nothing_are_decoded_without_a_panic() {
        assert_eq!(row_of(&[0; SOCKET_FDINFO_LEN]), None);
        assert_eq!(row_of(&[0xff; SOCKET_FDINFO_LEN]), None);

        for seed in 1..=500 {
            let mut info = arbitrary_bytes(seed);
            assert!(socket_fields(&info).is_some(), "seed {seed}");
            assert_eq!(row_of(&info), None, "seed {seed}");

            for (kind, number, protocol) in [
                (SOCKINFO_TCP, IPPROTO_TCP, Protocol::Tcp),
                (SOCKINFO_IN, IPPROTO_UDP, Protocol::Udp),
            ] {
                info[SOI_KIND..SOI_KIND + 4].copy_from_slice(&kind.to_ne_bytes());
                info[SOI_PROTOCOL..SOI_PROTOCOL + 4].copy_from_slice(&number.to_ne_bytes());

                let row = row_of(&info);

                assert!(
                    row.is_none_or(|row| row.pid == PID && row.key.protocol == protocol),
                    "seed {seed}: {row:?}"
                );
            }
        }
    }

    #[test]
    fn an_ipv4_tcp_socket_is_listed_with_its_addresses_ports_state_and_process() {
        assert_eq!(
            socket_row(PID, &tcp_ipv4()),
            Some(SocketRow {
                pid: PID,
                key: key(Protocol::Tcp, ("192.0.2.1", 50_000), ("198.51.100.2", 443)),
                tcp_state: Some(TcpState::Established),
            })
        );
    }

    #[test]
    fn an_ipv6_socket_is_listed_with_all_sixteen_bytes_of_each_address() {
        let local: Ipv6Addr = "2001:db8::1".parse().expect("local address");
        let remote: Ipv6Addr = "2001:db8:ffff::c633:6402".parse().expect("remote address");
        let fields = SocketFields {
            vflag: INI_IPV6,
            local_addr: local.octets(),
            remote_addr: remote.octets(),
            ..tcp_ipv4()
        };

        let row = socket_row(PID, &fields).expect("an IPv6 row");

        assert_eq!(row.key.local_addr, IpAddr::V6(local));
        assert_eq!(row.key.remote_addr, IpAddr::V6(remote));
        assert_eq!((row.key.local_port, row.key.remote_port), (50_000, 443));
    }

    /// With `INI_IPV4` alone the first twelve bytes are padding, whatever they hold.
    #[test]
    fn the_padding_of_an_ipv4_address_is_not_read() {
        let mut fields = tcp_ipv4();
        fields.local_addr[..12].fill(0xff);

        let row = socket_row(PID, &fields).expect("an IPv4 row");

        assert_eq!(row.key.local_addr, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    }

    #[test]
    fn a_wildcard_bind_takes_its_form_from_the_flags() {
        for (vflag, address) in [
            (INI_IPV4, "0.0.0.0"),
            (INI_IPV6, "::"),
            // A dual-stack socket that is not connected: one row, the IPv6 wildcard.
            (INI_IPV4 | INI_IPV6, "::"),
        ] {
            assert_eq!(
                socket_row(PID, &udp_wildcard(vflag)),
                Some(SocketRow {
                    pid: PID,
                    key: key(Protocol::Udp, (address, 5353), (address, 0)),
                    tcp_state: None,
                }),
                "vflag {vflag:#x}"
            );
        }
    }

    /// An IPv6 connection keeps its IPv6 addresses when both bits are set: the last four
    /// bytes of an IPv6 address are not an IPv4 address.
    #[test]
    fn both_flags_read_the_addresses_as_ipv6() {
        let local: Ipv6Addr = "2001:db8::c000:201".parse().expect("local address");
        let fields = SocketFields {
            vflag: INI_IPV4 | INI_IPV6,
            local_addr: local.octets(),
            ..tcp_ipv4()
        };

        let row = socket_row(PID, &fields).expect("an IPv6 row");

        assert_eq!(row.key.local_addr, IpAddr::V6(local));
    }

    #[test]
    fn a_socket_with_no_ip_version_is_not_listed() {
        for vflag in [0, 0x4, 0xf8] {
            let fields = SocketFields {
                vflag,
                ..tcp_ipv4()
            };
            assert_eq!(socket_row(PID, &fields), None, "vflag {vflag:#x}");
        }
    }

    /// `INP_V4MAPPEDV6` (0x4), which the kernel sets beside `INP_IPV4` on a UDP socket
    /// bound or connected to an IPv4-mapped address, changes nothing.
    #[test]
    fn other_flag_bits_are_ignored() {
        let fields = SocketFields {
            vflag: INI_IPV4 | 0x4,
            ..tcp_ipv4()
        };

        let row = socket_row(PID, &fields).expect("an IPv4 row");

        assert_eq!(row.key.local_addr, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    }

    #[test]
    fn ports_are_read_from_network_byte_order() {
        for (local, remote) in [(0, 0), (1, 65_535), (80, 443), (0x1234, 0x00ff)] {
            let fields = SocketFields {
                local_port: stored_port(local),
                remote_port: stored_port(remote),
                ..tcp_ipv4()
            };

            let row = socket_row(PID, &fields).expect("a row");

            assert_eq!((row.key.local_port, row.key.remote_port), (local, remote));
        }
    }

    /// The same rule in numbers written out. On a little-endian host the `int` the
    /// kernel stores is the port with its two bytes swapped: port 80 is the bytes `00 50`
    /// on the wire, and those two bytes are the number 0x5000 here.
    #[cfg(target_endian = "little")]
    #[test]
    fn a_stored_port_is_the_port_with_its_bytes_swapped_on_a_little_endian_host() {
        for (stored, port) in [
            (0x0000, 0),
            (0x0100, 1),
            (0x5000, 80),
            (0x8000, 128),
            (0xbb01, 443),
            (0x0080, 32_768),
            (0x50c3, 50_000),
            (0xffff, 65_535),
        ] {
            let fields = SocketFields {
                local_port: stored,
                remote_port: stored,
                ..tcp_ipv4()
            };

            let row = socket_row(PID, &fields).expect("a row");

            assert_eq!(
                (row.key.local_port, row.key.remote_port),
                (port, port),
                "stored {stored:#06x}"
            );
        }
    }

    #[test]
    fn a_port_that_does_not_fit_sixteen_bits_is_not_listed() {
        for port in [-1, 0x1_0000, i32::MAX, i32::MIN] {
            for fields in [
                SocketFields {
                    local_port: port,
                    ..tcp_ipv4()
                },
                SocketFields {
                    remote_port: port,
                    ..tcp_ipv4()
                },
            ] {
                assert_eq!(socket_row(PID, &fields), None, "port {port:#x}");
            }
        }
    }

    #[test]
    fn every_tcp_state_is_named() {
        for (value, state) in ALL_STATES {
            let fields = SocketFields {
                tcp_state: value,
                ..tcp_ipv4()
            };
            assert_eq!(
                socket_row(PID, &fields).and_then(|row| row.tcp_state),
                Some(state),
                "TSI_S value {value}"
            );
        }
    }

    #[test]
    fn a_tcp_socket_in_an_unknown_state_is_not_listed() {
        // 11 is `TSI_S_RESERVED`.
        for value in [-1, 11, 12, i32::MAX, i32::MIN] {
            let fields = SocketFields {
                tcp_state: value,
                ..tcp_ipv4()
            };
            assert_eq!(socket_row(PID, &fields), None, "TSI_S value {value}");
        }
    }

    /// A UDP socket has no TCP state, whatever the unused field holds.
    #[test]
    fn a_udp_socket_has_no_state() {
        for tcp_state in [0, 4, 99] {
            let fields = SocketFields {
                tcp_state,
                ..udp_wildcard(INI_IPV4)
            };
            assert_eq!(
                socket_row(PID, &fields).map(|row| (row.key.protocol, row.tcp_state)),
                Some((Protocol::Udp, None))
            );
        }
    }

    #[test]
    fn a_connected_udp_socket_is_listed_with_its_peer() {
        let fields = SocketFields {
            kind: SOCKINFO_IN,
            protocol: IPPROTO_UDP,
            ..tcp_ipv4()
        };

        assert_eq!(
            socket_row(PID, &fields),
            Some(SocketRow {
                pid: PID,
                key: key(Protocol::Udp, ("192.0.2.1", 50_000), ("198.51.100.2", 443)),
                tcp_state: None,
            })
        );
    }

    /// ICMP, raw IP and every other protocol of the IP domains are not listed.
    #[test]
    fn a_socket_that_is_neither_tcp_nor_udp_is_not_listed() {
        for protocol in [0, 1, 2, 58, 255, -1, i32::MAX] {
            for kind in [SOCKINFO_IN, SOCKINFO_TCP] {
                let fields = SocketFields {
                    kind,
                    protocol,
                    ..tcp_ipv4()
                };
                assert_eq!(socket_row(PID, &fields), None, "protocol {protocol}");
            }
        }
    }

    /// The kernel fills `soi_proto` by `soi_kind`: 0 is generic, 3 a Unix-domain socket,
    /// 4 to 7 the driver, kernel-event, kernel-control and vsock kinds. None of them has
    /// an `in_sockinfo`, so none is read as one, whatever its protocol number.
    #[test]
    fn a_socket_of_another_kind_is_not_listed() {
        for kind in [0, 3, 4, 5, 6, 7, 8, -1, i32::MAX] {
            for protocol in [IPPROTO_TCP, IPPROTO_UDP] {
                let fields = SocketFields {
                    kind,
                    protocol,
                    ..tcp_ipv4()
                };
                assert_eq!(socket_row(PID, &fields), None, "kind {kind}");
            }
        }
    }

    /// A TCP socket without a control block is `SOCKINFO_IN`: the kernel filled no
    /// `tcp_sockinfo` for it, so it has no state to read.
    #[test]
    fn a_tcp_socket_without_a_control_block_is_not_listed() {
        let fields = SocketFields {
            kind: SOCKINFO_IN,
            ..tcp_ipv4()
        };

        assert_eq!(socket_row(PID, &fields), None);
    }

    /// A UDP socket is never `SOCKINFO_TCP`, so such a row is not read as a datagram
    /// socket.
    #[test]
    fn a_udp_socket_of_the_tcp_kind_is_not_listed() {
        let fields = SocketFields {
            kind: SOCKINFO_TCP,
            ..udp_wildcard(INI_IPV4)
        };

        assert_eq!(socket_row(PID, &fields), None);
    }
}
