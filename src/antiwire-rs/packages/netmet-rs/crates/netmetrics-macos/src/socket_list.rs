//! The host's TCP and UDP sockets, read through libproc.
//!
//! libproc has no manual page. Its interface is `libproc.h` and `sys/proc_info.h` in the
//! macOS SDK, which Apple publishes as `libsyscall/wrappers/libproc/libproc.h` and
//! `bsd/sys/proc_info.h` of XNU (<https://github.com/apple-oss-distributions/xnu>). What a
//! call returns is in `libsyscall/wrappers/libproc/libproc.c`, and what the kernel writes
//! for it in `bsd/kern/proc_info.c` and `bsd/kern/socket_info.c`. The names below are from
//! those files.
//!
//! Each of the three calls made here returns zero when it fails, never a negative number:
//! the wrapper turns the system call's -1 into 0 and leaves the reason in `errno`. So a
//! result is read only after the return value says how much of it was written.

use crate::socket_rows::{
    self, SOCKET_FDINFO_LEN, SocketRow, read_table, socket_fields, socket_row,
};
use libc::{c_char, c_int, c_short, c_uchar, c_ushort, c_void};
use netmetrics_core::Protocol;
use std::io;
use std::mem::{offset_of, size_of, size_of_val};
use std::ptr;

/// `PROC_PIDFDSOCKETINFO`: the `proc_pidfdinfo` flavor that fills a `socket_fdinfo`.
const PROC_PIDFDSOCKETINFO: c_int = 3;
/// `TSI_T_NTIMERS`.
const TSI_T_NTIMERS: usize = 4;
/// `SOCK_MAXADDRLEN` (`bsd/sys/socket.h`), as an array length.
const SOCK_MAXADDRLEN: usize = libc::SOCK_MAXADDRLEN as usize;

// libc has `proc_fdinfo` and `vinfo_stat` but none of the structures below, so they are
// declared here from `bsd/sys/proc_info.h`, member for member. Nothing is ever read through
// them: the kernel's answer is taken as bytes, which `socket_rows` reads at the offsets it
// names. These give the compiler each member's offset on each architecture, and the
// assertions below hold those offsets to it.

/// `struct proc_fileinfo`.
#[repr(C)]
#[expect(
    clippy::struct_field_names,
    reason = "the members keep the names the header gives them"
)]
struct ProcFileInfo {
    fi_openflags: u32,
    fi_status: u32,
    fi_offset: libc::off_t,
    fi_type: i32,
    fi_guardflags: u32,
}

/// `struct sockbuf_info`.
#[repr(C)]
#[expect(
    clippy::struct_field_names,
    reason = "the members keep the names the header gives them"
)]
struct SockbufInfo {
    sbi_cc: u32,
    sbi_hiwat: u32,
    sbi_mbcnt: u32,
    sbi_mbmax: u32,
    sbi_lowat: u32,
    sbi_flags: c_short,
    sbi_timeo: c_short,
}

/// `struct in4in6_addr`.
#[repr(C)]
#[derive(Clone, Copy)]
struct In4In6Addr {
    i46a_pad32: [u32; 3],
    i46a_addr4: libc::in_addr,
}

/// The unnamed union that `insi_faddr` and `insi_laddr` are.
#[repr(C)]
#[derive(Clone, Copy)]
union InsiAddr {
    ina_46: In4In6Addr,
    ina_6: libc::in6_addr,
}

/// The unnamed structure that `insi_v4` is.
#[repr(C)]
#[derive(Clone, Copy)]
struct InsiV4 {
    in4_tos: c_uchar,
}

/// The unnamed structure that `insi_v6` is.
#[repr(C)]
#[derive(Clone, Copy)]
#[expect(
    clippy::struct_field_names,
    reason = "the members keep the names the header gives them"
)]
struct InsiV6 {
    in6_hlim: u8,
    in6_cksum: c_int,
    in6_ifindex: c_ushort,
    in6_hops: c_short,
}

/// `struct in_sockinfo`.
#[repr(C)]
#[derive(Clone, Copy)]
struct InSockInfo {
    insi_fport: c_int,
    insi_lport: c_int,
    insi_gencnt: u64,
    insi_flags: u32,
    insi_flow: u32,
    insi_vflag: u8,
    insi_ip_ttl: u8,
    rfu_1: u32,
    insi_faddr: InsiAddr,
    insi_laddr: InsiAddr,
    insi_v4: InsiV4,
    insi_v6: InsiV6,
}

/// `struct tcp_sockinfo`.
#[repr(C)]
#[derive(Clone, Copy)]
struct TcpSockInfo {
    tcpsi_ini: InSockInfo,
    tcpsi_state: c_int,
    tcpsi_timer: [c_int; TSI_T_NTIMERS],
    tcpsi_mss: c_int,
    tcpsi_flags: u32,
    rfu_1: u32,
    tcpsi_tp: u64,
}

/// `struct un_sockinfo`. Each of its addresses is a union of a `sockaddr_un` and
/// `SOCK_MAXADDRLEN` characters, which are the longer and have the same alignment.
#[repr(C)]
#[derive(Clone, Copy)]
#[expect(
    clippy::struct_field_names,
    reason = "the members keep the names the header gives them"
)]
struct UnSockInfo {
    unsi_conn_so: u64,
    unsi_conn_pcb: u64,
    unsi_addr: [c_char; SOCK_MAXADDRLEN],
    unsi_caddr: [c_char; SOCK_MAXADDRLEN],
}

/// The unnamed union that `soi_proto` is. `pri_un` is its largest member and gives it its
/// size. Its four other members are left out, `pri_ndrv`, `pri_kern_event`, `pri_kern_ctl`
/// and `pri_vsock`: each is shorter and no more strictly aligned, so they change nothing.
#[repr(C)]
union SoiProto {
    pri_in: InSockInfo,
    pri_tcp: TcpSockInfo,
    pri_un: UnSockInfo,
}

/// `struct socket_info`.
#[repr(C)]
struct SocketInfo {
    soi_stat: libc::vinfo_stat,
    soi_so: u64,
    soi_pcb: u64,
    soi_type: c_int,
    soi_protocol: c_int,
    soi_family: c_int,
    soi_options: c_short,
    soi_linger: c_short,
    soi_state: c_short,
    soi_qlen: c_short,
    soi_incqlen: c_short,
    soi_qlimit: c_short,
    soi_timeo: c_short,
    soi_error: c_ushort,
    soi_oobmark: u32,
    soi_rcv: SockbufInfo,
    soi_snd: SockbufInfo,
    soi_kind: c_int,
    rfu_1: u32,
    soi_proto: SoiProto,
}

/// `struct socket_fdinfo`, which `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` fills.
#[repr(C)]
struct SocketFdInfo {
    pfi: ProcFileInfo,
    psi: SocketInfo,
}

// The layout the header gives. It is the same on x86-64 and ARM64: every member has a fixed
// width, and both align a 64-bit integer to eight bytes.
const _: () = assert!(size_of::<ProcFileInfo>() == 24);
const _: () = assert!(size_of::<libc::vinfo_stat>() == 136);
const _: () = assert!(size_of::<SockbufInfo>() == 24);
const _: () = assert!(size_of::<In4In6Addr>() == 16);
const _: () = assert!(offset_of!(In4In6Addr, i46a_addr4) == socket_rows::IPV4_ADDRESS_OFFSET);
const _: () = assert!(size_of::<InsiAddr>() == 16);
const _: () = assert!(size_of::<InSockInfo>() == 80);
const _: () = assert!(offset_of!(InSockInfo, insi_fport) == 0);
const _: () = assert!(offset_of!(InSockInfo, insi_lport) == 4);
const _: () = assert!(offset_of!(InSockInfo, insi_vflag) == 24);
const _: () = assert!(offset_of!(InSockInfo, insi_faddr) == 32);
const _: () = assert!(offset_of!(InSockInfo, insi_laddr) == 48);
const _: () = assert!(size_of::<TcpSockInfo>() == 120);
const _: () = assert!(offset_of!(TcpSockInfo, tcpsi_ini) == 0);
const _: () = assert!(offset_of!(TcpSockInfo, tcpsi_state) == 80);
const _: () = assert!(size_of::<UnSockInfo>() == 528);
const _: () = assert!(size_of::<SoiProto>() == 528);
const _: () = assert!(size_of::<SocketInfo>() == 768);
const _: () = assert!(offset_of!(SocketInfo, soi_protocol) == 156);
const _: () = assert!(offset_of!(SocketInfo, soi_kind) == 232);
const _: () = assert!(offset_of!(SocketInfo, soi_proto) == 240);
const _: () = assert!(size_of::<SocketFdInfo>() == SOCKET_FDINFO_LEN);
const _: () = assert!(offset_of!(SocketFdInfo, psi) == 24);
const _: () = assert!(socket_rows::IPPROTO_TCP == libc::IPPROTO_TCP);
const _: () = assert!(socket_rows::IPPROTO_UDP == libc::IPPROTO_UDP);

/// Where `psi`, the `socket_info`, is in a `socket_fdinfo`.
const PSI: usize = offset_of!(SocketFdInfo, psi);
/// Where `soi_proto` is in a `socket_fdinfo`. `pri_in` and `pri_tcp` both begin there, and
/// `pri_tcp` begins with its `in_sockinfo`, so the `in_sockinfo` of either kind is here.
const SOI_PROTO: usize = PSI + offset_of!(SocketInfo, soi_proto);

// The offsets `socket_rows` reads a `socket_fdinfo` at, each held to the declarations
// above.
const _: () = assert!(socket_rows::SOI_PROTOCOL == PSI + offset_of!(SocketInfo, soi_protocol));
const _: () = assert!(socket_rows::SOI_KIND == PSI + offset_of!(SocketInfo, soi_kind));
const _: () = assert!(socket_rows::INSI_FPORT == SOI_PROTO + offset_of!(InSockInfo, insi_fport));
const _: () = assert!(socket_rows::INSI_LPORT == SOI_PROTO + offset_of!(InSockInfo, insi_lport));
const _: () = assert!(socket_rows::INSI_VFLAG == SOI_PROTO + offset_of!(InSockInfo, insi_vflag));
const _: () = assert!(socket_rows::INSI_FADDR == SOI_PROTO + offset_of!(InSockInfo, insi_faddr));
const _: () = assert!(socket_rows::INSI_LADDR == SOI_PROTO + offset_of!(InSockInfo, insi_laddr));
const _: () = assert!(socket_rows::TCPSI_STATE == SOI_PROTO + offset_of!(TcpSockInfo, tcpsi_state));

/// Lists the host's TCP and UDP sockets: `protocol`'s only, or both for `None`.
///
/// It walks every process (`proc_listallpids`), each of its descriptors
/// (`proc_pidinfo(PROC_PIDLISTFDS)`) and each socket among those
/// (`proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`), and returns one row per descriptor, naming
/// that process. So it lists only sockets a process still has open, and a socket that
/// several descriptors refer to has a row for each.
///
/// A process that has exited, or one of another user that only root may read, is left
/// out, and so is a descriptor that was closed after it was listed: neither is a failure.
///
/// # Errors
///
/// When the process table cannot be read, and when the kernel's `socket_fdinfo` is not
/// the size declared here, which would make every row unreadable.
pub(crate) fn sockets(protocol: Option<Protocol>) -> io::Result<Vec<SocketRow>> {
    let mut pids = Vec::new();
    read_table(&mut pids, 0, list_all_pids);
    if pids.is_empty() {
        return Err(io::Error::other("the process table could not be read"));
    }
    let unlisted = libc::proc_fdinfo {
        proc_fd: 0,
        proc_fdtype: 0,
    };
    // The descriptors of each process in turn, in one allocation for the whole walk.
    let mut descriptors = Vec::new();
    let mut rows = Vec::new();
    for pid in pids {
        // Process 0 is the kernel, which owns no flow, and no other identifier is below 1.
        let Some(owner) = u32::try_from(pid).ok().filter(|owner| *owner != 0) else {
            continue;
        };
        read_table(&mut descriptors, unlisted, |room| {
            list_descriptors(pid, room)
        });
        for descriptor in &descriptors {
            if c_int::try_from(descriptor.proc_fdtype) != Ok(libc::PROX_FDTYPE_SOCKET) {
                continue;
            }
            let Some(info) = socket_fdinfo(pid, descriptor.proc_fd)? else {
                continue;
            };
            if let Some(row) = socket_fields(&info).and_then(|fields| socket_row(owner, &fields))
                && protocol.is_none_or(|protocol| row.key.protocol == protocol)
            {
                rows.push(row);
            }
        }
    }
    Ok(rows)
}

/// The byte length of `buffer` as libproc takes it, an `int`. A buffer longer than an
/// `int` can say is passed as shorter than it is, which leaves its end unused.
fn byte_len<T>(buffer: &[T]) -> c_int {
    c_int::try_from(size_of_val(buffer)).unwrap_or(c_int::MAX)
}

/// What a list call is given for `buffer`: its start and byte length, or for an empty one
/// a null pointer and zero, which asks for the table's length and writes nothing.
fn list_arguments<T>(buffer: &mut [T]) -> (*mut c_void, c_int) {
    if buffer.is_empty() {
        (ptr::null_mut(), 0)
    } else {
        (buffer.as_mut_ptr().cast(), byte_len(buffer))
    }
}

/// Writes the identifiers of the host's processes to the front of `pids` and returns how
/// many it wrote. For an empty `pids` it returns how many the process table holds, with
/// room for some more. Zero means the call failed.
///
/// `proc_listallpids` (`libproc.c`) returns the byte count of
/// `proc_listpids(PROC_ALL_PIDS)` divided by `sizeof(int)`, and that count is zero when
/// the system call failed. The kernel's `proc_listpids` (`proc_info.c`) answers a null
/// buffer with the bytes the table needs, and otherwise writes at most
/// `buffersize / sizeof(int)` identifiers.
#[expect(unsafe_code, reason = "calls proc_listallpids")]
fn list_all_pids(pids: &mut [c_int]) -> usize {
    let (buffer, length) = list_arguments(pids);
    // SAFETY: `buffer` and `length` are `pids`' own start and byte length, or null and
    // zero. The call writes at most `length` bytes of `int` to `buffer`, for which any
    // bytes are a value, and nothing through a null one. `pids` is borrowed for writing
    // and not used again until the call has returned.
    let count = unsafe { libc::proc_listallpids(buffer, length) };
    usize::try_from(count).unwrap_or(0)
}

/// Writes the open descriptors of process `pid` to the front of `descriptors` and returns
/// how many it wrote. For an empty `descriptors` it returns how many the process's
/// descriptor table holds, with room for some more. Zero means the call failed, or that
/// the process has no descriptor open.
///
/// `proc_pidinfo` (`libproc.c`) returns the bytes the kernel wrote, and zero when the
/// system call failed. For `PROC_PIDLISTFDS` the kernel's `proc_pidfdlist`
/// (`proc_info.c`) answers a null buffer with the bytes the table needs, and otherwise
/// writes at most `buffersize / sizeof(struct proc_fdinfo)` entries. `proc_pidinfo` there
/// fails with `ESRCH` for a process that is gone, and with `EPERM` for one of another
/// user when the caller is not root (`proc_security_policy`).
#[expect(unsafe_code, reason = "calls proc_pidinfo")]
fn list_descriptors(pid: c_int, descriptors: &mut [libc::proc_fdinfo]) -> usize {
    let (buffer, length) = list_arguments(descriptors);
    // SAFETY: `buffer` and `length` are `descriptors`' own start and byte length, or null
    // and zero. The call writes at most `length` bytes of `proc_fdinfo` to `buffer`, two
    // integers for which any bytes are a value, and nothing through a null one.
    // `descriptors` is borrowed for writing and not used again until the call has
    // returned.
    let bytes = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, buffer, length) };
    usize::try_from(bytes).unwrap_or(0) / size_of::<libc::proc_fdinfo>()
}

/// Reads the `socket_fdinfo` of descriptor `fd` of process `pid`, as the bytes the kernel
/// wrote. `None` when there is none to read: the process is gone (`ESRCH`) or another
/// user's (`EPERM`), or the descriptor is closed (`EBADF`) or no socket (`ENOTSOCK`).
///
/// `proc_pidfdinfo` (`libproc.c`) returns the bytes the kernel wrote, and zero when the
/// system call failed. For `PROC_PIDFDSOCKETINFO` the kernel (`proc_pidfdinfo` and
/// `pid_socketinfo` in `proc_info.c`) writes one whole `socket_fdinfo` and returns its
/// size, or writes nothing. It fails with `ENOMEM` only when the buffer is shorter than
/// its own `socket_fdinfo`.
///
/// # Errors
///
/// When the kernel's `socket_fdinfo` is not the size declared here: it refused the buffer
/// as too short, or wrote a different length. No descriptor could be read then.
#[expect(unsafe_code, reason = "calls proc_pidfdinfo")]
fn socket_fdinfo(pid: c_int, fd: c_int) -> io::Result<Option<[u8; SOCKET_FDINFO_LEN]>> {
    let mut info = [0_u8; SOCKET_FDINFO_LEN];
    let length = byte_len(&info);
    // SAFETY: `info` is writable for `length` bytes, its own length, and lives until the
    // call returns. The call writes at most `length` bytes to it.
    let written = unsafe {
        libc::proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDSOCKETINFO,
            info.as_mut_ptr().cast(),
            length,
        )
    };
    if written == length {
        // Only now is `info` what the kernel wrote: all of one `socket_fdinfo`.
        return Ok(Some(info));
    }
    if written > 0 || io::Error::last_os_error().raw_os_error() == Some(libc::ENOMEM) {
        return Err(io::Error::other(format!(
            "proc_pidfdinfo does not fill a socket_fdinfo of {SOCKET_FDINFO_LEN} bytes"
        )));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netmetrics_core::{FlowKey, TcpState};
    use std::fs::File;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::os::fd::AsRawFd;

    /// An identifier no process has: the kernel gives none above 99,999 (`PID_MAX` in
    /// `bsd/sys/proc_internal.h`).
    const NO_PROCESS: c_int = c_int::MAX;
    /// A descriptor number no process has open: it is beyond any descriptor table.
    const NO_DESCRIPTOR: c_int = c_int::MAX;

    fn this_process() -> c_int {
        c_int::try_from(std::process::id()).expect("a process identifier fits an int")
    }

    fn tcp_key(local: SocketAddr, remote: SocketAddr) -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_addr: local.ip(),
            local_port: local.port(),
            remote_addr: remote.ip(),
            remote_port: remote.port(),
            sharer: 0,
        }
    }

    /// The rows of this process among `rows`.
    fn own(rows: &[SocketRow]) -> Vec<SocketRow> {
        rows.iter()
            .copied()
            .filter(|row| row.pid == std::process::id())
            .collect()
    }

    #[test]
    fn the_process_table_lists_this_process() {
        let held = list_all_pids(&mut []);
        assert!(held > 0, "the process table reports its length");

        let mut pids = Vec::new();
        read_table(&mut pids, 0, list_all_pids);

        assert!(pids.contains(&this_process()));
    }

    #[test]
    fn the_descriptor_table_lists_a_socket_this_process_opens() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let unlisted = libc::proc_fdinfo {
            proc_fd: 0,
            proc_fdtype: 0,
        };

        let mut descriptors = Vec::new();
        read_table(&mut descriptors, unlisted, |room| {
            list_descriptors(this_process(), room)
        });

        assert!(descriptors.iter().any(|descriptor| {
            descriptor.proc_fd == socket.as_raw_fd()
                && c_int::try_from(descriptor.proc_fdtype) == Ok(libc::PROX_FDTYPE_SOCKET)
        }));
    }

    /// The walk as the kernel answers it: a listener, both ends of a connection and a
    /// bound UDP socket of this process are each listed under it, with their addresses,
    /// ports and state. It runs without privilege too, where the descriptors of other
    /// users' processes cannot be listed, and those are left out without an error.
    #[test]
    fn the_walk_lists_the_sockets_this_process_opens() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
        let listening = listener.local_addr().expect("listener address");
        let client = TcpStream::connect(listening).expect("connect");
        let (accepted, _) = listener.accept().expect("accept");
        let datagram = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let bound = datagram.local_addr().expect("bound address");

        let rows = own(&sockets(None).expect("list the sockets"));

        assert!(
            rows.iter().any(|row| {
                row.key.protocol == Protocol::Tcp
                    && (row.key.local_addr, row.key.local_port)
                        == (listening.ip(), listening.port())
                    && row.key.remote_port == 0
                    && row.tcp_state == Some(TcpState::Listen)
            }),
            "the listener: {rows:?}"
        );
        for (end, socket) in [("client", &client), ("accepted", &accepted)] {
            let key = tcp_key(
                socket.local_addr().expect("local address"),
                socket.peer_addr().expect("peer address"),
            );
            assert!(
                rows.iter()
                    .any(|row| row.key == key && row.tcp_state == Some(TcpState::Established)),
                "the {end} end: {rows:?}"
            );
        }
        assert!(
            rows.iter().any(|row| {
                row.key.protocol == Protocol::Udp
                    && (row.key.local_addr, row.key.local_port) == (bound.ip(), bound.port())
                    && row.tcp_state.is_none()
            }),
            "the UDP socket: {rows:?}"
        );
    }

    #[test]
    fn the_walk_lists_only_the_protocol_asked_for() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
        let datagram = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let listening = listener.local_addr().expect("listener address").port();
        let bound = datagram.local_addr().expect("bound address").port();

        for (protocol, port) in [(Protocol::Tcp, listening), (Protocol::Udp, bound)] {
            let rows = sockets(Some(protocol)).expect("list the sockets");

            assert!(rows.iter().all(|row| row.key.protocol == protocol));
            assert!(
                own(&rows).iter().any(|row| row.key.local_port == port),
                "{protocol:?} port {port}"
            );
        }
    }

    /// A listener of the IPv6 domain bound to `::` takes IPv4 connections too, and the
    /// socket it accepts one on is of the IPv6 domain but carries IPv4. Its row has the
    /// IPv4 addresses its packets have, and the listener's row the IPv6 wildcard.
    #[test]
    fn a_dual_stack_socket_is_listed_in_the_form_it_carries() {
        let listener = TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0)).expect("listen");
        let port = listener.local_addr().expect("listener address").port();
        let client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect over IPv4");
        let (_accepted, _) = listener.accept().expect("accept");
        let client_address = client.local_addr().expect("client address");
        let server_address = client.peer_addr().expect("server address");

        let rows = own(&sockets(Some(Protocol::Tcp)).expect("list the sockets"));

        assert!(
            rows.iter().any(|row| {
                row.tcp_state == Some(TcpState::Listen)
                    && (row.key.local_addr, row.key.local_port)
                        == (Ipv6Addr::UNSPECIFIED.into(), port)
            }),
            "the listener: {rows:?}"
        );
        for (end, key) in [
            ("client", tcp_key(client_address, server_address)),
            ("accepted", tcp_key(server_address, client_address)),
        ] {
            assert!(
                rows.iter().any(|row| row.key == key),
                "the {end} end: {rows:?}"
            );
        }
    }

    /// A descriptor that is closed between the listing and the reading is the routine
    /// race. The call then returns zero and has written nothing, and no row is read.
    #[test]
    fn a_descriptor_that_is_not_open_has_no_socket_information() {
        let info = socket_fdinfo(this_process(), NO_DESCRIPTOR).expect("no layout error");

        assert!(info.is_none());
    }

    #[test]
    fn a_descriptor_that_is_no_socket_has_no_socket_information() {
        let file = File::open("/dev/null").expect("open /dev/null");

        let info = socket_fdinfo(this_process(), file.as_raw_fd()).expect("no layout error");

        assert!(info.is_none());
    }

    #[test]
    fn a_process_that_does_not_exist_has_no_descriptors_and_no_socket_information() {
        assert_eq!(list_descriptors(NO_PROCESS, &mut []), 0);
        let mut descriptors = [libc::proc_fdinfo {
            proc_fd: -1,
            proc_fdtype: u32::MAX,
        }; 4];
        assert_eq!(list_descriptors(NO_PROCESS, &mut descriptors), 0);
        assert!(
            descriptors
                .iter()
                .all(|descriptor| descriptor.proc_fd == -1 && descriptor.proc_fdtype == u32::MAX),
            "a failed call writes nothing"
        );

        let info = socket_fdinfo(NO_PROCESS, 0).expect("no layout error");

        assert!(info.is_none());
    }

    /// The whole structure is written for a socket, and the fields read from it are the
    /// socket's own: this is what holds the offsets it is read by to the kernel's.
    #[test]
    fn the_socket_information_of_a_bound_udp_socket_names_its_port() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let bound = socket.local_addr().expect("bound address");

        let info = socket_fdinfo(this_process(), socket.as_raw_fd())
            .expect("no layout error")
            .expect("the socket's information");
        let row = socket_fields(&info)
            .and_then(|fields| socket_row(std::process::id(), &fields))
            .expect("a row");

        assert_eq!(row.key.protocol, Protocol::Udp);
        assert_eq!(
            (row.key.local_addr, row.key.local_port),
            (bound.ip(), bound.port())
        );
        assert_eq!(row.key.remote_port, 0);
        assert_eq!(row.tcp_state, None);
    }
}
