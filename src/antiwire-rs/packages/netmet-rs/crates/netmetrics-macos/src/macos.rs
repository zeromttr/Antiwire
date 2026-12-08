use crate::bpf_records::{BUFFER_LENGTHS, MIN_BUFFER_LEN};
use crate::flows::{KnownFlows, SeenPacket, SocketCoverage, SocketTable};
use crate::pktap;
use crate::process_watch::KernelProcesses;
use crate::processes::Processes;
use crate::socket_list;
use libc::{
    BIOCGBLEN, BIOCGDLT, BIOCGSTATS, BIOCIMMEDIATE, BIOCSBLEN, BIOCSETIF, O_NONBLOCK, c_ulong,
    ioctl,
};
use netmetrics_core::unix_now_ms;
use netmetrics_core::{
    CookieSource, DegradeReason, DnsCallerIdentity, LocalEndpoint, Protocol, SocketCookie,
    SocketOwnerSnapshot, TcpState,
};
use netmetrics_sys::endpoint_owner::EndpointOwnerSource;
use netmetrics_sys::{
    Backend, BackendConfig, BackendError, BackendErrorKind, BackendEvent, BackgroundRead,
    DnsCapture, EventSink, FlowSources, MAX_FLOWS, NATIVE_RETRY_INTERVAL, StopFlag, TotalDelta,
    run_command, run_with_fallback,
};
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

/// `IOCPARM_MASK` from XNU's `bsd/sys/ioccom.h`: a command's parameter length is 13 bits.
const IOCPARM_MASK: c_ulong = 0x1fff;

/// `_IOC` from the same header: direction, parameter length, group and number.
const fn ioctl_command(direction: c_ulong, group: u8, number: u8, length: usize) -> c_ulong {
    direction
        | ((length as c_ulong & IOCPARM_MASK) << 16)
        | ((group as c_ulong) << 8)
        | number as c_ulong
}

/// `IOCPARM_LEN` from the same header: the parameter length `command` carries.
const fn ioctl_parameter_len(command: c_ulong) -> usize {
    ((command >> 16) & IOCPARM_MASK) as usize
}
const IOC_OUT: c_ulong = 0x4000_0000;
const IOC_IN: c_ulong = 0x8000_0000;
const IOC_INOUT: c_ulong = 0xc000_0000;
// The encoder reproduces the public commands libc publishes, so the private ones below,
// which libc does not have, are encoded the same way.
const _: () = assert!(ioctl_command(IOC_IN, b'B', 108, mem::size_of::<libc::ifreq>()) == BIOCSETIF);
const _: () = assert!(ioctl_command(IOC_IN, b'B', 112, mem::size_of::<u32>()) == BIOCIMMEDIATE);

/// `BIOCSWANTPKTAP`, `_IOWR('B', 127, u_int)` in XNU's private `bsd/net/bpf_private.h`. On
/// macOS a BPF descriptor opens without `BPF_WANT_PKTAP`, and binding it to a pktap
/// interface then picks that interface's `DLT_RAW` link instead of `DLT_PKTAP` (`bpf_setif`
/// in `bsd/net/bpf.c`). Apple's libpcap sets it before `BIOCSETIF`, and so does this.
const BIOCSWANTPKTAP: c_ulong = ioctl_command(IOC_INOUT, b'B', 127, mem::size_of::<u32>());

/// `struct bpf_stat` from XNU's `bsd/net/bpf.h`, which `BIOCGSTATS` fills: the packets the
/// descriptor has received and the packets it has dropped.
#[repr(C)]
#[derive(Default)]
struct BpfStat {
    received: u32,
    dropped: u32,
}
// `BIOCGSTATS` is `_IOR('B', 111, struct bpf_stat)`, so its command carries the size.
const _: () = assert!(ioctl_command(IOC_OUT, b'B', 111, mem::size_of::<BpfStat>()) == BIOCGSTATS);

/// `SIOCSDRVSPEC`, `_IOW('i', 123, struct ifdrv)` in XNU's `bsd/sys/sockio.h`.
const SIOCSDRVSPEC: c_ulong = ioctl_command(IOC_IN, b'i', 123, mem::size_of::<IfDrv>());

/// `struct ifdrv` from XNU's `bsd/net/if.h`, which declares it under `#pragma pack(4)`.
#[repr(C, packed(4))]
struct IfDrv {
    name: [libc::c_char; libc::IFNAMSIZ],
    command: c_ulong,
    length: usize,
    data: *mut libc::c_void,
}
const _: () = assert!(mem::size_of::<IfDrv>() == 40);
const _: () = assert!(mem::offset_of!(IfDrv, command) == 16);
const _: () = assert!(mem::offset_of!(IfDrv, length) == 24);
const _: () = assert!(mem::offset_of!(IfDrv, data) == 32);

/// The backend's name in the events it reports.
const BACKEND_NAME: &str = "macos-pktap";
/// The fallback's name in the events it reports.
const SNAPSHOT_SOURCE: &str = "macos-socket-table";

/// PKTAP reader using a non-blocking Berkeley Packet Filter device, with the socket table as
/// its fallback.
#[derive(Debug, Default)]
pub struct MacosBackend;

impl Backend for MacosBackend {
    fn name(&self) -> &'static str {
        BACKEND_NAME
    }

    fn run(
        &mut self,
        config: &BackendConfig,
        sink: EventSink,
        stop: StopFlag,
    ) -> Result<(), BackendError> {
        let max_flows = MAX_FLOWS;
        let poll_interval = Duration::from_millis(config.poll_interval_ms.max(250));
        let Some(interface) = env::var_os("NETMETRICS_PKTAP_INTERFACE") else {
            sink.emit(BackendEvent::Degraded(DegradeReason::SnapshotOnly {
                source: SNAPSHOT_SOURCE.to_owned(),
            }));
            if config.dns_hints {
                sink.emit(BackendEvent::Degraded(DegradeReason::SourceUnavailable {
                    source: "macos-dns-hints".to_owned(),
                    detail: "DNS side-channel requires PKTAP packet capture".to_owned(),
                }));
            }
            let mut snapshots = SocketTablePoll::default();
            let mut flows = KnownFlows::new(max_flows);
            while !stop.is_stop_requested() {
                snapshots.poll(&mut flows, &sink);
                stop.wait_timeout(poll_interval);
            }
            return Ok(());
        };
        let (kernel_processes, no_exit_reports) = KernelProcesses::new();
        if let Some(error) = no_exit_reports {
            sink.emit(BackendEvent::Degraded(DegradeReason::SourceUnavailable {
                source: "macos-process-exit".to_owned(),
                detail: format!("kqueue: {error}; process exits are polled for"),
            }));
        }
        let mut sources = PktapSources {
            interface: interface.to_string_lossy().into_owned(),
            dns_hints: config.dns_hints,
            max_flows,
            poll_interval,
            processes: Processes::new(kernel_processes, max_flows),
            snapshots: SocketTablePoll::default(),
        };
        let mut flows = KnownFlows::new(max_flows);
        let result = run_with_fallback(
            &mut sources,
            &mut flows,
            &sink,
            &stop,
            poll_interval,
            NATIVE_RETRY_INTERVAL,
        );
        flows.close_all(unix_now_ms(), &sink);
        result
    }
}

/// PKTAP capture and the socket table, as the backend reads them.
struct PktapSources {
    /// The PKTAP interface `NETMETRICS_PKTAP_INTERFACE` names, not yet checked.
    interface: String,
    dns_hints: bool,
    max_flows: usize,
    poll_interval: Duration,
    /// Kept across both sources: the kernel reports a process's exit whichever one is
    /// running, so a process that exits while capture is down is still reported stopped.
    processes: Processes<KernelProcesses>,
    snapshots: SocketTablePoll,
}

/// A BPF device bound to the PKTAP interface, and the endpoint owners its packets name.
/// Dropping it closes the device and withdraws the owners.
struct BpfDevice {
    file: File,
    /// The read size `BIOCGBLEN` requires.
    buffer_len: usize,
    /// Endpoint owners come only from packets, so lookups can use them only while capture
    /// runs: the socket table cannot say who owned an endpoint earlier.
    owners: EndpointOwnerSource,
}

impl FlowSources for PktapSources {
    const BACKEND_NAME: &'static str = BACKEND_NAME;
    const SNAPSHOT_SOURCE: &'static str = SNAPSHOT_SOURCE;
    type Native = BpfDevice;
    /// Both sources keep this one table, so a switch neither announces a flow again nor
    /// leaves one open that the next source would never close.
    type Flows = KnownFlows;

    fn start_native(&mut self, _: &EventSink) -> Result<BpfDevice, BackendError> {
        if !crate::is_safe_interface_name(&self.interface) {
            return Err(BackendError::new(
                BackendErrorKind::Unavailable,
                "pktap-bpf",
                "NETMETRICS_PKTAP_INTERFACE must be 1-15 ASCII letters or digits, starting with a letter",
            ));
        }
        ensure_pktap_interface(&self.interface)?;
        let (file, buffer_len) = open_bpf(&self.interface)?;
        Ok(BpfDevice {
            file,
            buffer_len,
            owners: EndpointOwnerSource::default(),
        })
    }

    fn read_native(
        &mut self,
        device: BpfDevice,
        flows: &mut KnownFlows,
        sink: &EventSink,
        stop: &StopFlag,
    ) -> Result<(), BackendError> {
        let owners = &device.owners;
        let mut file = &device.file;
        let fd = file.as_raw_fd();
        let mut buffer = vec![0_u8; device.buffer_len];
        // PKTAP captures DNS itself; it is decoded only when asked for.
        let mut dns_capture = self.dns_hints.then(|| DnsCapture::new(self.max_flows));
        let mut next_socket_poll = Instant::now();
        let mut reported_socket_error = false;
        // A read that held malformed records is reported once for each capture.
        let mut reported_malformed = false;
        let mut drops = TotalDelta::default();
        // Listing every socket of every process takes long enough for the kernel's capture
        // buffers to fill, and what arrives then is dropped. So it runs on a thread of its
        // own, and this one only applies each listing when it is ready.
        let mut socket_listing = BackgroundRead::start("netmetrics-socket-table", || {
            (unix_now_ms(), socket_coverage())
        })
        .map_err(|error| {
            BackendError::new(
                BackendErrorKind::Unavailable,
                SNAPSHOT_SOURCE,
                format!("the socket table thread could not be started: {error}"),
            )
        })?;
        while !stop.is_stop_requested() {
            if Instant::now() >= next_socket_poll {
                if socket_listing.has_stopped() {
                    return Err(BackendError::new(
                        BackendErrorKind::SessionLost,
                        SNAPSHOT_SOURCE,
                        "the socket table thread stopped",
                    ));
                }
                socket_listing.request();
                self.processes.sweep(unix_now_ms(), sink);
                report_capture_drops(file, &mut drops, sink);
                next_socket_poll = Instant::now() + self.poll_interval;
            }
            match socket_listing.take() {
                Some((read_at, Ok(coverage))) => {
                    flows.close_missing(&coverage, read_at, sink);
                    reported_socket_error = false;
                }
                Some((_, Err(error))) => {
                    flows.expire_idle_udp(unix_now_ms(), sink);
                    if !reported_socket_error {
                        reported_socket_error = true;
                        sink.emit(BackendEvent::Degraded(DegradeReason::SourceUnavailable {
                            source: SNAPSHOT_SOURCE.to_owned(),
                            detail: error.to_string(),
                        }));
                    }
                }
                None => {}
            }
            self.processes.apply_changes(unix_now_ms(), sink);
            owners.processing();
            // The whole buffer is offered: `bpf(4)` requires a read of exactly the length
            // `BIOCGBLEN` gave. The device was opened with `O_NONBLOCK`, so a read with
            // nothing waiting fails with `EWOULDBLOCK` and does not wait.
            let count = match file.read(&mut buffer) {
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => 0,
                Err(error) => {
                    return Err(BackendError::new(
                        BackendErrorKind::SessionLost,
                        "pktap-bpf",
                        error.to_string(),
                    ));
                }
            };
            if count == 0 {
                owners.drained();
                netmetrics_sys::wait_readable(
                    [fd, self.processes.source().readiness_fd()],
                    next_socket_poll,
                    MAX_READ_WAIT,
                );
                continue;
            }
            let malformed = parse_bpf_buffer(
                &buffer[..count],
                owners,
                sink,
                flows,
                &mut self.processes,
                dns_capture.as_mut(),
            );
            if malformed && !reported_malformed {
                reported_malformed = true;
                sink.emit(BackendEvent::Degraded(DegradeReason::DecodeError {
                    source: "pktap-bpf".to_owned(),
                }));
            }
        }
        Ok(())
    }

    /// A table that cannot be read is reported once, and the next poll tries again.
    fn poll_snapshot(
        &mut self,
        flows: &mut KnownFlows,
        sink: &EventSink,
    ) -> Result<(), BackendError> {
        self.snapshots.poll(flows, sink);
        let timestamp = unix_now_ms();
        self.processes.apply_changes(timestamp, sink);
        self.processes.sweep(timestamp, sink);
        Ok(())
    }
}

/// Reads the socket table for the fallback, reporting a failed read once until a read
/// succeeds again.
#[derive(Debug, Default)]
struct SocketTablePoll {
    reported_error: bool,
}

impl SocketTablePoll {
    fn poll(&mut self, flows: &mut KnownFlows, sink: &EventSink) {
        let timestamp = unix_now_ms();
        match socket_table(None) {
            Ok(table) => {
                self.reported_error = false;
                flows.apply_snapshot(&table, timestamp, sink);
            }
            Err(error) => {
                if !self.reported_error {
                    self.reported_error = true;
                    sink.emit(BackendEvent::Degraded(DegradeReason::SourceUnavailable {
                        source: SNAPSHOT_SOURCE.to_owned(),
                        detail: error.to_string(),
                    }));
                }
            }
        }
    }
}

/// Creates `interface` if it is missing, brings it up, and sets which interfaces it taps.
fn ensure_pktap_interface(interface: &str) -> Result<(), BackendError> {
    // `ifconfig <interface>` fails for an interface that does not exist.
    if run_command(Path::new(IFCONFIG), &[interface], None).is_err() {
        ifconfig(interface, "create")?;
    }
    ifconfig(interface, "up")?;
    set_pktap_filters(interface)
}

const IFCONFIG: &str = "/sbin/ifconfig";

/// Runs `ifconfig <interface> <action>`, as [`run_command`] runs a tool: with a time limit,
/// and with its output read, so it never reaches the host process's own streams.
fn ifconfig(interface: &str, action: &str) -> Result<(), BackendError> {
    run_command(Path::new(IFCONFIG), &[interface, action], None)
        .map(drop)
        .map_err(|error| BackendError::new(BackendErrorKind::Unavailable, "pktap-ifconfig", error))
}

/// Sets the interface types `interface` taps to [`pktap::filters`], with the
/// `PKTP_CMD_FILTER_SET` driver command (`pktap_setdrvspec` in XNU's `bsd/net/pktap.c`).
#[expect(unsafe_code, reason = "calls socket(2) and ioctl(2)")]
fn set_pktap_filters(interface: &str) -> Result<(), BackendError> {
    let mut filters = pktap::filters();
    let mut request = IfDrv {
        name: [0; libc::IFNAMSIZ],
        command: pktap::PKTP_CMD_FILTER_SET,
        length: filters.len(),
        data: filters.as_mut_ptr().cast(),
    };
    // `ensure_pktap_interface`'s caller checked the name: 1-15 ASCII bytes, so it fits with
    // its NUL.
    for (target, source) in request.name.iter_mut().zip(interface.bytes()) {
        *target = libc::c_char::try_from(source).expect("ASCII byte fits c_char");
    }
    // SAFETY: socket(2) takes no pointers; a returned descriptor is owned below.
    let socket = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if socket < 0 {
        return Err(pktap_filter_error(&io::Error::last_os_error()));
    }
    // SAFETY: `socket` is a fresh descriptor that nothing else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(socket) };
    // SAFETY: `request` is a valid `struct ifdrv` whose `data` points to `length` bytes in
    // `filters`, and both live until the call returns.
    let result = unsafe {
        ioctl(
            std::os::fd::AsRawFd::as_raw_fd(&socket),
            SIOCSDRVSPEC,
            &raw mut request,
        )
    };
    if result < 0 {
        return Err(pktap_filter_error(&io::Error::last_os_error()));
    }
    Ok(())
}

fn pktap_filter_error(error: &io::Error) -> BackendError {
    BackendError::new(
        if error.kind() == io::ErrorKind::PermissionDenied {
            BackendErrorKind::PermissionDenied
        } else {
            BackendErrorKind::Unavailable
        },
        "pktap-filter",
        error.to_string(),
    )
}

/// The BPF ioctls this module runs, each with the argument its command takes in XNU's
/// `bsd/net/bpf.h` (`BIOCSWANTPKTAP` in `bsd/net/bpf_private.h`). No other command can be
/// run: one whose argument holds a pointer the kernel follows would need a proof of its own.
enum BpfIoctl<'a> {
    /// `BIOCSWANTPKTAP`, `_IOWR('B', 127, u_int)`: whether the device wants `DLT_PKTAP`.
    WantPktap(&'a mut u32),
    /// `BIOCSBLEN`, `_IOWR('B', 102, u_int)`: the buffer length asked for, and given.
    SetBufferLen(&'a mut u32),
    /// `BIOCSETIF`, `_IOW('B', 108, struct ifreq)`: the interface named in `ifr_name`.
    SetInterface(&'a mut libc::ifreq),
    /// `BIOCIMMEDIATE`, `_IOW('B', 112, u_int)`: whether reads return at once.
    Immediate(&'a mut u32),
    /// `BIOCGDLT`, `_IOR('B', 106, u_int)`: the data link type.
    DataLinkType(&'a mut u32),
    /// `BIOCGBLEN`, `_IOR('B', 102, u_int)`: the buffer length.
    BufferLen(&'a mut u32),
    /// `BIOCGSTATS`, `_IOR('B', 111, struct bpf_stat)`: the packets received and dropped.
    Stats(&'a mut BpfStat),
}

/// Refuses `command` unless it carries `length` as the length of its argument.
///
/// A command carries the length of its argument, and that many bytes are what the kernel
/// copies in from it, out to it, or both (`IOCPARM_LEN`, `IOC_IN` and `IOC_OUT` in XNU's
/// `bsd/sys/ioccom.h`).
///
/// # Errors
///
/// `InvalidInput` when the lengths differ.
fn require_argument_len(command: c_ulong, length: usize) -> io::Result<()> {
    if ioctl_parameter_len(command) == length {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("ioctl {command:#x} does not take an argument of {length} bytes"),
        ))
    }
}

/// Runs `request` on a BPF device.
///
/// # Errors
///
/// `InvalidInput`, without asking the kernel, when a command does not carry the length of
/// the argument it is paired with ([`require_argument_len`]). Otherwise the error of
/// `ioctl(2)`, which returns -1 and sets `errno` when it fails.
#[expect(unsafe_code, reason = "calls ioctl(2)")]
fn bpf_ioctl(device: &File, request: BpfIoctl<'_>) -> io::Result<()> {
    fn raw<T>(argument: &mut T) -> (*mut libc::c_void, usize) {
        (ptr::from_mut(argument).cast(), mem::size_of::<T>())
    }
    let (command, (argument, length)) = match request {
        BpfIoctl::WantPktap(word) => (BIOCSWANTPKTAP, raw(word)),
        BpfIoctl::SetBufferLen(word) => (BIOCSBLEN, raw(word)),
        BpfIoctl::SetInterface(interface) => (BIOCSETIF, raw(interface)),
        BpfIoctl::Immediate(word) => (BIOCIMMEDIATE, raw(word)),
        BpfIoctl::DataLinkType(word) => (BIOCGDLT, raw(word)),
        BpfIoctl::BufferLen(word) => (BIOCGBLEN, raw(word)),
        BpfIoctl::Stats(stats) => (BIOCGSTATS, raw(stats)),
    };
    require_argument_len(command, length)?;
    // SAFETY: `ioctl(2)`: "An ioctl request has encoded in it whether the argument is an
    // "in" parameter or "out" parameter, and the size of the argument argp in bytes." The
    // check above made that size `length`, and `argument` points to `length` bytes the
    // caller lent for this call, to read and to write. `command` is one of the seven above,
    // each paired with the type XNU's headers give it ([`BpfIoctl`]), and `bpfioctl` in XNU's
    // `bsd/net/bpf.c` only copies a `u_int`, a `struct bpf_stat`, or the `ifr_name` array of
    // a `struct ifreq` in or out of that buffer: none follows a pointer inside it. Each type
    // is plain data, so whatever the kernel writes leaves a valid value. `device` is open
    // for as long as it is borrowed.
    if unsafe { ioctl(device.as_raw_fd(), command, argument) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Opens a BPF device, makes it a reader of the PKTAP `interface`, and returns it with the
/// length every read from it has to have.
#[expect(unsafe_code, reason = "zeroes an ifreq")]
fn open_bpf(interface: &str) -> Result<(File, usize), BackendError> {
    if !crate::is_safe_interface_name(interface) {
        return Err(BackendError::new(
            BackendErrorKind::Unavailable,
            "pktap-bpf",
            "interface name must be 1-15 ASCII letters or digits, starting with a letter",
        ));
    }
    // `bpf(4)`: a device is opened by one reader at a time, "if a file is in use, the open
    // will fail and errno will be set to EBUSY", so each is tried in turn.
    //
    // `open(2)` says of `O_NONBLOCK` that it "has the effect of making all subsequent I/O
    // on the open file non-blocking", which is what the read loop needs. The standard
    // library adds `O_CLOEXEC`, with which a descriptor is "marked as close-on-exec": the
    // `ifconfig` and `pfctl` this process starts do not inherit the device.
    let device = (0..256)
        .find_map(|index| {
            OpenOptions::new()
                .read(true)
                .custom_flags(O_NONBLOCK)
                .open(format!("/dev/bpf{index}"))
                .ok()
        })
        .ok_or_else(|| {
            BackendError::new(
                BackendErrorKind::PermissionDenied,
                "pktap-bpf",
                "no readable /dev/bpf device; root or packet-capture entitlement is required",
            )
        })?;
    // SAFETY: `ifreq` is plain data: a name array and a union of integers, addresses and a
    // pointer, for each of which all zero bytes are a valid value.
    let mut request: libc::ifreq = unsafe { mem::zeroed() };
    for (target, source) in request.ifr_name.iter_mut().zip(interface.bytes()) {
        *target = libc::c_char::try_from(source).expect("ASCII byte fits c_char");
    }
    let (data_link_type, buffer_len) = attach_to_pktap(&device, &mut request).map_err(|error| {
        BackendError::new(
            if error.kind() == io::ErrorKind::PermissionDenied {
                BackendErrorKind::PermissionDenied
            } else {
                BackendErrorKind::Unavailable
            },
            "pktap-bpf",
            error.to_string(),
        )
    })?;
    crate::bpf_records::validate_data_link(data_link_type)
        .map_err(|error| BackendError::new(BackendErrorKind::Unavailable, "pktap-bpf", error))?;
    // The kernel may give less than was asked for. A buffer too short for a whole packet
    // would lose every packet longer than it, without a word.
    if buffer_len < MIN_BUFFER_LEN {
        return Err(BackendError::new(
            BackendErrorKind::Unavailable,
            "pktap-bpf",
            format!(
                "the kernel gave a capture buffer of {buffer_len} bytes, and {MIN_BUFFER_LEN} are needed to hold a whole packet"
            ),
        ));
    }
    Ok((device, usize::try_from(buffer_len).unwrap_or(usize::MAX)))
}

/// Attaches `device` to the PKTAP interface `request` names, and returns the data link
/// type it then has (`BIOCGDLT`) and the length of its buffer (`BIOCGBLEN`). The first
/// ioctl that fails ends it, and its error is the one returned.
fn attach_to_pktap(device: &File, request: &mut libc::ifreq) -> io::Result<(u32, u32)> {
    let mut wants_pktap = 1;
    bpf_ioctl(device, BpfIoctl::WantPktap(&mut wants_pktap))?;
    attach_with_buffer(device, request)?;
    // `bpf(4)`: with `BIOCIMMEDIATE`, "reads return immediately upon packet reception",
    // and do not wait for the buffer to fill.
    let mut immediate = 1;
    bpf_ioctl(device, BpfIoctl::Immediate(&mut immediate))?;
    let mut data_link_type = 0;
    bpf_ioctl(device, BpfIoctl::DataLinkType(&mut data_link_type))?;
    let mut buffer_len = 0;
    bpf_ioctl(device, BpfIoctl::BufferLen(&mut buffer_len))?;
    Ok((data_link_type, buffer_len))
}

/// Sets the device's buffer length and attaches it to the interface `request` names.
///
/// The length has to be set first: `bpf(4)` says of `BIOCSBLEN` that "the buffer must be
/// set before the file is attached to an interface with BIOCSETIF", and the kernel refuses
/// it afterwards. `BIOCSETIF` is what allocates the buffers (`bpf_allocbufs` in XNU's
/// `bsd/net/bpf.c`). It fails with `ENOMEM` when it cannot, and older kernels with
/// `ENOBUFS`, so each shorter length in [`BUFFER_LENGTHS`] is tried after such a failure.
fn attach_with_buffer(device: &File, request: &mut libc::ifreq) -> io::Result<()> {
    let mut attached = Ok(());
    for mut length in BUFFER_LENGTHS {
        bpf_ioctl(device, BpfIoctl::SetBufferLen(&mut length))?;
        attached = bpf_ioctl(device, BpfIoctl::SetInterface(request));
        let out_of_memory = attached
            .as_ref()
            .is_err_and(|error| matches!(error.raw_os_error(), Some(libc::ENOMEM | libc::ENOBUFS)));
        if !out_of_memory {
            break;
        }
    }
    attached
}

/// Reports the packets the kernel dropped from the capture buffer since the last report,
/// from the running total `BIOCGSTATS` gives in `bs_drop`, an unsigned 32-bit count. BPF
/// drops a packet when the reader has not emptied the buffer in time (`bd_dcount` in
/// `catchpacket`). Its bytes were counted nowhere, so flow totals fall short by them.
fn report_capture_drops(device: &File, drops: &mut TotalDelta<u32>, sink: &EventSink) {
    let mut stat = BpfStat::default();
    if bpf_ioctl(device, BpfIoctl::Stats(&mut stat)).is_err() {
        return;
    }
    let dropped = drops.since_last(stat.dropped);
    if dropped > 0 {
        sink.emit(BackendEvent::Degraded(DegradeReason::BufferOverflow {
            dropped,
        }));
    }
}

/// Longest wait for packets before the loop checks its stop flag again.
const MAX_READ_WAIT: Duration = Duration::from_millis(250);

/// Counts the packets in one read from the device. Returns whether the read held bytes
/// that are not a whole record: the packets from there on were not counted.
fn parse_bpf_buffer(
    buffer: &[u8],
    owners: &EndpointOwnerSource,
    sink: &EventSink,
    flows: &mut KnownFlows,
    processes: &mut Processes<KernelProcesses>,
    mut dns_capture: Option<&mut DnsCapture>,
) -> bool {
    let mut records = crate::bpf_records::records(buffer);
    for record in records.by_ref() {
        let timestamp = unix_now_ms();
        if let Some(packet) = pktap::decode(record.packet) {
            if let Some(event_at) = record
                .timestamp
                .and_then(netmetrics_sys::endpoint_owner::realtime_event_time)
            {
                owners.record(packet.key, packet.pid, event_at);
            }
            processes.saw(packet.pid, &packet.command, timestamp, sink);
            let cookie = packet.flow_id.map(|flow_id| SocketCookie {
                value: u64::from(flow_id),
                source: CookieSource::MacosFlowId,
            });
            let delta = flows.saw_packet(
                &SeenPacket {
                    key: packet.key,
                    pid: packet.pid,
                    cookie,
                    delta: packet.delta,
                    outbound: packet.outbound,
                    tcp_flags: packet.tcp_flags,
                },
                timestamp,
                sink,
            );
            // Nothing is reported for a TCP connection until it is established: bytes
            // would open a flow for it.
            if !delta.is_zero() {
                sink.emit(BackendEvent::Bytes {
                    key: packet.key,
                    pid: packet.pid,
                    delta,
                    timestamp,
                    // A different flow ID on the same addresses is a new socket that
                    // reused them, and the collector starts a new flow for it.
                    cookie,
                });
            }
            if let (Some(dns), Some(capture)) = (packet.dns, dns_capture.as_deref_mut()) {
                // Only a packet this host sent names who asked. The same query arriving,
                // on loopback or from another host, carries the process it was sent to.
                let caller = if packet.outbound {
                    DnsCallerIdentity {
                        logging_pid: None,
                        requesting_pid: Some(packet.pid).filter(|pid| *pid != 0),
                        resolver_pid: packet.acting_pid,
                    }
                } else {
                    DnsCallerIdentity::default()
                };
                capture.observe(dns, timestamp, sink, |_| caller);
            }
        }
    }
    records.malformed()
}

/// Reads the socket table from the sockets of `protocol`, or of both for `None`: its
/// established TCP connections and its bound UDP sockets.
///
/// [`socket_list::sockets`] returns one row for each descriptor of each process. So the
/// table holds only sockets a process still has open, and a socket that several descriptors
/// refer to appears once for each; [`SocketTable::list_tcp`] lists it once. A connection
/// that no descriptor refers to is not seen: one a listener has not accepted yet, or one
/// its application has closed.
fn socket_table(protocol: Option<Protocol>) -> io::Result<SocketTable> {
    let mut table = SocketTable::default();
    for row in socket_list::sockets(protocol)? {
        let key = row.key;
        match key.protocol {
            Protocol::Tcp => table.list_tcp(key, row.tcp_state, row.pid),
            // Only flows capture announced before it went down use these.
            Protocol::Udp if key.local_port != 0 => {
                table.udp_binds.insert(key.local_addr, key.local_port);
            }
            Protocol::Udp => {}
        }
    }
    Ok(table)
}

/// Reads the socket table for capture, which closes its flows by it.
fn socket_coverage() -> io::Result<SocketCoverage> {
    let mut coverage = SocketCoverage::default();
    for row in socket_list::sockets(None)? {
        let key = row.key;
        match key.protocol {
            Protocol::Tcp
                if row.tcp_state != Some(TcpState::Listen)
                    && key.local_port != 0
                    && key.remote_port != 0 =>
            {
                coverage.tcp.insert(key);
            }
            Protocol::Udp if key.local_port != 0 => {
                coverage.udp_binds.insert(key.local_addr, key.local_port);
            }
            Protocol::Tcp | Protocol::Udp => {}
        }
    }
    Ok(coverage)
}

/// Returns the number of established TCP connections processes on this host hold: the
/// connections the socket-table fallback lists as flows, each counted once however many
/// descriptors refer to it.
///
/// # Errors
///
/// Returns the reason when the socket table cannot be read; that is no count, not zero.
pub fn active_socket_count() -> Result<u32, String> {
    let table = socket_table(Some(Protocol::Tcp)).map_err(|error| error.to_string())?;
    Ok(u32::try_from(table.connections.len()).unwrap_or(u32::MAX))
}

/// TCP 5-tuple, TCP listener and UDP bind owners from the host socket table.
#[must_use]
pub fn socket_owner_snapshot() -> SocketOwnerSnapshot {
    socket_owners(None)
}

/// Owners of `protocol`'s sockets only.
///
/// A lookup by local endpoint only ever matches rows of its own protocol, so it gets the
/// same answer from this as from [`socket_owner_snapshot`].
#[must_use]
pub fn socket_owner_snapshot_for(protocol: Protocol) -> SocketOwnerSnapshot {
    socket_owners(Some(protocol))
}

fn socket_owners(protocol: Option<Protocol>) -> SocketOwnerSnapshot {
    let Ok(rows) = socket_list::sockets(protocol) else {
        return SocketOwnerSnapshot::default();
    };
    let mut snapshot = SocketOwnerSnapshot::default();
    for row in rows {
        let key = row.key;
        let local = LocalEndpoint {
            address: key.local_addr,
            port: key.local_port,
        };
        match key.protocol {
            // An inbound connection whose own row has already left the table is attributed
            // to the process listening on its local port.
            Protocol::Tcp if row.tcp_state == Some(TcpState::Listen) => {
                snapshot.insert_tcp_listener(local, row.pid);
            }
            Protocol::Tcp if key.local_port != 0 && key.remote_port != 0 => {
                snapshot.insert_tcp(key, row.pid);
            }
            Protocol::Udp if key.local_port != 0 => snapshot.insert_udp(local, row.pid),
            Protocol::Tcp | Protocol::Udp => {}
        }
    }
    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;
    use netmetrics_core::FlowKey;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    /// The table as the kernel fills it: a connection this process holds is listed at each
    /// end under this process, also while a second descriptor refers to one end.
    #[test]
    fn the_socket_table_lists_an_established_connection_of_this_process() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
        let client =
            TcpStream::connect(listener.local_addr().expect("listener address")).expect("connect");
        let (accepted, _) = listener.accept().expect("accept");
        let _second_descriptor = client.try_clone().expect("duplicate the client");

        let table = socket_table(Some(Protocol::Tcp)).expect("read the socket table");
        for (end, socket) in [("client", &client), ("accepted", &accepted)] {
            let local = socket.local_addr().expect("local address");
            let remote = socket.peer_addr().expect("peer address");
            let key = FlowKey {
                protocol: Protocol::Tcp,
                local_addr: local.ip(),
                local_port: local.port(),
                remote_addr: remote.ip(),
                remote_port: remote.port(),
            };
            assert_eq!(
                table.connections.get(&key),
                Some(&std::process::id()),
                "{end} end"
            );
        }
    }

    /// The capture loop reports a read whose bytes stop being records, so it has to be told
    /// from a read that ends at the end of a record.
    #[test]
    fn a_read_that_holds_a_malformed_record_says_so() {
        let (sender, _events) = std::sync::mpsc::sync_channel(8);
        let sink = EventSink::new(sender, std::sync::Arc::default());
        let owners = EndpointOwnerSource::default();
        let mut flows = KnownFlows::new(8);
        let mut processes = Processes::new(KernelProcesses::new().0, 8);
        let mut malformed =
            |read: &[u8]| parse_bpf_buffer(read, &owners, &sink, &mut flows, &mut processes, None);

        // A header of the shortest length there is, before a packet of no bytes.
        let mut whole = [0_u8; 18];
        whole[16..].copy_from_slice(&18_u16.to_ne_bytes());
        assert!(!malformed(&whole));
        assert!(!malformed(&[]));
        // The same header saying it is shorter than a header can be.
        assert!(malformed(&[0_u8; 18]));
    }

    /// The kernel copies as many bytes as the command carries, so a command given an
    /// argument of another length never reaches it.
    #[test]
    fn a_bpf_ioctl_is_refused_when_its_argument_is_not_as_long_as_the_command_says() {
        let refused = require_argument_len(BIOCGSTATS, mem::size_of::<u32>())
            .expect_err("a command that fills a `bpf_stat`, given a word");
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(refused.raw_os_error(), None, "the kernel was asked");
        require_argument_len(BIOCGSTATS, mem::size_of::<BpfStat>()).expect("a `bpf_stat`");
    }

    /// Each command is paired with the argument it takes, so each reaches the kernel, which
    /// knows no such command for a device that is not a BPF one.
    #[test]
    #[expect(unsafe_code, reason = "zeroes an ifreq")]
    fn every_bpf_ioctl_reaches_the_kernel_with_its_argument() {
        let not_bpf = File::open("/dev/null").expect("open /dev/null");
        let ask = |request: BpfIoctl<'_>| {
            let asked = bpf_ioctl(&not_bpf, request).expect_err("a device that is not BPF");
            assert!(asked.raw_os_error().is_some(), "{asked}");
        };
        let mut word = 0;
        ask(BpfIoctl::WantPktap(&mut word));
        ask(BpfIoctl::SetBufferLen(&mut word));
        ask(BpfIoctl::Immediate(&mut word));
        ask(BpfIoctl::DataLinkType(&mut word));
        ask(BpfIoctl::BufferLen(&mut word));
        ask(BpfIoctl::Stats(&mut BpfStat::default()));
        // SAFETY: `ifreq` is plain data, for which all zero bytes are a valid value.
        let mut request: libc::ifreq = unsafe { mem::zeroed() };
        ask(BpfIoctl::SetInterface(&mut request));
    }

    /// `BIOCSETIF` fails with `ENXIO` for an interface that does not exist (`bpfioctl` in
    /// XNU's `bsd/net/bpf.c`), and that is the error to report: not the `EINVAL` that
    /// `BIOCGDLT` then fails with on a descriptor attached to nothing.
    #[test]
    #[ignore = "requires root: opens a /dev/bpf device"]
    fn elevated_attaching_to_an_interface_that_does_not_exist_reports_that_failure() {
        // A name no interface cloner matches, so no interface has it.
        let error = open_bpf("nmnocapture0").expect_err("an interface that does not exist");
        assert_eq!(error.kind, BackendErrorKind::Unavailable);
        assert_eq!(
            error.detail,
            io::Error::from_raw_os_error(libc::ENXIO).to_string()
        );
    }
}
