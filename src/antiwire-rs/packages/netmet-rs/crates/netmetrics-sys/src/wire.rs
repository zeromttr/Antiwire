use crate::BackendEvent;
use netmetrics_core::{
    ByteDelta, CookieSource, FlowKey, Protocol, SocketCookie, Timestamp, UnknownCause,
};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAGIC: u32 = u32::from_le_bytes(*b"NMT1");

/// The one version the decoder accepts, which is the one the eBPF program writes. Its flow
/// record ends with a `u64` socket cookie, where zero means "unavailable", a flags byte and
/// three reserved bytes. Version 4 added the program's file and the path exec was given to
/// the process record; version 5 put the flags where the socket's bound interface index was,
/// which nothing read; version 6 ended the exit record after the name and added to the exec
/// record what led to the process and its arguments.
const VERSION: u8 = 6;

/// Byte size of a flow record.
const WIRE_RECORD_LEN: usize = 76;

/// Flag of a flow record whose running process is outside the loader's PID namespace, which
/// therefore names it with PID zero.
const FLAG_OUTSIDE_NAMESPACE: u8 = 1;

/// Smallest prefix that carries magic, version and kind.
const HEADER_LEN: usize = 6;

/// Offset of the kind every record carries after its magic and version.
const KIND_OFFSET: usize = 5;

/// Kind of a record reporting that a process replaced its program.
const KIND_PROCESS_EXEC: u8 = 6;
/// Kind of a record reporting that a process ended.
const KIND_PROCESS_EXIT: u8 = 7;
/// Kind of a flow record reporting that a TCP connection is no longer established. Kinds 6
/// and 7 belong to the process records, which share the ring.
const KIND_FLOW_FINISHING: u8 = 8;

/// Byte size of an exit record: the six-byte header and two reserved bytes, then the PID,
/// the event time, the start time and a 16-byte name.
const WIRE_EXIT_RECORD_LEN: usize = 44;

/// Byte size of an exec record, which begins as an exit record does: then come the program's
/// mount namespace, device and inode, the PID of the process that led to it, the length of
/// the arguments, that process's start time, the 256-byte path exec was given, and 1,024
/// bytes for the arguments.
const WIRE_EXEC_RECORD_LEN: usize = 1_364;

/// Length of the `comm` field of a process record.
const PROCESS_NAME_LEN: usize = 16;

/// Length of the `interp` field of an exec record.
const EXEC_INTERP_LEN: usize = 256;

/// Length of the `args` field that ends an exec record.
const EXEC_ARGS_LEN: usize = 1_024;

/// Native flow record operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireFlowKind {
    /// Flow became active.
    Open,
    /// Flow ended.
    Close,
    /// Local send bytes.
    Sent,
    /// Local receive bytes.
    Received,
    /// The process using the socket from its own system call: at connect, when accept
    /// returns it, or at send entry, before the packet can be delivered. Carries no bytes.
    Owner,
    /// The TCP connection is no longer established, and its socket is still open.
    Finishing,
}

/// Validated record decoded from an eBPF ring buffer or binary fixture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireFlowRecord {
    /// Operation.
    pub kind: WireFlowKind,
    /// Flow identity.
    pub key: FlowKey,
    /// Owning process.
    pub pid: u32,
    /// Native source timestamp (Linux uses `CLOCK_MONOTONIC` nanoseconds).
    pub timestamp: u64,
    /// Byte count for send/receive records.
    byte_count: u64,
    /// The kernel's socket cookie, absent while the kernel has not assigned one: it does so
    /// only when something first asks for the cookie, which the object's cookie programs
    /// do where the kernel lets them.
    cookie: Option<u64>,
    /// Why `pid` is zero, when the record says.
    unknown: Option<UnknownCause>,
}

impl WireFlowRecord {
    /// The kernel's socket cookie, absent while the kernel has not assigned one.
    #[must_use]
    pub const fn cookie(&self) -> Option<u64> {
        self.cookie
    }

    /// Parses a fixed-width, versioned record without unaligned reads.
    ///
    /// # Errors
    ///
    /// Returns a validation error for an incorrect length, magic, version,
    /// operation, protocol, or address family.
    fn decode(bytes: &[u8]) -> Result<Self, WireRecordError> {
        let (kind, mut fields) = Reader::header(bytes)?;
        if bytes.len() != WIRE_RECORD_LEN {
            return Err(fields.short());
        }
        let kind = match kind {
            1 => WireFlowKind::Open,
            2 => WireFlowKind::Close,
            3 => WireFlowKind::Sent,
            4 => WireFlowKind::Received,
            5 => WireFlowKind::Owner,
            KIND_FLOW_FINISHING => WireFlowKind::Finishing,
            value => return Err(WireRecordError::Kind(value)),
        };
        let [protocol] = fields.take()?;
        let protocol =
            Protocol::from_ip_number(protocol).ok_or(WireRecordError::Protocol(protocol))?;
        let [family] = fields.take()?;
        let pid = u32::from_le_bytes(fields.take()?);
        let timestamp = u64::from_le_bytes(fields.take()?);
        let byte_count = u64::from_le_bytes(fields.take()?);
        let local_port = u16::from_be_bytes(fields.take()?);
        let remote_port = u16::from_be_bytes(fields.take()?);
        let local_addr = decode_address(family, fields.take()?)?;
        let remote_addr = decode_address(family, fields.take()?)?;
        // Zero is the wire's "unavailable" marker: a socket the kernel has not given a
        // cookie yet degrades to an absent cookie rather than a bogus one.
        let cookie = Some(u64::from_le_bytes(fields.take()?)).filter(|value| *value != 0);
        // Flags this decoder does not know, and the three reserved bytes, are not read.
        let [flags] = fields.take()?;
        let unknown = (pid == 0 && flags & FLAG_OUTSIDE_NAMESPACE != 0)
            .then_some(UnknownCause::OutsideNamespace);
        Ok(Self {
            kind,
            key: FlowKey {
                protocol,
                local_addr,
                local_port,
                remote_addr,
                remote_port,
                sharer: 0,
            },
            pid,
            timestamp,
            byte_count,
            cookie,
            unknown,
        })
    }

    /// Converts a byte operation into the public incremental representation.
    fn byte_delta(self) -> Option<ByteDelta> {
        match self.kind {
            WireFlowKind::Sent => Some(ByteDelta {
                sent: self.byte_count,
                received: 0,
            }),
            WireFlowKind::Received => Some(ByteDelta {
                sent: 0,
                received: self.byte_count,
            }),
            WireFlowKind::Open
            | WireFlowKind::Close
            | WireFlowKind::Owner
            | WireFlowKind::Finishing => None,
        }
    }

    /// Turns a decoded ring record into a single collector ingress event.
    ///
    /// Byte records carry any already-available cookie on the observation so the
    /// collector can reconcile identity before applying the delta.
    pub fn backend_event(self, timestamp: Timestamp) -> Option<BackendEvent> {
        let cookie = self.cookie.map(|value| SocketCookie {
            value,
            source: CookieSource::LinuxSockCookie,
        });
        match self.kind {
            WireFlowKind::Open => Some(BackendEvent::Opened {
                key: self.key,
                pid: self.pid,
                unknown: self.unknown,
                cookie,
                timestamp,
                start_key: 0,
            }),
            WireFlowKind::Close => {
                if self.key.protocol == Protocol::Udp && self.key.local_port != 0 {
                    Some(BackendEvent::LocalEndpointClosed {
                        protocol: Protocol::Udp,
                        local_addr: self.key.local_addr,
                        local_port: self.key.local_port,
                        cookie,
                    })
                } else {
                    Some(BackendEvent::Closed {
                        pid: 0,
                        key: self.key,
                        at: timestamp.at,
                    })
                }
            }
            WireFlowKind::Sent | WireFlowKind::Received => {
                let delta = self.byte_delta()?;
                Some(BackendEvent::Bytes {
                    key: self.key,
                    pid: self.pid,
                    unknown: self.unknown,
                    delta,
                    timestamp,
                    cookie,
                    start_key: 0,
                })
            }
            WireFlowKind::Finishing => Some(BackendEvent::Finishing { key: self.key }),
            // The owner is known before any byte record names it, at connect or accept. It
            // enriches the flow the lifecycle records report, with the socket's cookie when
            // the kernel assigned one, and never opens one: a connect that fails has an
            // owner and no flow. An accepted connection opens with no owner, so without
            // this, a kernel that assigns no cookie would leave it unnamed until a read.
            // One that names neither an owner, nor why it has none, nor a cookie says
            // nothing.
            WireFlowKind::Owner => (self.pid != 0 || self.unknown.is_some() || cookie.is_some())
                .then_some(BackendEvent::CookieResolved {
                    key: self.key,
                    pid: self.pid,
                    unknown: self.unknown,
                    cookie,
                    timestamp,
                }),
        }
    }
}

/// What a [`WireProcessRecord`] reports.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WireProcessKind {
    /// The process replaced its program, keeping its PID and start time.
    Exec(WireExec),
    /// The last thread of the process exited.
    Exit,
}

/// A process changing its program or ending, from the same ring as the flow records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireProcessRecord {
    /// What happened.
    pub kind: WireProcessKind,
    /// The process, as `/proc` numbers it.
    pub pid: u32,
    /// When the process started, in nanoseconds since boot: the value
    /// `/proc/<pid>/stat` reports as `starttime`, before its conversion to clock ticks.
    pub start_boottime_ns: u64,
    /// The kernel's name for the process, as `/proc/<pid>/comm` shows it.
    pub name: String,
}

/// The program a process went on as, and how it came to.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WireExec {
    /// The program's file; `None` when the kernel named none.
    pub executable: Option<ExecutableFile>,
    /// The path exec was given for that program, as the process passed it (the
    /// interpreter's, for a script), possibly relative. Empty when the kernel did not give
    /// it, when it is not UTF-8, or when it is 255 bytes or longer: the kernel copies no
    /// more, so such a path may have been cut short.
    pub interp: String,
    /// The process whose program led to this one: the one that forked it, or the nearest one
    /// before that which ran a program of its own. `None` when nothing did, or when the
    /// reader is outside the initial PID namespace.
    pub creator: Option<ProcessStart>,
    /// The arguments of the program, each followed by a NUL character. `None` when they cannot
    /// be read, or take more than 1,024 bytes.
    pub arguments: Option<String>,
}

/// A process, told from every other that has or will have its PID.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ProcessStart {
    /// The PID, as `/proc` numbers it.
    pub pid: u32,
    /// When it started, as [`WireProcessRecord::start_boottime_ns`] says.
    pub start_boottime_ns: u64,
}

/// A program's file as the kernel identifies it, the same whatever path names it.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ExecutableFile {
    /// Inode number of the mount namespace the process ran it in, as
    /// `/proc/<pid>/ns/mnt` shows it.
    pub mnt_ns: u64,
    /// The file system's device in the kernel's own encoding (`s_dev`), which is not the
    /// `st_dev` that `stat(2)` reports.
    pub dev: u64,
    /// The file's inode number.
    pub ino: u64,
}

impl WireProcessRecord {
    /// The process it is of.
    pub fn process(&self) -> ProcessStart {
        ProcessStart {
            pid: self.pid,
            start_boottime_ns: self.start_boottime_ns,
        }
    }

    /// Parses a fixed-width process record without unaligned reads.
    ///
    /// # Errors
    ///
    /// Returns a validation error for an incorrect length, magic, version or kind.
    fn decode(bytes: &[u8]) -> Result<Self, WireRecordError> {
        let (kind, mut fields) = Reader::header(bytes)?;
        let len = match kind {
            KIND_PROCESS_EXEC => WIRE_EXEC_RECORD_LEN,
            KIND_PROCESS_EXIT => WIRE_EXIT_RECORD_LEN,
            value => return Err(WireRecordError::Kind(value)),
        };
        if bytes.len() != len {
            return Err(fields.short());
        }
        fields.skip::<2>()?; // Reserved.
        let pid = u32::from_le_bytes(fields.take()?);
        fields.skip::<8>()?; // When the event happened.
        let start_boottime_ns = u64::from_le_bytes(fields.take()?);
        let name: [u8; PROCESS_NAME_LEN] = fields.take()?;
        Ok(Self {
            kind: if kind == KIND_PROCESS_EXEC {
                WireProcessKind::Exec(WireExec::decode(&mut fields)?)
            } else {
                WireProcessKind::Exit
            },
            pid,
            start_boottime_ns,
            name: crate::c_str_lossy(&name).into_owned(),
        })
    }
}

impl WireExec {
    /// Parses what an exec record has after its process.
    fn decode(fields: &mut Reader<'_>) -> Result<Self, WireRecordError> {
        let mnt_ns = u64::from_le_bytes(fields.take()?);
        let dev = u64::from_le_bytes(fields.take()?);
        let ino = u64::from_le_bytes(fields.take()?);
        let creator_pid = u32::from_le_bytes(fields.take()?);
        let args_len = u32::from_le_bytes(fields.take()?);
        let start_boottime_ns = u64::from_le_bytes(fields.take()?);
        let interp: [u8; EXEC_INTERP_LEN] = fields.take()?;
        let args: [u8; EXEC_ARGS_LEN] = fields.take()?;
        Ok(Self {
            executable: (ino != 0).then_some(ExecutableFile { mnt_ns, dev, ino }),
            interp: whole_path(&interp),
            creator: (creator_pid != 0).then_some(ProcessStart {
                pid: creator_pid,
                start_boottime_ns,
            }),
            arguments: usize::try_from(args_len)
                .ok()
                .and_then(|len| args.get(..len))
                .filter(|args| !args.is_empty())
                .map(|args| String::from_utf8_lossy(args).into_owned()),
        })
    }
}

/// The path in an exec record's `interp` field, when the field holds all of it as UTF-8.
fn whole_path(field: &[u8; EXEC_INTERP_LEN]) -> String {
    field
        .iter()
        .position(|byte| *byte == 0)
        .filter(|end| *end < EXEC_INTERP_LEN - 1)
        .and_then(|end| std::str::from_utf8(&field[..end]).ok())
        .unwrap_or_default()
        .to_owned()
}

/// Any record the eBPF ring carries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WireRecord {
    /// A socket's lifecycle, bytes or owner.
    Flow(WireFlowRecord),
    /// A process changing its program or ending.
    Process(WireProcessRecord),
}

impl WireRecord {
    /// Parses whichever record `bytes` holds, told apart by its kind.
    ///
    /// # Errors
    ///
    /// Returns the validation error of the record type the kind selects. A kind neither
    /// type knows is reported by the flow decoder.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireRecordError> {
        match bytes.get(KIND_OFFSET) {
            Some(&(KIND_PROCESS_EXEC | KIND_PROCESS_EXIT)) => {
                WireProcessRecord::decode(bytes).map(Self::Process)
            }
            _ => WireFlowRecord::decode(bytes).map(Self::Flow),
        }
    }
}

/// Reads a record's fields in order, each checked against the bytes left.
struct Reader<'a> {
    rest: &'a [u8],
    /// The length of the whole record, which a read past its end reports.
    len: usize,
}

impl<'a> Reader<'a> {
    /// Reads the header every record starts with, and returns its kind and a reader at the
    /// byte after it. Magic and version are read before the record's length is checked, so
    /// that a stale `netmetrics.bpf.o` emitting a shorter, older record is reported as its
    /// version.
    fn header(bytes: &'a [u8]) -> Result<(u8, Self), WireRecordError> {
        let mut fields = Self {
            rest: bytes,
            len: bytes.len(),
        };
        if bytes.len() < HEADER_LEN {
            return Err(fields.short());
        }
        if u32::from_le_bytes(fields.take()?) != MAGIC {
            return Err(WireRecordError::Magic);
        }
        let [version, kind] = fields.take()?;
        if version != VERSION {
            return Err(WireRecordError::Version(version));
        }
        Ok((kind, fields))
    }

    fn take<const N: usize>(&mut self) -> Result<[u8; N], WireRecordError> {
        let (field, rest) = self.rest.split_first_chunk().ok_or_else(|| self.short())?;
        self.rest = rest;
        Ok(*field)
    }

    fn skip<const N: usize>(&mut self) -> Result<(), WireRecordError> {
        self.take::<N>().map(drop)
    }

    fn short(&self) -> WireRecordError {
        WireRecordError::Length { actual: self.len }
    }
}

fn decode_address(family: u8, bytes: [u8; 16]) -> Result<IpAddr, WireRecordError> {
    match family {
        4 => {
            let [a, b, c, d, ..] = bytes;
            Ok(IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
        }
        6 => Ok(IpAddr::V6(Ipv6Addr::from(bytes))),
        value => Err(WireRecordError::AddressFamily(value)),
    }
}

/// Validation error for a binary native record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WireRecordError {
    /// Record has the wrong fixed size.
    Length {
        /// Supplied byte count.
        actual: usize,
    },
    /// Magic prefix does not match.
    Magic,
    /// Unsupported record version.
    Version(u8),
    /// Unsupported event kind.
    Kind(u8),
    /// Protocol is not TCP or UDP.
    Protocol(u8),
    /// Address family is not IPv4 or IPv6.
    AddressFamily(u8),
}

impl Display for WireRecordError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Length { actual } => write!(
                formatter,
                "record length is {actual}, expected {WIRE_RECORD_LEN} for a flow, {WIRE_EXEC_RECORD_LEN} for an exec or {WIRE_EXIT_RECORD_LEN} for an exit"
            ),
            Self::Magic => formatter.write_str("invalid record magic"),
            Self::Version(version) => write!(formatter, "unsupported record version {version}"),
            Self::Kind(kind) => write!(formatter, "unsupported flow event kind {kind}"),
            Self::Protocol(protocol) => write!(formatter, "unsupported IP protocol {protocol}"),
            Self::AddressFamily(family) => {
                write!(formatter, "unsupported address family {family}")
            }
        }
    }
}

impl Error for WireRecordError {}

#[cfg(test)]
mod tests {
    use super::*;
    use netmetrics_core::test_support::{moment, mutate};
    use proptest::prelude::*;

    /// Offset of the cookie field of a flow record.
    const COOKIE_OFFSET: usize = 64;
    /// Offset of the flags byte of a flow record, after the cookie.
    const FLAGS_OFFSET: usize = 72;
    /// Offset of the `comm` field of a process record.
    const PROCESS_NAME_OFFSET: usize = 28;
    /// Offset of the `args` field of an exec record.
    const EXEC_ARGS_OFFSET: usize = WIRE_EXEC_RECORD_LEN - EXEC_ARGS_LEN;

    /// A record of 999 bytes sent by PID 42 from 192.0.2.1:50000 to 198.51.100.2:443 over
    /// TCP, on a socket with `cookie`.
    fn flow_fixture(cookie: u64) -> [u8; WIRE_RECORD_LEN] {
        let mut bytes = [0_u8; WIRE_RECORD_LEN];
        bytes[0..4].copy_from_slice(b"NMT1");
        bytes[4] = VERSION;
        bytes[5] = 3;
        bytes[6] = 6;
        bytes[7] = 4;
        bytes[8..12].copy_from_slice(&42_u32.to_le_bytes());
        bytes[12..20].copy_from_slice(&123_u64.to_le_bytes());
        bytes[20..28].copy_from_slice(&999_u64.to_le_bytes());
        bytes[28..30].copy_from_slice(&50_000_u16.to_be_bytes());
        bytes[30..32].copy_from_slice(&443_u16.to_be_bytes());
        bytes[32..36].copy_from_slice(&[192, 0, 2, 1]);
        bytes[48..52].copy_from_slice(&[198, 51, 100, 2]);
        bytes[COOKIE_OFFSET..COOKIE_OFFSET + 8].copy_from_slice(&cookie.to_le_bytes());
        bytes
    }

    /// An exit record for PID 4242, `curl`, started 9 seconds after boot.
    fn exit_fixture() -> [u8; WIRE_EXIT_RECORD_LEN] {
        let mut bytes = [0_u8; WIRE_EXIT_RECORD_LEN];
        bytes[0..4].copy_from_slice(b"NMT1");
        bytes[4] = VERSION;
        bytes[KIND_OFFSET] = KIND_PROCESS_EXIT;
        bytes[8..12].copy_from_slice(&4242_u32.to_le_bytes());
        bytes[12..20].copy_from_slice(&123_u64.to_le_bytes());
        bytes[20..28].copy_from_slice(&9_000_000_000_u64.to_le_bytes());
        bytes[PROCESS_NAME_OFFSET..PROCESS_NAME_OFFSET + 4].copy_from_slice(b"curl");
        bytes
    }

    /// An exec record of the same process, with nothing known of its program.
    fn exec_fixture() -> [u8; WIRE_EXEC_RECORD_LEN] {
        let mut bytes = [0_u8; WIRE_EXEC_RECORD_LEN];
        bytes[..WIRE_EXIT_RECORD_LEN].copy_from_slice(&exit_fixture());
        bytes[KIND_OFFSET] = KIND_PROCESS_EXEC;
        bytes
    }

    /// What the exec record in `bytes` says of the program.
    fn decode_exec(bytes: &[u8]) -> WireExec {
        match WireRecord::decode(bytes).expect("exec record") {
            WireRecord::Process(WireProcessRecord {
                kind: WireProcessKind::Exec(exec),
                ..
            }) => exec,
            other => panic!("an exec kind decodes as an exec, not {other:?}"),
        }
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..96),
        ) {
            let _ = WireFlowRecord::decode(&bytes);
            let _ = WireRecord::decode(&bytes);
        }

        #[test]
        fn mutated_records_never_panic(
            edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 0..8),
            keep in 0_usize..=WIRE_RECORD_LEN,
        ) {
            let _ = WireFlowRecord::decode(&mutate(flow_fixture(7).to_vec(), &edits, keep));
            let _ = WireRecord::decode(&mutate(exit_fixture().to_vec(), &edits, keep));
        }

        #[test]
        fn mutated_exec_records_never_panic(
            edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 0..8),
        ) {
            let len = WIRE_EXEC_RECORD_LEN;
            let _ = WireRecord::decode(&mutate(exec_fixture().to_vec(), &edits, len));
        }

        #[test]
        fn flow_fields_round_trip(
            pid in any::<u32>(),
            byte_count in any::<u64>(),
            local_port in any::<u16>(),
            cookie in 1_u64..,
        ) {
            let mut bytes = flow_fixture(cookie);
            bytes[8..12].copy_from_slice(&pid.to_le_bytes());
            bytes[20..28].copy_from_slice(&byte_count.to_le_bytes());
            bytes[28..30].copy_from_slice(&local_port.to_be_bytes());
            let record = WireFlowRecord::decode(&bytes).expect("valid record");
            prop_assert_eq!(record.pid, pid);
            prop_assert_eq!(record.byte_count, byte_count);
            prop_assert_eq!(record.key.local_port, local_port);
            prop_assert_eq!(record.cookie, Some(cookie));
        }
    }

    #[test]
    fn a_process_record_carries_who_exited_and_when_it_started() {
        let record = |kind| {
            WireRecord::Process(WireProcessRecord {
                kind,
                pid: 4242,
                start_boottime_ns: 9_000_000_000,
                name: "curl".to_owned(),
            })
        };
        assert_eq!(
            WireRecord::decode(&exit_fixture()),
            Ok(record(WireProcessKind::Exit))
        );
        assert_eq!(
            WireRecord::decode(&exec_fixture()),
            Ok(record(WireProcessKind::Exec(WireExec::default())))
        );
    }

    #[test]
    fn an_exec_record_names_the_program_and_what_led_to_it() {
        let mut bytes = exec_fixture();
        bytes[44..52].copy_from_slice(&4_026_531_841_u64.to_le_bytes());
        bytes[52..60].copy_from_slice(&((8_u64 << 20) | 1).to_le_bytes());
        bytes[60..68].copy_from_slice(&1_234_567_u64.to_le_bytes());
        bytes[68..72].copy_from_slice(&4200_u32.to_le_bytes());
        bytes[72..76].copy_from_slice(&8_u32.to_le_bytes());
        bytes[76..84].copy_from_slice(&5_000_000_000_u64.to_le_bytes());
        bytes[84..99].copy_from_slice(b"/usr/bin/curl\0x");
        bytes[EXEC_ARGS_OFFSET..EXEC_ARGS_OFFSET + 10].copy_from_slice(b"curl\0-s\0xx");
        assert_eq!(
            decode_exec(&bytes),
            WireExec {
                executable: Some(ExecutableFile {
                    mnt_ns: 4_026_531_841,
                    dev: (8 << 20) | 1,
                    ino: 1_234_567,
                }),
                interp: "/usr/bin/curl".to_owned(),
                creator: Some(ProcessStart {
                    pid: 4200,
                    start_boottime_ns: 5_000_000_000,
                }),
                arguments: Some("curl\0-s\0".to_owned()),
            }
        );
    }

    /// Arguments may fill their field, and a length no field has says nothing of them.
    #[test]
    fn exec_arguments_are_read_up_to_their_length() {
        let arguments = |len: u32| {
            let mut bytes = exec_fixture();
            bytes[72..76].copy_from_slice(&len.to_le_bytes());
            bytes[EXEC_ARGS_OFFSET..].fill(b'a');
            decode_exec(&bytes).arguments.map(|args| args.len())
        };
        assert_eq!(arguments(0), None);
        assert_eq!(arguments(1_024), Some(1_024));
        assert_eq!(arguments(1_025), None);
        assert_eq!(arguments(u32::MAX), None);
    }

    /// The kernel cuts the path exec was given to 255 bytes, so one that long may be part
    /// of a path, which names another file or none; and a path that is not UTF-8 cannot
    /// be told from its lossy decoding. Neither is decoded.
    #[test]
    fn an_exec_path_that_may_be_cut_or_is_not_utf8_is_left_empty() {
        let interp = |path: &[u8]| {
            let mut bytes = exec_fixture();
            bytes[84..84 + path.len()].copy_from_slice(path);
            decode_exec(&bytes).interp
        };
        assert_eq!(interp(&[b'a'; 254]).len(), 254);
        assert_eq!(interp(&[b'a'; 255]), "");
        assert_eq!(interp(&[b'a'; 256]), "");
        assert_eq!(interp(b"/usr/bin/caf\xe9"), "");
    }

    #[test]
    fn a_process_name_filling_its_field_needs_no_terminator() {
        let mut bytes = exit_fixture();
        bytes[PROCESS_NAME_OFFSET..PROCESS_NAME_OFFSET + 16].copy_from_slice(b"0123456789abcdef");
        let WireRecord::Process(record) = WireRecord::decode(&bytes).expect("process record")
        else {
            panic!("a process kind decodes as a process record");
        };
        assert_eq!(record.name, "0123456789abcdef");
    }

    #[test]
    fn a_process_record_of_the_wrong_length_or_version_is_rejected() {
        assert_eq!(
            WireRecord::decode(&exit_fixture()[..WIRE_EXIT_RECORD_LEN - 1]),
            Err(WireRecordError::Length { actual: 43 })
        );
        let mut short_exec = exit_fixture();
        short_exec[KIND_OFFSET] = KIND_PROCESS_EXEC;
        assert_eq!(
            WireRecord::decode(&short_exec),
            Err(WireRecordError::Length { actual: 44 })
        );
        let mut older = exit_fixture();
        older[4] = 2;
        assert_eq!(WireRecord::decode(&older), Err(WireRecordError::Version(2)));
        // The flow decoder does not know the kind and says so.
        assert_eq!(
            WireFlowRecord::decode(&flow_fixture(1)).map(|record| record.kind),
            Ok(WireFlowKind::Sent)
        );
        let mut flow_sized = flow_fixture(1);
        flow_sized[KIND_OFFSET] = KIND_PROCESS_EXIT;
        assert_eq!(
            WireFlowRecord::decode(&flow_sized),
            Err(WireRecordError::Kind(KIND_PROCESS_EXIT))
        );
    }

    #[test]
    fn a_flow_record_decodes_as_a_flow() {
        assert_eq!(
            WireRecord::decode(&flow_fixture(7)),
            WireFlowRecord::decode(&flow_fixture(7)).map(WireRecord::Flow)
        );
    }

    /// An owner is known at connect or accept, before the flow carries a byte.
    #[test]
    fn an_owner_record_with_a_cookie_names_the_owner_of_a_tracked_flow() {
        let mut bytes = flow_fixture(7);
        bytes[KIND_OFFSET] = 5;
        let record = WireFlowRecord::decode(&bytes).expect("owner record");
        assert_eq!(record.kind, WireFlowKind::Owner);
        assert_eq!(record.byte_delta(), None);
        assert_eq!(
            record.backend_event(moment(9)),
            Some(BackendEvent::CookieResolved {
                key: record.key,
                pid: 42,
                unknown: None,
                cookie: Some(SocketCookie {
                    value: 7,
                    source: CookieSource::LinuxSockCookie,
                }),
                timestamp: moment(9),
            })
        );
    }

    /// A kernel that assigns no cookie (before 5.12) still names the owner at connect,
    /// accept or send: an accepted connection's open carries none (L7).
    #[test]
    fn an_owner_record_without_a_cookie_still_names_the_owner() {
        let mut without_cookie = flow_fixture(0);
        without_cookie[KIND_OFFSET] = 5;
        let record = WireFlowRecord::decode(&without_cookie).expect("owner record");
        assert_eq!(
            record.backend_event(moment(9)),
            Some(BackendEvent::CookieResolved {
                key: record.key,
                pid: 42,
                unknown: None,
                cookie: None,
                timestamp: moment(9),
            })
        );
    }

    /// An owner record that names neither an owner nor a cookie says nothing, so it
    /// becomes no event.
    #[test]
    fn an_owner_record_naming_nothing_is_no_event() {
        let mut bytes = flow_fixture(0);
        bytes[KIND_OFFSET] = 5;
        bytes[8..12].copy_from_slice(&0_u32.to_le_bytes());
        let record = WireFlowRecord::decode(&bytes).expect("owner record");
        assert_eq!(record.backend_event(moment(9)), None);
    }

    #[test]
    fn decodes_golden_ipv4_record() {
        let record = WireFlowRecord::decode(&flow_fixture(0)).expect("valid fixture");
        assert_eq!(record.kind, WireFlowKind::Sent);
        assert_eq!(record.pid, 42);
        assert_eq!(record.key.local_port, 50_000);
        assert_eq!(record.key.remote_addr.to_string(), "198.51.100.2");
        assert_eq!(
            record.byte_delta(),
            Some(ByteDelta {
                sent: 999,
                received: 0
            })
        );
    }

    /// What an object built before version 6 writes: before version 3, the same fields in
    /// a shorter flow record; from version 3 on, a flow record of today's length.
    #[test]
    fn records_of_an_older_version_are_rejected_at_their_own_length() {
        let today = WIRE_RECORD_LEN;
        for (version, length) in [(1, 64), (2, 72), (3, today), (4, today), (5, today)] {
            let mut bytes = flow_fixture(7);
            bytes[4] = version;
            assert_eq!(
                WireFlowRecord::decode(&bytes[..length]),
                Err(WireRecordError::Version(version))
            );
            assert_eq!(
                WireRecord::decode(&bytes[..length]),
                Err(WireRecordError::Version(version))
            );
        }
    }

    /// Flags the decoder does not know, and the reserved bytes after the flags, are not read.
    #[test]
    fn flow_records_ignore_unknown_flags_and_the_reserved_bytes() {
        let mut bytes = flow_fixture(7);
        bytes[FLAGS_OFFSET..].copy_from_slice(&[0xfe, 1, 2, 3]);
        let record = WireFlowRecord::decode(&bytes).expect("flow fixture");
        assert_eq!(record.cookie, Some(7));
        assert_eq!(Ok(record), WireFlowRecord::decode(&flow_fixture(7)));
        // Without a PID, only the outside-namespace bit gives a reason, whatever else is set.
        bytes[8..12].copy_from_slice(&0_u32.to_le_bytes());
        for (flags, unknown) in [(0xfe, None), (0xff, Some(UnknownCause::OutsideNamespace))] {
            bytes[FLAGS_OFFSET] = flags;
            let record = WireFlowRecord::decode(&bytes).expect("flow fixture");
            assert_eq!(record.unknown, unknown, "{flags:#x}");
        }
    }

    /// A record whose process is outside the loader's PID namespace names no PID, and says
    /// why: a byte record and an owner record both carry the reason, and an owner record
    /// that gives only the reason still says something.
    #[test]
    fn a_record_made_outside_the_loaders_namespace_says_so() {
        let outside = Some(UnknownCause::OutsideNamespace);
        let mut bytes = flow_fixture(0);
        bytes[8..12].copy_from_slice(&0_u32.to_le_bytes());
        bytes[FLAGS_OFFSET] = FLAG_OUTSIDE_NAMESPACE;
        let record = WireFlowRecord::decode(&bytes).expect("byte record");
        assert!(matches!(
            record.backend_event(moment(9)),
            Some(BackendEvent::Bytes { pid: 0, unknown, .. }) if unknown == outside
        ));
        bytes[KIND_OFFSET] = 5;
        let record = WireFlowRecord::decode(&bytes).expect("owner record");
        assert_eq!(
            record.backend_event(moment(9)),
            Some(BackendEvent::CookieResolved {
                key: record.key,
                pid: 0,
                unknown: outside,
                cookie: None,
                timestamp: moment(9),
            })
        );
        // A record that names a PID needs no reason.
        let mut named = flow_fixture(0);
        named[FLAGS_OFFSET] = FLAG_OUTSIDE_NAMESPACE;
        let record = WireFlowRecord::decode(&named).expect("byte record");
        assert!(matches!(
            record.backend_event(moment(9)),
            Some(BackendEvent::Bytes {
                pid: 42,
                unknown: None,
                ..
            })
        ));
    }

    #[test]
    fn a_zero_cookie_means_unavailable() {
        let record = WireFlowRecord::decode(&flow_fixture(0)).expect("flow fixture");
        assert_eq!(
            record.cookie, None,
            "a socket without a cookie must degrade, not report cookie zero"
        );
    }

    #[test]
    fn unknown_versions_are_rejected() {
        let mut bytes = flow_fixture(7);
        bytes[4] = VERSION + 1;
        assert_eq!(
            WireFlowRecord::decode(&bytes),
            Err(WireRecordError::Version(VERSION + 1))
        );
    }

    #[test]
    fn every_truncated_length_is_rejected_without_panic() {
        let record = flow_fixture(7);
        for length in 0..WIRE_RECORD_LEN {
            assert!(matches!(
                WireFlowRecord::decode(&record[..length]),
                Err(WireRecordError::Length { actual }) if actual == length
            ));
        }
    }

    fn sample_record(kind: WireFlowKind, cookie: Option<u64>) -> WireFlowRecord {
        WireFlowRecord {
            kind,
            key: WireFlowRecord::decode(&flow_fixture(0))
                .expect("fixture")
                .key,
            pid: 42,
            timestamp: 123,
            byte_count: 999,
            cookie,
            unknown: None,
        }
    }

    #[test]
    fn open_records_carry_the_socket_cookie() {
        let cookie = SocketCookie {
            value: 7,
            source: CookieSource::LinuxSockCookie,
        };
        assert_eq!(
            sample_record(WireFlowKind::Open, Some(7)).backend_event(moment(50)),
            Some(BackendEvent::Opened {
                key: sample_record(WireFlowKind::Open, Some(7)).key,
                pid: 42,
                unknown: None,
                cookie: Some(cookie),
                timestamp: moment(50),
                start_key: 0,
            })
        );
    }

    #[test]
    fn a_finishing_record_reports_the_flow_finishing() {
        let mut bytes = flow_fixture(0);
        bytes[5] = KIND_FLOW_FINISHING;
        let record = WireFlowRecord::decode(&bytes).expect("finishing record");
        assert_eq!(record.kind, WireFlowKind::Finishing);
        assert_eq!(record.byte_delta(), None);
        assert_eq!(
            record.backend_event(moment(50)),
            Some(BackendEvent::Finishing { key: record.key })
        );
    }

    #[test]
    fn udp_close_drains_the_local_bind() {
        let mut record = sample_record(WireFlowKind::Close, None);
        record.key.protocol = Protocol::Udp;
        assert_eq!(
            record.backend_event(moment(50)),
            Some(BackendEvent::LocalEndpointClosed {
                protocol: Protocol::Udp,
                local_addr: record.key.local_addr,
                local_port: record.key.local_port,
                cookie: None,
            })
        );
    }

    #[test]
    fn byte_records_carry_cookies_on_the_observation() {
        let record = sample_record(WireFlowKind::Sent, Some(9));
        assert!(matches!(
            record.backend_event(moment(50)),
            Some(BackendEvent::Bytes {
                cookie: Some(SocketCookie {
                    value: 9,
                    source: CookieSource::LinuxSockCookie
                }),
                ..
            })
        ));
    }

    #[test]
    fn byte_records_without_cookies_do_not_emit_identity() {
        assert!(matches!(
            sample_record(WireFlowKind::Received, None).backend_event(moment(50)),
            Some(BackendEvent::Bytes { cookie: None, .. })
        ));
    }
}
