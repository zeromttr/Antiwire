//! The names of a collector's ETW sessions, and the process each name says owns it.
//!
//! A session is named `netmetrics-<pid>-<created>-<run>-<role>`, after the process that
//! started it, so two collectors never share a name, in one process or in two, and a
//! session whose owning process has exited can be told from a live one by its name alone.
//!
//! `StartTraceW`
//! (<https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-starttracew>)
//! limits a name to 1,024 characters, compares names without case, and advises: "Do not
//! use a GUID or other non-deterministic or non-descriptive value. Do not append random
//! digits to make your session name unique." These names differ from run to run, which
//! departs from the letter of that advice on purpose. They keep what it is for: the name
//! says who owns the session, a collector has one set of sessions, and every start stops
//! the sessions dead collectors left behind.

use crate::process_image::own_creation_time;
use std::sync::atomic::{AtomicU32, Ordering};

/// The first field of every session name this crate starts.
const PREFIX: &str = "netmetrics";
const KERNEL_ROLE: &str = "kernel";
const DNS_ROLE: &str = "dns";
const PROCESS_ROLE: &str = "process";
const TCPIP_ROLE: &str = "tcpip";
/// The role of each session a collector's run may start, the last field of its name.
pub(crate) const ROLES: [&str; 4] = [KERNEL_ROLE, DNS_ROLE, PROCESS_ROLE, TCPIP_ROLE];

/// The process that owns a session: its identifier and its creation time.
///
/// The creation time is the raw `FILETIME` of `GetProcessTimes`. It tells the owner from a
/// later process that was given the same identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SessionOwnerId {
    pub(crate) pid: u32,
    pub(crate) created: u64,
}

impl SessionOwnerId {
    /// This process, or `None` when its creation time cannot be read.
    pub(crate) fn current() -> Option<Self> {
        Some(Self {
            pid: std::process::id(),
            created: own_creation_time()?,
        })
    }

    /// The owner's identifier and creation time, when `name` is a session name of this
    /// crate. A name any other program chose is `None`, and so is every name an earlier
    /// version used (`netmetrics`, `netmetrics-dns`, `netmetrics-process-<hash>`), so
    /// neither is ever taken for a session to clean up.
    ///
    /// A name has exactly five fields separated by `-`, compared without case as ETW
    /// compares names: `netmetrics`, the decimal identifier (above 4, the System
    /// process), the creation time as 16 hexadecimal digits (not zero), the decimal run
    /// number, and the role.
    pub(crate) fn parse(name: &str) -> Option<(u32, u64)> {
        let mut fields = name.split('-');
        let prefix = fields.next()?;
        let pid = fields.next()?;
        let created = fields.next()?;
        let run = fields.next()?;
        let role = fields.next()?;
        if fields.next().is_some() || !prefix.eq_ignore_ascii_case(PREFIX) {
            return None;
        }
        if !ROLES.iter().any(|known| role.eq_ignore_ascii_case(known)) {
            return None;
        }
        let pid = decimal(pid)?;
        decimal(run)?;
        if created.len() != 16 || !created.bytes().all(|digit| digit.is_ascii_hexdigit()) {
            return None;
        }
        let created = u64::from_str_radix(created, 16).ok()?;
        (pid > 4 && created != 0).then_some((pid, created))
    }
}

/// `digits` as a number, when it is ASCII digits and nothing else. `str::parse` alone
/// would also accept a leading `+`.
fn decimal(digits: &str) -> Option<u32> {
    if digits.is_empty() || !digits.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The three session names of one [`crate::WindowsBackend`] run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SessionNames {
    kernel: String,
    dns: String,
    process: String,
    tcpip: String,
}

impl SessionNames {
    /// The names of a new run by `owner`. Each call takes the next run number, so two
    /// collectors in one process get different names, and one run keeps its names for
    /// every retry it makes.
    pub(crate) fn for_run(owner: SessionOwnerId) -> Self {
        static NEXT_RUN: AtomicU32 = AtomicU32::new(0);
        Self::new(owner, NEXT_RUN.fetch_add(1, Ordering::Relaxed))
    }

    /// At most 57 ASCII characters each, well inside the 200 `ferrisetw` 1.2 accepts.
    pub(crate) fn new(owner: SessionOwnerId, run: u32) -> Self {
        let SessionOwnerId { pid, created } = owner;
        let name = |role: &str| format!("{PREFIX}-{pid}-{created:016x}-{run}-{role}");
        Self {
            kernel: name(KERNEL_ROLE),
            dns: name(DNS_ROLE),
            process: name(PROCESS_ROLE),
            tcpip: name(TCPIP_ROLE),
        }
    }

    pub(crate) fn kernel(&self) -> &str {
        &self.kernel
    }

    pub(crate) fn dns(&self) -> &str {
        &self.dns
    }

    pub(crate) fn process(&self) -> &str {
        &self.process
    }

    pub(crate) fn tcpip(&self) -> &str {
        &self.tcpip
    }
}

#[cfg(test)]
mod tests {
    use super::{SessionNames, SessionOwnerId};

    const OWNER: SessionOwnerId = SessionOwnerId {
        pid: 4_242,
        created: 0x01dc_6f3a_9b2c_4d5e,
    };

    #[test]
    fn every_role_names_its_owner() {
        let names = SessionNames::new(OWNER, 7);
        assert_eq!(names.kernel(), "netmetrics-4242-01dc6f3a9b2c4d5e-7-kernel");
        assert_eq!(names.dns(), "netmetrics-4242-01dc6f3a9b2c4d5e-7-dns");
        assert_eq!(
            names.process(),
            "netmetrics-4242-01dc6f3a9b2c4d5e-7-process"
        );
        assert_eq!(names.tcpip(), "netmetrics-4242-01dc6f3a9b2c4d5e-7-tcpip");
        for name in [names.kernel(), names.dns(), names.process(), names.tcpip()] {
            assert_eq!(
                SessionOwnerId::parse(name),
                Some((OWNER.pid, OWNER.created))
            );
            assert_eq!(
                SessionOwnerId::parse(&name.to_ascii_uppercase()),
                Some((OWNER.pid, OWNER.created)),
                "ETW compares session names without case"
            );
        }
    }

    #[test]
    fn the_longest_name_is_57_ascii_characters() {
        let owner = SessionOwnerId {
            pid: u32::MAX,
            created: u64::MAX,
        };
        let names = SessionNames::new(owner, u32::MAX);
        assert_eq!(names.process().len(), 57);
        for name in [names.kernel(), names.dns(), names.process(), names.tcpip()] {
            assert!(name.is_ascii() && name.len() <= 57, "{name}");
            assert_eq!(SessionOwnerId::parse(name), Some((u32::MAX, u64::MAX)));
        }
    }

    #[test]
    fn each_run_of_this_process_gets_its_own_names() {
        let owner = SessionOwnerId::current().expect("this process");
        assert_eq!(owner.pid, std::process::id());
        let first = SessionNames::for_run(owner);
        let second = SessionNames::for_run(owner);
        let all = [
            first.kernel(),
            first.dns(),
            first.process(),
            second.kernel(),
            second.dns(),
            second.process(),
        ];
        for (index, name) in all.iter().enumerate() {
            assert_eq!(
                SessionOwnerId::parse(name),
                Some((owner.pid, owner.created))
            );
            assert!(!all[..index].contains(name), "{name} is used twice");
        }
    }

    #[test]
    fn names_of_earlier_versions_and_of_other_programs_never_parse() {
        for name in [
            // What earlier versions named their sessions.
            "netmetrics",
            "netmetrics-dns",
            "netmetrics-process-0123456789abcdef",
            "netmetrics-Antiwire-Net",
            "netmetrics-Antiwire-Net-dns",
            "netmetrics-kernel-test-4242",
            // Other programs' sessions.
            "",
            "NT Kernel Logger",
            "Circular Kernel Context Logger",
            "EventLog-System",
            "DiagLog",
            "8696EAC4-1288-4288-A4EE-49EE431B0AD9",
            "other-4242-01dc6f3a9b2c4d5e-7-kernel",
            "netmetrics2-4242-01dc6f3a9b2c4d5e-7-kernel",
        ] {
            assert_eq!(SessionOwnerId::parse(name), None, "{name:?}");
        }
    }

    #[test]
    fn a_name_that_is_nearly_right_never_parses() {
        for name in [
            // Too few or too many fields.
            "netmetrics-4242-01dc6f3a9b2c4d5e-7",
            "netmetrics-4242-01dc6f3a9b2c4d5e-kernel",
            "netmetrics-4242-01dc6f3a9b2c4d5e-7-kernel-",
            "netmetrics-4242-01dc6f3a9b2c4d5e-7-kernel-x",
            "netmetrics-4242-01dc6f3a9b2c4d5e--7-kernel",
            "-netmetrics-4242-01dc6f3a9b2c4d5e-7-kernel",
            // The System Idle Process, the System process, and what lies between.
            "netmetrics-0-01dc6f3a9b2c4d5e-7-kernel",
            "netmetrics-4-01dc6f3a9b2c4d5e-7-kernel",
            "netmetrics-3-01dc6f3a9b2c4d5e-7-kernel",
            // An identifier that is not plain decimal digits, or does not fit.
            "netmetrics--01dc6f3a9b2c4d5e-7-kernel",
            "netmetrics-+4242-01dc6f3a9b2c4d5e-7-kernel",
            "netmetrics-0x1092-01dc6f3a9b2c4d5e-7-kernel",
            "netmetrics-4242 -01dc6f3a9b2c4d5e-7-kernel",
            "netmetrics- 4242-01dc6f3a9b2c4d5e-7-kernel",
            "netmetrics-\u{ff14}\u{ff12}\u{ff14}\u{ff12}-01dc6f3a9b2c4d5e-7-kernel",
            "netmetrics-4294967296-01dc6f3a9b2c4d5e-7-kernel",
            // A creation time that is not exactly 16 hexadecimal digits, or is zero.
            "netmetrics-4242-1dc6f3a9b2c4d5e-7-kernel",
            "netmetrics-4242-001dc6f3a9b2c4d5e-7-kernel",
            "netmetrics-4242-01dc6f3a9b2c4d5g-7-kernel",
            "netmetrics-4242-+1dc6f3a9b2c4d5e-7-kernel",
            "netmetrics-4242-0000000000000000-7-kernel",
            "netmetrics-4242--7-kernel",
            // A run number that is not plain decimal digits, or does not fit.
            "netmetrics-4242-01dc6f3a9b2c4d5e--kernel",
            "netmetrics-4242-01dc6f3a9b2c4d5e-+7-kernel",
            "netmetrics-4242-01dc6f3a9b2c4d5e-7a-kernel",
            "netmetrics-4242-01dc6f3a9b2c4d5e-4294967296-kernel",
            // A role this crate does not start.
            "netmetrics-4242-01dc6f3a9b2c4d5e-7-",
            "netmetrics-4242-01dc6f3a9b2c4d5e-7-kernels",
            "netmetrics-4242-01dc6f3a9b2c4d5e-7-flow",
            "netmetrics-4242-01dc6f3a9b2c4d5e-7-kernel ",
            "netmetrics-4242-01dc6f3a9b2c4d5e-7-kernel\0",
        ] {
            assert_eq!(SessionOwnerId::parse(name), None, "{name:?}");
        }
        // The same checks accept the first identifier above the System process.
        assert_eq!(
            SessionOwnerId::parse("netmetrics-8-0000000000000001-0-dns"),
            Some((8, 1))
        );
    }
}
