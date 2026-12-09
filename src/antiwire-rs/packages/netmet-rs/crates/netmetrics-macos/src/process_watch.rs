//! Process descriptions from libproc, and exec and exit notifications from kqueue.

use crate::processes::{ProcessChange, ProcessDescription, ProcessSource, Watch};
use libc::c_int;
use netmetrics_sys::c_str_lossy;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

/// Notifications taken from the queue in one call.
const EVENT_BATCH: usize = 32;
/// [`EVENT_BATCH`] as kevent(2) takes the length of its event list, `nevents`.
const EVENT_BATCH_LEN: c_int = 32;
const _: () = assert!(EVENT_BATCH_LEN as usize == EVENT_BATCH);

/// A `struct kevent` that describes nothing, for the slots of an event list before
/// kevent(2) fills them: every field is an integer or a pointer, and each is zero.
const EMPTY_EVENT: libc::kevent = libc::kevent {
    ident: 0,
    filter: 0,
    flags: 0,
    fflags: 0,
    data: 0,
    udata: ptr::null_mut(),
};

/// The kernel's account of processes: `proc_pidinfo` and `proc_pidpath` describe one, and
/// a kqueue with `EVFILT_PROC` says when a watched one execs or exits.
#[derive(Debug)]
pub(crate) struct KernelProcesses {
    /// `None` when the queue could not be created; exits are then found by polling.
    queue: Option<OwnedFd>,
}

impl KernelProcesses {
    /// Creates the notification queue. Returns the source without one, and the reason,
    /// when kqueue(2) fails.
    #[expect(unsafe_code, reason = "calls kqueue(2)")]
    pub(crate) fn new() -> (Self, Option<io::Error>) {
        // SAFETY: kqueue(2) takes no arguments and returns a new descriptor or -1.
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return (Self { queue: None }, Some(io::Error::last_os_error()));
        }
        // SAFETY: the successful `kqueue` call returned a new descriptor nothing else owns.
        let queue = unsafe { OwnedFd::from_raw_fd(fd) };
        (Self { queue: Some(queue) }, None)
    }

    /// The descriptor that becomes readable when a watched process execs or exits, or -1,
    /// which poll(2) ignores, when there is no queue.
    pub(crate) fn readiness_fd(&self) -> RawFd {
        self.queue.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }

    /// Adds or deletes the `EVFILT_PROC` filter for `pid`.
    #[expect(unsafe_code, reason = "calls kevent(2)")]
    fn change(&self, pid: u32, flags: u16) -> io::Result<()> {
        let queue = self
            .queue
            .as_ref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
        let change = libc::kevent {
            ident: usize::try_from(pid).map_err(io::Error::other)?,
            filter: libc::EVFILT_PROC,
            flags,
            fflags: libc::NOTE_EXIT | libc::NOTE_EXEC,
            data: 0,
            udata: ptr::null_mut(),
        };
        // SAFETY: `change` is one initialized `struct kevent`, the event list is empty, and
        // `queue` is an open kqueue. With no room for an `EV_ERROR` event, kevent(2)
        // reports a failed change by returning -1 with `errno` set.
        let result = unsafe {
            libc::kevent(
                queue.as_raw_fd(),
                &raw const change,
                1,
                ptr::null_mut(),
                0,
                ptr::null(),
            )
        };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl ProcessSource for KernelProcesses {
    fn describe(&self, pid: u32) -> Option<ProcessDescription> {
        let (start_ts, name) = process_start_and_name(pid)?;
        Some(ProcessDescription {
            start_ts,
            name,
            executable: process_path(pid).unwrap_or_default(),
        })
    }

    /// kqueue(2): `EVFILT_PROC` takes the PID as the identifier and reports the events in
    /// `fflags`; adding it for a process that does not exist fails with `ESRCH`.
    fn watch(&mut self, pid: u32) -> Watch {
        match self.change(pid, libc::EV_ADD) {
            Ok(()) => Watch::Watching,
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Watch::Gone,
            Err(_) => Watch::Unavailable,
        }
    }

    fn unwatch(&mut self, pid: u32) {
        // The filter is already gone if the process exited, which is the only failure.
        let _ = self.change(pid, libc::EV_DELETE);
    }

    #[expect(unsafe_code, reason = "calls kevent(2)")]
    fn take_changes(&mut self) -> Vec<(u32, ProcessChange)> {
        let Some(queue) = &self.queue else {
            return Vec::new();
        };
        let mut changes = Vec::new();
        let mut events = [EMPTY_EVENT; EVENT_BATCH];
        let no_wait = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        loop {
            // SAFETY: kevent(2): "nevents determines the size of eventlist", and kevent
            // "returns the number of events placed in the eventlist, up to the value given
            // by nevents". `events` is writable for `EVENT_BATCH_LEN` entries, which the
            // const assertion above makes its length. The change list is empty, `no_wait`
            // is a zero timeout, which "effect[s] a poll", and `queue` is an open kqueue
            // for as long as it is borrowed. A count below zero is a failure, after which
            // nothing is read from `events`.
            let count = unsafe {
                libc::kevent(
                    queue.as_raw_fd(),
                    ptr::null(),
                    0,
                    events.as_mut_ptr(),
                    EVENT_BATCH_LEN,
                    &raw const no_wait,
                )
            };
            let Ok(count) = usize::try_from(count) else {
                break;
            };
            for event in events.iter().take(count) {
                // `struct kevent` is packed, so its fields are copied out before use.
                let (ident, filter, fflags) = (event.ident, event.filter, event.fflags);
                let Ok(pid) = u32::try_from(ident) else {
                    continue;
                };
                if filter != libc::EVFILT_PROC {
                    continue;
                }
                // An exit ends the process whatever else happened to it since the last
                // call; its filter is removed with it.
                if fflags & libc::NOTE_EXIT != 0 {
                    changes.push((pid, ProcessChange::Exited));
                } else if fflags & libc::NOTE_EXEC != 0 {
                    changes.push((pid, ProcessChange::Replaced));
                }
            }
            if count < EVENT_BATCH {
                break;
            }
        }
        changes
    }
}

/// When `pid` started, in Unix epoch milliseconds, and its short name, `pbi_comm`, or `None`
/// once it has exited. A zombie has exited: it only waits for its parent to collect it.
#[expect(unsafe_code, reason = "calls proc_pidinfo")]
fn process_start_and_name(pid: u32) -> Option<(u64, String)> {
    let pid = i32::try_from(pid).ok()?;
    let mut info = mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = c_int::try_from(mem::size_of::<libc::proc_bsdinfo>()).ok()?;
    // SAFETY: `info` points to a buffer of `size` bytes for the requested
    // PROC_PIDTBSDINFO structure. A full-size return initializes the buffer.
    let bytes = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if bytes != size {
        return None;
    }
    // SAFETY: proc_pidinfo returned the full size of `proc_bsdinfo`.
    let info = unsafe { info.assume_init() };
    if info.pbi_status == libc::SZOMB {
        return None;
    }
    let start_ms = info
        .pbi_start_tvsec
        .saturating_mul(1_000)
        .saturating_add(info.pbi_start_tvusec / 1_000);
    // Up to `MAXCOMLEN` bytes, ended by a NUL when shorter.
    let name = info
        .pbi_comm
        .map(|byte| u8::from_ne_bytes(byte.to_ne_bytes()));
    Some((start_ms, c_str_lossy(&name).into_owned()))
}

/// The executable `pid` is running, from `proc_pidpath`. `libproc.h` in the macOS SDK
/// declares it: it writes the path into a buffer of at most `PROC_PIDPATHINFO_MAXSIZE`
/// bytes and returns the path's length, or zero on failure.
#[expect(unsafe_code, reason = "calls proc_pidpath")]
fn process_path(pid: u32) -> Option<String> {
    const BUFFER_LEN: usize = 4 * 1024;
    const _: () = assert!(BUFFER_LEN == libc::PROC_PIDPATHINFO_MAXSIZE as usize);
    let pid = i32::try_from(pid).ok()?;
    let mut buffer = [0_u8; BUFFER_LEN];
    // SAFETY: `buffer` is writable for the length passed, which is the largest
    // `proc_pidpath` accepts, and it writes no more than that.
    let length = unsafe {
        libc::proc_pidpath(
            pid,
            buffer.as_mut_ptr().cast(),
            u32::try_from(BUFFER_LEN).ok()?,
        )
    };
    let length = usize::try_from(length).ok().filter(|length| *length > 0)?;
    Some(String::from_utf8_lossy(buffer.get(..length)?).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command};
    use std::time::{Duration, Instant};

    /// How long a test waits for the kernel to report what a child did.
    const WAIT: Duration = Duration::from_secs(10);

    /// A child process that is killed and collected when the test ends, whatever it asserts.
    struct Running(Child);

    impl Running {
        fn spawn(program: &str, arguments: &[&str]) -> Self {
            Self(
                Command::new(program)
                    .args(arguments)
                    .spawn()
                    .expect("start a child"),
            )
        }

        fn pid(&self) -> u32 {
            self.0.id()
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// The changes the queue reports for `pid` until `done` accepts them or [`WAIT`] passes.
    fn changes_of(
        processes: &mut KernelProcesses,
        pid: u32,
        done: impl Fn(&[ProcessChange]) -> bool,
    ) -> Vec<ProcessChange> {
        let deadline = Instant::now() + WAIT;
        let mut seen = Vec::new();
        while !done(&seen) && Instant::now() < deadline {
            seen.extend(
                processes
                    .take_changes()
                    .into_iter()
                    .filter(|(changed, _)| *changed == pid)
                    .map(|(_, change)| change),
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        seen
    }

    #[test]
    fn this_process_is_described_by_its_start_and_its_executable() {
        let (processes, error) = KernelProcesses::new();
        assert!(error.is_none(), "{error:?}");
        assert!(processes.readiness_fd() >= 0);
        let description = processes
            .describe(std::process::id())
            .expect("this process is running");
        assert!(description.start_ts > 0);
        let executable = std::env::current_exe().expect("this executable");
        assert_eq!(
            std::fs::canonicalize(&description.executable).expect("the described path"),
            std::fs::canonicalize(executable).expect("this executable's path")
        );
    }

    /// The kernel reports the exit of a watched child, and a child that has exited and
    /// been collected is neither described nor watched.
    #[test]
    fn a_watched_child_is_reported_exited_and_then_is_gone() {
        let (mut processes, _) = KernelProcesses::new();
        let mut child = Running::spawn("/bin/sleep", &["30"]);
        let pid = child.pid();
        assert_eq!(processes.watch(pid), Watch::Watching);
        child.0.kill().expect("kill the child");
        child.0.wait().expect("collect the child");

        let changes = changes_of(&mut processes, pid, |seen| {
            seen.contains(&ProcessChange::Exited)
        });
        assert!(changes.contains(&ProcessChange::Exited), "{changes:?}");
        assert_eq!(processes.describe(pid), None);
        assert_eq!(processes.watch(pid), Watch::Gone);
    }

    /// A child that has exited and not been collected is a zombie, which has exited.
    #[test]
    fn a_child_that_exited_and_was_not_collected_is_not_described() {
        let (processes, _) = KernelProcesses::new();
        let mut child = Running::spawn("/bin/sleep", &["30"]);
        let pid = child.pid();
        assert!(processes.describe(pid).is_some(), "the child is running");
        child.0.kill().expect("kill the child");
        let deadline = Instant::now() + WAIT;
        while processes.describe(pid).is_some() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(processes.describe(pid), None);
    }

    /// A shell that replaces itself with another program keeps its PID and start time,
    /// and the kernel reports the exec. macOS's `/bin/sh` first replaces itself with the
    /// shell it stands for, which is reported the same way when the watch began before it.
    #[test]
    fn a_watched_child_that_execs_is_reported_replaced() {
        let (mut processes, _) = KernelProcesses::new();
        let child = Running::spawn("/bin/sh", &["-c", "/bin/sleep 1; exec /bin/sleep 30"]);
        let pid = child.pid();
        let before = processes.describe(pid).expect("the shell is running");
        assert_eq!(processes.watch(pid), Watch::Watching);

        let runs_sleep = |processes: &KernelProcesses| {
            processes
                .describe(pid)
                .is_some_and(|program| program.executable == "/bin/sleep")
        };
        let deadline = Instant::now() + WAIT;
        let mut changes = Vec::new();
        while (changes.is_empty() || !runs_sleep(&processes)) && Instant::now() < deadline {
            changes.extend(changes_of(&mut processes, pid, |seen| !seen.is_empty()));
        }
        assert!(!changes.is_empty(), "the exec is reported");
        assert!(
            changes
                .iter()
                .all(|change| *change == ProcessChange::Replaced),
            "{changes:?}"
        );
        let after = processes.describe(pid).expect("the program is running");
        assert_eq!(after.start_ts, before.start_ts);
        assert_eq!(after.executable, "/bin/sleep");

        processes.unwatch(pid);
    }

    /// Without a queue nothing can be watched, and nothing is reported.
    #[test]
    fn without_a_queue_a_process_cannot_be_watched() {
        let mut processes = KernelProcesses { queue: None };
        assert_eq!(processes.readiness_fd(), -1);
        assert_eq!(processes.watch(std::process::id()), Watch::Unavailable);
        assert_eq!(processes.take_changes(), []);
    }
}
