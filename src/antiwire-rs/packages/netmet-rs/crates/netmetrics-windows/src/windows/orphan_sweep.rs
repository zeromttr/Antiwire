//! Stops the ETW sessions that collectors which have exited left running.
//!
//! A session belongs to the system, not to the process that started it: it "remains
//! active until the session is stopped, the computer is restarted, an I/O error occurs"
//! (<https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-starttracew>). A
//! collector that dies without stopping its sessions leaves them holding their buffers and
//! a system session slot each. Every session name says which process started it
//! (see [`crate::session_names`]), so any collector can tell such an orphan from a session
//! in use, and stop it.

use super::session::{EtwError, list_sessions, stop_session};
use crate::process_image::process_creation_time;
use crate::session_names::SessionOwnerId;
use netmetrics_sys::BackendError;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::ProcessStatus::K32EnumProcesses;

/// Process identifiers the first `K32EnumProcesses` call makes room for.
const FIRST_PROCESS_CAPACITY: usize = 1024;
/// The most process identifiers a call is given room for: 4 MiB of them.
const MAX_PROCESS_CAPACITY: usize = 1 << 20;

/// Starts a trace with `start`. When ETW has no session slot left for it, stops the
/// sessions dead collectors left behind and, if that stopped any, starts once more.
///
/// Any other failure is returned as it is, without a sweep: a caller that may not start a
/// session, or runs where none can start, stops nobody's sessions. A failure is reported
/// under `source`, with the kind of the last attempt's error.
pub(super) fn start_sweeping_orphans<T>(
    source: &str,
    start: impl FnMut() -> Result<T, EtwError>,
) -> Result<T, BackendError> {
    start_sweeping_with(source, start, sweep_orphaned_sessions)
}

/// [`start_sweeping_orphans`] with the sweep passed in. `sweep` returns how many sessions
/// it stopped.
fn start_sweeping_with<T>(
    source: &str,
    mut start: impl FnMut() -> Result<T, EtwError>,
    sweep: impl FnOnce() -> usize,
) -> Result<T, BackendError> {
    let first = match start() {
        Ok(trace) => return Ok(trace),
        Err(error) if error.is_out_of_session_slots() => error,
        Err(error) => return Err(error.into_backend_error(source)),
    };
    if sweep() == 0 {
        return Err(first.into_backend_error(source));
    }
    start().map_err(|retry| {
        BackendError::new(
            retry.kind(),
            source,
            format!(
                "{}; retry after stopping orphaned sessions: {}",
                first.detail(),
                retry.detail()
            ),
        )
    })
}

/// Stops every session of this crate whose owning process has exited, and returns how
/// many it stopped. A session is left running whenever its owner cannot be proved dead,
/// and nothing is stopped when either list below cannot be read in full.
///
/// Call it only once ETW has shown that this process may control sessions here: after one
/// of its own sessions started, or when a start failed for want of a slot.
pub(super) fn sweep_orphaned_sessions() -> usize {
    let Some(own) = SessionOwnerId::current() else {
        return 0;
    };
    // Sessions first, processes second. A session in the first list was started by a
    // process that was running then. If that process is still running, the later process
    // list has its identifier, so an identifier missing from it proves the owner exited.
    // The other order would not: a collector that started between the two lists would be
    // missing from the process list while its session was in the session list, and would
    // be stopped while in use.
    let Ok(sessions) = list_sessions() else {
        return 0;
    };
    let candidates = sessions_of_other_owners(sessions, own);
    if candidates.is_empty() {
        return 0;
    }
    let Some(pids) = process_ids() else {
        return 0;
    };
    orphaned_sessions(candidates, &pids, own)
        .iter()
        // Another collector may have stopped it first; that and any other failure leave
        // at worst an orphan for the next sweep.
        .filter(|name| stop_session(name) == ERROR_SUCCESS.0)
        .count()
}

/// The names among `candidates` whose owner has certainly exited. `pids` lists the running
/// processes, and was taken after the sessions were listed.
///
/// A complete process list has this process's own identifier in it. One without it was
/// cut short, or is not a process list at all, and every running collector missing from
/// it would look as if it had exited. Such a list proves nothing, so no session is an
/// orphan by it.
fn orphaned_sessions(
    candidates: Vec<(String, (u32, u64))>,
    pids: &[u32],
    own: SessionOwnerId,
) -> Vec<String> {
    if !pids.contains(&own.pid) {
        return Vec::new();
    }
    candidates
        .into_iter()
        .filter(|(_, owner)| owner_has_exited(pids, *owner))
        .map(|(name, _)| name)
        .collect()
}

/// The sessions in `sessions` that carry this crate's names and belong to another owner
/// than `own`, each with the identifier and creation time its name gives.
///
/// The whole owner is compared, not the identifier alone: a session left by an earlier
/// process that had this process's identifier is another owner's, and a candidate.
fn sessions_of_other_owners(
    sessions: Vec<String>,
    own: SessionOwnerId,
) -> Vec<(String, (u32, u64))> {
    sessions
        .into_iter()
        .filter_map(|name| {
            let owner = SessionOwnerId::parse(&name)?;
            (owner != (own.pid, own.created)).then_some((name, owner))
        })
        .collect()
}

/// Whether the process with identifier `pid`, created at `created`, has certainly exited.
/// `pids` is a complete list of the running processes, taken after that process was known
/// to run.
fn owner_has_exited(pids: &[u32], (pid, created): (u32, u64)) -> bool {
    if !pids.contains(&pid) {
        return true;
    }
    // The identifier is in use. Another creation time means a later process was given
    // it, so the owner is gone. The same one means the owner runs. A process that cannot
    // be opened or read proves neither, and counts as running: `OpenProcess` documents no
    // error that means "no such process"
    // (<https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess>).
    process_creation_time(pid).is_some_and(|actual| actual != created)
}

/// The identifier of every process on the system, or `None` when the list cannot be shown
/// to be complete.
fn process_ids() -> Option<Vec<u32>> {
    process_ids_within(FIRST_PROCESS_CAPACITY, MAX_PROCESS_CAPACITY)
}

/// The buffer sizes [`process_ids_within`] tries in turn, in identifiers: `first`, raised
/// to one and lowered to `ceiling` where it lies outside them, then twice the last, until
/// `ceiling` has been tried. None when `ceiling` is zero.
fn capacities(first: usize, ceiling: usize) -> impl Iterator<Item = usize> {
    let start = (ceiling > 0).then(|| first.clamp(1, ceiling));
    std::iter::successors(start, move |&capacity| {
        (capacity < ceiling).then(|| capacity.saturating_mul(2).min(ceiling))
    })
}

/// [`process_ids`], starting with room for `first` identifiers and never asking for more
/// than `ceiling`.
///
/// `K32EnumProcesses`
/// (<https://learn.microsoft.com/windows/win32/api/psapi/nf-psapi-enumprocesses>) takes
/// and returns sizes in bytes, and reports a short buffer in no other way than by filling
/// it: "There is no indication given when the buffer is too small to store all process
/// identifiers. Therefore, if lpcbNeeded equals cb, consider retrying the call with a
/// larger array." A list cut short would make running processes look as if they had
/// exited, so a full buffer is never accepted, and neither is an empty list: this process
/// at least is running.
#[expect(unsafe_code, reason = "calls K32EnumProcesses")]
fn process_ids_within(first: usize, ceiling: usize) -> Option<Vec<u32>> {
    for capacity in capacities(first, ceiling) {
        let mut pids = vec![0_u32; capacity];
        let bytes = u32::try_from(capacity.checked_mul(size_of::<u32>())?).ok()?;
        let mut returned = 0_u32;
        // SAFETY: `pids` is a live, writable array of `capacity` identifiers, and `bytes`
        // is its size in bytes, which is the most the call writes. `returned` is a live
        // `u32`.
        let listed = unsafe { K32EnumProcesses(pids.as_mut_ptr(), bytes, &raw mut returned) };
        if !listed.as_bool() {
            return None;
        }
        let entry = u32::try_from(size_of::<u32>()).ok()?;
        if returned == 0 || !returned.is_multiple_of(entry) {
            return None;
        }
        if returned < bytes {
            let count = usize::try_from(returned / entry).ok()?;
            pids.truncate(count.min(capacity));
            return Some(pids);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_names::{ROLES, SessionNames};
    use crate::windows::WindowsBackend;
    use crate::windows::fallback::IP_HELPER_SOURCE;
    use crate::windows::{process_trace, tcpip_trace};
    use ferrisetw::native::EvntraceNativeError;
    use ferrisetw::trace::TraceError;
    use netmetrics_core::DegradeReason;
    use netmetrics_sys::{
        Backend, BackendConfig, BackendErrorKind, BackendEvent, EventSink, StopFlag,
    };
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Lines, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_NO_SYSTEM_RESOURCES};

    fn native_error(code: windows::Win32::Foundation::WIN32_ERROR) -> EtwError {
        // What ferrisetw 1.2.0 builds for a failed `StartTraceW` or `EnableTraceEx2`.
        EtwError::Native(TraceError::EtwNativeError(EvntraceNativeError::IoError(
            std::io::Error::from_raw_os_error(code.to_hresult().0),
        )))
    }

    #[test]
    fn only_the_out_of_slots_error_asks_for_a_sweep() {
        assert!(native_error(ERROR_NO_SYSTEM_RESOURCES).is_out_of_session_slots());
        assert!(!native_error(ERROR_ACCESS_DENIED).is_out_of_session_slots());
        // The Win32 code itself is not what ferrisetw reports.
        assert!(
            !EtwError::Native(TraceError::EtwNativeError(EvntraceNativeError::IoError(
                std::io::Error::from_raw_os_error(1450),
            )))
            .is_out_of_session_slots()
        );
        assert!(
            !EtwError::Native(TraceError::EtwNativeError(
                EvntraceNativeError::AlreadyExist
            ))
            .is_out_of_session_slots()
        );
        assert!(!EtwError::Native(TraceError::InvalidTraceName).is_out_of_session_slots());
        assert!(!EtwError::Worker("no thread".to_owned()).is_out_of_session_slots());
    }

    /// Runs [`start_sweeping_with`] over `starts`, one result for each attempt, with a sweep
    /// that stops `swept` sessions. Returns the result, the attempts made and the sweeps
    /// run.
    fn start_with(
        starts: Vec<Result<u8, EtwError>>,
        swept: usize,
    ) -> (Result<u8, BackendError>, usize, usize) {
        let attempts = Cell::new(0_usize);
        let sweeps = Cell::new(0_usize);
        let mut starts = starts.into_iter();
        let result = start_sweeping_with(
            "test ETW",
            || {
                attempts.set(attempts.get() + 1);
                starts.next().expect("no further start was expected")
            },
            || {
                sweeps.set(sweeps.get() + 1);
                swept
            },
        );
        (result, attempts.get(), sweeps.get())
    }

    #[test]
    fn a_start_that_succeeds_or_fails_for_another_reason_sweeps_nothing() {
        assert_eq!(start_with(vec![Ok(7)], 3), (Ok(7), 1, 0));

        let (result, attempts, sweeps) =
            start_with(vec![Err(native_error(ERROR_ACCESS_DENIED))], 3);
        assert_eq!(
            result.map_err(|error| error.kind),
            Err(BackendErrorKind::PermissionDenied)
        );
        assert_eq!(
            (attempts, sweeps),
            (1, 0),
            "an unelevated collector never sweeps"
        );

        let (result, attempts, sweeps) =
            start_with(vec![Err(EtwError::Worker("no thread".to_owned()))], 3);
        assert_eq!(
            result,
            Err(BackendError::new(
                BackendErrorKind::SessionLost,
                "test ETW",
                "no thread"
            ))
        );
        assert_eq!((attempts, sweeps), (1, 0));
    }

    #[test]
    fn a_start_out_of_slots_is_retried_once_and_only_after_a_sweep_stopped_a_session() {
        let out_of_slots = || Err(native_error(ERROR_NO_SYSTEM_RESOURCES));

        let (result, attempts, sweeps) = start_with(vec![out_of_slots()], 0);
        assert!(result.is_err());
        assert_eq!((attempts, sweeps), (1, 1), "nothing was freed, so no retry");

        assert_eq!(start_with(vec![out_of_slots(), Ok(9)], 2), (Ok(9), 2, 1));

        let (result, attempts, sweeps) = start_with(vec![out_of_slots(), out_of_slots()], 1);
        let error = result.expect_err("both attempts failed");
        assert_eq!(error.kind, BackendErrorKind::SessionLost);
        assert!(
            error
                .detail
                .contains("retry after stopping orphaned sessions"),
            "{error:?}"
        );
        assert_eq!(
            (attempts, sweeps),
            (2, 1),
            "one retry, never a second sweep"
        );

        // The retry's error says what kind of failure it was.
        let (result, ..) = start_with(
            vec![out_of_slots(), Err(native_error(ERROR_ACCESS_DENIED))],
            1,
        );
        assert_eq!(
            result.map_err(|error| error.kind),
            Err(BackendErrorKind::PermissionDenied)
        );
    }

    #[test]
    fn only_another_owners_sessions_are_candidates() {
        let own = SessionOwnerId {
            pid: 4_242,
            created: 0x01dc_6f3a_9b2c_4d5e,
        };
        let earlier_process_with_this_pid = SessionOwnerId {
            created: own.created - 1,
            ..own
        };
        let other = SessionOwnerId {
            pid: 9_000,
            created: 0x01dc_0000_0000_0001,
        };
        let mine = SessionNames::new(own, 0);
        let reused = SessionNames::new(earlier_process_with_this_pid, 3);
        let theirs = SessionNames::new(other, 1);
        let sessions = [
            "NT Kernel Logger",
            "netmetrics",
            "netmetrics-dns",
            "netmetrics-process-0123456789abcdef",
            mine.kernel(),
            mine.dns(),
            mine.process(),
            reused.kernel(),
            theirs.dns(),
            "NETMETRICS-9000-01DC000000000001-1-PROCESS",
        ]
        .map(str::to_owned)
        .to_vec();

        assert_eq!(
            sessions_of_other_owners(sessions, own),
            [
                (
                    reused.kernel().to_owned(),
                    (own.pid, earlier_process_with_this_pid.created)
                ),
                (theirs.dns().to_owned(), (other.pid, other.created)),
                (
                    "NETMETRICS-9000-01DC000000000001-1-PROCESS".to_owned(),
                    (other.pid, other.created)
                ),
            ]
        );
    }

    #[test]
    fn the_process_list_is_complete_from_a_tiny_first_buffer() {
        let grown = process_ids_within(1, MAX_PROCESS_CAPACITY).expect("a complete list");
        let direct = process_ids().expect("a complete list");
        for pids in [&grown, &direct] {
            assert!(pids.contains(&std::process::id()), "this process is listed");
            assert!(pids.contains(&4), "the System process is listed");
            assert!(pids.len() > 2);
        }
        // Processes start and stop between the two calls, so the lists are compared
        // loosely: one that was cut short at a doubling would be far smaller.
        assert!(
            grown.len() * 2 > direct.len(),
            "{} against {}",
            grown.len(),
            direct.len()
        );
    }

    #[test]
    fn the_buffer_doubles_from_the_first_size_and_never_passes_the_ceiling() {
        let tried = |first, ceiling| capacities(first, ceiling).collect::<Vec<_>>();
        assert_eq!(tried(1, 5), [1, 2, 4, 5]);
        assert_eq!(tried(3, 12), [3, 6, 12]);
        assert_eq!(
            tried(0, 4),
            [1, 2, 4],
            "a buffer holds at least one identifier"
        );
        assert_eq!(tried(2, 2), [2]);
        assert_eq!(
            tried(8, 1),
            [1],
            "a first size above the ceiling is lowered"
        );
        assert_eq!(tried(usize::MAX, 7), [7]);
        assert_eq!(tried(1, 0), Vec::<usize>::new(), "no room to ask with");
        assert_eq!(tried(8, 0), Vec::<usize>::new());
        assert_eq!(
            tried(usize::MAX / 2 + 2, usize::MAX),
            [usize::MAX / 2 + 2, usize::MAX],
            "doubling saturates at the ceiling"
        );
        let production = tried(FIRST_PROCESS_CAPACITY, MAX_PROCESS_CAPACITY);
        assert_eq!(production.first(), Some(&FIRST_PROCESS_CAPACITY));
        assert_eq!(production.last(), Some(&MAX_PROCESS_CAPACITY));
        assert_eq!(production.len(), 11);
    }

    #[test]
    fn a_process_list_that_fills_the_largest_buffer_is_refused() {
        // Every system runs more than two processes, so a buffer of one or two entries is
        // always filled, and a filled buffer may have been cut short. Each call below
        // ends at its ceiling: the test above shows the sizes it tried on the way.
        assert_eq!(process_ids_within(1, 2), None, "one entry, then two");
        assert_eq!(process_ids_within(2, 2), None, "two entries");
        assert_eq!(process_ids_within(8, 1), None, "one entry, not eight");
        assert_eq!(process_ids_within(8, 0), None, "no call at all");
    }

    #[test]
    fn nothing_is_an_orphan_by_a_process_list_without_this_process() {
        let own = SessionOwnerId::current().expect("this process");
        let exited = SessionNames::new(
            SessionOwnerId {
                pid: u32::MAX,
                created: 0x01dc_0000_0000_0001,
            },
            0,
        );
        let reused = SessionNames::new(
            SessionOwnerId {
                created: own.created - 1,
                ..own
            },
            0,
        );
        let candidates = || {
            sessions_of_other_owners(
                vec![exited.kernel().to_owned(), reused.dns().to_owned()],
                own,
            )
        };
        assert_eq!(candidates().len(), 2);

        // With this process in the list, both owners have exited: one identifier is
        // missing, and the other is this process's, which was created at another time.
        assert_eq!(
            orphaned_sessions(candidates(), &[0, 4, own.pid], own),
            [exited.kernel(), reused.dns()]
        );
        // Without it, the same lists prove nothing.
        assert_eq!(
            orphaned_sessions(candidates(), &[0, 4], own),
            Vec::<String>::new()
        );
        assert_eq!(
            orphaned_sessions(candidates(), &[], own),
            Vec::<String>::new()
        );
        assert_eq!(
            orphaned_sessions(Vec::new(), &[0, 4, own.pid], own),
            Vec::<String>::new()
        );
    }

    #[test]
    fn this_process_is_running_and_the_wrong_creation_time_is_a_reused_identifier() {
        let own = SessionOwnerId::current().expect("this process");
        let pids = process_ids().expect("a complete list");
        assert!(!owner_has_exited(&pids, (own.pid, own.created)), "a match");
        assert!(
            owner_has_exited(&pids, (own.pid, own.created - 1)),
            "the identifier is in use by a process created at another time"
        );
        assert!(
            owner_has_exited(&pids, (own.pid, own.created + 1)),
            "the identifier is in use by a process created at another time"
        );
    }

    #[test]
    fn a_process_missing_from_the_list_has_exited_and_one_that_cannot_be_read_has_not() {
        let own = SessionOwnerId::current().expect("this process");
        assert!(
            owner_has_exited(&[0, 4], (own.pid, own.created)),
            "an identifier missing from a complete list"
        );
        // The System process is always listed and is never opened, so nothing can be
        // read about it: that is not proof it exited.
        let pids = process_ids().expect("a complete list");
        assert_eq!(process_creation_time(4), None);
        assert!(!owner_has_exited(&pids, (4, 1)));
    }

    /// Waits for `condition`, checking every 25 ms for up to `timeout`.
    fn eventually(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if condition() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    #[test]
    fn a_reaped_child_has_exited() {
        // A child that waits on its input, so it is still running when it is read.
        let mut child = Command::new("cmd.exe")
            .args(["/D", "/C", "set /p line="])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn a child");
        let pid = child.id();
        let created = process_creation_time(pid).expect("a running child can be read");
        let pids = process_ids().expect("a complete list");
        assert!(pids.contains(&pid));
        assert!(!owner_has_exited(&pids, (pid, created)), "it is running");

        child.kill().expect("kill the child");
        child.wait().expect("reap the child");
        drop(child);

        // Either nothing has the identifier any more, or a new process has it and was
        // created at another time. Windows may hold the process object a moment longer.
        // While another program holds a handle to it, the identifier still opens it and
        // reads its creation time, though the process list no longer has it, so only the
        // list says that it has exited.
        assert!(
            eventually(Duration::from_secs(5), || {
                process_ids().is_some_and(|pids| owner_has_exited(&pids, (pid, created)))
            }),
            "process {pid} still reads as running after it was reaped"
        );
    }

    // The elevated tests below start real ETW sessions. Two of them run a second
    // collector in a child process, which is this test binary running the same test with
    // `CHILD_ENV` set.

    /// Held by each elevated test while it runs its parent side. They sweep, and assert
    /// on which sessions are running, so one would stop or count what another started.
    static ONE_SWEEP_TEST: Mutex<()> = Mutex::new(());

    /// Waits for the other elevated tests of this module. One that failed does not stop
    /// the next from running.
    fn one_sweep_test_at_a_time() -> MutexGuard<'static, ()> {
        ONE_SWEEP_TEST
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    const CHILD_ENV: &str = "NETMETRICS_ORPHAN_SWEEP_CHILD";
    const CHILD_SAYS: &str = "netmetrics-orphan-sweep-child: ";
    const PAYLOAD_LEN: usize = 64 * 1024;

    /// What a running backend has reported.
    #[derive(Default)]
    struct Seen {
        /// Kernel ETW started.
        native: bool,
        /// The backend fell back to IP Helper.
        snapshot_only: bool,
        /// Bytes counted for each port, as either end of a flow.
        bytes: HashMap<u16, u64>,
    }

    /// A [`WindowsBackend`] running on its own thread. Dropping it stops the backend, and
    /// so its sessions, when a failed assertion skips [`RunningBackend::stop`].
    struct RunningBackend {
        stop: StopFlag,
        run: Option<JoinHandle<Result<(), BackendError>>>,
        drain: Option<JoinHandle<()>>,
        seen: Arc<Mutex<Seen>>,
    }

    impl Drop for RunningBackend {
        fn drop(&mut self) {
            self.stop.stop();
            if let Some(run) = self.run.take() {
                let _ = run.join();
            }
            if let Some(drain) = self.drain.take() {
                let _ = drain.join();
            }
        }
    }

    impl RunningBackend {
        /// Starts a backend with DNS on, so it runs every session, and waits until one run
        /// of this process has all of them listed that it did not have before.
        /// Other tests in this process may start sessions of their own meanwhile.
        fn start() -> Self {
            let own = SessionOwnerId::current().expect("this process");
            let own = (own.pid, own.created);
            let before = sessions_of(own);
            let (sink, receiver) = EventSink::channel(65_536);
            let stop = StopFlag::new();
            let seen = Arc::new(Mutex::new(Seen::default()));
            let config = BackendConfig {
                poll_interval_ms: 250,
                dns_hints: true,
                ignore_loopback: false,
            };
            let run = {
                let stop = stop.clone();
                thread::spawn(move || WindowsBackend.run(&config, sink, stop))
            };
            let drain = {
                let seen = Arc::clone(&seen);
                thread::spawn(move || {
                    for event in receiver {
                        let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
                        match event {
                            BackendEvent::Restored { source } if source == IP_HELPER_SOURCE => {
                                seen.native = true;
                            }
                            BackendEvent::Degraded(DegradeReason::SnapshotOnly { .. }) => {
                                seen.snapshot_only = true;
                            }
                            BackendEvent::Bytes { key, delta, .. } => {
                                let total = delta.sent.saturating_add(delta.received);
                                for port in [key.local_port, key.remote_port] {
                                    let counted = seen.bytes.entry(port).or_default();
                                    *counted = counted.saturating_add(total);
                                }
                            }
                            _ => {}
                        }
                    }
                })
            };
            let backend = Self {
                stop,
                run: Some(run),
                drain: Some(drain),
                seen,
            };
            let started = eventually(Duration::from_secs(15), || {
                let (native, snapshot_only) = {
                    let seen = backend.seen();
                    (seen.native, seen.snapshot_only)
                };
                assert!(
                    !snapshot_only,
                    "kernel ETW did not start: run this ignored test from an elevated shell"
                );
                // A name ends `-<run>-<role>`, and the sessions of a run share its number.
                let mut sessions_of_run = HashMap::<String, usize>::new();
                for name in sessions_of(own) {
                    if let Some(run) = name.rsplit('-').nth(1)
                        && !before.contains(&name)
                    {
                        *sessions_of_run.entry(run.to_owned()).or_default() += 1;
                    }
                }
                native
                    && sessions_of_run
                        .values()
                        .any(|sessions| *sessions == sessions_per_collector())
            });
            assert!(
                started,
                "no run of this process started {} sessions: before {before:?}, now {:?}",
                sessions_per_collector(),
                sessions_of(own)
            );
            backend
        }

        fn seen(&self) -> MutexGuard<'_, Seen> {
            self.seen.lock().unwrap_or_else(PoisonError::into_inner)
        }

        /// Sends [`PAYLOAD_LEN`] bytes over a loopback connection and waits for the
        /// backend to count them. Returns what it counted for the connection.
        fn count_a_transfer(&self) -> u64 {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
            let address = listener.local_addr().expect("server address");
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept");
                std::io::copy(&mut stream, &mut std::io::sink()).expect("read the payload");
            });
            let mut client = TcpStream::connect(address).expect("connect");
            let port = client.local_addr().expect("client address").port();
            client
                .write_all(&vec![7_u8; PAYLOAD_LEN])
                .expect("write the payload");
            drop(client);
            server.join().expect("server");
            let counted = || self.seen().bytes.get(&port).copied().unwrap_or(0);
            eventually(Duration::from_secs(8), || counted() >= PAYLOAD_LEN as u64);
            counted()
        }

        /// Stops the backend, which stops its sessions, and checks that it ran and
        /// stopped cleanly.
        fn stop(mut self) {
            self.stop.stop();
            let run = self.run.take().expect("a running backend");
            let drain = self.drain.take().expect("a running backend");
            run.join()
                .expect("backend thread")
                .expect("the backend stops cleanly");
            drain.join().expect("drain thread");
            assert!(
                !self.seen().snapshot_only,
                "the backend fell back to IP Helper"
            );
        }
    }

    /// How many sessions a collector with DNS on runs on this system: one for each role,
    /// but TCPIP's below the build it starts on.
    fn sessions_per_collector() -> usize {
        ROLES.len() - usize::from(!tcpip_trace::runs_on_this_system())
    }

    /// The running sessions whose names say `owner` started them.
    fn sessions_of(owner: (u32, u64)) -> Vec<String> {
        list_sessions()
            .expect("an elevated caller can list sessions")
            .into_iter()
            .filter(|name| SessionOwnerId::parse(name) == Some(owner))
            .collect()
    }

    /// Whether no session of `owner` is listed any more, within a few seconds.
    fn sessions_end(owner: (u32, u64)) -> bool {
        eventually(Duration::from_secs(5), || sessions_of(owner).is_empty())
    }

    /// Stops whatever sessions are still named for `owner`. It runs while a failed test
    /// unwinds, so it reports nothing and never panics.
    fn stop_sessions_of(owner: (u32, u64)) {
        for name in list_sessions().unwrap_or_default() {
            if SessionOwnerId::parse(&name) == Some(owner) {
                stop_session(&name);
            }
        }
    }

    /// Runs the child's side when this process is the child, and says whether it was.
    ///
    /// The child runs one collector, reports `ready`, then obeys the lines on its input:
    /// `transfer` counts a loopback transfer and reports `counted <bytes>`, and `stop`, or
    /// the end of its input, stops the collector cleanly.
    fn ran_as_child() -> bool {
        if std::env::var_os(CHILD_ENV).is_none() {
            return false;
        }
        let backend = RunningBackend::start();
        println!("{CHILD_SAYS}ready");
        for line in std::io::stdin().lines() {
            match line.expect("read a command").trim() {
                "transfer" => println!("{CHILD_SAYS}counted {}", backend.count_a_transfer()),
                "stop" => break,
                other => panic!("unknown command {other:?}"),
            }
        }
        backend.stop();
        println!("{CHILD_SAYS}stopped");
        true
    }

    /// This test binary, running the test `test` as the child.
    ///
    /// Dropping it leaves nothing of the child behind, however the test ended: a child
    /// still running is stopped, by the end of its input or else by force, and then every
    /// session still named for it is stopped.
    struct ChildCollector {
        /// `None` once the child was killed and its handle closed.
        child: Option<Child>,
        input: Option<ChildStdin>,
        output: Lines<BufReader<ChildStdout>>,
        owner: (u32, u64),
    }

    impl Drop for ChildCollector {
        fn drop(&mut self) {
            // The end of its input stops the child's collector cleanly.
            drop(self.input.take());
            if let Some(mut child) = self.child.take() {
                let exited = eventually(Duration::from_secs(10), || {
                    matches!(child.try_wait(), Ok(Some(_)))
                });
                if !exited {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
            stop_sessions_of(self.owner);
        }
    }

    impl ChildCollector {
        /// Starts the child and waits until its collector runs every session.
        fn spawn(test: &str) -> Self {
            // libtest names a unit test by its module path without the crate's name.
            let module = module_path!()
                .split_once("::")
                .expect("a module inside the crate")
                .1;
            let mut child = Command::new(std::env::current_exe().expect("this test binary"))
                .args([
                    "--exact",
                    &format!("{module}::{test}"),
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD_ENV, "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn this test binary as the child");
            let pid = child.id();
            let created = process_creation_time(pid).expect("the child is running");
            let input = child.stdin.take().expect("child input");
            let output = BufReader::new(child.stdout.take().expect("child output")).lines();
            let mut collector = Self {
                child: Some(child),
                input: Some(input),
                output,
                owner: (pid, created),
            };
            collector.expect("ready");
            assert_eq!(
                sessions_of(collector.owner).len(),
                sessions_per_collector(),
                "the child runs a session for each role"
            );
            collector
        }

        /// Reads the child's output up to its next report, which must start with `report`,
        /// and returns the rest of that line.
        fn expect(&mut self, report: &str) -> String {
            let mut read = Vec::new();
            for line in &mut self.output {
                let line = line.expect("read the child's output");
                // The test harness may have written the test's name on the same line first.
                if let Some((_, said)) = line.split_once(CHILD_SAYS) {
                    return said
                        .strip_prefix(report)
                        .unwrap_or_else(|| panic!("the child said {said:?}, not {report:?}"))
                        .trim()
                        .to_owned();
                }
                read.push(line);
            }
            panic!("the child exited before it said {report:?}; it printed {read:#?}");
        }

        fn tell(&mut self, command: &str) {
            let input = self.input.as_mut().expect("a child that still listens");
            writeln!(input, "{command}").expect("write to the child");
        }

        /// Stops the child's collector and waits for the child to pass its test.
        fn stop(mut self) {
            self.tell("stop");
            self.expect("stopped");
            let mut child = self.child.take().expect("a running child");
            assert!(child.wait().expect("child exit").success());
        }

        /// Kills the child and closes every handle to its process, as a crash would. Its
        /// sessions stay, until something stops them or this value is dropped.
        fn kill(&mut self) {
            let mut child = self.child.take().expect("a running child");
            child.kill().expect("kill the child");
            child.wait().expect("reap the child");
            drop(self.input.take());
        }
    }

    /// Plan test 3: a collector that is killed leaves its sessions running, and
    /// the next collector to start, in another process, stops them.
    #[test]
    #[ignore = "requires Administrator; starts kernel ETW sessions in this process and in a child it kills"]
    fn a_killed_collectors_sessions_are_stopped_by_the_next_collector_to_start() {
        if ran_as_child() {
            return;
        }
        let _alone = one_sweep_test_at_a_time();
        // Held to the end: if an assertion fails before the sweep under test has run, its
        // drop stops the sessions the killed child leaves.
        let mut child = ChildCollector::spawn(
            "a_killed_collectors_sessions_are_stopped_by_the_next_collector_to_start",
        );
        let owner = child.owner;
        child.kill();
        // Windows may hold the process object a moment after its last handle closes.
        assert!(
            eventually(Duration::from_secs(5), || {
                process_ids().is_some_and(|pids| owner_has_exited(&pids, owner))
            }),
            "the killed child still reads as running"
        );
        assert_eq!(
            sessions_of(owner).len(),
            sessions_per_collector(),
            "ETW sessions outlive the process that started them"
        );

        // Its kernel session starts, then it sweeps, then it starts the others.
        let backend = RunningBackend::start();
        assert!(
            sessions_end(owner),
            "the sweep left the dead collector's sessions running: {:?}",
            sessions_of(owner)
        );
        assert!(backend.count_a_transfer() >= PAYLOAD_LEN as u64);
        backend.stop();
    }

    /// Plan test 4: a sweep leaves a running collector's sessions alone, in whatever
    /// process it runs.
    #[test]
    #[ignore = "requires Administrator; starts kernel ETW sessions in this process and in a child"]
    fn a_running_collectors_sessions_survive_another_collectors_sweep() {
        if ran_as_child() {
            return;
        }
        let _alone = one_sweep_test_at_a_time();
        let mut child =
            ChildCollector::spawn("a_running_collectors_sessions_survive_another_collectors_sweep");
        let owner = child.owner;

        let backend = RunningBackend::start();
        // The backend swept when it started; sweep again now that the child's sessions
        // are the only other ones of this crate.
        let stopped = sweep_orphaned_sessions();
        assert_eq!(
            sessions_of(owner).len(),
            sessions_per_collector(),
            "a sweep stopped a running collector's sessions (it reports {stopped} stopped)"
        );

        child.tell("transfer");
        let counted: u64 = child.expect("counted").parse().expect("a byte count");
        assert!(
            counted >= PAYLOAD_LEN as u64,
            "the child counted {counted} bytes after the sweep"
        );
        assert!(backend.count_a_transfer() >= PAYLOAD_LEN as u64);

        child.stop();
        assert!(
            sessions_end(owner),
            "a collector that stopped cleanly left sessions running: {:?}",
            sessions_of(owner)
        );
        backend.stop();
    }

    /// Plan test 5: a session whose name carries an identifier that is in use, with
    /// another creation time, was left by an earlier process with that identifier.
    #[test]
    #[ignore = "requires Administrator; starts two process-image ETW sessions and sweeps"]
    fn a_session_named_for_a_reused_identifier_is_swept_and_this_processes_own_is_not() {
        let _alone = one_sweep_test_at_a_time();
        let own = SessionOwnerId::current().expect("this process");
        let earlier_process_with_this_pid = SessionOwnerId {
            created: own.created - 1,
            ..own
        };
        let genuine = SessionNames::for_run(own);
        let orphaned = SessionNames::new(earlier_process_with_this_pid, 0);
        let (sink, _receiver) = EventSink::channel(1024);
        let mine = process_trace::start(genuine.process(), &sink).expect("this process's session");
        let orphan = process_trace::start(orphaned.process(), &sink).expect("the orphan's session");
        let running = list_sessions().expect("an elevated caller can list sessions");
        assert!(running.iter().any(|name| name == genuine.process()));
        assert!(running.iter().any(|name| name == orphaned.process()));

        let stopped = sweep_orphaned_sessions();

        let running = list_sessions().expect("an elevated caller can list sessions");
        assert!(stopped >= 1, "the sweep stopped nothing");
        assert!(
            !running.iter().any(|name| name == orphaned.process()),
            "the reused identifier's session is still running"
        );
        assert!(
            running.iter().any(|name| name == genuine.process()),
            "the sweep stopped this process's own session"
        );
        mine.trace
            .stop()
            .expect("this process's session is still its own to stop");
        // The sweep stopped this one's session already, so its own stop has nothing left
        // to stop.
        let _ = orphan.trace.stop();
    }
}
