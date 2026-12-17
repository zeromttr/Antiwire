//! Waiting on the process object rather than probing the pid: it is signaled
//! the moment the process exits, whoever else still holds handles, and
//! holding it pins the process's identity against pid reuse. A process that
//! cannot be opened is retried rather than read as dead.

#![allow(unsafe_code)]

use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::time::{Duration, Instant};

use super::{ProcessWait, pause_before_retry};

use tracing::warn;
use windows::Win32::Foundation::{
    ERROR_INVALID_PARAMETER, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::System::Threading::{
    INFINITE, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

/// First pause before retrying a process that could not be opened or waited on.
const RETRY_INITIAL: Duration = Duration::from_millis(250);
/// Cap on the doubling pause between retries.
const RETRY_MAX: Duration = Duration::from_secs(5);

/// A process whose pid names no other process while this is held: "the identifier
/// is valid until all handles to the process are closed"
/// (<https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ns-processthreadsapi-process_information>).
/// Lets a caller wait later for a process that may have exited by then.
#[derive(Debug)]
pub struct PinnedProcess {
    pid: u32,
    _handle: OwnedHandle,
}

impl PinnedProcess {
    /// Pins the process `pid`, which must be running.
    ///
    /// # Errors
    ///
    /// When there is no such process, or it cannot be opened.
    pub fn open(pid: u32) -> std::io::Result<Self> {
        Ok(Self {
            pid,
            _handle: open_process(pid)?,
        })
    }

    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }
}

/// Opens `pid` to wait on it.
/// <https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess>
fn open_process(pid: u32) -> windows::core::Result<OwnedHandle> {
    // SAFETY: `OpenProcess` only reads its arguments, and the binding turns a
    // failure, a null handle, into `Err`.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }?;
    // SAFETY: `handle` is the valid handle `OpenProcess` just returned, which
    // the caller has to close with `CloseHandle`. Nothing else owns it, and
    // `OwnedHandle` closes it that way exactly once.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle.0) })
}

/// `OpenProcess` reports a pid that does not exist as
/// `ERROR_INVALID_PARAMETER`; that alone counts as exited. Any other open
/// failure, such as `ERROR_ACCESS_DENIED`, is logged and the open retried. A
/// wait that fails closes the handle and reopens it, so it falls back to
/// polling the open instead of spinning on a broken handle.
pub(super) fn wait_for_exit(pid: u32, deadline: Option<Instant>) -> ProcessWait {
    let mut pause = RETRY_INITIAL;
    let mut reported: Option<String> = None;
    loop {
        match open_process(pid) {
            Ok(handle) => {
                let millis = deadline.map_or(INFINITE, |deadline| {
                    let left = deadline.saturating_duration_since(Instant::now());
                    u32::try_from(left.as_millis()).unwrap_or(INFINITE - 1)
                });
                // SAFETY: `handle` was opened with `PROCESS_SYNCHRONIZE` and
                // stays open until the end of this arm.
                let waited = unsafe { WaitForSingleObject(HANDLE(handle.as_raw_handle()), millis) };
                let error = std::io::Error::last_os_error();
                if waited == WAIT_OBJECT_0 {
                    return ProcessWait::Exited;
                }
                if waited == WAIT_TIMEOUT {
                    return ProcessWait::TimedOut;
                }
                let detail = if waited == WAIT_FAILED {
                    format!("wait failed: {error}")
                } else {
                    format!("wait returned {:#x}", waited.0)
                };
                report(pid, &detail, &mut reported);
            }
            Err(error) if error.code() == ERROR_INVALID_PARAMETER.to_hresult() => {
                return ProcessWait::Exited;
            }
            Err(error) => report(
                pid,
                &format!("cannot open the process: {error}"),
                &mut reported,
            ),
        }
        let Some(pause_for) = pause_before_retry(pause, deadline) else {
            return ProcessWait::TimedOut;
        };
        std::thread::sleep(pause_for);
        pause = pause.saturating_mul(2).min(RETRY_MAX);
    }
}

/// Logs a failure once per distinct cause, so a retry loop does not flood
/// the log.
fn report(pid: u32, detail: &str, reported: &mut Option<String>) {
    if reported.as_deref() != Some(detail) {
        warn!(pid, %detail, "cannot wait on the process yet; retrying");
        *reported = Some(detail.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pinned_process_can_be_waited_for_after_it_exited() {
        let mut child = super::super::tests::long_running();
        let pinned = PinnedProcess::open(child.id()).expect("running");
        child.kill().expect("kill");
        child.wait().expect("collect");
        drop(child);
        let deadline = Some(Instant::now() + Duration::from_secs(5));
        assert_eq!(wait_for_exit(pinned.pid(), deadline), ProcessWait::Exited);
        assert!(PinnedProcess::open(0xFFFF_FFFC).is_err(), "no such process");
    }

    /// The regression this guards: any failed open, including access denied,
    /// was read as "already exited". The System process (pid 4) never exits,
    /// and an unelevated process cannot open it.
    #[test]
    fn a_process_that_cannot_be_opened_is_not_taken_for_dead() {
        let waited = wait_for_exit(4, Some(Instant::now() + Duration::from_millis(300)));
        assert_eq!(waited, ProcessWait::TimedOut);
    }
}
