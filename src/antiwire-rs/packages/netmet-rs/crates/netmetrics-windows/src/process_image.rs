//! Best-effort process-start image resolution with PID reuse validation.

use crate::filetime::filetime_to_unix_ms;
use std::sync::OnceLock;
use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{Error, PWSTR};

struct ProcessHandle(HANDLE);
impl Drop for ProcessHandle {
    #[expect(unsafe_code, reason = "calls CloseHandle")]
    fn drop(&mut self) {
        // SAFETY: this guard uniquely owns a successfully opened process handle.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Image path and creation time for a process that is still running.
pub(crate) struct LiveProcessImage {
    /// Full executable path.
    pub path: String,
    /// Process creation time, Unix epoch milliseconds.
    pub start_unix_ms: u64,
}

/// Resolves the image path and creation time while `pid` is still alive.
#[cfg(target_arch = "x86_64")]
pub(crate) fn resolve_live_process_image(pid: u32) -> Option<LiveProcessImage> {
    let (handle, created) = open_process_image(pid)?;
    let path = query_full_image_path(&handle).ok()?;
    Some(LiveProcessImage {
        path,
        start_unix_ms: filetime_to_unix_ms(created).unwrap_or(0),
    })
}

#[expect(unsafe_code, reason = "calls OpenProcess")]
fn open_process_image(pid: u32) -> Option<(ProcessHandle, u64)> {
    if matches!(pid, 0 | 4) {
        return None;
    }
    // SAFETY: query-only access; the returned handle is immediately guarded.
    let handle =
        ProcessHandle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?);
    let created = creation_time(handle.0)?;
    Some((handle, created))
}

/// The creation time of the process `process` refers to, as the raw `FILETIME`: 100 ns
/// units since 1601. `None` when the handle is not a process handle that grants
/// `PROCESS_QUERY_LIMITED_INFORMATION`, which `GetProcessTimes`
/// (<https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes>)
/// asks for. Any handle value is safe to pass: the system checks it and fails the call.
#[expect(unsafe_code, reason = "calls GetProcessTimes")]
fn creation_time(process: HANDLE) -> Option<u64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: the four outputs are live, writable `FILETIME`s of this frame, which is all
    // the call writes to. It reads nothing through `process` in this process's memory.
    unsafe {
        GetProcessTimes(
            process,
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        )
    }
    .ok()?;
    Some((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

/// The creation time of the running process `pid`, as the raw `FILETIME`. `None` when the
/// process cannot be opened or read, which does not show that it has exited.
pub(crate) fn process_creation_time(pid: u32) -> Option<u64> {
    open_process_image(pid).map(|(_, created)| created)
}

/// This process's creation time, as the raw `FILETIME`, read once.
///
/// It is read through `GetCurrentProcess`, as the `OpenProcess` page advises
/// (<https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess>):
/// the pseudo handle carries `PROCESS_ALL_ACCESS`, so no security descriptor on this
/// process can refuse the read.
#[expect(unsafe_code, reason = "calls GetCurrentProcess")]
pub(crate) fn own_creation_time() -> Option<u64> {
    static CREATED: OnceLock<u64> = OnceLock::new();
    if let Some(created) = CREATED.get() {
        return Some(*created);
    }
    // SAFETY: `GetCurrentProcess` takes no arguments and cannot fail. It returns a pseudo
    // handle, a constant that "need not be closed", so nothing here owns a handle
    // (<https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getcurrentprocess>).
    let this_process = unsafe { GetCurrentProcess() };
    let created = creation_time(this_process)?;
    Some(*CREATED.get_or_init(|| created))
}

/// `created` is the raw event FILETIME, before conversion to milliseconds.
pub(crate) fn resolve_process_image(pid: u32, created: Option<u64>) -> Option<LiveProcessImage> {
    let (handle, actual) = open_process_image(pid)?;
    if !creation_matches(created, Some(actual)) {
        return None;
    }
    let path = query_full_image_path(&handle).ok()?;
    Some(LiveProcessImage {
        path,
        start_unix_ms: filetime_to_unix_ms(actual).unwrap_or(0),
    })
}

fn creation_matches(expected: Option<u64>, actual: Option<u64>) -> bool {
    expected.is_none() || expected == actual
}

#[expect(unsafe_code, reason = "calls QueryFullProcessImageNameW")]
fn query_full_image_path(handle: &ProcessHandle) -> Result<String, Error> {
    let mut capacity = 1024u32;
    loop {
        let mut buffer = vec![0u16; capacity as usize];
        let mut size = capacity;
        // SAFETY: the guard keeps the handle alive and size describes the writable buffer.
        match unsafe {
            QueryFullProcessImageNameW(
                handle.0,
                PROCESS_NAME_WIN32,
                PWSTR(buffer.as_mut_ptr()),
                &raw mut size,
            )
        } {
            // On success `size` is "the number of characters written to the buffer, not
            // including the null-terminating character"
            // (<https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew>).
            // A count the buffer does not hold names no path.
            Ok(()) => {
                return buffer
                    .get(..size as usize)
                    .map(String::from_utf16_lossy)
                    .ok_or_else(|| ERROR_INSUFFICIENT_BUFFER.into());
            }
            Err(error)
                if error.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() && capacity < 32_768 =>
            {
                capacity *= 2;
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creation_validation_rejects_reuse_and_failed_queries() {
        assert!(creation_matches(None, None));
        assert!(creation_matches(None, Some(123)));
        assert!(creation_matches(Some(123), Some(123)));
        assert!(!creation_matches(Some(123), Some(124)));
        assert!(!creation_matches(Some(123), None));
    }

    #[test]
    fn sentinel_processes_do_not_query_handles() {
        assert!(resolve_process_image(0, None).is_none());
        assert!(resolve_process_image(4, None).is_none());
        assert_eq!(process_creation_time(0), None);
        assert_eq!(process_creation_time(4), None);
    }

    #[test]
    fn this_process_reads_one_creation_time_by_either_handle() {
        let own = own_creation_time().expect("this process's creation time");
        assert_ne!(own, 0);
        assert_eq!(own_creation_time(), Some(own), "the cached value is stable");
        assert_eq!(
            process_creation_time(std::process::id()),
            Some(own),
            "a handle from OpenProcess and the pseudo handle name the same process"
        );
        let now = u64::try_from(crate::filetime::filetime_now()).expect("a time after 1601");
        assert!(own <= now, "created at {own}, and it is now {now}");
    }
}
