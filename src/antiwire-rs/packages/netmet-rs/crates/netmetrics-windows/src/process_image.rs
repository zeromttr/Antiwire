//! Process creation times, and the file name of an image path.

use std::sync::OnceLock;
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

struct ProcessHandle(HANDLE);
impl Drop for ProcessHandle {
    #[expect(unsafe_code, reason = "calls CloseHandle")]
    fn drop(&mut self) {
        // SAFETY: this guard uniquely owns a successfully opened process handle.
        let _ = unsafe { CloseHandle(self.0) };
    }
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

/// The file name at the end of an image path: what follows its last `\` or `/`.
pub(crate) fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentinel_processes_do_not_query_handles() {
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
