//! Asks Windows about one running process.

use windows::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessBasicInformation, ProcessCommandLineInformation,
};
use windows::Win32::Foundation::{
    CloseHandle, FILETIME, HANDLE, STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_BASIC_INFORMATION, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

/// A process that is held open. While it is, no other process is given its PID.
///
/// It is opened for `PROCESS_QUERY_LIMITED_INFORMATION`, which is all that what is asked of it
/// here needs. Each answer is `None` when Windows does not give it, as for a protected process.
pub(super) struct OpenProcessHandle(HANDLE);

impl OpenProcessHandle {
    /// The process that has `pid`, or `None` when there is none or it cannot be opened.
    ///
    /// <https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess>
    #[expect(unsafe_code, reason = "FFI call to OpenProcess")]
    pub(super) fn open(pid: u32) -> Option<Self> {
        // SAFETY: the call takes no pointer, and any PID may be asked for. What it returns is
        // closed by `Drop` alone.
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .ok()
            .filter(|handle| !handle.is_invalid())
            .map(Self)
    }

    /// When it was created, in Unix milliseconds.
    ///
    /// <https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes>
    #[expect(unsafe_code, reason = "FFI call to GetProcessTimes")]
    pub(super) fn created_ms(&self) -> Option<u64> {
        /// The Unix epoch as a `FILETIME`, which counts 100 ns from 1601.
        const UNIX_EPOCH: u64 = 116_444_736_000_000_000;

        let mut created = FILETIME::default();
        let [mut exited, mut kernel, mut user] = [FILETIME::default(); 3];
        // SAFETY: the handle is open with the right the call asks for, and the four outputs are
        // live values of this frame, which is all it writes to.
        unsafe {
            GetProcessTimes(
                self.0,
                &raw mut created,
                &raw mut exited,
                &raw mut kernel,
                &raw mut user,
            )
        }
        .ok()?;
        let ticks = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        Some(ticks.checked_sub(UNIX_EPOCH)? / 10_000)
    }

    /// The path of the executable it runs.
    ///
    /// <https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew>
    #[expect(unsafe_code, reason = "FFI call to QueryFullProcessImageNameW")]
    pub(super) fn executable(&self) -> Option<String> {
        // Most paths fit the first. None is longer than the second:
        // <https://learn.microsoft.com/windows/win32/fileio/maximum-file-path-limitation>
        for capacity in [512, 32_768] {
            let mut path = vec![0_u16; capacity];
            let mut length = u32::try_from(capacity).ok()?;
            // SAFETY: the handle is open with the right the call asks for. `path` is live and
            // has room for the `length` characters the call is told it may write.
            let read = unsafe {
                QueryFullProcessImageNameW(
                    self.0,
                    PROCESS_NAME_WIN32,
                    PWSTR(path.as_mut_ptr()),
                    &raw mut length,
                )
            };
            if read.is_ok() {
                // It is now how many were written, without the null that ends them.
                return String::from_utf16(path.get(..length as usize)?).ok();
            }
        }
        None
    }

    /// The PID of the process that created it, which another may have by now.
    ///
    /// It is `InheritedFromUniqueProcessId` of
    /// <https://learn.microsoft.com/windows/win32/api/winternl/nf-winternl-ntqueryinformationprocess>,
    /// which says that later versions of Windows may change the function. They would then fail
    /// it, and the parent is not known.
    #[expect(
        unsafe_code,
        reason = "FFI call to NtQueryInformationProcess for the parent"
    )]
    pub(super) fn parent(&self) -> Option<u32> {
        let mut basics = PROCESS_BASIC_INFORMATION::default();
        let size = u32::try_from(size_of::<PROCESS_BASIC_INFORMATION>()).ok()?;
        // SAFETY: the handle is open with the right the call asks for. `basics` is live, is the
        // structure this class writes, and is `size` bytes. The returned length may be null.
        let status = unsafe {
            NtQueryInformationProcess(
                self.0,
                ProcessBasicInformation,
                (&raw mut basics).cast(),
                size,
                std::ptr::null_mut(),
            )
        };
        status
            .is_ok()
            .then(|| u32::try_from(basics.InheritedFromUniqueProcessId).ok())?
    }

    /// The command line it was created with. One that has ended has none any more.
    pub(super) fn command_line(&self) -> Option<String> {
        command_line(self.0)
    }
}

impl Drop for OpenProcessHandle {
    #[expect(unsafe_code, reason = "FFI call to CloseHandle")]
    fn drop(&mut self) {
        // SAFETY: the handle was opened by `open`, is owned by this value alone, and is not
        // used again.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Reads the command line of the process `handle` refers to, which is open for
/// `PROCESS_QUERY_LIMITED_INFORMATION`. Any failure returns `None`.
#[expect(
    unsafe_code,
    reason = "FFI call to NtQueryInformationProcess for the process command line"
)]
fn command_line(handle: HANDLE) -> Option<String> {
    /// Absolute ceiling for one command-line read; the OS caps command lines
    /// at 32 KiB, so anything beyond this is a corrupt length.
    const MAX_COMMAND_LINE_BYTES: usize = 131_072;

    let mut capacity_bytes = 2048usize;
    for _ in 0..4 {
        // u64 backing guarantees the 8-byte alignment `UNICODE_STRING` needs;
        // a u16 buffer would only align to 2.
        let mut buffer = vec![0u64; capacity_bytes.div_ceil(8)];
        let capacity_u32 = u32::try_from(buffer.len() * 8).ok()?;
        let mut return_len = 0u32;
        // SAFETY: `buffer` is alive for the call and `return_len` is a valid
        // out pointer; the handle is open with query rights.
        let status = unsafe {
            NtQueryInformationProcess(
                handle,
                ProcessCommandLineInformation,
                buffer.as_mut_ptr().cast::<std::ffi::c_void>(),
                capacity_u32,
                &raw mut return_len,
            )
        };
        if status != STATUS_INFO_LENGTH_MISMATCH && !status.is_ok() {
            // Exited, protected, or otherwise unreadable: terminal.
            return None;
        }
        if !status.is_ok() {
            // `STATUS_INFO_LENGTH_MISMATCH` carries the required size.
            let needed = return_len as usize;
            if needed > capacity_bytes && needed <= MAX_COMMAND_LINE_BYTES {
                capacity_bytes = needed + 64;
                continue;
            }
            return None;
        }
        // SAFETY: the u64 backing is correctly aligned; copy the struct out
        // rather than borrowing the unaligned-capable buffer.
        let info: UNICODE_STRING =
            unsafe { std::ptr::read(buffer.as_ptr().cast::<UNICODE_STRING>()) };
        let len_bytes = usize::from(info.Length);
        if len_bytes == 0 || len_bytes % 2 != 0 || info.Buffer.is_null() {
            return None;
        }
        // `Length` alone bounds only the size, not the location: verify the
        // string lies inside the buffer ntdll wrote into before dereferencing
        // it. A pointer outside the allocation must never be read, even from
        // a trusted source.
        let buffer_start = buffer.as_ptr() as usize;
        let buffer_len = buffer.len().checked_mul(8)?;
        let string_start = info.Buffer.0 as usize;
        let string_end = string_start.checked_add(len_bytes)?;
        let buffer_end = buffer_start.checked_add(buffer_len)?;
        if string_start < buffer_start
            || string_end > buffer_end
            || !string_start.is_multiple_of(std::mem::align_of::<u16>())
        {
            return None;
        }
        // SAFETY: the (Buffer, Length) range was validated to sit inside
        // `buffer`, which is alive; `Length` is even so it holds whole UTF-16
        // units.
        let units = unsafe { std::slice::from_raw_parts(info.Buffer.0, len_bytes / 2) };
        let command_line = String::from_utf16_lossy(units);
        return (!command_line.trim().is_empty()).then_some(command_line);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A process may always open itself, so this needs no elevation.
    #[test]
    fn this_process_says_what_it_is_and_how_it_was_started() {
        let own = OpenProcessHandle::open(std::process::id()).expect("this process");
        let executable = std::env::current_exe().expect("its path");
        assert_eq!(own.executable().as_deref(), executable.to_str());
        let created = own.created_ms().expect("a time");
        let now = netmetrics_core::unix_now_ms();
        assert!(created <= now && now - created < 24 * 60 * 60_000);
        assert!(own.command_line().is_some_and(|line| !line.is_empty()));
    }

    /// The path is longer than the first buffer that is tried for it.
    #[test]
    fn a_process_names_its_parent_and_a_long_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut folder = dir.path().canonicalize().expect("a path of any length");
        while folder.as_os_str().len() < 700 {
            folder.push("x".repeat(100));
        }
        std::fs::create_dir_all(&folder).expect("the folder");
        let program = folder.join("child.exe");
        let shell = std::env::var_os("ComSpec").expect("a shell");
        std::fs::copy(shell, &program).expect("a program");
        let mut child = std::process::Command::new(&program)
            .args(["/c", "set /p x="])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("started");
        let opened = OpenProcessHandle::open(child.id()).expect("the child");
        let (parent, executable) = (opened.parent(), opened.executable());
        drop(child.stdin.take());
        child.wait().expect("ended");
        assert_eq!(parent, Some(std::process::id()));
        let executable = executable.expect("its path");
        assert!(executable.ends_with(r"\child.exe"), "{executable}");
        assert!(executable.len() > 512, "{executable}");
    }

    #[test]
    fn a_process_that_is_not_there_cannot_be_opened() {
        assert!(OpenProcessHandle::open(0).is_none());
        assert!(OpenProcessHandle::open(crate::test_support::NO_SUCH_PID).is_none());
    }
}
