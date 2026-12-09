//! Reads a running Windows process's command line.

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

/// Reads a process's full command line via `NtQueryInformationProcess`.
///
/// Only `PROCESS_QUERY_LIMITED_INFORMATION` is needed on modern Windows. Any
/// failure (exited, protected, or unsupported OS) returns `None`; callers keep
/// the plain identity, so a failure here can never make attribution worse.
#[expect(
    unsafe_code,
    reason = "FFI call to NtQueryInformationProcess for the process command line"
)]
pub fn process_command_line(pid: u32) -> Option<String> {
    use windows::Wdk::System::Threading::{
        NtQueryInformationProcess, ProcessCommandLineInformation,
    };
    use windows::Win32::Foundation::{STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING};

    /// Absolute ceiling for one command-line read; the OS caps command lines
    /// at 32 KiB, so anything beyond this is a corrupt length.
    const MAX_COMMAND_LINE_BYTES: usize = 131_072;

    let handle = open_process(pid)?;
    let _guard = ProcessHandleGuard(handle);

    let mut capacity_bytes = 2048usize;
    for _ in 0..4 {
        // u64 backing guarantees the 8-byte alignment `UNICODE_STRING` needs;
        // a u16 buffer would only align to 2.
        let mut buffer = vec![0u64; capacity_bytes.div_ceil(8)];
        let capacity_u32 = u32::try_from(buffer.len() * 8).ok()?;
        let mut return_len = 0u32;
        // SAFETY: `buffer` is alive for the call and `return_len` is a valid
        // out pointer; the handle was opened with query rights above.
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

#[expect(unsafe_code, reason = "FFI call to OpenProcess")]
fn open_process(pid: u32) -> Option<HANDLE> {
    // SAFETY: `OpenProcess` is called with a valid PID and limited query rights.
    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .ok()
        .filter(|handle| !handle.is_invalid())
}

struct ProcessHandleGuard(HANDLE);

impl Drop for ProcessHandleGuard {
    #[expect(unsafe_code, reason = "FFI call to CloseHandle")]
    fn drop(&mut self) {
        // SAFETY: `CloseHandle` is only called on a handle opened by this module.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_process_command_line_is_readable() {
        // The test process can always open itself with limited-query rights,
        // so this exercises the real `NtQueryInformationProcess` path without
        // elevation or live fixtures.
        let command_line =
            process_command_line(std::process::id()).expect("own command line resolves");
        assert_ne!(command_line.trim(), "");
    }

    #[test]
    fn exited_process_command_line_is_none() {
        // PID 0 can never be opened: the failure must surface as `None`, never
        // a panic, so callers keep the plain identity.
        assert_eq!(process_command_line(0), None);
    }
}
