//! A Windows job object that kills every process in it when it closes.
//!
//! Microsoft Learn: `CreateJobObjectW`, `SetInformationJobObject` with
//! `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`, and `AssignProcessToJobObject`.
//! A process a job member starts joins the job too, unless it asks to break
//! away, which `JOB_OBJECT_LIMIT_BREAKAWAY_OK` (not set here) would allow.
#![allow(unsafe_code)]

use std::io;
use std::os::windows::io::AsRawHandle;
use std::process::Child;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows::core::PCWSTR;

/// `CREATE_NO_WINDOW`, as `Command::creation_flags` takes it.
pub(crate) const CREATE_NO_WINDOW: u32 = windows::Win32::System::Threading::CREATE_NO_WINDOW.0;

/// An unnamed job with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: dropping it
/// terminates every process still in it.
pub(crate) struct KillOnClose(HANDLE);

impl KillOnClose {
    pub(crate) fn new() -> io::Result<Self> {
        // SAFETY: no security attributes and no name; on success the handle is
        // owned by the returned value, which closes it once in `Drop`.
        let job =
            Self(unsafe { CreateJobObjectW(None, PCWSTR::null()) }.map_err(io::Error::other)?);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let size = u32::try_from(std::mem::size_of_val(&limits))
            .map_err(|_| io::Error::other("job limits do not fit a DWORD"))?;
        // SAFETY: `job.0` is the live job created above, and `limits` is an
        // initialized `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` of `size` bytes,
        // the structure `JobObjectExtendedLimitInformation` reads. It outlives
        // the call.
        unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&limits).cast(),
                size,
            )
        }
        .map_err(io::Error::other)?;
        Ok(job)
    }

    /// Puts `child` in the job.
    pub(crate) fn assign(&self, child: &Child) -> io::Result<()> {
        // SAFETY: both handles are live for the call: the job is owned by
        // `self`, and `child` owns its process handle until it is dropped.
        unsafe { AssignProcessToJobObject(self.0, HANDLE(child.as_raw_handle())) }
            .map_err(io::Error::other)
    }
}

impl Drop for KillOnClose {
    fn drop(&mut self) {
        // SAFETY: the handle is owned here and closed exactly once. Closing
        // the last handle to the job terminates every process in it.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_job_is_created_and_takes_a_child() {
        let job = KillOnClose::new().expect("job");
        let mut child = std::process::Command::new(crate::require_system_program("cmd").unwrap())
            .args(["/d", "/c", "ping -n 30 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn");
        job.assign(&child).expect("assign");
        drop(job);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while child.try_wait().expect("wait").is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "closing the job did not end the child"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
