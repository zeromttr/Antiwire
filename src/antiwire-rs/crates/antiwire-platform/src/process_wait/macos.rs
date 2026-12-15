//! A `NOTE_EXIT` kevent fires when the process exits, before any parent
//! collects the zombie: kqueue(2), `EVFILT_PROC`.

#![allow(unsafe_code)]

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Instant;

use rustix::process::Pid;

use super::{ProcessWait, poll_for_exit};

pub(super) fn wait_for_exit(pid: Pid, deadline: Option<Instant>) -> ProcessWait {
    // SAFETY: `kqueue` takes no arguments and returns a new descriptor or -1.
    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        return poll_for_exit(pid, deadline);
    }
    // SAFETY: `kq` is a new descriptor from `kqueue` that nothing else owns;
    // `OwnedFd` closes it once, on every path from here.
    let kq = unsafe { OwnedFd::from_raw_fd(kq) };
    let Ok(ident) = usize::try_from(pid.as_raw_nonzero().get()) else {
        return ProcessWait::Exited;
    };
    let change = libc::kevent {
        ident,
        filter: libc::EVFILT_PROC,
        flags: libc::EV_ADD | libc::EV_ONESHOT,
        fflags: libc::NOTE_EXIT,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    loop {
        let timeout = match deadline {
            None => None,
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return ProcessWait::TimedOut;
                }
                // A wait too long to express has no practical end.
                libc::time_t::try_from(left.as_secs())
                    .ok()
                    .map(|seconds| libc::timespec {
                        tv_sec: seconds,
                        tv_nsec: libc::c_long::from(left.subsec_nanos()),
                    })
            }
        };
        let timeout_ptr = timeout
            .as_ref()
            .map_or(std::ptr::null(), std::ptr::from_ref);
        let mut event = libc::kevent {
            ident: 0,
            filter: 0,
            flags: 0,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        // SAFETY: one change and room for one event, both valid for the call,
        // and a timeout that is null (block until the event) or points to
        // `timeout`, which outlives the call. Re-adding the same filter after
        // a timeout or an interruption is idempotent.
        let ready = unsafe {
            libc::kevent(
                kq.as_raw_fd(),
                &raw const change,
                1,
                &raw mut event,
                1,
                timeout_ptr,
            )
        };
        if ready > 0 {
            if event.flags & libc::EV_ERROR == 0 {
                return ProcessWait::Exited;
            }
            // The filter could not be attached; ESRCH means the process is
            // already gone.
            if event.data == libc::ESRCH as isize {
                return ProcessWait::Exited;
            }
            return poll_for_exit(pid, deadline);
        }
        if ready < 0 {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR) => {}
                Some(libc::ESRCH) => return ProcessWait::Exited,
                _ => return poll_for_exit(pid, deadline),
            }
        }
    }
}
