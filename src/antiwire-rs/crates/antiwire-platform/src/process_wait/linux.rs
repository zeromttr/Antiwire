//! A pidfd becomes readable when its process exits, before any parent
//! collects the zombie: `pidfd_open(2)`. Kernels older than 5.3 have no
//! `pidfd_open`, and the wait polls instead.

use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, pidfd_open};

use super::{ProcessWait, poll_for_exit};

pub(super) fn wait_for_exit(pid: Pid, deadline: Option<Instant>) -> ProcessWait {
    let pidfd = match pidfd_open(pid, PidfdFlags::empty()) {
        Ok(pidfd) => pidfd,
        Err(Errno::SRCH) => return ProcessWait::Exited,
        Err(_) => return poll_for_exit(pid, deadline),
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
                Timespec::try_from(left).ok()
            }
        };
        let mut pidfds = [PollFd::new(&pidfd, PollFlags::IN)];
        match poll(&mut pidfds, timeout.as_ref()) {
            Ok(0) | Err(Errno::INTR) => {}
            Ok(_) => return ProcessWait::Exited,
            Err(_) => return poll_for_exit(pid, deadline),
        }
    }
}
