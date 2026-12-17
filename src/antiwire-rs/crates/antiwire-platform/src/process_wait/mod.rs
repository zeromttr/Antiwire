//! Waiting for another process to exit.
//!
//! Probing the pid is not enough on any platform: a Windows process object
//! outlives the process while anyone holds a handle to it, and a Unix process
//! lingers as a zombie until its parent collects it. A probe reports both as
//! alive. Windows, Linux and macOS instead wait for the kernel's exit
//! notification. Where there is none (Linux before 5.3, other Unix systems),
//! the wait polls, and only on Linux can it tell a zombie from a live process.
//!
//! Only a pid that no longer exists counts as exited. A process that cannot be
//! opened or signaled, most often for lack of access, is still running as far
//! as anyone can tell.

use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::PinnedProcess;

/// How [`wait_for_exit`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessWait {
    /// The process exited, or no process with that pid exists.
    Exited,
    /// `deadline` passed first.
    TimedOut,
}

/// Blocks until the process `pid` exits, or `deadline` passes. `None` waits
/// with no deadline.
#[must_use]
pub fn wait_for_exit(pid: u32, deadline: Option<Instant>) -> ProcessWait {
    #[cfg(windows)]
    {
        windows::wait_for_exit(pid, deadline)
    }
    #[cfg(unix)]
    {
        // pid 0 and negative pids name process groups, never one process.
        let Some(pid) = i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        else {
            return ProcessWait::Exited;
        };
        #[cfg(target_os = "linux")]
        {
            linux::wait_for_exit(pid, deadline)
        }
        #[cfg(target_os = "macos")]
        {
            macos::wait_for_exit(pid, deadline)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            poll_for_exit(pid, deadline)
        }
    }
}

/// How long to pause before the next attempt, or `None` once `deadline`
/// has passed.
fn pause_before_retry(pause: Duration, deadline: Option<Instant>) -> Option<Duration> {
    match deadline {
        None => Some(pause),
        Some(deadline) => {
            let left = deadline.saturating_duration_since(Instant::now());
            (!left.is_zero()).then(|| pause.min(left))
        }
    }
}

/// How often [`poll_for_exit`] checks the process.
#[cfg(unix)]
const POLL_INTERVAL: Duration = Duration::from_millis(200);

/// The fallback where the kernel offers no exit notification.
#[cfg(unix)]
fn poll_for_exit(pid: rustix::process::Pid, deadline: Option<Instant>) -> ProcessWait {
    while alive(pid) {
        let Some(pause) = pause_before_retry(POLL_INTERVAL, deadline) else {
            return ProcessWait::TimedOut;
        };
        std::thread::sleep(pause);
    }
    ProcessWait::Exited
}

/// Whether `pid` is a live process. Signal 0 checks only that it exists:
/// `EPERM` means it does, but belongs to someone else (kill(2)). A zombie
/// still exists, so on Linux its `/proc` state is checked as well.
#[cfg(unix)]
fn alive(pid: rustix::process::Pid) -> bool {
    let exists = !matches!(
        rustix::process::test_kill_process(pid),
        Err(rustix::io::Errno::SRCH)
    );
    exists && !is_zombie(pid)
}

#[cfg(target_os = "linux")]
fn is_zombie(pid: rustix::process::Pid) -> bool {
    // The state follows the parenthesized command name, which may itself
    // contain spaces or parentheses: proc_pid_stat(5).
    std::fs::read_to_string(format!("/proc/{}/stat", pid.as_raw_nonzero())).is_ok_and(|stat| {
        stat.rsplit_once(')')
            .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z'))
    })
}

#[cfg(all(unix, not(target_os = "linux")))]
fn is_zombie(_pid: rustix::process::Pid) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc;

    /// Tells [`child_process`] to run on.
    const SLEEP: &str = "ANTIWIRE_PROCESS_WAIT_SLEEP";

    /// Run as a child by [`long_running`].
    #[test]
    fn child_process() {
        if std::env::var_os(SLEEP).is_some() {
            std::thread::sleep(Duration::from_secs(30));
        }
    }

    /// A long-running child: this test binary, so that killing it leaves no
    /// process of its own behind.
    pub(super) fn long_running() -> Child {
        Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "process_wait::tests::child_process",
                "--nocapture",
            ])
            .env(SLEEP, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn")
    }

    /// Waits for `pid` with no deadline on another thread.
    fn wait_in_background(pid: u32) -> mpsc::Receiver<ProcessWait> {
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(wait_for_exit(pid, None));
        });
        finished
    }

    #[test]
    fn a_live_process_is_waited_on_until_it_exits() {
        let mut child = long_running();
        let finished = wait_in_background(child.id());
        assert!(
            finished.recv_timeout(Duration::from_millis(500)).is_err(),
            "returned while the process was still running"
        );
        child.kill().expect("kill");
        assert_eq!(
            finished.recv_timeout(Duration::from_secs(5)),
            Ok(ProcessWait::Exited)
        );
        let _ = child.wait();
    }

    /// The child is killed but never collected, so its handle stays open
    /// (Windows) or it stays a zombie (Unix): the two states in which a pid
    /// probe wrongly reports a dead process alive.
    #[test]
    fn a_killed_process_is_dead_even_before_anyone_collects_it() {
        let mut child = long_running();
        child.kill().expect("kill");
        assert_eq!(
            wait_in_background(child.id()).recv_timeout(Duration::from_secs(5)),
            Ok(ProcessWait::Exited)
        );
        drop(child);
    }

    #[test]
    fn a_running_process_times_out() {
        let mut child = long_running();
        let waited = wait_for_exit(
            child.id(),
            Some(Instant::now() + Duration::from_millis(200)),
        );
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(waited, ProcessWait::TimedOut);
    }

    /// No process has this pid, so there is nothing to wait for.
    #[test]
    fn a_pid_that_does_not_exist_has_exited() {
        #[cfg(windows)]
        let pid = 0xFFFF_FFFC;
        // Above any pid_max the kernels allow.
        #[cfg(unix)]
        let pid = 0x7FFF_FFFF;
        let waited = wait_for_exit(pid, Some(Instant::now() + Duration::from_secs(5)));
        assert_eq!(waited, ProcessWait::Exited);
    }

    #[cfg(unix)]
    #[test]
    fn the_polling_fallback_waits_for_the_process() {
        let mut child = long_running();
        let pid = rustix::process::Pid::from_child(&child);
        assert_eq!(
            poll_for_exit(pid, Some(Instant::now() + Duration::from_millis(300))),
            ProcessWait::TimedOut
        );
        child.kill().expect("kill");
        let _ = child.wait();
        assert_eq!(poll_for_exit(pid, None), ProcessWait::Exited);
    }

    #[test]
    fn retries_stop_at_the_deadline() {
        let past = Instant::now();
        std::thread::sleep(Duration::from_millis(5));
        let pause = Duration::from_millis(250);
        assert_eq!(pause_before_retry(pause, Some(past)), None);
        assert_eq!(pause_before_retry(pause, None), Some(pause));
        let soon = Instant::now() + Duration::from_millis(50);
        assert!(
            pause_before_retry(Duration::from_secs(5), Some(soon))
                .is_some_and(|p| p <= Duration::from_millis(50))
        );
    }
}
