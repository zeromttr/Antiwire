//! Blocking waits on native event descriptors.

use std::os::fd::RawFd;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, BorrowedFd};
use std::time::{Duration, Instant};

/// Blocks until one of `fds` is readable or `deadline` arrives, waiting at most
/// `max_wait`. A negative descriptor is skipped, as poll(2) specifies, so an optional
/// source can be passed as -1.
///
/// The wait is at least one millisecond, so a deadline already past still
/// yields briefly instead of spinning. A failed `poll` returns early; the
/// caller's next read reports whatever went wrong.
#[expect(unsafe_code, reason = "calls poll(2)")]
pub fn wait_readable<const N: usize>(fds: [RawFd; N], deadline: Instant, max_wait: Duration) {
    let wait = deadline
        .saturating_duration_since(Instant::now())
        .clamp(Duration::from_millis(1), max_wait);
    let timeout_ms = libc::c_int::try_from(wait.as_millis()).unwrap_or(libc::c_int::MAX);
    let mut pollfds = fds.map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    let Ok(count) = libc::nfds_t::try_from(N) else {
        return;
    };
    // SAFETY: `pollfds` holds `count` valid entries for the duration of the call; the
    // caller keeps the descriptors open until it returns.
    unsafe {
        libc::poll(pollfds.as_mut_ptr(), count, timeout_ms);
    }
}

/// Whether `fd` has data to read now, without waiting. A poll that fails, or
/// reports an error on `fd`, counts as data, so a caller waiting for none
/// waits on.
#[cfg(target_os = "linux")]
#[expect(unsafe_code, reason = "calls poll(2)")]
pub(crate) fn has_data(fd: BorrowedFd<'_>) -> bool {
    let mut pollfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pollfd` is one valid entry for the duration of the call, and `fd` is
    // borrowed, so it stays open until the call returns.
    unsafe { libc::poll(&raw mut pollfd, 1, 0) != 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn returns_once_the_deadline_passes_on_an_idle_descriptor() {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let started = Instant::now();
        wait_readable(
            [reader.as_raw_fd(), -1],
            started + Duration::from_millis(20),
            Duration::from_secs(1),
        );
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn has_data_reports_unread_bytes_without_waiting() {
        use std::io::Write;
        use std::os::fd::AsFd;
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        assert!(!has_data(reader.as_fd()));
        writer.write_all(b"x").expect("write");
        assert!(has_data(reader.as_fd()));
    }
}
