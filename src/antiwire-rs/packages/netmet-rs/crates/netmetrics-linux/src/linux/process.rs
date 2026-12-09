//! Process executable names and creation times read from procfs.

use netmetrics_core::ProcessIdentity;
use std::cell::OnceCell;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[cfg(test)]
pub(super) mod fake_proc;
#[cfg(test)]
mod tests;

/// What `/proc` says about a process, with the value that tells it from every other
/// process that has had, or will have, its PID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ProcessReading {
    pub(super) identity: ProcessIdentity,
    /// `proc_pid_stat(5)` field 22, `starttime`: when the process started, in clock ticks
    /// since boot. It is fixed for the life of the process.
    ///
    /// `identity.start_ts` is not. It adds the boot time, `btime` in `proc_stat(5)`, which the
    /// kernel works out from the wall clock each time the file is read (`getboottime64`
    /// in `kernel/time/timekeeping.c`). After the clock has been set, the same process
    /// reads a different `start_ts`, so whether two readings are of one process is
    /// decided on this value.
    pub(super) start_ticks: Option<u64>,
}

impl ProcessReading {
    /// Whether this reading is of the process `known` was read from, by their starts in clock
    /// ticks since boot, keeping `known`'s start time when it is. Read again, one process's
    /// `identity.start_ts` can differ (see `start_ticks`), and that is no new process.
    pub(super) fn keep_known_start(&mut self, known: &Self) -> bool {
        let same = same_start(known.start_ticks, self.start_ticks) == Some(true);
        if same {
            self.identity.start_ts = known.identity.start_ts;
        }
        same
    }
}

/// Whether two start times, in clock ticks since boot, belong to one process. `None`
/// when either is unknown: nothing then says whether a PID was reused in between.
pub(super) fn same_start(known: Option<u64>, seen: Option<u64>) -> Option<bool> {
    Some(known? == seen?)
}

/// When the host booted, `btime` in `proc_stat(5)`, read at most once for a set of
/// readings made together. The kernel works it out from the wall clock at each read of
/// `/proc/stat`, so the readings of one set share one value.
pub(super) struct BootTime<'a> {
    proc_root: &'a Path,
    /// Seconds since the epoch, once read: `None` inside when it could not be.
    seconds: OnceCell<Option<u64>>,
}

impl<'a> BootTime<'a> {
    pub(super) fn new(proc_root: &'a Path) -> Self {
        Self {
            proc_root,
            seconds: OnceCell::new(),
        }
    }

    /// A start `start_ticks` after boot, in milliseconds since the epoch.
    fn epoch_ms(&self, start_ticks: u64) -> Option<u64> {
        let boot_seconds = (*self.seconds.get_or_init(|| read_boot_time(self.proc_root)))?;
        let ticks_per_second = clock_ticks_per_second()?;
        Some(
            boot_seconds
                .saturating_mul(1000)
                .saturating_add(start_ticks.saturating_mul(1000) / ticks_per_second),
        )
    }
}

fn read_boot_time(proc_root: &Path) -> Option<u64> {
    fs::read_to_string(proc_root.join("stat"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .parse()
        .ok()
}

pub(super) fn read_process(proc_root: &Path, pid: u32, boot: &BootTime) -> Option<ProcessReading> {
    let root = proc_root.join(pid.to_string());
    let (executable, replaced) = executable_path(&root).map_or_else(Default::default, |found| {
        (found.path.to_string_lossy().into_owned(), found.replaced)
    });
    let name = fs::read_to_string(root.join("comm"))
        .ok()
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .or_else(|| {
            Path::new(&executable)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })?;
    // An unreadable stat means an unknown creation time (zero), never the
    // observation time: stamping "now" as the process start would both poison
    // PID-reuse validation downstream and let a later re-read displace the
    // real value in the process table.
    let start_ticks = read_start_ticks(&root);
    Some(ProcessReading {
        identity: ProcessIdentity {
            executable,
            name,
            start_ts: start_ticks
                .and_then(|ticks| boot.epoch_ms(ticks))
                .unwrap_or(0),
            replaced,
            start_key: 0,
        },
        start_ticks,
    })
}

/// When the process at `process`, a `/proc/<pid>` directory, started, in clock ticks since
/// boot: `None` when it is gone or its `stat` cannot be read.
pub(super) fn read_start_ticks(process: &Path) -> Option<u64> {
    parse_proc_start_ticks(&fs::read_to_string(process.join("stat")).ok()?)
}

/// The path of the program process `pid` runs, as its `/proc/<pid>/exe` link names it,
/// without the " (deleted)" the kernel appends once the file was unlinked. `None` when the
/// process is gone or its link cannot be read: a kernel thread has none, and another
/// user's process needs `CAP_SYS_PTRACE`.
pub fn process_executable(pid: u32) -> Option<PathBuf> {
    executable_path(&Path::new("/proc").join(pid.to_string())).map(|found| found.path)
}

/// The program a process runs, as its `exe` link names it.
struct Executable {
    path: PathBuf,
    /// The program's file was unlinked while the process ran it (D12).
    replaced: bool,
}

/// The executable path the `exe` link of `process` (a `/proc/<pid>` directory) names,
/// without the " (deleted)" the kernel appends once the file was unlinked (`d_path` in
/// `fs/d_path.c`; `proc_pid_exe(5)`). The process still runs that program, so it keeps its
/// path, marked replaced. Only the program itself, found at that path in the process's
/// root, keeps the suffix as part of its name: any other file there, or a symlink to the
/// program, could have been put there to make an unlinked program look like a live one.
/// The suffix is checked on the kernel's bytes, which need not be UTF-8.
fn executable_path(process: &Path) -> Option<Executable> {
    const DELETED: &[u8] = b" (deleted)";
    let link = process.join("exe");
    let executable = fs::read_link(&link).ok()?;
    let Some(path) = executable.as_os_str().as_bytes().strip_suffix(DELETED) else {
        return Some(Executable {
            path: executable,
            replaced: false,
        });
    };
    let in_root = process
        .join("root")
        .join(executable.strip_prefix("/").unwrap_or(&executable));
    // The kernel's link leads to the program itself. The path in the root is not followed
    // past its last part: a symlink there to the program is not the program.
    let is_the_program = match (fs::metadata(&link), fs::symlink_metadata(in_root)) {
        (Ok(running), Ok(found)) => (running.dev(), running.ino()) == (found.dev(), found.ino()),
        _ => false,
    };
    Some(if is_the_program {
        Executable {
            path: executable,
            replaced: false,
        }
    } else {
        Executable {
            path: PathBuf::from(OsStr::from_bytes(path)),
            replaced: true,
        }
    })
}

/// What a process record says about a process: its name, start time and, when the caller
/// knows it, its executable path.
pub(super) fn recorded_process(
    executable: String,
    name: &str,
    start_boottime_ns: u64,
    boot: &BootTime,
) -> Option<ProcessIdentity> {
    if name.is_empty() {
        return None;
    }
    Some(ProcessIdentity {
        executable,
        name: name.to_owned(),
        start_ts: boottime_ticks(start_boottime_ns)
            .and_then(|ticks| boot.epoch_ms(ticks))
            .unwrap_or(0),
        replaced: false,
        start_key: 0,
    })
}

/// A start time in nanoseconds since boot, in the clock ticks `proc_pid_stat(5)` reports
/// `starttime` in. The kernel makes this conversion itself, from the same nanosecond
/// value (`nsec_to_clock_t` in `do_task_stat`, `fs/proc/array.c`), dropping the fraction
/// of a tick; where a tick is not a whole number of nanoseconds it rounds another way,
/// and the answer here is `None`.
pub(super) fn boottime_ticks(start_boottime_ns: u64) -> Option<u64> {
    const NANOSECONDS_PER_SECOND: u64 = 1_000_000_000;
    let ticks_per_second = clock_ticks_per_second()?;
    NANOSECONDS_PER_SECOND
        .is_multiple_of(ticks_per_second)
        .then(|| start_boottime_ns / (NANOSECONDS_PER_SECOND / ticks_per_second))
}

fn parse_proc_start_ticks(stat: &str) -> Option<u64> {
    let end_name = stat.rfind(')')?;
    // Field 22 is starttime. After the closing ')' the first token is field 3.
    stat[end_name + 1..]
        .split_ascii_whitespace()
        .nth(19)
        .and_then(|value| value.parse().ok())
}

/// The clock ticks in a second that proc(5) counts times in. It is fixed for the life of
/// the process (`sysconf(3)`: `_SC_CLK_TCK`), so it is asked once.
pub(super) fn clock_ticks_per_second() -> Option<u64> {
    static TICKS_PER_SECOND: OnceLock<Option<u64>> = OnceLock::new();
    *TICKS_PER_SECOND.get_or_init(read_clock_ticks_per_second)
}

#[expect(unsafe_code, reason = "calls sysconf(3)")]
fn read_clock_ticks_per_second() -> Option<u64> {
    // SAFETY: sysconf(3) takes no pointer and changes nothing; it returns -1 for a name
    // it does not know, which the conversion below rejects.
    let ticks_per_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    u64::try_from(ticks_per_second)
        .ok()
        .filter(|value| *value > 0)
}
