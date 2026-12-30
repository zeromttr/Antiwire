//! What the system says of a running process.

use std::path::{Path, PathBuf};

use netmetrics::{ProcessIdentity, ProcessInfo};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// How far two readings of when a process started may be apart. The system gives it in whole
/// seconds here, and Linux from a boot time that moves with the clock.
const START_SKEW_MS: u64 = 2_000;

/// A running process.
pub(super) struct Running {
    pub(super) process: ProcessInfo,
    /// The PID of the process that started it, which another may have by now.
    pub(super) parent: Option<u32>,
    #[cfg(windows)]
    pub(super) command_line: Option<String>,
    /// Empty when they cannot be read.
    #[cfg(not(windows))]
    pub(super) arguments: Vec<String>,
}

/// The process that runs as `pid`.
#[cfg(windows)]
pub(super) fn read(pid: u32) -> Option<Running> {
    // Only this process is opened. `sysinfo` lists every process each time it is asked of one,
    // which takes milliseconds.
    let running = crate::process_resolver::windows::OpenProcessHandle::open(pid)?;
    let executable = running.executable()?;
    Some(Running {
        process: process(pid, executable, String::new(), running.created_ms()?),
        parent: running.parent(),
        command_line: running.command_line(),
    })
}

/// The process that runs as `pid`.
#[cfg(not(windows))]
pub(super) fn read(pid: u32) -> Option<Running> {
    let kind = ProcessRefreshKind::nothing()
        .with_cmd(UpdateKind::Always)
        .with_exe(UpdateKind::Always);
    let system = look_up(pid, kind);
    let running = system.process(Pid::from_u32(pid))?;
    let executable = running
        .exe()
        .map(|path| path.to_string_lossy().into_owned());
    let started = started_ms(running)?;
    Some(Running {
        process: process(
            pid,
            executable.unwrap_or_default(),
            running.name().to_string_lossy().into_owned(),
            started,
        ),
        parent: running.parent().map(Pid::as_u32),
        arguments: running
            .cmd()
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect(),
    })
}

/// The folder `process` is in now, while it runs.
pub(super) fn directory(process: &ProcessInfo) -> Option<PathBuf> {
    let kind = ProcessRefreshKind::nothing().with_cwd(UpdateKind::Always);
    let system = look_up(process.pid, kind);
    let running = system.process(Pid::from_u32(process.pid))?;
    started_together(started_ms(running)?, process.identity.start_ts)
        .then(|| running.cwd().map(Path::to_path_buf))?
}

/// Whether `running`, which has the PID of `process`, is that process, and runs the same
/// program still.
pub(super) fn is_same(running: &ProcessInfo, process: &ProcessInfo) -> bool {
    // A process on Unix can go on as another program. macOS gives the path as it was put to
    // start it, which may be a link.
    let has_changed = cfg!(target_os = "linux")
        && !process.identity.replaced
        && !running.identity.executable.is_empty()
        && running.identity.executable != process.identity.executable;
    !has_changed && started_together(running.identity.start_ts, process.identity.start_ts)
}

fn started_together(one: u64, other: u64) -> bool {
    one.abs_diff(other) <= START_SKEW_MS
}

fn process(pid: u32, executable: String, name: String, start_ts: u64) -> ProcessInfo {
    ProcessInfo {
        pid,
        identity: ProcessIdentity {
            executable,
            name,
            start_ts,
            replaced: false,
            start_key: 0,
        },
    }
}

/// When `running` started, in Unix milliseconds.
fn started_ms(running: &sysinfo::Process) -> Option<u64> {
    Some(running.start_time().saturating_mul(1_000)).filter(|started| *started > 0)
}

fn look_up(pid: u32, kind: ProcessRefreshKind) -> System {
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[Pid::from_u32(pid)]),
        true,
        kind.without_tasks(),
    );
    system
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_running_process_is_read() {
        let own = read(std::process::id()).expect("this process runs");
        let arguments: Vec<_> = std::env::args().collect();
        #[cfg(windows)]
        assert_eq!(
            own.command_line
                .as_deref()
                .map(crate::process_resolver::command_line::split),
            Some(arguments)
        );
        #[cfg(not(windows))]
        assert_eq!(own.arguments, arguments);
        assert_eq!(
            Path::new(&own.process.identity.executable).file_name(),
            std::env::current_exe().expect("its path").file_name()
        );
        let folder = directory(&own.process).expect("its folder");
        assert_eq!(
            folder.components().collect::<PathBuf>(),
            std::env::current_dir().expect("current folder")
        );
        let parent = own.parent.expect("something started it");
        let parent = read(parent).expect("which runs");
        assert!(parent.process.identity.start_ts <= own.process.identity.start_ts);
    }

    #[test]
    fn another_process_with_the_pid_is_not_taken_for_it() {
        let own = read(std::process::id()).expect("this process runs").process;
        assert!(is_same(&own, &own));
        let mut earlier = own.clone();
        earlier.identity.start_ts -= 60_000;
        assert!(!is_same(&own, &earlier));
        assert_eq!(directory(&earlier), None);
        assert!(read(crate::test_support::NO_SUCH_PID).is_none());
    }
}
