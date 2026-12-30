//! What the system says of a running process.

use std::path::{Path, PathBuf};

use netmetrics::{ProcessIdentity, ProcessInfo};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// How far two readings of when a process started may be apart. The system gives it in whole
/// seconds here, and Linux from a boot time that moves with the clock.
const START_SKEW_MS: u64 = 2_000;

/// A running process.
pub(super) struct Running {
    /// The PID of the process that started it, which another may have by now.
    pub(super) parent: Option<u32>,
    #[cfg(windows)]
    pub(super) command_line: Option<String>,
    /// Empty when they cannot be read.
    #[cfg(not(windows))]
    pub(super) arguments: Vec<String>,
    pub(super) directory: Option<PathBuf>,
}

/// `process`, if it still runs, and runs the same program.
pub(super) fn read(process: &ProcessInfo) -> Option<Running> {
    let kind = ProcessRefreshKind::nothing()
        .without_tasks()
        .with_cwd(UpdateKind::Always);
    // On Windows the command line is read below: this would split it.
    #[cfg(not(windows))]
    let kind = kind
        .with_cmd(UpdateKind::Always)
        .with_exe(UpdateKind::Always);
    let system = look_up(process.pid, kind);
    let running = system.process(Pid::from_u32(process.pid))?;
    let started = running.start_time().saturating_mul(1_000);
    if started.abs_diff(process.identity.start_ts) > START_SKEW_MS {
        return None;
    }
    // A process on Unix can go on as another program. macOS gives the path as it was put to
    // start it, which may be a link.
    #[cfg(target_os = "linux")]
    if !process.identity.replaced
        && running
            .exe()
            .is_some_and(|executable| executable != Path::new(&process.identity.executable))
    {
        return None;
    }
    Some(Running {
        parent: running.parent().map(Pid::as_u32),
        #[cfg(windows)]
        command_line: crate::process_resolver::windows::process_command_line(process.pid),
        #[cfg(not(windows))]
        arguments: running
            .cmd()
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect(),
        directory: running.cwd().map(Path::to_path_buf),
    })
}

/// The process running as `pid`, if it can have started one that began at `start_ts`: then it
/// is no older than that.
pub(super) fn holder(pid: u32, start_ts: u64) -> Option<ProcessInfo> {
    let kind = ProcessRefreshKind::nothing()
        .without_tasks()
        .with_exe(UpdateKind::Always);
    let system = look_up(pid, kind);
    let running = system.process(Pid::from_u32(pid))?;
    let started = running.start_time().saturating_mul(1_000);
    (started > 0 && started <= start_ts).then(|| ProcessInfo {
        pid,
        identity: ProcessIdentity {
            executable: running
                .exe()
                .map_or_else(String::new, |path| path.to_string_lossy().into_owned()),
            name: running.name().to_string_lossy().into_owned(),
            start_ts: started,
            replaced: false,
            start_key: 0,
        },
    })
}

fn look_up(pid: u32, kind: ProcessRefreshKind) -> System {
    let mut system = System::new();
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[Pid::from_u32(pid)]), true, kind);
    system
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This process, as the system names it.
    fn own() -> ProcessInfo {
        holder(std::process::id(), u64::MAX).expect("this process runs")
    }

    #[test]
    fn a_running_process_is_read() {
        let own = own();
        let running = read(&own).expect("this process runs");
        let arguments: Vec<_> = std::env::args().collect();
        #[cfg(windows)]
        assert_eq!(
            running
                .command_line
                .as_deref()
                .map(crate::process_resolver::command_line::split),
            Some(arguments)
        );
        #[cfg(not(windows))]
        assert_eq!(running.arguments, arguments);
        let directory = running.directory.expect("its folder");
        assert_eq!(
            directory.components().collect::<PathBuf>(),
            std::env::current_dir().expect("current folder")
        );
        let parent = running.parent.expect("something started it");
        assert!(holder(parent, own.identity.start_ts).is_some());
    }

    #[test]
    fn another_process_with_the_pid_is_not_taken_for_it() {
        let mut earlier = own();
        earlier.identity.start_ts -= 60_000;
        assert!(read(&earlier).is_none());
        assert!(
            holder(earlier.pid, earlier.identity.start_ts).is_none(),
            "a process that started later has started none of these"
        );
        let nobody = crate::test_support::NO_SUCH_PID;
        assert!(holder(nobody, u64::MAX).is_none());
    }
}
