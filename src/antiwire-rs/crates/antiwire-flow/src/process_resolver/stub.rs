//! Non-Windows live process lookup via sysinfo.

use std::sync::OnceLock;

use parking_lot::Mutex;
use sysinfo::{Pid, ProcessesToUpdate, System};

use super::path::normalize_process_name;
use super::ResolvedIdentity;

fn system() -> &'static Mutex<System> {
    static SYSTEM: OnceLock<Mutex<System>> = OnceLock::new();
    SYSTEM.get_or_init(|| Mutex::new(System::new()))
}

/// Passes each process already running before collection started to `seed`.
///
/// Returns how many processes were enumerated and how many produced a usable
/// identity, so startup logs can prove the rundown ran.
pub fn running_processes(mut seed: impl FnMut(u32, &ResolvedIdentity)) -> super::BootstrapStats {
    let mut stats = super::BootstrapStats::default();
    let mut system = system().lock();
    system.refresh_processes(ProcessesToUpdate::All, true);
    let pids: Vec<u32> = system
        .processes()
        .keys()
        .map(|pid| pid.as_u32())
        .filter(|&pid| super::has_own_image(pid))
        .collect();

    for pid in pids {
        stats.enumerated += 1;
        let sys_pid = Pid::from_u32(pid);
        let Some(process) = system.process(sys_pid) else {
            continue;
        };
        let raw_name = process.name().to_string_lossy();
        let name = normalize_process_name(&raw_name);
        let path = executable(process);
        if path.is_empty() {
            continue;
        }
        seed(
            pid,
            &ResolvedIdentity {
                path,
                name,
                start_ts: sysinfo_start_ts(process),
            },
        );
        stats.seeded += 1;
    }
    stats
}

/// Resolves a live process identity using sysinfo.
pub fn live_lookup(pid: u32) -> Result<ResolvedIdentity, super::ProcessLookupError> {
    let mut system = system().lock();
    let sys_pid = Pid::from_u32(pid);
    system.refresh_processes(ProcessesToUpdate::Some(&[sys_pid]), true);
    let Some(process) = system.process(sys_pid) else {
        return Err(super::ProcessLookupError::NotFound);
    };

    let raw_name = process.name().to_string_lossy();
    let name = normalize_process_name(&raw_name);
    let path = executable(process);
    if path.is_empty() {
        return Err(super::ProcessLookupError::NotFound);
    }
    Ok(ResolvedIdentity {
        path,
        name,
        start_ts: sysinfo_start_ts(process),
    })
}

/// The path of the program `process` runs. On Linux netmetrics reads it, as it reads the
/// processes its collector reports: an unlinked program keeps its path, without the
/// " (deleted)" `/proc/<pid>/exe` appends.
fn executable(process: &sysinfo::Process) -> String {
    #[cfg(target_os = "linux")]
    let path = netmetrics::process_executable(process.pid().as_u32());
    #[cfg(not(target_os = "linux"))]
    let path = process.exe().map(std::path::Path::to_path_buf);
    path.map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// `sysinfo` reports creation time in whole seconds; the contract stores Unix
/// epoch milliseconds.
fn sysinfo_start_ts(process: &sysinfo::Process) -> u64 {
    process.start_time().saturating_mul(1_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_lookup_reports_a_start_timestamp() {
        let lookup = live_lookup(std::process::id()).expect("own process resolves");
        assert!(!lookup.path.is_empty());
        assert!(lookup.start_ts > 0);
    }

    /// A process whose program was unlinked still runs it, and is named by its path:
    /// without the " (deleted)" `/proc/<pid>/exe` appends, as netmetrics names it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_whose_program_was_unlinked_is_named_by_its_path() {
        let dir = std::env::temp_dir().join(format!("antiwire-unlinked-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create program directory");
        let program = dir.join("shell");
        // A shell waiting on its input runs no other program. (`sleep` can be one name of
        // a multicall binary, which a copy under another name does not run as.)
        std::fs::copy("/bin/sh", &program).expect("copy a program");
        let mut child = std::process::Command::new(&program)
            .args(["-c", "read line"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("run the program");
        std::fs::remove_dir_all(&dir).expect("unlink the program");

        let lookup = live_lookup(child.id());
        let mut seeded = None;
        running_processes(|pid, identity| {
            if pid == child.id() {
                seeded = Some(identity.path.clone());
            }
        });
        child.kill().expect("stop the program");
        child.wait().expect("reap the program");

        let expected = program.to_string_lossy();
        assert_eq!(lookup.expect("the process resolves").path, expected);
        assert_eq!(seeded.as_deref(), Some(&*expected));
    }
}
