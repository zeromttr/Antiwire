//! Turns the owner netmet names into an executable path and process name.

mod path;

#[cfg(windows)]
mod hosted;

#[cfg(windows)]
mod windows;

use antiwire_tuning::PROCESS_TABLE_CAP;
use netmetrics_core::{Owner, ProcessInfo, ProcessTable, PROCESS_CLOCK_SKEW_MS};
use parking_lot::Mutex;

use crate::sanitize;
use path::{executable_name, is_trusted_process_path, normalize_process_name, placeholder_path};

#[cfg(any(windows, test))]
pub(crate) use path::is_system_host_binary;
pub(crate) use path::name_without_stray_suffix;
pub use path::{is_recoverable_placeholder, is_synthetic_path, is_unknown_placeholder};

/// A process's executable identity.
///
/// `start_ts` (Unix epoch milliseconds, zero when unknown) tells one process
/// from a later one with the same PID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ResolvedIdentity {
    pub path: String,
    pub name: String,
    pub start_ts: u64,
}

/// Whether `pid` is the Windows System process. Elsewhere PID 4 is an ordinary process.
pub(crate) fn is_windows_system(pid: u32) -> bool {
    cfg!(windows) && pid == netmetrics_core::WINDOWS_SYSTEM_PID
}

/// Display name of every unknown identity: no owner, exited, or access denied.
pub(crate) use antiwire_policy::UNKNOWN_APP_NAME;

/// Returns true when a process created at `start_ts` started after `at`, both
/// Unix milliseconds, allowing the skew netmet allows between creation times. Such a
/// process is a later holder of a reused PID, not the one that was running at
/// `at`. Zero on either side means unknown and never counts as later.
pub(crate) fn started_after(start_ts: u64, at: u64) -> bool {
    start_ts != 0 && at != 0 && start_ts > at.saturating_add(PROCESS_CLOCK_SKEW_MS)
}

/// The identities of the processes netmet reports.
///
/// netmet names the owner of every flow and DNS event, and [`Self::identity_of`] turns
/// that owner into a path and a name. Evidence that carries only a PID, a DNS answer the
/// stub served or a blocked query, is named by [`Self::identity_at`] from the starts and
/// stops netmet reported.
///
/// Each value is independent. Two resolvers never share evidence, so a test
/// can own one without serialising against every other test.
pub(crate) struct ProcessIdentities {
    /// The processes netmet reported, for naming a PID as of a moment.
    table: Mutex<ProcessTable>,
    #[cfg(windows)]
    hosted: hosted::HostedIdentities,
    /// Identities tests give PIDs, standing in for what a live host process says it
    /// hosts.
    #[cfg(test)]
    labelled: Mutex<std::collections::HashMap<u32, ResolvedIdentity>>,
}

impl ProcessIdentities {
    pub(crate) fn new() -> Self {
        Self {
            table: Mutex::new(ProcessTable::new(PROCESS_TABLE_CAP)),
            #[cfg(windows)]
            hosted: hosted::HostedIdentities::new(),
            #[cfg(test)]
            labelled: Mutex::default(),
        }
    }

    /// Records a process start netmet reported.
    pub(crate) fn process_started(&self, process: &ProcessInfo) {
        self.table.lock().started(process.clone());
        // The PID's label, if it had one, was an earlier process's.
        #[cfg(windows)]
        self.hosted.forget(process.pid);
    }

    /// Records the start of `pid` running `executable` under `name`, as netmet reports
    /// one.
    #[cfg(test)]
    pub(crate) fn started(&self, pid: u32, executable: &str, name: &str, start_ts: u64) {
        self.process_started(&ProcessInfo {
            pid,
            identity: netmetrics_core::ProcessIdentity {
                executable: executable.to_owned(),
                name: name.to_owned(),
                start_ts,
                replaced: false,
                start_key: 0,
            },
        });
    }

    /// Names `pid` as a labelled host process, which production learns by asking the
    /// live process what it hosts.
    #[cfg(test)]
    pub(crate) fn label(&self, pid: u32, path: &str, name: &str, start_ts: u64) {
        self.labelled.lock().insert(
            pid,
            ResolvedIdentity {
                path: path.to_owned(),
                name: name.to_owned(),
                start_ts,
            },
        );
    }

    /// Records a process exit netmet reported, at `stop_ts` in Unix epoch milliseconds.
    pub(crate) fn process_stopped(&self, pid: u32, stop_ts: u64) {
        let mut table = self.table.lock();
        table.stopped_with_identity(pid, stop_ts, None);
        table.sweep(stop_ts);
        drop(table);
        #[cfg(windows)]
        self.hosted.forget(pid);
    }

    /// The identity of the owner netmet names for a flow.
    ///
    /// A process with a full path is that executable. One known by name only gets the
    /// `Path unavailable` placeholder with its name, and one known only by its PID is
    /// unknown. The Windows kernel is `System`. No owner is the empty identity.
    #[cfg_attr(
        not(any(windows, test)),
        expect(
            clippy::unused_self,
            reason = "only Windows asks a host process what it hosts, which this remembers"
        )
    )]
    pub(crate) fn identity_of(&self, owner: &Owner) -> ResolvedIdentity {
        let (pid, identity) = match owner {
            Owner::Process(ProcessInfo { pid, identity }) => (
                *pid,
                named(
                    *pid,
                    &identity.executable,
                    &identity.name,
                    identity.start_ts,
                ),
            ),
            Owner::Partial {
                pid,
                name,
                start_ts,
            } => (
                *pid,
                named(*pid, "", name.as_deref().unwrap_or(""), *start_ts),
            ),
            Owner::Kernel if cfg!(windows) => return windows_system(),
            _ => return no_owner(),
        };
        #[cfg(any(windows, test))]
        let identity = self.told_apart(pid, identity);
        #[cfg(not(any(windows, test)))]
        let _ = pid;
        identity
    }

    /// The process that had `pid` at `at_ms`, in Unix epoch milliseconds, or `None` when
    /// netmet reported none for that time. The Windows System process is `System`.
    ///
    /// This is for evidence that names only a PID and arrives after the fact: by then the
    /// process may have exited, and another may have the PID.
    pub(crate) fn identity_at(&self, pid: u32, at_ms: u64) -> Option<ResolvedIdentity> {
        if is_windows_system(pid) {
            return Some(windows_system());
        }
        if pid == 0 || at_ms == 0 {
            return None;
        }
        let process = self.table.lock().at(pid, at_ms).cloned()?;
        let identity = named(pid, &process.executable, &process.name, process.start_ts);
        #[cfg(any(windows, test))]
        let identity = self.told_apart(pid, identity);
        Some(identity)
    }

    /// Whether the process that had `pid` at `at_ms` has it now.
    pub(crate) fn is_current(&self, pid: u32, at_ms: u64) -> bool {
        let table = self.table.lock();
        match (
            table.at(pid, at_ms),
            table.at(pid, netmetrics_core::unix_now_ms()),
        ) {
            (Some(then), Some(now)) => std::ptr::eq(then, now),
            _ => false,
        }
    }

    /// `identity`, the identity of process `pid`, with what a host process hosts told
    /// apart: Windows runs many services in processes of one image.
    #[cfg(any(windows, test))]
    fn told_apart(&self, pid: u32, identity: ResolvedIdentity) -> ResolvedIdentity {
        #[cfg(test)]
        if let Some(labelled) = self.labelled.lock().get(&pid) {
            return labelled.clone();
        }
        #[cfg(windows)]
        let identity = self.hosted.disambiguate(pid, identity);
        identity
    }
}

/// The identity of process `pid`, from the path and name netmet gave for it.
///
/// A path is taken only when it is an absolute location: anything else a source
/// gives as one is a bare file name, which names the process and no executable.
fn named(pid: u32, executable: &str, name: &str, start_ts: u64) -> ResolvedIdentity {
    if pid == 0 {
        return no_owner();
    }
    if is_windows_system(pid) {
        return windows_system();
    }
    let named = if name.is_empty() {
        executable_name(executable)
    } else {
        name.to_owned()
    };
    let name = sanitize::trimmed(&normalize_process_name(&named), sanitize::MAX_NAME_CHARS);
    if is_trusted_process_path(executable) {
        return ResolvedIdentity {
            path: executable.to_owned(),
            name,
            start_ts,
        };
    }
    if name.is_empty() {
        return ResolvedIdentity {
            path: "Unknown (Exited)".to_owned(),
            name: UNKNOWN_APP_NAME.to_owned(),
            start_ts: 0,
        };
    }
    ResolvedIdentity {
        path: placeholder_path().to_owned(),
        name,
        start_ts,
    }
}

/// The identity of a flow nothing names an owner for.
fn no_owner() -> ResolvedIdentity {
    ResolvedIdentity {
        path: String::new(),
        name: String::new(),
        start_ts: 0,
    }
}

/// The Windows kernel: a genuine identity, not a failed resolution.
fn windows_system() -> ResolvedIdentity {
    ResolvedIdentity {
        path: "System".to_owned(),
        name: "system".to_owned(),
        start_ts: 0,
    }
}

#[cfg(test)]
mod tests {
    use netmetrics_core::{ProcessIdentity, UnknownCause};

    use super::*;

    const CURL_PATH: &str = if cfg!(windows) {
        r"C:\tools\curl.exe"
    } else {
        "/usr/bin/curl"
    };
    const CURL_NAME: &str = if cfg!(windows) { "curl.exe" } else { "curl" };

    fn process(pid: u32, executable: &str, name: &str, start_ts: u64) -> ProcessInfo {
        ProcessInfo {
            pid,
            identity: ProcessIdentity {
                executable: executable.to_owned(),
                name: name.to_owned(),
                start_ts,
                replaced: false,
                start_key: 0,
            },
        }
    }

    #[test]
    fn a_process_with_a_full_path_is_that_executable() {
        let identities = ProcessIdentities::new();
        let owner = Owner::Process(process(917_001, CURL_PATH, "curl", 5_000));
        assert_eq!(
            identities.identity_of(&owner),
            ResolvedIdentity {
                path: CURL_PATH.to_owned(),
                name: CURL_NAME.to_owned(),
                start_ts: 5_000,
            }
        );
    }

    #[test]
    fn a_process_with_no_name_is_named_by_its_file() {
        let identities = ProcessIdentities::new();
        let owner = Owner::Process(process(917_002, CURL_PATH, "", 5_000));
        assert_eq!(identities.identity_of(&owner).name, CURL_NAME);
    }

    #[test]
    fn a_path_that_is_no_absolute_location_names_no_executable() {
        let identities = ProcessIdentities::new();
        for executable in ["curl", "tools/curl", "Unknown (Exited)", "System"] {
            let owner = Owner::Process(process(917_003, executable, "curl", 5_000));
            let identity = identities.identity_of(&owner);
            assert_eq!(identity.path, placeholder_path(), "{executable}");
            assert_eq!(identity.name, CURL_NAME, "{executable}");
            assert_eq!(identity.start_ts, 5_000, "{executable}");
        }
    }

    #[test]
    fn a_process_known_by_name_only_gets_the_placeholder_path() {
        let identities = ProcessIdentities::new();
        let owner = Owner::Partial {
            pid: 917_004,
            name: Some("curl".to_owned()),
            start_ts: 7_000,
        };
        assert_eq!(
            identities.identity_of(&owner),
            ResolvedIdentity {
                path: placeholder_path().to_owned(),
                name: CURL_NAME.to_owned(),
                start_ts: 7_000,
            }
        );
    }

    #[test]
    fn a_process_known_by_pid_only_is_unknown() {
        let identities = ProcessIdentities::new();
        let owner = Owner::Partial {
            pid: 917_005,
            name: None,
            start_ts: 7_000,
        };
        let identity = identities.identity_of(&owner);
        assert_eq!(identity.path, "Unknown (Exited)");
        assert_eq!(identity.name, UNKNOWN_APP_NAME);
        assert!(is_unknown_placeholder(&identity.path));
    }

    #[test]
    fn no_owner_is_the_empty_identity() {
        let identities = ProcessIdentities::new();
        for owner in [
            Owner::Unknown(UnknownCause::NoSource),
            Owner::Process(process(0, CURL_PATH, "curl", 5_000)),
        ] {
            assert_eq!(identities.identity_of(&owner), no_owner());
        }
    }

    #[test]
    fn the_kernel_is_system_only_on_windows() {
        let identities = ProcessIdentities::new();
        let kernel = identities.identity_of(&Owner::Kernel);
        let pid_four = identities.identity_of(&Owner::Process(process(4, CURL_PATH, "curl", 1)));
        if cfg!(windows) {
            assert_eq!(kernel, windows_system());
            assert_eq!(pid_four, windows_system());
            assert_eq!(identities.identity_at(4, 1_000), Some(windows_system()));
        } else {
            assert_eq!(kernel, no_owner());
            assert_eq!(pid_four.path, CURL_PATH);
            assert_eq!(identities.identity_at(4, 1_000), None);
        }
    }

    #[test]
    fn a_name_is_sanitized_before_it_is_reported() {
        let identities = ProcessIdentities::new();
        let forged = format!("{CURL_NAME}\nINFO forged");
        let owner = Owner::Process(process(917_006, CURL_PATH, &forged, 5_000));
        let name = identities.identity_of(&owner).name;
        assert!(!name.contains('\n'), "{name:?}");
        assert!(name.starts_with(CURL_NAME), "{name:?}");
    }

    #[test]
    fn a_pid_is_named_as_of_a_moment_by_the_process_that_had_it_then() {
        let identities = ProcessIdentities::new();
        let pid = 917_007;
        let other = if cfg!(windows) {
            r"C:\tools\wget.exe"
        } else {
            "/usr/bin/wget"
        };
        identities.process_started(&process(pid, CURL_PATH, "curl", 10_000));
        identities.process_stopped(pid, 20_000);
        identities.process_started(&process(pid, other, "wget", 30_000));

        assert_eq!(identities.identity_at(pid, 15_000).unwrap().path, CURL_PATH);
        assert_eq!(identities.identity_at(pid, 35_000).unwrap().path, other);
        assert_eq!(identities.identity_at(pid, 5_000), None, "before either");
        assert_eq!(identities.identity_at(pid, 0), None, "no time");
        assert_eq!(identities.identity_at(0, 15_000), None, "no PID");
        assert_eq!(identities.identity_at(pid + 1, 15_000), None, "unheard of");
    }

    #[test]
    fn a_stopped_process_is_forgotten_a_minute_after_it_stopped() {
        let identities = ProcessIdentities::new();
        identities.process_started(&process(917_008, CURL_PATH, "curl", 10_000));
        identities.process_stopped(917_008, 20_000);
        assert!(identities.identity_at(917_008, 15_000).is_some());

        // Another process's stop, over a minute later, sweeps the first out.
        identities.process_started(&process(917_009, CURL_PATH, "curl", 10_000));
        identities.process_stopped(917_009, 20_000 + 61_000);
        assert_eq!(identities.identity_at(917_008, 15_000), None);
    }

    #[test]
    fn started_after_allows_the_creation_time_skew() {
        assert!(!started_after(10_500, 10_000));
        assert!(started_after(11_001, 10_000));
        assert!(!started_after(0, 10_000));
        assert!(!started_after(11_001, 0));
    }

    #[test]
    fn identities_do_not_share_evidence() {
        let (first, second) = (ProcessIdentities::new(), ProcessIdentities::new());
        first.process_started(&process(917_010, CURL_PATH, "curl", 10_000));
        assert!(first.identity_at(917_010, 15_000).is_some());
        assert_eq!(second.identity_at(917_010, 15_000), None);
    }
}

#[cfg(all(test, windows))]
mod live_tests {
    use super::*;

    /// The image and creation time of a running process named `file`, from the system.
    fn running(file: &str) -> Option<ProcessInfo> {
        use sysinfo::{ProcessRefreshKind, RefreshKind, System, UpdateKind};
        let system = System::new_with_specifics(
            RefreshKind::nothing()
                .with_processes(ProcessRefreshKind::nothing().with_exe(UpdateKind::Always)),
        );
        system.processes().values().find_map(|process| {
            let executable = process.exe()?.to_string_lossy().into_owned();
            executable_name(&executable)
                .eq_ignore_ascii_case(file)
                .then(|| ProcessInfo {
                    pid: process.pid().as_u32(),
                    identity: netmetrics_core::ProcessIdentity {
                        executable,
                        name: file.to_owned(),
                        start_ts: process.start_time().saturating_mul(1_000),
                        replaced: false,
                        start_key: 0,
                    },
                })
        })
    }

    #[test]
    fn a_running_service_host_is_named_by_what_it_hosts() {
        let Some(host) = running("svchost.exe") else {
            eprintln!("skipped: no svchost.exe whose image this process can read");
            return;
        };
        let identity = ProcessIdentities::new().identity_of(&Owner::Process(host.clone()));
        // An instance whose services cannot be read keeps its plain identity.
        if identity.path != host.identity.executable {
            assert!(identity.path.contains("::"), "{identity:?}");
            assert!(identity.name.contains("svchost.exe"), "{identity:?}");
        }
    }
}
