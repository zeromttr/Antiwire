//! Turns the owner netmet names into an application: a path and a name.

mod command_line;
mod launch;
mod origins;
mod path;
mod scripts;

#[cfg(windows)]
mod hosted;

#[cfg(windows)]
mod windows;

use std::sync::Arc;

use antiwire_policy::AppIdentity;
use antiwire_store::Origin;
use netmetrics::{Owner, Owners};
#[cfg(test)]
use parking_lot::Mutex;

use crate::sanitize;
use path::{executable_name, is_trusted_process_path, normalize_process_name};

#[cfg(any(windows, test))]
pub(crate) use path::is_system_host_binary;

/// The applications that own what netmet reports.
///
/// netmet says who owns what, in its events or when [`Self::owners`] is asked, and
/// [`Self::identity_of`] turns that owner into a path and a name.
///
/// Each value is independent, so a test can own one without serialising against every
/// other test.
pub(crate) struct ProcessIdentities {
    owners: Owners,
    #[cfg(windows)]
    hosted: hosted::HostedIdentities,
    origins: origins::Origins,
    /// Identities tests give PIDs, standing in for what a live host process says it
    /// hosts.
    #[cfg(test)]
    labelled: Mutex<std::collections::HashMap<u32, AppIdentity>>,
}

impl ProcessIdentities {
    pub(crate) fn new() -> Self {
        Self {
            owners: Owners::new(),
            #[cfg(windows)]
            hosted: hosted::HostedIdentities::new(),
            origins: origins::Origins::new(),
            #[cfg(test)]
            labelled: Mutex::default(),
        }
    }

    /// Who had each PID, which the collector given it records.
    pub(crate) fn owners(&self) -> &Owners {
        &self.owners
    }

    /// Records the start of `pid` running `executable` under `name`, as netmet reports
    /// one it finds running now, or, for one yet to start, once it does.
    #[cfg(test)]
    pub(crate) fn started(&self, pid: u32, executable: &str, name: &str, start_ts: u64) {
        let seen = start_ts.max(netmetrics_core::unix_now_ms());
        self.owners.report_start(
            crate::test_support::process(pid, executable, name, start_ts),
            crate::test_support::timestamp_of(seen),
        );
    }

    /// Names `pid` as a labelled host process, which production learns by asking the
    /// live process what it hosts.
    #[cfg(test)]
    pub(crate) fn label(&self, pid: u32, path: &str, name: &str) {
        self.labelled
            .lock()
            .insert(pid, AppIdentity::program(path, name));
    }

    /// The application `owner` is, with what a host process hosts told apart: Windows
    /// runs many services in processes of one image.
    ///
    /// A process with a full path is that program. One known by its name is known by name
    /// only, and one known only by its PID is unidentified. The kernel is the system on
    /// Windows, and no owner elsewhere.
    #[cfg_attr(
        not(any(windows, test)),
        expect(
            clippy::unused_self,
            reason = "only Windows asks a host process what it hosts, which this remembers"
        )
    )]
    pub(crate) fn identity_of(&self, owner: &Owner) -> AppIdentity {
        #[cfg(test)]
        if let Some(labelled) = owner
            .pid()
            .and_then(|pid| self.labelled.lock().get(&pid).cloned())
        {
            return labelled;
        }
        let identity = reported_identity(owner);
        #[cfg(windows)]
        let identity = self.hosted.disambiguate(&self.owners, owner, identity);
        identity
    }

    /// What `owner` comes from: the script it runs, if it is a process of a runtime that runs
    /// one, and the processes that led to it. It changes nothing about whose the traffic is,
    /// which [`Self::identity_of`] alone says. Asks the system about a process seen for the
    /// first time.
    pub(crate) fn origin_of(&self, owner: &Owner) -> Option<Arc<Origin>> {
        self.origins.origin_of(self, owner)
    }

    /// Whether [`Self::identity_of`] would ask Windows what `owner` hosts, which can take
    /// as long as Windows likes. It asks only about a service host or the like, and only
    /// when it does not remember the answer.
    #[cfg(windows)]
    pub(crate) fn must_ask(&self, owner: &Owner) -> bool {
        self.hosted.must_ask(owner, &reported_identity(owner))
    }
}

/// The application `owner` is, by what netmet says of it alone.
fn reported_identity(owner: &Owner) -> AppIdentity {
    match owner {
        Owner::Process(process) => named(&process.identity.executable, &process.identity.name),
        Owner::Partial { name, .. } => named("", name.as_deref().unwrap_or("")),
        // The Windows kernel is a genuine identity, not a failed resolution.
        Owner::Kernel if cfg!(windows) => AppIdentity::system(),
        _ => AppIdentity::no_owner(),
    }
}

/// The application of a process, from the path and name netmet gave for it.
///
/// A path is taken only when it is an absolute location: anything else a source
/// gives as one is a bare file name, which names the process and no executable.
fn named(executable: &str, name: &str) -> AppIdentity {
    let named = if name.is_empty() {
        executable_name(executable)
    } else {
        name.to_owned()
    };
    let name = sanitize::trimmed(&normalize_process_name(&named), sanitize::MAX_NAME_CHARS);
    if is_trusted_process_path(executable) {
        AppIdentity::program(executable, name)
    } else if name.is_empty() {
        AppIdentity::unidentified()
    } else {
        AppIdentity::name_only(name)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use netmetrics::{Ownership, UnknownCause};
    use netmetrics_core::test_support::moment;

    use super::*;
    use crate::test_support::process;

    const CURL_PATH: &str = if cfg!(windows) {
        r"C:\tools\curl.exe"
    } else {
        "/usr/bin/curl"
    };
    const CURL_NAME: &str = if cfg!(windows) { "curl.exe" } else { "curl" };

    /// The application an owner with this path and name is.
    fn identity(executable: &str, name: &str) -> AppIdentity {
        let owner = Owner::Process(process(917_001, executable, name, 5_000));
        ProcessIdentities::new().identity_of(&owner)
    }

    #[test]
    fn a_process_with_a_full_path_is_that_executable() {
        assert_eq!(
            identity(CURL_PATH, "curl"),
            AppIdentity::program(CURL_PATH, CURL_NAME)
        );
    }

    #[test]
    fn a_process_with_no_name_is_named_by_its_file() {
        assert_eq!(identity(CURL_PATH, "").name, CURL_NAME);
    }

    #[test]
    fn a_path_that_is_no_absolute_location_names_no_executable() {
        for executable in ["curl", "tools/curl", "Unknown (Exited)", "System"] {
            assert_eq!(
                identity(executable, "curl"),
                AppIdentity::name_only(CURL_NAME),
                "{executable}"
            );
        }
    }

    #[test]
    fn a_process_known_in_part_says_so() {
        let known_by = |name: Option<&str>| {
            ProcessIdentities::new().identity_of(&Owner::Partial {
                pid: 917_004,
                name: name.map(str::to_owned),
                start_ts: 7_000,
            })
        };
        assert_eq!(known_by(Some("curl")), AppIdentity::name_only(CURL_NAME));
        assert_eq!(known_by(None), AppIdentity::unidentified());
    }

    #[test]
    fn the_kernel_is_system_only_on_windows() {
        let identities = ProcessIdentities::new();
        let nobody = identities.identity_of(&Owner::Unknown(UnknownCause::NoSource));
        assert_eq!(nobody, AppIdentity::no_owner());
        let kernel = identities.identity_of(&Owner::Kernel);
        let pid_four = identities.identity_of(
            &identities
                .owners()
                .at(Ownership::Resolved(4), Instant::now()),
        );
        if cfg!(windows) {
            assert_eq!(kernel, AppIdentity::system());
            assert_eq!(pid_four, AppIdentity::system());
        } else {
            assert_eq!(kernel, nobody);
            assert_eq!(pid_four, AppIdentity::unidentified());
        }
    }

    #[test]
    fn a_name_is_sanitized_before_it_is_reported() {
        let name = identity(CURL_PATH, &format!("{CURL_NAME}\nINFO forged")).name;
        assert!(!name.contains('\n'), "{name:?}");
        assert!(name.starts_with(CURL_NAME), "{name:?}");
    }

    #[test]
    fn a_pid_is_named_as_of_a_moment_by_the_process_that_had_it_then() {
        let identities = ProcessIdentities::new();
        let pid = 917_007;
        let report = |start_ts, stop| {
            identities
                .owners()
                .report_start(process(pid, CURL_PATH, "curl", start_ts), moment(start_ts));
            identities.owners().report_stop(pid, moment(stop));
        };
        report(10_000, 20_000);

        let at = |pid, ms| {
            identities.identity_of(
                &identities
                    .owners()
                    .at(Ownership::Resolved(pid), moment(ms).at),
            )
        };
        assert_eq!(at(pid, 15_000), AppIdentity::program(CURL_PATH, CURL_NAME));
        assert_eq!(at(pid, 25_000), AppIdentity::unidentified());
        assert_eq!(at(0, 15_000), AppIdentity::no_owner());
    }
}

#[cfg(all(test, windows))]
mod live_tests {
    use super::*;
    use netmetrics::ProcessInfo;

    /// The image and creation time of a running process named `file`, from the system.
    fn running(file: &str) -> Option<ProcessInfo> {
        use sysinfo::{ProcessRefreshKind, RefreshKind, System, UpdateKind};
        let system = System::new_with_specifics(
            RefreshKind::nothing()
                .with_processes(ProcessRefreshKind::nothing().with_exe(UpdateKind::Always)),
        );
        system.processes().values().find_map(|process| {
            let executable = process.exe()?.to_string_lossy();
            executable_name(&executable)
                .eq_ignore_ascii_case(file)
                .then(|| {
                    crate::test_support::process(
                        process.pid().as_u32(),
                        &executable,
                        file,
                        process.start_time().saturating_mul(1_000),
                    )
                })
        })
    }

    #[test]
    fn a_running_service_host_is_named_by_what_it_hosts() {
        let Some(host) = running("svchost.exe") else {
            eprintln!("skipped: no svchost.exe whose image this process can read");
            return;
        };
        let executable = host.identity.executable.clone();
        let identity = ProcessIdentities::new().identity_of(&Owner::Process(host));
        // An instance whose services cannot be read keeps its plain identity.
        if identity.path != executable {
            assert!(identity.path.contains("::"), "{identity:?}");
            assert!(identity.name.contains("svchost.exe"), "{identity:?}");
        }
    }
}
