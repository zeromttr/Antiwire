//! Splits generic Windows host processes into one identity per hosted workload.
//!
//! ETW attributes a flow to a process, so every service sharing one
//! `svchost.exe` and every DLL run through `rundll32.exe` would otherwise land
//! in one opaque application row. Each [`Host`] names such a binary and how to
//! ask an instance what it hosts. This module owns the rest: which identities
//! qualify, the per-process caches, and the stored `exe::label` identity shape.

mod rundll32;
mod svchost;

use std::time::Duration;

use antiwire_tuning::{HOST_LABEL_CACHE_CAP, HOST_LABEL_CACHE_TTL_MS};
use moka::policy::EvictionPolicy;
use moka::sync::Cache;

use super::launch::Started;
use super::path::{is_system_host_binary, path_ends_with_ignore_ascii_case};
use antiwire_policy::AppIdentity;
use netmetrics::{Owner, Owners, ProcessInfo};

#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};

/// The labelled host identities of one [`super::ProcessIdentities`].
pub(super) struct HostedIdentities {
    hosts: [Host; 2],
}

impl HostedIdentities {
    pub(super) fn new() -> Self {
        Self {
            hosts: [
                Host::new("svchost.exe", |host| {
                    svchost::hosted_services(host.process().pid)
                }),
                Host::new("rundll32.exe", rundll32::hosted_module),
            ],
        }
    }

    /// Gives a host process, which `owner` names and is known as `identity`, the
    /// identity of what it hosts. Any other identity is returned unchanged. `owners` knows how
    /// the process was started.
    pub(super) fn disambiguate(
        &self,
        owners: &Owners,
        owner: &Owner,
        identity: AppIdentity,
    ) -> AppIdentity {
        match self.hosts.iter().find(|host| host.names(&identity)) {
            Some(host) => host.disambiguate(owners, owner, identity),
            None => identity,
        }
    }

    /// Whether [`Self::disambiguate`] would ask Windows about the process `owner`
    /// names, known as `identity`: it is a host whose label is not remembered.
    pub(super) fn must_ask(&self, owner: &Owner, identity: &AppIdentity) -> bool {
        self.hosts.iter().any(|host| {
            host.names(identity)
                && is_system_host_binary(&identity.path, host.file)
                && host.cached(owner).is_none()
        })
    }
}

/// One process: its PID and its creation time, which no later process with the PID has.
type ProcessKey = (u32, u64);

/// The key of the process `owner` names, or `None` when its creation time is unknown: a
/// label remembered for its PID alone could be given to a later process.
fn process_key(owner: &Owner) -> Option<ProcessKey> {
    Some((owner.pid()?, owner.start_ts()?))
}

/// A Windows binary that runs other code on its behalf.
struct Host {
    /// Image file name, as installed under the Windows directory.
    file: &'static str,
    /// Names what an instance hosts, or `None` when that cannot be read or the
    /// instance hosts nothing identifiable.
    label: fn(&Started<'_>) -> Option<String>,
    /// Labelled identities of the processes asked.
    cache: Cache<ProcessKey, AppIdentity>,
    /// How many times `label` ran, so tests can prove a query was skipped.
    #[cfg(test)]
    queries: AtomicU64,
}

impl Host {
    fn new(file: &'static str, label: fn(&Started<'_>) -> Option<String>) -> Self {
        Self {
            file,
            label,
            cache: Cache::builder()
                .max_capacity(HOST_LABEL_CACHE_CAP)
                .time_to_live(Duration::from_millis(HOST_LABEL_CACHE_TTL_MS))
                .eviction_policy(EvictionPolicy::lru())
                .build(),
            #[cfg(test)]
            queries: AtomicU64::new(0),
        }
    }

    /// Whether `identity` is this host, by process name or by image path.
    fn names(&self, identity: &AppIdentity) -> bool {
        let stem = self.file.strip_suffix(".exe").unwrap_or(self.file);
        identity.name.eq_ignore_ascii_case(self.file)
            || identity.name.eq_ignore_ascii_case(stem)
            || path_ends_with_ignore_ascii_case(&identity.path, self.file)
    }

    fn disambiguate(&self, owners: &Owners, owner: &Owner, identity: AppIdentity) -> AppIdentity {
        // Only a program's path can be checked against the Windows directory.
        let (Owner::Process(instance), Some(_)) = (owner, identity.executable()) else {
            return identity;
        };
        if let Some(cached) = self.cached(owner) {
            return cached;
        }
        let labelled = self.labelled(owners, instance, &identity);
        if let Some(process) = process_key(owner) {
            self.cache.insert(process, labelled.clone());
        }
        labelled
    }

    fn cached(&self, owner: &Owner) -> Option<AppIdentity> {
        self.cache.get(&process_key(owner)?)
    }

    fn labelled(
        &self,
        owners: &Owners,
        instance: &ProcessInfo,
        identity: &AppIdentity,
    ) -> AppIdentity {
        // Only the copy installed under the Windows directory is asked what it
        // hosts. Asking every self-named binary would let any process make the
        // daemon walk the service database or read its command line.
        let label = if is_system_host_binary(&identity.path, self.file) {
            #[cfg(test)]
            self.queries.fetch_add(1, Ordering::Relaxed);
            (self.label)(&Started::new(owners, instance.clone()))
        } else {
            None
        };
        match label {
            Some(label) => hosted_identity(&identity.path, self.file, &label),
            // A failed disambiguation must never be worse than none, so the
            // host keeps its plain name.
            None => AppIdentity::program(identity.path.clone(), self.file),
        }
    }

    #[cfg(test)]
    fn query_count(&self) -> u64 {
        self.queries.load(Ordering::Relaxed)
    }
}

/// The identity of one workload inside the host at `path`. The `exe::label` path keeps the
/// executable recoverable for icon lookup, and `label (host.exe)` names the
/// row. Both are stored, so changing either renames existing applications.
fn hosted_identity(path: &str, file: &str, label: &str) -> AppIdentity {
    let label = label.trim();
    AppIdentity::program(format!("{path}::{label}"), format!("{label} ({file})"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::program;

    /// A process no test asks Windows about: it can never be opened.
    const UNREADABLE: u32 = crate::test_support::NO_SUCH_PID;

    impl HostedIdentities {
        fn host(&self, file: &str) -> &Host {
            self.hosts
                .iter()
                .find(|host| host.file == file)
                .expect("host")
        }
    }

    fn system_path(file: &str) -> String {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        format!(r"{root}\System32\{file}")
    }

    /// The process `pid` that runs `path`, created at `start_ts`, and what it is known as.
    fn running(pid: u32, path: &str, name: &str, start_ts: u64) -> (Owner, AppIdentity) {
        (
            program(pid, path, name, start_ts),
            AppIdentity::program(path, name),
        )
    }

    #[test]
    fn hosted_identities_keep_their_stored_shape() {
        assert_eq!(
            hosted_identity(
                r"C:\Windows\System32\svchost.exe",
                "svchost.exe",
                " BITS,Dnscache ",
            ),
            AppIdentity::program(
                r"C:\Windows\System32\svchost.exe::BITS,Dnscache",
                "BITS,Dnscache (svchost.exe)"
            )
        );
        assert_eq!(
            hosted_identity(
                r"C:\Windows\System32\rundll32.exe",
                "rundll32.exe",
                "shell32.dll,Control_RunDLL",
            ),
            AppIdentity::program(
                r"C:\Windows\System32\rundll32.exe::shell32.dll,Control_RunDLL",
                "shell32.dll,Control_RunDLL (rundll32.exe)"
            )
        );
    }

    #[test]
    fn hosts_are_named_by_process_name_or_image_path() {
        for host in &HostedIdentities::new().hosts {
            let names = |path: &str, name: &str| host.names(&AppIdentity::program(path, name));
            let stem = host.file.trim_end_matches(".exe");
            assert!(names("", host.file));
            assert!(names("", &stem.to_ascii_uppercase()));
            assert!(names(&system_path(host.file), "renamed.exe"));
            assert!(!names(r"C:\Tools\tool.exe", "tool.exe"));
        }
    }

    #[test]
    fn other_processes_pass_through_even_with_multibyte_paths() {
        // Five three-byte characters: 15 bytes, so a host-name suffix window
        // starting at byte 3 or 4 lands inside a character.
        let (owner, identity) = running(UNREADABLE, "€€€€€", "tool.exe", 1);
        let result = HostedIdentities::new().disambiguate(&Owners::new(), &owner, identity.clone());
        assert_eq!(result, identity);
    }

    #[test]
    fn self_named_hosts_outside_the_windows_directory_are_not_queried() {
        for host in &HostedIdentities::new().hosts {
            let path = format!(r"C:\Users\me\AppData\Local\Temp\{}", host.file);
            let (owner, identity) = running(51_500, &path, host.file, 1);
            assert_eq!(
                host.disambiguate(&Owners::new(), &owner, identity.clone()),
                identity
            );
            assert_eq!(
                host.query_count(),
                0,
                "a self-named {} must not be asked what it hosts",
                host.file
            );
        }
    }

    #[test]
    fn a_process_known_by_name_only_is_not_looked_up_again_by_pid() {
        // A live PID whose image is not a host: querying it would label this
        // test binary under the host's name.
        let pid = std::process::id();
        for host in &HostedIdentities::new().hosts {
            let owner = program(pid, "", host.file, 1);
            let named = AppIdentity::name_only(host.file);
            assert_eq!(
                host.disambiguate(&Owners::new(), &owner, named.clone()),
                named
            );
            assert_eq!(host.query_count(), 0);
        }
    }

    #[test]
    fn an_unreadable_label_keeps_the_plain_identity() {
        let hosted = HostedIdentities::new();
        let rundll32 = hosted.host("rundll32.exe");
        let path = system_path(rundll32.file);
        let (owner, identity) = running(UNREADABLE, &path, "RUNDLL32", 1);
        assert_eq!(
            rundll32.disambiguate(&Owners::new(), &owner, identity),
            AppIdentity::program(path, "rundll32.exe")
        );
        assert_eq!(
            rundll32.query_count(),
            1,
            "the system host is still asked once"
        );
    }

    /// How a process was started is reported as it is, so one that has ended is named too.
    #[test]
    fn a_host_that_has_ended_is_named_by_the_command_line_it_was_started_with() {
        let hosted = HostedIdentities::new();
        let owners = Owners::new();
        let path = system_path("rundll32.exe");
        let start_ts = netmetrics_core::unix_now_ms();
        let (owner, identity) = running(UNREADABLE, &path, "rundll32.exe", start_ts);
        let Owner::Process(process) = &owner else {
            panic!("a process");
        };
        let seen = crate::test_support::timestamp_of(start_ts);
        owners.report_start(process.clone(), seen);
        let launch = netmetrics::Launch {
            parent: 0,
            command_line: Some("rundll32.exe a.dll,Entry".to_owned()),
        };
        owners.report_launch(UNREADABLE, launch, seen.at);
        assert_eq!(
            hosted.disambiguate(&owners, &owner, identity).name,
            "a.dll,Entry (rundll32.exe)"
        );
    }

    #[test]
    fn only_a_system_host_with_no_remembered_label_is_asked_about() {
        let hosted = HostedIdentities::new();
        let path = system_path("rundll32.exe");
        let must_ask = |(owner, identity): &(Owner, AppIdentity)| hosted.must_ask(owner, identity);
        let host = running(UNREADABLE, &path, "rundll32.exe", 1_000);
        assert!(must_ask(&host));
        hosted.disambiguate(&Owners::new(), &host.0, host.1.clone());
        assert!(!must_ask(&host), "the answer is remembered");
        let next = running(UNREADABLE, &path, "rundll32.exe", 1_001);
        assert!(must_ask(&next), "the next process with the PID is another");

        // Nothing would tell the next process with the PID from this one.
        let undated = running(UNREADABLE, &path, "rundll32.exe", 0);
        hosted.disambiguate(&Owners::new(), &undated.0, undated.1.clone());
        assert!(must_ask(&undated));

        let impostor = r"C:\Users\me\AppData\Local\Temp\rundll32.exe";
        for (path, name) in [
            (r"C:\Tools\tool.exe", "tool.exe"),
            (impostor, "rundll32.exe"),
        ] {
            assert!(!must_ask(&running(UNREADABLE, path, name, 1)), "{path}");
        }
    }
}
