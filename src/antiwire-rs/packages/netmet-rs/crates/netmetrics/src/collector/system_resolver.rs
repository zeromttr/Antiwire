//! The system resolvers that send DNS queries for other processes.

use netmetrics_core::{Owner, UnknownCause};

/// Programs that resolve names for the processes that ask them, by their file names.
const PROGRAMS: [&str; 5] = ["systemd-resolved", "dnsmasq", "unbound", "named", "nscd"];

/// Directories the system's own programs are installed in. A program of a resolver's name
/// elsewhere, such as `/tmp/named` or `/usr/sbin/sub/named`, is any user's program, whose
/// queries are its own.
const DIRECTORIES: [&str; 7] = [
    "/usr/lib/systemd",
    "/lib/systemd",
    "/usr/sbin",
    "/sbin",
    "/usr/bin",
    "/bin",
    "/usr/libexec",
];

/// Where NixOS installs programs, each in a directory of its own below this one.
const NIX_STORE: &str = "/nix/store/";

/// Who asked a DNS question `sender` sent: no process it names, when it
/// [asks for others](asks_for_others); otherwise `sender`.
pub(super) fn asker(sender: Owner) -> Owner {
    if asks_for_others(&sender) {
        Owner::Unknown(UnknownCause::ViaSystemResolver)
    } else {
        sender
    }
}

/// Whether `sender` is a system resolver on Linux, which asks for whichever process asked
/// it. Only Linux sees the resolver's own queries: Windows names the process that asked the
/// DNS client, and macOS the one `mDNSResponder` asks for when it tells.
pub(crate) fn asks_for_others(sender: &Owner) -> bool {
    cfg!(target_os = "linux") && runs_system_resolver(sender)
}

/// Whether `owner` is a system resolver, by the path of its program: a process known
/// only by name is not one, since Linux cuts `systemd-resolved` to `systemd-resolve` there.
fn runs_system_resolver(owner: &Owner) -> bool {
    matches!(owner, Owner::Process(process) if is_system_resolver(&process.identity.executable))
}

/// Whether the Linux program at `executable`, a whole path, is a system resolver: one of
/// [`PROGRAMS`] installed in one of [`DIRECTORIES`] or inside [`NIX_STORE`]. Such a
/// resolver sends DNS queries for the processes that ask it, so a query from it names
/// none of them.
pub fn is_system_resolver(executable: &str) -> bool {
    executable.rsplit_once('/').is_some_and(|(dir, program)| {
        PROGRAMS.contains(&program) && (DIRECTORIES.contains(&dir) || in_nix_store(dir))
    })
}

/// Whether `dir` is a directory inside [`NIX_STORE`], named without an empty, `.` or `..`
/// component that could lead out of it.
fn in_nix_store(dir: &str) -> bool {
    dir.strip_prefix(NIX_STORE).is_some_and(|inside| {
        inside
            .split('/')
            .all(|component| !matches!(component, "" | "." | ".."))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use netmetrics_core::{ProcessIdentity, ProcessInfo};

    fn running(executable: &str) -> Owner {
        Owner::Process(ProcessInfo {
            pid: 53,
            identity: ProcessIdentity {
                executable: executable.to_owned(),
                name: String::new(),
                start_ts: 1,
                replaced: false,
                start_key: 0,
            },
        })
    }

    #[test]
    fn a_system_resolver_is_one_of_its_programs_installed_with_the_system() {
        for path in [
            "/usr/lib/systemd/systemd-resolved",
            "/lib/systemd/systemd-resolved",
            "/usr/sbin/dnsmasq",
            "/usr/sbin/unbound",
            "/usr/sbin/named",
            "/usr/sbin/nscd",
            "/nix/store/0abc-dnsmasq-2.90/bin/dnsmasq",
            "/nix/store/0abc-systemd-256/lib/systemd/systemd-resolved",
        ] {
            assert!(runs_system_resolver(&running(path)), "{path}");
        }
        for path in [
            "/tmp/dnsmasq",
            "/home/user/bin/named",
            "/usr/bin/curl",
            "/usr/sbin/dnsmasq-helper",
            "dnsmasq",
            "/usr/bin/../../tmp/dnsmasq",
            "/usr/sbin/sub/dnsmasq",
            "/nix/store/dnsmasq",
            "/nix/store//dnsmasq",
            "/nix/store/../../../tmp/dnsmasq",
            "/nix/store/0abc/./bin/dnsmasq",
            "/nix/store/0abc/../../tmp/dnsmasq",
        ] {
            assert!(!runs_system_resolver(&running(path)), "{path}");
        }
        let partial = Owner::Partial {
            pid: 53,
            name: Some("dnsmasq".to_owned()),
            start_ts: 1,
        };
        assert!(!runs_system_resolver(&partial));
    }
}
