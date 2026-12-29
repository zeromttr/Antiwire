//! The system resolvers that send DNS queries for other processes.
//!
//! The set is closed, and a resolver a user runs is not in it: a forwarder such as Acrylic,
//! `tailscaled`, or `dnsmasq` outside a system directory counts as any other process, and
//! what it sends for others is taken for its own.

use netmetrics_core::{Owner, UnknownCause};

#[cfg(target_os = "linux")]
use linux::is_system_resolver;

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

/// Whether `sender` is known to send DNS questions of its own only: it runs a program that
/// is no system resolver. This cannot be told of a process whose program is not known.
pub(crate) fn asks_for_itself(sender: &Owner) -> bool {
    matches!(sender, Owner::Process(_)) && !runs_system_resolver(sender)
}

/// Whether `owner` is a system resolver, by the path of its program: a process known
/// only by name is not one, since Linux cuts `systemd-resolved` to `systemd-resolve` there.
fn runs_system_resolver(owner: &Owner) -> bool {
    matches!(owner, Owner::Process(process) if is_system_resolver(&process.identity.executable))
}

/// Whether the program at `executable`, a whole path, resolves names for other processes:
/// the host of the DNS Client and of Internet Connection Sharing, or the DNS server.
/// Nothing here tells which services a service host runs, so each may be the DNS Client's.
#[cfg(windows)]
fn is_system_resolver(executable: &str) -> bool {
    netmetrics_windows::system_program(executable).is_some_and(|program| {
        ["svchost.exe", "dns.exe"]
            .iter()
            .any(|resolver| resolver.eq_ignore_ascii_case(program))
    })
}

/// Whether the program at `executable`, a whole path, resolves names for other processes.
#[cfg(target_os = "macos")]
fn is_system_resolver(executable: &str) -> bool {
    executable == "/usr/sbin/mDNSResponder"
}

#[cfg(any(test, target_os = "linux"))]
mod linux {
    /// Programs that resolve names for the processes that ask them, by their file names.
    const PROGRAMS: [&str; 5] = ["systemd-resolved", "dnsmasq", "unbound", "named", "nscd"];

    /// Directories the system's own programs are installed in. A program of a resolver's
    /// name elsewhere, such as `/tmp/named` or `/usr/sbin/sub/named`, is any user's program,
    /// whose queries are its own.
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

    /// Whether the program at `executable`, a whole path, resolves names for other
    /// processes: one of [`PROGRAMS`] installed in one of [`DIRECTORIES`] or inside
    /// [`NIX_STORE`]. A query from it names none of the processes that asked it.
    pub(super) fn is_system_resolver(executable: &str) -> bool {
        executable.rsplit_once('/').is_some_and(|(dir, program)| {
            PROGRAMS.contains(&program) && (DIRECTORIES.contains(&dir) || in_nix_store(dir))
        })
    }

    /// Whether `dir` is a directory inside [`NIX_STORE`], named without an empty, `.` or
    /// `..` component that could lead out of it.
    fn in_nix_store(dir: &str) -> bool {
        dir.strip_prefix(NIX_STORE).is_some_and(|inside| {
            inside
                .split('/')
                .all(|component| !matches!(component, "" | "." | ".."))
        })
    }
}

/// Where a system resolver of this platform is.
#[cfg(test)]
pub(crate) fn a_system_resolver() -> String {
    if cfg!(windows) {
        let root = std::env::var("SystemRoot").expect("Windows sets it");
        format!(r"{root}\System32\svchost.exe")
    } else if cfg!(target_os = "macos") {
        "/usr/sbin/mDNSResponder".to_owned()
    } else {
        "/usr/lib/systemd/systemd-resolved".to_owned()
    }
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
    fn a_linux_resolver_is_one_of_its_programs_installed_with_the_system() {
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
            assert!(linux::is_system_resolver(path), "{path}");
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
            assert!(!linux::is_system_resolver(path), "{path}");
        }
    }

    /// Only a program that is known, and is no system resolver, is taken at its word.
    #[test]
    fn a_program_that_is_no_resolver_asks_for_itself() {
        let resolver = a_system_resolver();
        assert!(!asks_for_itself(&running(&resolver)), "{resolver}");
        let program = resolver.rsplit(['\\', '/']).next().expect("a file name");
        for other in [format!("/tmp/{program}"), format!(r"C:\apps\{program}")] {
            assert!(asks_for_itself(&running(&other)), "{other}");
        }
        let by_name = Owner::Partial {
            pid: 53,
            name: Some("curl".to_owned()),
            start_ts: 1,
        };
        for unclear in [
            by_name,
            Owner::Kernel,
            Owner::Unknown(UnknownCause::NoSource),
        ] {
            assert!(!asks_for_itself(&unclear), "{unclear:?}");
        }
    }
}
