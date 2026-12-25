//! Linux nftables and iptables backends.

use firew_core::{Error, Exemption, Rule};

// Keep privileged tool selection independent of the caller's PATH. Some
// distributions merge sbin into bin, others install separate executables.
fn system_tool(names: [&'static str; 4]) -> &'static str {
    names
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file())
        .unwrap_or(names[0])
}

/// Rejects the matchers neither Linux firewall can express. A packet's mark is
/// all that both can tell its sender by.
fn reject_unsupported_matchers(backend: &str, rule: &Rule) -> Result<(), Error> {
    firew_sys::reject_application_matchers(backend, backend, rule)?;
    firew_sys::reject_exemptions_other_than(backend, backend, rule, |exemption| {
        matches!(exemption, Exemption::SocketMark(_))
    })
}

pub mod detect;
mod ipset;
mod iptables;
#[cfg(target_os = "linux")]
mod linux;
mod nftables;

#[cfg(target_os = "linux")]
pub use linux::LinuxBackend;

#[cfg(not(target_os = "linux"))]
mod unsupported {
    use firew_core::{Error, ErrorKind};
    use firew_sys::BackendPreference;

    /// Cross-compile stub.
    #[derive(Debug, Default)]
    pub struct LinuxBackend;

    firew_sys::unavailable_backend!(
        LinuxBackend,
        name = "linux-stub",
        reason = "stub",
        open = |config| {
            if !matches!(
                config.prefer_backend,
                BackendPreference::Auto | BackendPreference::Nftables | BackendPreference::Iptables
            ) {
                return Error::new(
                    ErrorKind::BackendUnavailable,
                    "invalid backend preference for linux",
                );
            }
            Error::new(
                ErrorKind::BackendUnavailable,
                "linux backend unavailable on this target",
            )
        }
    );
}

#[cfg(not(target_os = "linux"))]
pub use unsupported::LinuxBackend;
