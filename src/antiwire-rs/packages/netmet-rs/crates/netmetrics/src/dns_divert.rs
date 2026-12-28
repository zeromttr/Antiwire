//! Diverts outbound port 53 that bypasses the local stub.
//!
//! Dropping [`DnsDivert`] removes the platform filter: the nftables table on Linux, the pf
//! anchor on macOS, and on Windows the filters in the Windows Filtering Platform or, with
//! `WinDivert` turned on, the `WinDivert` handle.
//!
//! Linux and macOS send such DNS back to the stub, and so does Windows with `WinDivert`.
//! Windows without it cannot: redirecting needs a kernel driver there. It refuses the
//! traffic instead, so a program that names its own resolver fails to resolve where
//! elsewhere it would get the stub's answer. See [`start`].
//!
//! # The state directory
//!
//! [`start`] and [`clear_leftover`] take the directory the divert keeps its state in: what a
//! later process needs to finish removing a divert that this one leaves behind. This library
//! chooses no directory of its own, and reads no environment variable to find one.
//!
//! Linux records the selected backend so cleanup can detect missing tools.
//! macOS records the pf reference token for release by a later process.
//! On both platforms supply an existing directory writable only by root.
//!
//! Every platform refuses a path that is not absolute, so that a mistake shows wherever it
//! is made.

use crate::platform;
use std::path::Path;

pub use netmetrics_core::DivertEvent;
/// What [`exempt_socket`] marks a socket with. This value is public and
/// other processes with network capabilities can set it too.
#[cfg(target_os = "linux")]
pub use netmetrics_core::LINUX_DNS_DIVERT_EXEMPT_MARK as EXEMPT_SOCKET_MARK;
use netmetrics_core::{LocalEndpoint, Protocol};
#[cfg(windows)]
pub use netmetrics_windows::DohBlock;

/// What the errors call the directory [`start`] and [`clear_leftover`] are given.
const STATE_DIRECTORY: &str = "divert state directory";

/// Returns the original local endpoint behind a Windows DNS redirect.
///
/// A mapped synthetic endpoint is reserved for its origin until expiry or
/// shutdown. Resolve ownership of the returned endpoint before answering the
/// query. Returns `None` for ordinary clients and on other platforms, whose
/// redirect rules preserve the client endpoint.
#[must_use]
pub(crate) fn original_endpoint(
    protocol: Protocol,
    endpoint: LocalEndpoint,
) -> Option<LocalEndpoint> {
    #[cfg(windows)]
    {
        platform::dns_divert_original_endpoint(protocol, endpoint)
    }
    #[cfg(not(windows))]
    {
        let _ = (protocol, endpoint);
        None
    }
}

/// Live port-53 divert. Dropping it disables the divert: the platform divert
/// it holds, kept only for its `Drop`, releases its filter once.
pub struct DnsDivert {
    _inner: platform::DnsDivert,
}

impl std::fmt::Debug for DnsDivert {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DnsDivert")
    }
}

/// Installs the divert, replacing anything a previous process left behind.
///
/// `state_directory` is where the divert keeps its state: see [the module](self). Give
/// [`clear_leftover`] the same directory.
///
/// Pass `redirect_v6` only if the stub also serves `[::1]:53`. This controls
/// port 53 redirects. Explicit blocking rules still cover both families.
///
/// `report` hears, on a thread the divert owns, each time the divert stops
/// working after a successful start ([`DivertEvent::Lost`]), each time it works
/// again ([`DivertEvent::Restored`]), and when putting it back failed
/// ([`DivertEvent::RestoreFailed`]); in between, DNS that bypasses the stub is
/// not redirected. On Windows that is the packet reader stopping and reopening:
/// after a second, then after twice as long each time that fails, up to a minute,
/// and not again after a failure that cannot pass, as when `WinDivert` has been
/// turned off since. The divert then stays lost until it is dropped.
/// On Linux and macOS, where any root process can remove kernel rules, the
/// divert checks its rules every five seconds and puts them back
/// when they are removed, emptied or, on macOS, pf is switched off.
///
/// On Windows the form is chosen when this is called. With `WinDivert` turned on
/// (`windivert::enable`), which only `x86_64` can do, bypassing DNS is sent
/// to the stub. Otherwise filters in the Windows Filtering Platform refuse outbound TCP
/// and UDP to ports 53 and 853 for every program but this one and the service host that
/// runs the system resolver, loopback excepted; no driver is involved, and Windows deletes
/// the filters if this process ends without dropping the divert. Drop the divert and start
/// it again after turning `WinDivert` on or off. In the filter form the report hears of
/// filters that another tool deleted, checked every five seconds as on Linux and macOS.
///
/// # Errors
///
/// Returns an error when `state_directory` is not an absolute path, in which case what a
/// previous process left behind is still removed and nothing is installed, and when the
/// platform filter cannot be installed. The caller should keep resolving through the stub;
/// a missing divert is not fatal.
pub fn start(
    state_directory: &Path,
    redirect_v6: bool,
    report: impl Fn(DivertEvent) + Send + 'static,
) -> Result<DnsDivert, String> {
    clear_leftover(state_directory)?;
    let report: netmetrics_core::DivertReport = Box::new(report);
    #[cfg(windows)]
    let inner = platform::install_dns_divert(redirect_v6, report)?;
    #[cfg(unix)]
    let inner = platform::install_dns_divert(state_directory, redirect_v6, report)?;
    Ok(DnsDivert { _inner: inner })
}

/// Marks `socket` as the stub's own way to its upstream resolver, which the Linux divert
/// lets through. The divert exempts nothing else there: not a user, and not root.
///
/// Call it before the socket sends anything, a TCP socket before it connects. Windows
/// exempts the process that holds the divert and macOS exempts root, so neither has this.
///
/// # Errors
///
/// `PermissionDenied` without `CAP_NET_ADMIN` or `CAP_NET_RAW`. Installing the divert needs
/// `CAP_NET_ADMIN` as well, so a process this fails for has no divert to be exempt from.
#[cfg(target_os = "linux")]
pub fn exempt_socket(socket: &impl std::os::fd::AsFd) -> std::io::Result<()> {
    platform::exempt_socket_from_dns_divert(socket)
}

/// Removes a divert left behind after a crash or an already-finished session.
///
/// `state_directory` is the one [`start`] was given: see [the module](self). On macOS the
/// pf reference recorded there is released, and its record removed.
///
/// # Errors
///
/// When cleanup fails or the state directory is relative. For a relative path, what
/// is left then is a pf reference recorded on macOS, which is not looked for.
pub fn clear_leftover(state_directory: &Path) -> Result<(), String> {
    let checked = netmetrics_sys::require_absolute(state_directory, STATE_DIRECTORY);
    #[cfg(unix)]
    platform::clear_dns_divert(checked.is_ok().then_some(state_directory))?;
    checked
}

/// Windows keeps nothing in the state directory, and leaves nothing behind for
/// [`clear_leftover`] to remove, so these calls change nothing on the host there. On Linux and
/// macOS they would remove the divert of a daemon running beside the tests.
#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn a_state_directory_that_is_not_absolute_is_refused() {
        for path in ["", "state", r"..\state", "C:state", r"\state"] {
            let refused = clear_leftover(Path::new(path)).expect_err(path);
            assert!(refused.contains("divert state directory"), "{refused}");
            let refused = start(Path::new(path), true, |_| ()).expect_err(path);
            assert!(refused.contains("divert state directory"), "{refused}");
        }
    }

    #[test]
    fn an_absolute_state_directory_is_taken() {
        clear_leftover(&std::env::temp_dir()).expect("an absolute directory");
    }
}
