//! The per-OS calls a redirect is made of: per-adapter settings on Windows,
//! network services on macOS, `/etc/resolv.conf` on Linux.
//!
//! [`backend`] is the active platform's. Named platform modules are cfg-gated
//! to their OS, plus `cfg(test)` so their unit tests run everywhere.

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
compile_error!("antiwire-dns-redirect only supports Windows, Linux, and macOS");

#[cfg(any(unix, test))]
mod common;
pub(crate) mod redirect_journal;

#[cfg(any(target_os = "linux", test))]
pub(crate) mod linux;

#[cfg(any(target_os = "macos", test))]
pub(crate) mod macos;

#[cfg(windows)]
pub(crate) mod windows;

#[cfg(windows)]
pub(crate) use windows as backend;

/// Only Windows registers a boot task to restore DNS. Linux and macOS have
/// nothing to arm or disarm, so their backends offer these as no-ops and
/// callers need no platform check.
#[cfg(not(windows))]
mod no_boot_heal {
    use std::path::Path;

    pub fn register_boot_heal(_data_dir: &Path) {}

    pub fn unregister_boot_heal() {}
}

#[cfg(target_os = "linux")]
pub(crate) mod backend {
    #[cfg(feature = "live-tests")]
    pub use crate::os::linux::capture_state;
    pub use crate::os::linux::{
        apply_redirect, flush_cache, plan_redirect, restore, valid_snapshot,
    };
    pub use crate::os::no_boot_heal::{register_boot_heal, unregister_boot_heal};

    #[must_use]
    pub fn is_elevated() -> bool {
        crate::os::is_elevated()
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod backend {
    #[cfg(feature = "live-tests")]
    pub use crate::os::macos::capture_state;
    pub use crate::os::macos::{
        apply_redirect, flush_cache, plan_redirect, restore, valid_snapshot,
    };
    pub use crate::os::no_boot_heal::{register_boot_heal, unregister_boot_heal};

    #[must_use]
    pub fn is_elevated() -> bool {
        crate::os::is_elevated()
    }
}

/// What a redirect changed, as `backend::apply_redirect` reports it when it
/// redirected anything at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedRedirect {
    /// The snapshot a restore must reverse.
    pub snapshot: String,
    /// Whether the redirect reached every adapter it tried.
    pub coverage: RedirectCoverage,
}

/// How much of its plan a redirect reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectCoverage {
    /// Every adapter the plan records and that could be redirected now was:
    /// one that is down or absent is not tried.
    Complete,
    /// Some adapters were redirected and the rest could not be. Those still
    /// resolve through their own DNS, unfiltered, so the caller should apply
    /// the redirect again.
    Partial,
}

impl AppliedRedirect {
    /// A redirect that reached every adapter it tried.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn complete(snapshot: impl Into<String>) -> Self {
        Self {
            snapshot: snapshot.into(),
            coverage: RedirectCoverage::Complete,
        }
    }
}

/// Unix elevation check (`geteuid() == 0`). Windows uses [`windows::is_elevated`].
#[cfg(unix)]
#[must_use]
#[expect(unsafe_code, reason = "geteuid has no safe std API")]
pub(crate) fn is_elevated() -> bool {
    // SAFETY: `geteuid` takes no arguments and has no safety preconditions.
    unsafe { libc::geteuid() == 0 }
}
