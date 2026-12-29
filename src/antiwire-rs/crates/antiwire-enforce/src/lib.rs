//! Keeps the host firewall holding what each [`antiwire_policy::UserRule`] and the `DoH`
//! block ask for, via [`firew_rs`].

#![expect(
    clippy::missing_errors_doc,
    reason = "errors are documented on the error type"
)]

/// Manager tag identifying rules this daemon owns.
///
/// Also the prefix of country rule keys, so the names shown by the OS are
/// recognisably ours.
pub(crate) const MANAGER_PREFIX: &str = "antiwire";

/// Whether a rule on an application can be enforced on this system.
///
/// Such a rule becomes a firewall rule that matches the program, which only the Windows
/// firewall backends have. Elsewhere it is refused when it is added, so the API says so
/// up front and the client offers none.
pub const APPLICATION_RULES_SUPPORTED: bool = firew_rs::APPLICATION_MATCHERS_SUPPORTED;

mod country;
mod error;
mod filter;
mod firew;
mod mapping;
mod packet_filter;
mod worker;

use std::path::Path;

pub use error::{EnforceError, Result};

pub use filter::DohBlock;
#[cfg(any(test, feature = "test-support"))]
pub use filter::FirewallFilter;

pub use worker::{EnforcementClient, RejectedRule};

/// Removes firewall rules a daemon with the data directory `data_dir` installed.
///
/// Used when the daemon dies without running its own stop path. Persistent
/// mode is the caller's decision; this always removes the managed set.
///
/// # Errors
///
/// Returns an error when the firewall backend cannot be opened or a removal fails.
pub fn purge_ephemeral_rules(data_dir: &Path) -> Result<()> {
    firew::purge_rules(MANAGER_PREFIX, data_dir, false)
}

/// Removes only the firewall rules a dead daemon left that must not outlive
/// its DNS resolver (the `DoH` blocks), keeping the rest.
///
/// Used in place of [`purge_ephemeral_rules`] when rules persist offline.
///
/// # Errors
///
/// Returns an error when the firewall backend cannot be opened or a removal fails.
pub fn purge_resolver_dependent_rules(data_dir: &Path) -> Result<()> {
    firew::purge_rules(MANAGER_PREFIX, data_dir, true)
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
