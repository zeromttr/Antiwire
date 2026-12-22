//! pf divert of port 53 that bypasses the stub, kept in place while it is held.
//!
//! The rules, `netmetrics_core::macos_dns_divert_rules`, route such a query to
//! `lo0` and redirect it to the stub there. A [`PfReference`] keeps pf enabled
//! for them, its token recorded in the directory the application names.
//! Shutdown flushes only this anchor and releases that reference, so pf is not
//! turned off for the rest of the system.
//!
//! Any root process can take the divert away. `pfctl -a <anchor> -F` flushes the anchor, and
//! pf deletes an anchor left empty. `pfctl -d` stops pf. Loading or flushing the main
//! ruleset leaves the anchor's rules loaded, since a pf transaction replaces only the ruleset it
//! names (`pf_begin_rules`, `pf_commit_rules`), but a main ruleset without the `com.apple/*`
//! anchors never runs them. Each check looks for all three, and the anchor is loaded again.

use crate::pf::{PfReference, pfctl, release_recorded};
use netmetrics_core::{DivertReport, MacosPfctlCommand};
use netmetrics_sys::{DivertRules, DivertWatch};
use std::path::{Path, PathBuf};

/// The file the token of the pf reference is recorded in, in the state directory.
const TOKEN_FILE: &str = "pf-enable-token";

/// Live pf anchor. Dropping it flushes the anchor and releases the pf reference.
pub struct ActiveDivert {
    /// Held for its `Drop`, which stops watching, flushes the anchor and releases the pf
    /// reference.
    _watch: DivertWatch<PfDivert>,
}

/// Loads the port 53 divert into its anchor and takes a pf enable reference, and keeps both
/// in place until the divert drops.
///
/// The token of the reference is recorded in `state_directory` for as long as it is held, so
/// that [`clear`], given the same directory, can release it from a later process. The caller
/// has checked that the path is absolute (`netmetrics::dns_divert`). The directory is not
/// created. Failure to record the reference aborts installation.
///
/// `report` hears when the divert is lost, when it is back, and when it could not be put back.
///
/// # Errors
///
/// Returns an error when `pfctl` is missing, when the main ruleset would not run
/// the anchor's rules, or when `pfctl` rejects them.
pub fn install(
    state_directory: &Path,
    redirect_v6: bool,
    report: DivertReport,
) -> Result<ActiveDivert, String> {
    check_main_ruleset()?;
    let mut rules = PfDivert {
        redirect_v6,
        reference: PfReference::take(&token_file(state_directory))?,
        installed: String::new(),
    };
    rules.load()?;
    Ok(ActiveDivert {
        _watch: DivertWatch::start(rules, report)?,
    })
}

/// The loaded anchor, the reference that keeps pf enabled for it, and how pfctl listed the
/// anchor when it was loaded.
struct PfDivert {
    redirect_v6: bool,
    reference: PfReference,
    installed: String,
}

impl PfDivert {
    /// Loads the port 53 divert rules into the divert anchor, replacing what it held, and
    /// keeps the listing of what pf loaded.
    fn load(&mut self) -> Result<(), String> {
        pfctl(
            MacosPfctlCommand::LoadAnchor,
            Some(&netmetrics_core::macos_dns_divert_rules(self.redirect_v6)),
        )?;
        let installed = anchor_rules()?;
        if installed.trim().is_empty() {
            return Err("pfctl lists none of the divert rules it loaded".to_owned());
        }
        self.installed = installed;
        Ok(())
    }
}

impl DivertRules for PfDivert {
    fn check(&mut self) -> Result<(), String> {
        if anchor_rules()? != self.installed {
            return Err("the pf anchor no longer holds the rules the divert loaded".to_owned());
        }
        if !self.reference.pf_is_running()? {
            return Err("pf is disabled".to_owned());
        }
        check_main_ruleset()
    }

    fn install(&mut self) -> Result<(), String> {
        check_main_ruleset()?;
        self.reference.renew()?;
        self.load()
    }
}

impl Drop for PfDivert {
    /// Dropping `reference`, after this, releases it.
    fn drop(&mut self) {
        let _ = flush_anchor();
    }
}

/// Refuses a main ruleset under which the anchor's rules would load but not work.
///
/// Loading an unattached anchor succeeds but never applies its rules: the
/// `rdr` rules run only through an `rdr-anchor`, and the filter rules only
/// through an `anchor`, that reaches `com.apple/*`. And pf "does not process
/// in any way" a packet on an interface the main ruleset skips (`set skip on`,
/// `pf.conf(5)`). With `lo0` skipped, every query the filter rule routes there
/// would arrive untranslated and be lost instead of answered.
fn check_main_ruleset() -> Result<(), String> {
    for (list, kind) in [
        (MacosPfctlCommand::ListTranslation, "rdr-anchor"),
        (MacosPfctlCommand::ListFilter, "anchor"),
    ] {
        if !anchor_attached(&pfctl(list, None)?.stdout, kind) {
            return Err(format!(
                "PF main ruleset does not attach {kind} for com.apple/*"
            ));
        }
    }
    match lo0_skipped(&pfctl(MacosPfctlCommand::ListLoopback, None)?.stdout) {
        Some(false) => Ok(()),
        Some(true) => Err("PF skips lo0, where the divert hands queries to the stub".to_owned()),
        None => Err("pfctl -s Interfaces did not list lo0".to_owned()),
    }
}

/// The divert anchor's translation and filter rules as pfctl lists them. pfctl fails to list
/// an anchor pf has deleted.
fn anchor_rules() -> Result<String, String> {
    let translation = pfctl(MacosPfctlCommand::ListAnchorTranslation, None)?;
    let filter = pfctl(MacosPfctlCommand::ListAnchorFilter, None)?;
    Ok(translation.stdout + &filter.stdout)
}

/// Removes a divert left by this process or a previous one: flushes the anchor and releases
/// the reference whose token is recorded in `state_directory`.
///
/// `None` is for a caller whose directory was refused (`netmetrics::dns_divert` checks that
/// the path is absolute): the anchor is flushed all the same, and no recorded token is
/// looked for.
///
/// # Errors
/// Returns an error when removing the residual divert cannot be confirmed.
pub fn clear(state_directory: Option<&Path>) -> Result<(), String> {
    flush_anchor()?;
    state_directory.map_or(Ok(()), |directory| release_recorded(&token_file(directory)))
}

/// Flushes the anchor's rules.
fn flush_anchor() -> Result<(), String> {
    if let Err(error) = pfctl(MacosPfctlCommand::FlushAnchor, None) {
        // A repeated flush can fail after the anchor disappeared.
        if !anchor_rules()?.trim().is_empty() {
            return Err(error);
        }
    }
    Ok(())
}

/// Where the token of the pf reference is recorded under `state_directory`. The name is
/// this crate's, and the same in every version, so a token one version recorded is found
/// by the next.
fn token_file(state_directory: &Path) -> PathBuf {
    state_directory.join(TOKEN_FILE)
}

fn anchor_attached(rules: &str, kind: &str) -> bool {
    rules.lines().any(|line| {
        line.trim_start().starts_with(kind)
            && (line.contains("com.apple/*")
                || line.contains(netmetrics_core::MACOS_DNS_DIVERT_ANCHOR))
    })
}

/// Whether `pfctl -s Interfaces -v -i lo0` marks `lo0` as skipped, or `None`
/// when it does not list `lo0` at all.
///
/// `pfctl(8)` says that with `-v` this listing "lists which interfaces have skip
/// rules activated", but not how. Apple has not published its pfctl source; the
/// BSD pfctl it derives from prints ` (skip)` after the interface's name
/// (FreeBSD `sbin/pfctl/pfctl_table.c`, `print_iface`).
fn lo0_skipped(listing: &str) -> Option<bool> {
    listing.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("lo0")).then(|| words.any(|word| word.contains("skip")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The file name is part of what a later process must agree on: a daemon that finds the
    /// token an older one recorded releases that one's reference.
    #[test]
    fn the_token_is_recorded_in_a_file_of_a_fixed_name_in_the_state_directory() {
        let directory = std::env::temp_dir().join("netmetrics-state");
        assert_eq!(token_file(&directory), directory.join("pf-enable-token"));
    }

    #[test]
    fn anchor_must_be_referenced_by_the_main_ruleset() {
        assert!(anchor_attached(
            "rdr-anchor \"com.apple/*\" all",
            "rdr-anchor"
        ));
        assert!(anchor_attached("anchor \"com.apple/*\" all", "anchor"));
        assert!(!anchor_attached("anchor \"other/*\" all", "anchor"));
    }

    #[test]
    fn a_skipped_lo0_is_told_apart_from_a_missing_one() {
        assert_eq!(lo0_skipped("lo0\n"), Some(false));
        assert_eq!(lo0_skipped("lo0 (skip)\n"), Some(true));
        assert_eq!(lo0_skipped("lo (skip)\nlo0 (skip)\n"), Some(true));
        assert_eq!(lo0_skipped("lo01\nen0 (skip)\n"), None);
        assert_eq!(lo0_skipped(""), None);
    }
}
