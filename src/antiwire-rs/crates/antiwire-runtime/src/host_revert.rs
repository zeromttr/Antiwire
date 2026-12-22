//! Reverts host changes after the daemon process is already gone.
//!
//! Stop-path destructors do not run on kill, crash, or abort. The detached
//! reaper calls this once it observes the daemon pid exit, and, outside
//! Windows, so does `--heal-host-state`.

use std::path::Path;

use antiwire_dns::clear_port53_divert;
use antiwire_dns_redirect::{OrphanedRedirect, RedirectError, restore_orphaned};
use antiwire_platform::DataPaths;
use antiwire_store::Store;
use anyhow::Context;
use tracing::{info, warn};

/// Outstanding DNS work. A blocked record remains an error until repaired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingDns {
    Retry,
    Missing(u8),
    Blocked,
}

/// The parts of the daemon's host changes that are not reverted yet, after
/// a daemon's own stop or after a dead daemon's revert.
#[must_use]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OrphanedPending {
    /// Adapter DNS is still recorded as redirected and was not confirmed
    /// restored.
    pub dns: Option<PendingDns>,
    /// A residual port 53 filter could still intercept DNS.
    pub divert: bool,
    /// Removing the firewall rules failed.
    pub firewall: bool,
}

impl OrphanedPending {
    /// Whether anything is still owed a revert.
    #[must_use]
    pub const fn any(self) -> bool {
        self.dns.is_some() || self.divert || self.firewall
    }

    /// Whether another automatic attempt can make progress.
    #[must_use]
    pub const fn retryable(self) -> bool {
        self.divert || self.needs_store()
    }

    const fn needs_store(self) -> bool {
        self.firewall || matches!(self.dns, Some(PendingDns::Retry | PendingDns::Missing(_)))
    }

    /// What is still owed, for a stop that reports it.
    pub(crate) fn describe(self) -> String {
        let mut pending = Vec::new();
        if self.dns.is_some() {
            pending.push("adapter DNS was not confirmed restored");
        }
        if self.divert {
            pending.push("port 53 diversion was not removed");
        }
        if self.firewall {
            pending.push("firewall rules were not removed");
        }
        format!(
            "host state was not fully reverted ({}); recovery will retry",
            pending.join(", ")
        )
    }
}

/// What reverting a dead daemon's host changes achieved.
#[must_use]
#[derive(Debug)]
pub struct OrphanedRevert {
    /// What is not reverted yet. [`retry_orphaned_host_state`] tries again.
    pub pending: OrphanedPending,
    /// Whether the store and its settings could be read.
    pub result: anyhow::Result<()>,
}

/// Restores DNS, removes the port-53 divert, and drops firewall rules unless
/// they were marked persistent. Persistent or not, the rules that depend on
/// the resolver are removed.
///
/// A failed DNS or firewall revert is logged and does not hide the other.
/// Either one that fails is reported in [`OrphanedRevert::pending`] for the
/// caller to retry; the DNS recovery record is kept until then.
///
/// `data_dir` is the dead daemon's: the macOS pf enable tokens its divert and
/// its firewall recorded are found there.
pub fn revert_orphaned_host_state(data_dir: &Path) -> OrphanedRevert {
    revert_pending(
        data_dir,
        OrphanedPending {
            divert: true,
            dns: Some(PendingDns::Retry),
            firewall: true,
        },
    )
}

/// Retry only work left over from a previous attempt.
pub fn retry_orphaned_host_state(data_dir: &Path, pending: OrphanedPending) -> OrphanedPending {
    revert_pending(data_dir, pending).pending
}

fn revert_pending(data_dir: &Path, mut pending: OrphanedPending) -> OrphanedRevert {
    pending.divert = pending.divert && !clear_port53_divert(data_dir);
    if !pending.needs_store() {
        return OrphanedRevert {
            pending,
            result: Ok(()),
        };
    }
    let (store, persist) = match open_store(data_dir) {
        Ok(db) => {
            let setting = pending
                .firewall
                .then(|| db.persist_rules_offline().context("settings"))
                .transpose();
            (Some(db), setting)
        }
        Err(error) => (None, Err(error)),
    };
    pending.dns = pending
        .dns
        .and_then(|previous| restore_dns(data_dir, store.as_ref(), previous));
    pending.firewall =
        pending.firewall && !revert_firewall(data_dir, persist.as_ref().ok().copied().flatten());
    OrphanedRevert {
        pending,
        result: persist.map(|_| ()),
    }
}

/// Removes the firewall rules the persistence setting says must go. Returns
/// whether that succeeded.
fn revert_firewall(data_dir: &Path, persist: Option<bool>) -> bool {
    let persist = persist.unwrap_or_else(|| {
        warn!("reaper: settings unavailable; removing managed firewall rules");
        false
    });
    finish_revert(
        persist,
        || antiwire_enforce::purge_ephemeral_rules(data_dir).map_err(Into::into),
        || antiwire_enforce::purge_resolver_dependent_rules(data_dir).map_err(Into::into),
    )
}

fn open_store(data_dir: &Path) -> anyhow::Result<Store> {
    let paths = DataPaths::new(data_dir.to_path_buf());
    Store::open_for_recovery(paths.database())
        .context("open store")
        .inspect_err(|error| warn!(%error,"recovery store unavailable"))
}

/// Restore adapter DNS under the daemon lock, falling back to the journal.
///
/// # Errors
/// Reports an unreadable record or unconfirmed recovery.
pub fn restore_adapter_dns(data_dir: &Path) -> Result<OrphanedRedirect, RedirectError> {
    restore_orphaned(open_store(data_dir).as_ref().ok(), data_dir)
}

/// Called under the daemon lock before replacing the database or removing
/// the last recovery executable. A failed cleanup must block both operations.
///
/// # Errors
/// Fails when DNS recovery or divert cleanup cannot be confirmed.
pub fn restore_stopped_dns(data_dir: &Path) -> anyhow::Result<()> {
    let divert = clear_port53_divert(data_dir);
    restore_adapter_dns(data_dir)?;
    anyhow::ensure!(divert, "port 53 diversion still pending");
    Ok(())
}

fn restore_dns(data_dir: &Path, store: Option<&Store>, previous: PendingDns) -> Option<PendingDns> {
    if previous == PendingDns::Blocked {
        return Some(previous);
    }
    match restore_orphaned(store, data_dir) {
        Ok(OrphanedRedirect::Clean) => None,
        Ok(outcome) => {
            info!(?outcome, "reaper: DNS redirect recovery finished");
            None
        }
        Err(error) => {
            warn!(%error, "reaper: DNS redirect recovery did not finish");
            match error {
                RedirectError::NoRecord | RedirectError::RecordUnreadable(_) => {
                    Some(match previous {
                        PendingDns::Missing(0..=1) => PendingDns::Blocked,
                        PendingDns::Missing(n) => PendingDns::Missing(n - 1),
                        _ => PendingDns::Missing(3),
                    })
                }
                _ if error.dns_restored() => None,
                _ if error.is_retryable() => Some(PendingDns::Retry),
                _ => Some(PendingDns::Blocked),
            }
        }
    }
}

/// Runs the purge `persist` calls for. Returns whether it succeeded.
fn finish_revert(
    persist: bool,
    purge: impl FnOnce() -> anyhow::Result<()>,
    purge_resolver_dependent: impl FnOnce() -> anyhow::Result<()>,
) -> bool {
    if persist {
        match purge_resolver_dependent() {
            Ok(()) => {
                info!("reaper: firewall rules left in place (persist enabled)");
                true
            }
            Err(error) => {
                warn!(
                    error = %error,
                    "reaper: firewall rules left in place, but DoH block removal failed"
                );
                false
            }
        }
    } else if let Err(error) = purge() {
        warn!(error = %error, "reaper: firewall rule removal failed");
        false
    } else {
        info!("reaper: firewall rules removed");
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn store_failure_still_attempts_firewall_cleanup() {
        let called = Cell::new(false);
        let removed = finish_revert(
            false,
            || {
                called.set(true);
                Ok(())
            },
            || panic!("without settings every managed rule is removed"),
        );
        assert!(removed);
        assert!(called.get());
    }

    #[test]
    fn a_failed_firewall_cleanup_is_reported() {
        let failed = || Err(anyhow::anyhow!("firewall unavailable"));
        assert!(!finish_revert(false, failed, || Ok(())));
        assert!(!finish_revert(true, || Ok(()), failed));
    }

    #[test]
    fn persistent_rules_survive_orphan_cleanup() {
        let resolver_dependent = Cell::new(false);
        let removed = finish_revert(
            true,
            || panic!("persistent firewall rules must not be removed"),
            || {
                resolver_dependent.set(true);
                Ok(())
            },
        );
        assert!(removed);
        assert!(
            resolver_dependent.get(),
            "DoH blocks must not outlive the resolver"
        );
    }

    #[test]
    fn an_unavailable_store_without_a_journal_remains_pending() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut state = PendingDns::Retry;
        for _ in 0..4 {
            state = restore_dns(dir.path(), None, state).unwrap();
        }
        assert_eq!(state, PendingDns::Blocked);
        let pending = OrphanedPending {
            dns: Some(state),
            ..Default::default()
        };
        assert!(pending.any());
        assert!(!pending.retryable());
        assert!(
            OrphanedPending {
                divert: true,
                ..pending
            }
            .retryable()
        );
    }
}
