//! The firewall block on public DNS-over-HTTPS resolvers.

use std::sync::Arc;

use antiwire_enforce::{EnforceError, EnforcementClient};
use antiwire_policy::EnforcementOp;
use antiwire_store::{DaemonSetting, Store, StoreError};
use parking_lot::Mutex;

/// Why the `DoH` block could not be brought in line with the settings.
#[derive(Debug, thiserror::Error)]
pub enum DohBlockError {
    #[error("could not read the settings: {0}")]
    Settings(#[from] StoreError),
    #[error(transparent)]
    Enforce(#[from] EnforceError),
}

/// Keeps the native `DoH` block matching the saved settings.
///
/// The block is a setting, not a user rule, so it has its own owner. It reads
/// the settings itself, under its own lock, so two reconciles can never
/// install blocks for different settings out of order.
pub struct DohBlocker {
    store: Arc<Store>,
    enforce: EnforcementClient,
    installed: Mutex<Installed>,
}

/// The addresses to block, or `None` for no block.
type Targets = Option<Vec<String>>;

/// What the last reconcile left in the firewall.
enum Installed {
    /// Nothing for [`DohBlocker::refresh`] to change: no reconcile has run, or
    /// the last one spares a resolver that is being switched away from, and
    /// the switch ends with another.
    Provisional,
    Failed,
    Targets(Targets),
}

impl DohBlocker {
    #[must_use]
    pub fn new(store: Arc<Store>, enforce: EnforcementClient) -> Self {
        Self {
            store,
            enforce,
            installed: Mutex::new(Installed::Provisional),
        }
    }

    /// Installs or removes the block to match the saved settings.
    ///
    /// The resolver the saved settings use always stays reachable, and so does
    /// each one in `also_spare`: during a resolver change, the one still in use
    /// until the switch completes. Blocking.
    ///
    /// Run after [`RuleService::install_saved_rules`](crate::RuleService::install_saved_rules)
    /// at startup, which clears every managed rule, this block included.
    ///
    /// # Errors
    ///
    /// [`DohBlockError::Settings`] when the settings cannot be read, and
    /// [`DohBlockError::Enforce`] when the firewall rejects the change.
    pub fn reconcile(&self, also_spare: &[&DaemonSetting]) -> Result<(), DohBlockError> {
        let mut installed = self.installed.lock();
        let result = self
            .targets(also_spare)
            .and_then(|targets| self.install(targets));
        *installed = match &result {
            _ if !also_spare.is_empty() => Installed::Provisional,
            Ok(targets) => Installed::Targets(targets.clone()),
            Err(_) => Installed::Failed,
        };
        result.map(|_| ())
    }

    /// Installs the block again when the last reconcile failed, or when the
    /// resolver has since looked up an address of its upstream that the block
    /// covers. Blocking.
    pub(crate) fn refresh(&self) -> Result<(), DohBlockError> {
        let mut installed = self.installed.lock();
        if matches!(*installed, Installed::Provisional) {
            return Ok(());
        }
        let targets = self.targets(&[])?;
        if !matches!(&*installed, Installed::Targets(current) if *current == targets) {
            *installed = Installed::Targets(self.install(targets)?);
        }
        Ok(())
    }

    fn targets(&self, also_spare: &[&DaemonSetting]) -> Result<Targets, DohBlockError> {
        let settings = self.store.get_settings()?;
        Ok(doh_block_wanted(&settings).then(|| {
            let mut in_use = vec![&settings];
            in_use.extend_from_slice(also_spare);
            antiwire_dns::doh_block_targets(&in_use)
        }))
    }

    /// Replaces the block in the firewall, and returns `targets` once it has.
    fn install(&self, targets: Targets) -> Result<Targets, DohBlockError> {
        self.enforce.apply(match &targets {
            Some(addresses) => EnforcementOp::AddDohBlock {
                doh_ips: addresses.clone(),
                port: antiwire_dns::DOH_PORT,
            },
            None => EnforcementOp::RemoveDohBlocks,
        })?;
        Ok(targets)
    }
}

/// Whether `settings` ask for the `DoH` block and allow the firewall rules it is made of.
pub(crate) fn doh_block_wanted(settings: &DaemonSetting) -> bool {
    settings.doh_blocking_enabled && settings.uses_packet_rules()
}

#[cfg(test)]
mod tests {
    use super::*;
    use antiwire_enforce::test_support::FakeFirewall;
    fn blocker() -> (
        tempfile::NamedTempFile,
        Arc<Store>,
        FakeFirewall,
        DohBlocker,
    ) {
        let file = tempfile::NamedTempFile::new().expect("temp");
        let store = Arc::new(Store::open(file.path()).expect("open"));
        let applied = FakeFirewall::requiring_start(|_| true);
        let enforce = EnforcementClient::with_filter(applied.clone()).expect("enforcement worker");
        enforce.start().expect("start");
        let doh = DohBlocker::new(Arc::clone(&store), enforce);
        (file, store, applied, doh)
    }

    fn doh_ips(applied: &FakeFirewall) -> Vec<String> {
        match applied.applied().last() {
            Some(EnforcementOp::AddDohBlock { doh_ips, port }) => {
                assert_eq!(*port, 443);
                doh_ips.clone()
            }
            other => panic!("expected a DoH block, got {other:?}"),
        }
    }

    #[test]
    fn retries_a_failed_block_once_and_respects_temporary_exemptions() {
        let (_file, store, recorded, doh) = blocker();
        let mut settings = store.get_settings().unwrap();
        settings.doh_blocking_enabled = true;
        store.update_settings(&settings).unwrap();
        doh.enforce.stop().unwrap();
        assert!(doh.reconcile(&[]).is_err());
        doh.enforce.start().unwrap();
        doh.refresh().unwrap();
        doh.refresh().unwrap();
        assert_eq!(recorded.applied().len(), 1);
        doh.enforce.stop().unwrap();
        assert!(doh.reconcile(&[&settings]).is_err());
        doh.enforce.start().unwrap();
        doh.refresh().unwrap();
        assert_eq!(recorded.applied().len(), 1);
    }

    /// The resolver can look up an upstream's address long after the block was
    /// installed. The saved settings stand in for it here: what matters is that
    /// the addresses to block are no longer the installed ones.
    #[test]
    fn a_block_whose_targets_changed_is_installed_again() {
        let (_file, store, recorded, doh) = blocker();
        let mut settings = store.get_settings().expect("settings");
        settings.doh_blocking_enabled = true;
        settings.dns_protocol = "doh".to_owned();
        settings.doh_provider = "cloudflare".to_owned();
        store.update_settings(&settings).expect("save");
        doh.refresh().expect("refresh");
        assert_eq!(recorded.applied(), [], "nothing before the first reconcile");
        doh.reconcile(&[]).expect("reconcile");

        settings.doh_provider = "google".to_owned();
        store.update_settings(&settings).expect("save");
        doh.refresh().expect("refresh");
        assert_eq!(recorded.applied().len(), 2);
        assert!(!doh_ips(&recorded).iter().any(|ip| ip == "8.8.8.8"));
        doh.refresh().expect("refresh");
        assert_eq!(recorded.applied().len(), 2, "installed once");
    }

    #[test]
    fn the_block_spares_the_saved_resolver_and_each_one_still_in_use() {
        let (_file, store, recorded, doh) = blocker();
        let mut settings = store.get_settings().expect("settings");
        settings.doh_blocking_enabled = true;
        settings.dns_protocol = "doh".to_owned();
        settings.doh_provider = "cloudflare".to_owned();
        store.update_settings(&settings).expect("save");

        doh.reconcile(&[]).expect("reconcile");
        let blocked = doh_ips(&recorded);
        assert!(blocked.iter().any(|ip| ip == "8.8.8.8"));
        assert!(
            !blocked.iter().any(|ip| ip == "1.1.1.1"),
            "the daemon's own upstream must stay reachable"
        );

        let mut previous = settings.clone();
        previous.doh_provider = "google".to_owned();
        doh.reconcile(&[&previous]).expect("reconcile");
        let blocked = doh_ips(&recorded);
        assert!(!blocked.iter().any(|ip| ip == "8.8.8.8" || ip == "1.1.1.1"));
    }

    #[test]
    fn a_disabled_block_is_removed() {
        let (_file, store, applied, doh) = blocker();
        let mut settings = store.get_settings().expect("settings");
        settings.doh_blocking_enabled = false;
        store.update_settings(&settings).expect("save");

        doh.reconcile(&[]).expect("reconcile");

        assert!(matches!(
            applied.applied().as_slice(),
            [EnforcementOp::RemoveDohBlocks]
        ));
    }

    /// The block is made of firewall rules, which Private Relay compatibility leaves out.
    #[test]
    fn the_block_is_left_out_while_packet_rules_are_off() {
        let (_file, store, applied, doh) = blocker();
        let mut settings = store.get_settings().expect("settings");
        settings.doh_blocking_enabled = true;
        settings.private_relay_compatibility = true;
        store.update_settings(&settings).expect("save");

        doh.reconcile(&[]).expect("reconcile");

        assert!(matches!(
            applied.applied().as_slice(),
            [EnforcementOp::RemoveDohBlocks]
        ));
    }
}
