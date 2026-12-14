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
    retry: Mutex<bool>,
}

impl DohBlocker {
    #[must_use]
    pub fn new(store: Arc<Store>, enforce: EnforcementClient) -> Self {
        Self {
            store,
            enforce,
            retry: Mutex::new(false),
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
        let mut retry = self.retry.lock();
        let result = self.apply(also_spare);
        // Never replace a temporary exemption while the resolver is switching.
        *retry = also_spare.is_empty() && result.is_err();
        result
    }

    pub(crate) fn retry_failed(&self) -> Result<(), DohBlockError> {
        let mut retry = self.retry.lock();
        if *retry {
            self.apply(&[])?;
            *retry = false;
        }
        Ok(())
    }

    fn apply(&self, also_spare: &[&DaemonSetting]) -> Result<(), DohBlockError> {
        let settings = self.store.get_settings()?;
        let op = if doh_block_wanted(&settings) {
            let mut in_use = vec![&settings];
            in_use.extend_from_slice(also_spare);
            EnforcementOp::AddDohBlock {
                doh_ips: antiwire_dns::doh_block_targets(&in_use),
                port: antiwire_dns::DOH_PORT,
            }
        } else {
            EnforcementOp::RemoveDohBlocks
        };
        self.enforce.apply(op)?;
        Ok(())
    }
}

/// Whether `settings` ask for the `DoH` block and allow the firewall rules it is made of.
pub(crate) fn doh_block_wanted(settings: &DaemonSetting) -> bool {
    settings.doh_blocking_enabled && settings.uses_packet_rules()
}

#[cfg(test)]
mod tests {
    use super::*;
    use antiwire_enforce::FirewallFilter;

    struct Recording {
        started: bool,
        applied: Arc<Mutex<Vec<EnforcementOp>>>,
    }

    impl FirewallFilter for Recording {
        fn start(&mut self) -> antiwire_enforce::Result<()> {
            self.started = true;
            Ok(())
        }

        fn stop(&mut self) -> antiwire_enforce::Result<()> {
            self.started = false;
            Ok(())
        }

        fn is_enforcing(&self) -> bool {
            self.started
        }

        fn apply(&mut self, op: &EnforcementOp) -> antiwire_enforce::Result<()> {
            if !self.started {
                return Err(EnforceError::NotStarted);
            }
            self.applied.lock().push(op.clone());
            Ok(())
        }
    }

    fn blocker() -> (
        tempfile::NamedTempFile,
        Arc<Store>,
        Arc<Mutex<Vec<EnforcementOp>>>,
        DohBlocker,
    ) {
        let file = tempfile::NamedTempFile::new().expect("temp");
        let store = Arc::new(Store::open(file.path()).expect("open"));
        let applied = Arc::new(Mutex::new(Vec::new()));
        let enforce = EnforcementClient::with_filter(Recording {
            started: false,
            applied: Arc::clone(&applied),
        })
        .expect("enforcement worker");
        enforce.start().expect("start");
        let doh = DohBlocker::new(Arc::clone(&store), enforce);
        (file, store, applied, doh)
    }

    fn doh_ips(applied: &Mutex<Vec<EnforcementOp>>) -> Vec<String> {
        match applied.lock().last() {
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
        doh.retry_failed().unwrap();
        doh.retry_failed().unwrap();
        assert_eq!(recorded.lock().len(), 1);
        doh.enforce.stop().unwrap();
        assert!(doh.reconcile(&[&settings]).is_err());
        doh.enforce.start().unwrap();
        doh.retry_failed().unwrap();
        assert_eq!(recorded.lock().len(), 1);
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
            applied.lock().as_slice(),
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
            applied.lock().as_slice(),
            [EnforcementOp::RemoveDohBlocks]
        ));
    }
}
