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
/// the settings itself, under its own lock, so two reconciles can never apply
/// different settings out of order.
///
/// It covers the resolver Antiwire itself uses like any other, because the
/// rules leave the daemon's own connections alone. So it does not depend on
/// which resolver that is.
pub struct DohBlocker {
    store: Arc<Store>,
    enforce: EnforcementClient,
    /// Whether the last reconcile failed, and is to be tried again.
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

    /// Installs or removes the block to match the saved settings. Blocking.
    ///
    /// Run after [`RuleService::install_saved_rules`](crate::RuleService::install_saved_rules)
    /// at startup, which clears every managed rule, this block included.
    ///
    /// # Errors
    ///
    /// [`DohBlockError::Settings`] when the settings cannot be read, and
    /// [`DohBlockError::Enforce`] when the firewall rejects the change.
    pub fn reconcile(&self) -> Result<(), DohBlockError> {
        self.apply(&mut self.retry.lock())
    }

    /// Reconciles again when the last attempt failed. Blocking.
    pub(crate) fn retry_failed(&self) -> Result<(), DohBlockError> {
        let mut retry = self.retry.lock();
        if *retry {
            self.apply(&mut retry)?;
        }
        Ok(())
    }

    fn apply(&self, retry: &mut bool) -> Result<(), DohBlockError> {
        *retry = true;
        let op = if doh_block_wanted(&self.store.get_settings()?) {
            EnforcementOp::AddDohBlock {
                doh_ips: antiwire_dns::doh_block_targets(),
                port: antiwire_dns::DOH_PORT,
            }
        } else {
            EnforcementOp::RemoveDohBlocks
        };
        self.enforce.apply(op)?;
        *retry = false;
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

    #[test]
    fn a_failed_block_is_tried_again_until_it_is_installed() {
        let (_file, store, applied, doh) = blocker();
        let mut settings = store.get_settings().expect("settings");
        settings.doh_blocking_enabled = true;
        store.update_settings(&settings).expect("save");
        doh.retry_failed().expect("retry");
        assert_eq!(applied.applied(), [], "nothing before the first reconcile");

        doh.enforce.stop().expect("stop");
        assert!(doh.reconcile().is_err());
        assert!(doh.retry_failed().is_err());
        doh.enforce.start().expect("start");
        doh.retry_failed().expect("retry");
        doh.retry_failed().expect("retry");
        assert_eq!(
            applied.applied(),
            [EnforcementOp::AddDohBlock {
                doh_ips: antiwire_dns::doh_block_targets(),
                port: 443,
            }]
        );
    }

    #[test]
    fn a_disabled_block_is_removed() {
        let (_file, store, applied, doh) = blocker();
        let mut settings = store.get_settings().expect("settings");
        settings.doh_blocking_enabled = false;
        store.update_settings(&settings).expect("save");

        doh.reconcile().expect("reconcile");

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

        doh.reconcile().expect("reconcile");

        assert!(matches!(
            applied.applied().as_slice(),
            [EnforcementOp::RemoveDohBlocks]
        ));
    }
}
