//! The firewall block on public DNS-over-HTTPS resolvers.
//!
//! The block is a setting, not a user rule. It covers the resolver Antiwire itself uses
//! like any other, because the rules leave the daemon's own connections alone. So it does
//! not depend on which resolver that is.

use antiwire_enforce::DohBlock;
use antiwire_store::DaemonSetting;

use super::error::Result;
use super::service::RuleService;

impl RuleService {
    /// Installs or removes the `DoH` block to match the saved settings. Blocking.
    ///
    /// # Errors
    ///
    /// A store failure reading the settings, or a firewall failure. The block is tried
    /// again at the next [`Self::check_enforcement`].
    pub(crate) fn apply_doh_setting(&self) -> Result<()> {
        let _guard = self.begin_change();
        self.restore_doh_block()
    }

    /// As [`Self::apply_doh_setting`], for a caller that holds the gate.
    pub(super) fn restore_doh_block(&self) -> Result<()> {
        self.set_doh_block(&self.store.get_settings()?)
    }

    pub(super) fn set_doh_block(&self, settings: &DaemonSetting) -> Result<()> {
        let block = doh_block_wanted(settings).then(|| DohBlock {
            addresses: antiwire_dns::doh_block_targets(),
            port: antiwire_dns::DOH_PORT,
        });
        Ok(self.enforce.set_doh_block(block)?)
    }
}

/// Whether `settings` ask for the `DoH` block and allow the firewall rules it is made of.
pub(crate) fn doh_block_wanted(settings: &DaemonSetting) -> bool {
    settings.doh_blocking_enabled && settings.uses_packet_rules()
}
