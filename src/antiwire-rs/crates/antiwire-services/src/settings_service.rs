//! Saving the daemon settings and putting them into effect.

use std::sync::Arc;

use antiwire_dns::{
    DnsDependencies, DnsInterceptorSlot, apply_dns_settings_change, doh_block_targets,
};
use antiwire_platform::{SiemConfig, SiemExporter};
use antiwire_store::{DaemonSetting, StoreError};
use antiwire_tuning::UPDATE_CHECK_INTERVAL_HOURS;
use tokio::sync::{Mutex, OwnedMutexGuard};
use tokio::time::Instant;
use tokio_util::task::TaskTracker;

use crate::doh::{DohBlocker, doh_block_wanted};
use crate::geo_database::GeoDatabaseService;
use crate::hosts_blocklist::HostsBlocklistService;
use crate::settings_feed::SettingsFeed;

/// Why a settings update was refused or failed. Nothing was saved.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    /// The settings are not valid. Nothing was saved.
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Store(StoreError),
    #[error("settings save did not finish: {0}")]
    Interrupted(String),
    /// An earlier change was still being put into effect when the wait for
    /// it ran out.
    #[error("an earlier settings change is still being put into effect; try again shortly")]
    Busy,
}

/// A saved settings update.
#[derive(Debug, Clone)]
pub struct SettingsUpdate {
    pub settings: DaemonSetting,
    /// Each part that could not be put into effect, naming the part and why.
    pub not_applied: Vec<String>,
}

/// What the settings service applies changes to.
pub struct SettingsServiceParts {
    pub settings: SettingsFeed,
    pub rules: Arc<crate::RuleService>,
    pub doh: Arc<DohBlocker>,
    pub dns: DnsDependencies,
    pub dns_interceptor: Arc<DnsInterceptorSlot>,
    pub hosts_blocklist: Arc<HostsBlocklistService>,
    pub geo_database: Arc<GeoDatabaseService>,
    pub siem: SiemExporter,
}

/// Saves settings changes and puts them into effect, one change at a time.
pub struct SettingsService {
    apply: Arc<SettingsServiceParts>,
    /// Held from saving a change until it is fully applied, so a later
    /// change cannot save after this one and then be overtaken applying.
    gate: Arc<Mutex<()>>,
    /// Applies that outlived their caller's deadline, waited for at shutdown so
    /// none is cut off half done.
    applying: TaskTracker,
}

impl SettingsService {
    #[must_use]
    pub fn new(parts: SettingsServiceParts) -> Self {
        Self {
            apply: Arc::new(parts),
            gate: Arc::new(Mutex::new(())),
            applying: TaskTracker::new(),
        }
    }

    /// Waits for a change still being applied. Call once shutdown has begun;
    /// later updates are not tracked.
    pub async fn shutdown(&self) {
        self.applying.close();
        self.applying.wait().await;
    }

    /// The settings as last saved.
    #[must_use]
    pub fn current(&self) -> Arc<DaemonSetting> {
        self.apply.settings.current()
    }

    /// Saves the settings `merge` derives from the saved ones, then puts the
    /// change into effect.
    ///
    /// Waits up to [`antiwire_tuning::SETTINGS_APPLY_DEADLINE`] in all: first
    /// for an earlier change that is still being applied, then for this one.
    /// What is still running then carries on in the background, still ahead
    /// of any later update, and is reported in `not_applied` as not done yet.
    ///
    /// # Errors
    ///
    /// [`SettingsError::Invalid`] for settings the daemon cannot put into
    /// effect, [`SettingsError::Busy`] when an earlier change does not finish
    /// in time, or a store failure. Nothing is saved then.
    pub async fn update<F>(&self, merge: F) -> Result<SettingsUpdate, SettingsError>
    where
        F: FnOnce(&DaemonSetting) -> DaemonSetting + Send + 'static,
    {
        let deadline = Instant::now() + antiwire_tuning::SETTINGS_APPLY_DEADLINE;
        let gate = lock_by(&self.gate, deadline).await?;
        let feed = self.apply.settings.clone();
        let (previous, updated) = tokio::task::spawn_blocking(move || {
            feed.modify(|saved| {
                let merged = merge(saved);
                validate(&merged).map_err(StoreError::InvalidInput)?;
                Ok(merged)
            })
        })
        .await
        .map_err(|error| SettingsError::Interrupted(error.to_string()))?
        .map_err(|error| match error {
            StoreError::InvalidInput(problem) => SettingsError::Invalid(problem),
            other => SettingsError::Store(other),
        })?;

        let mut applying = self.applying.spawn(apply(
            Arc::clone(&self.apply),
            previous,
            updated.clone(),
            gate,
        ));
        let not_applied = match tokio::time::timeout_at(deadline, &mut applying).await {
            Ok(Ok(not_applied)) => not_applied,
            Ok(Err(error)) => vec![format!("Applying the settings stopped: {error}")],
            Err(_) => {
                vec!["Some settings are still being put into effect in the background".to_owned()]
            }
        };
        Ok(SettingsUpdate {
            settings: updated,
            not_applied,
        })
    }
}

/// Takes `gate` once the change holding it has been applied, or gives up at
/// `deadline`.
async fn lock_by(
    gate: &Arc<Mutex<()>>,
    deadline: Instant,
) -> Result<OwnedMutexGuard<()>, SettingsError> {
    tokio::time::timeout_at(deadline, Arc::clone(gate).lock_owned())
        .await
        .map_err(|_| SettingsError::Busy)
}

/// Why the daemon cannot put `settings` into effect, checked before saving.
fn validate(settings: &DaemonSetting) -> Result<(), String> {
    if !antiwire_dns::is_known_dns_protocol(&settings.dns_protocol) {
        return Err(format!("unknown DNS protocol: {}", settings.dns_protocol));
    }
    antiwire_dns::check_upstream_settings(settings).map_err(|error| error.to_string())?;
    let max_age = settings.dns_new_domain_max_age_days;
    if !antiwire_dns::is_supported_new_domain_max_age(max_age) {
        return Err(format!(
            "new domain age must be one of {:?} days, not {max_age}",
            antiwire_dns::NEW_DOMAIN_MAX_AGE_DAYS
        ));
    }
    let check_interval = settings.update_check_interval_hours;
    if !UPDATE_CHECK_INTERVAL_HOURS.contains(&check_interval) {
        return Err(format!(
            "update checks must be one of {UPDATE_CHECK_INTERVAL_HOURS:?} hours apart, \
             not {check_interval}"
        ));
    }
    Ok(())
}

/// Puts the change from `previous` to `updated` into effect, in order, and
/// returns what could not be. Releases `gate` when done.
async fn apply(
    parts: Arc<SettingsServiceParts>,
    previous: DaemonSetting,
    updated: DaemonSetting,
    gate: OwnedMutexGuard<()>,
) -> Vec<String> {
    let mut not_applied = Vec::new();
    if let Some(sink) = &parts.dns.block_sink {
        sink.update_runtime_settings(
            updated.log_daemon_connections,
            updated.notify_threat_detected,
        );
    }

    // First: this starts or stops the firewall, which the `DoH` block below is installed in,
    // and starting it clears every rule Antiwire manages.
    if previous.uses_packet_rules() != updated.uses_packet_rules()
        && let Err(error) = reinstall_rules(&parts.rules).await
    {
        tracing::warn!(%error, "firewall rules were not brought in line with the settings");
        not_applied.push(format!("Firewall rules: {error}"));
    }

    if !previous.persist_rules_offline
        && updated.persist_rules_offline
        && updated.uses_packet_rules()
    {
        let rules = Arc::clone(&parts.rules);
        match tokio::task::spawn_blocking(move || rules.persistence_requires_restart()).await {
            Ok(Ok(false)) => {}
            Ok(Ok(true)) => not_applied.push(
                "Restart the daemon to keep WFP firewall rules active while Antiwire is offline."
                    .into(),
            ),
            Ok(Err(error)) => not_applied.push(format!("Firewall persistence: {error}")),
            Err(error) => not_applied.push(format!("Firewall persistence: {error}")),
        }
    }

    // Before the resolver restarts: it installs the port 53 divert only once this allows
    // the driver, and the flow collector follows it on its own.
    not_applied.extend(windivert_not_applied(
        &previous,
        &updated,
        antiwire_dns::apply_windivert_setting,
    ));

    let doh_changed = doh_blocking_changed(&previous, &updated);
    if doh_changed && doh_block_wanted(&updated) {
        // Spare both resolvers until the switch below completes, so neither
        // the old nor the new upstream is cut off mid-change.
        if let Err(error) = reconcile_doh(&parts.doh, Some(previous.clone())).await {
            not_applied.push(format!("DNS-over-HTTPS blocking: {error}"));
        }
    }
    if let Err(error) =
        apply_dns_settings_change(&parts.dns_interceptor, &parts.dns, &previous, &updated).await
    {
        tracing::warn!(%error, "dns settings apply failed");
        not_applied.push(format!("DNS: {error}"));
    }
    if doh_changed && let Err(error) = reconcile_doh(&parts.doh, None).await {
        not_applied.push(format!("DNS-over-HTTPS blocking: {error}"));
    }
    if let Err(error) = parts
        .hosts_blocklist
        .on_settings_changed(&previous, &updated)
        .await
    {
        tracing::warn!(%error, "hosts blocklist rebuild after a settings change failed");
        not_applied.push(format!("Blocklists: {error}"));
    }
    parts.geo_database.on_settings_changed(&previous, &updated);
    if let Err(error) = apply_siem_config(&parts.siem, &updated).await {
        tracing::warn!(%error, "siem settings apply failed");
        not_applied.push(format!("SIEM forwarding: {error}"));
    }
    drop(gate);
    not_applied
}

/// Allows or forbids `WinDivert` with `apply` when the change is to that setting, and
/// returns what to tell the user when it could not be put into effect.
fn windivert_not_applied(
    previous: &DaemonSetting,
    updated: &DaemonSetting,
    apply: impl FnOnce(&DaemonSetting) -> Result<(), String>,
) -> Option<String> {
    if previous.windivert_enabled == updated.windivert_enabled {
        return None;
    }
    let error = apply(updated).err()?;
    tracing::warn!(%error, "WinDivert was not turned on");
    Some(format!("WinDivert: {error}"))
}

/// Installs the saved rules again, or takes them all out, as the saved settings now say.
async fn reinstall_rules(rules: &Arc<crate::RuleService>) -> Result<(), String> {
    let rules = Arc::clone(rules);
    tokio::task::spawn_blocking(move || rules.install_saved_rules())
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())
}

/// Brings the `DoH` block in line with the saved settings, also sparing the
/// resolver of `still_in_use` while a switch away from it completes.
async fn reconcile_doh(
    doh: &Arc<DohBlocker>,
    still_in_use: Option<DaemonSetting>,
) -> Result<(), String> {
    let doh = Arc::clone(doh);
    tokio::task::spawn_blocking(move || doh.reconcile(still_in_use.as_ref().as_slice()))
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| {
            tracing::warn!(%error, "DoH blocking apply failed");
            error.to_string()
        })
}

/// Hands `settings` to the SIEM exporter. The update waits for the worker to
/// finish its current export, which can take seconds.
async fn apply_siem_config(siem: &SiemExporter, settings: &DaemonSetting) -> std::io::Result<()> {
    let siem = siem.clone();
    let config = SiemConfig::from_settings(settings);
    tokio::task::spawn_blocking(move || siem.update_config(config))
        .await
        .unwrap_or_else(|error| Err(std::io::Error::other(error.to_string())))
}

/// Whether the `DoH` block for `next` differs from the one installed for `prev`.
fn doh_blocking_changed(prev: &DaemonSetting, next: &DaemonSetting) -> bool {
    doh_block_wanted(prev) != doh_block_wanted(next)
        || (doh_block_wanted(next) && doh_block_targets(&[prev]) != doh_block_targets(&[next]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(enabled: bool, provider: &str) -> DaemonSetting {
        DaemonSetting {
            doh_blocking_enabled: enabled,
            dns_protocol: "doh".to_owned(),
            doh_provider: provider.to_owned(),
            ..DaemonSetting::default()
        }
    }

    #[test]
    fn the_doh_block_follows_the_toggle_and_the_upstream() {
        let on = settings(true, "cloudflare");
        assert!(!doh_blocking_changed(&on, &on.clone()));
        assert!(doh_blocking_changed(&on, &settings(false, "cloudflare")));
        assert!(doh_blocking_changed(&settings(false, "cloudflare"), &on));
        assert!(doh_blocking_changed(&on, &settings(true, "google")));
        // Off on both sides: a provider change installs nothing.
        assert!(!doh_blocking_changed(
            &settings(false, "cloudflare"),
            &settings(false, "google")
        ));
    }

    /// `SettingsUpdate::not_applied` is how Settings learns that a saved change did not
    /// take: `WinDivert` that could not be turned on is one, and names its reason.
    #[test]
    fn windivert_that_could_not_be_turned_on_is_reported_as_not_applied() {
        let off = DaemonSetting::default();
        let on = DaemonSetting {
            windivert_enabled: true,
            ..DaemonSetting::default()
        };
        let refused = |_: &DaemonSetting| Err("LOCALAPPDATA is not set".to_owned());

        assert_eq!(
            windivert_not_applied(&off, &on, refused),
            Some("WinDivert: LOCALAPPDATA is not set".to_owned())
        );
        assert_eq!(windivert_not_applied(&off, &on, |_| Ok(())), None);
        // A change to another setting leaves the driver's switch alone.
        let untouched = |_: &DaemonSetting| panic!("the setting did not change");
        assert_eq!(windivert_not_applied(&on, &on.clone(), untouched), None);
    }

    #[test]
    fn switching_packet_rules_off_or_on_takes_the_doh_block_with_it() {
        let on = settings(true, "cloudflare");
        let compatible = DaemonSetting {
            private_relay_compatibility: true,
            ..on.clone()
        };
        assert!(doh_blocking_changed(&on, &compatible));
        assert!(doh_blocking_changed(&compatible, &on));
        // No block either way while packet rules are off.
        assert!(!doh_blocking_changed(
            &compatible,
            &DaemonSetting {
                doh_provider: "google".to_owned(),
                ..compatible.clone()
            }
        ));
    }

    #[tokio::test]
    async fn a_change_waits_for_the_one_being_applied_only_until_the_deadline() {
        let gate = Arc::new(Mutex::new(()));
        let applying = lock_by(&gate, Instant::now())
            .await
            .expect("a free gate is taken at once");
        assert!(matches!(
            lock_by(&gate, Instant::now()).await,
            Err(SettingsError::Busy)
        ));
        drop(applying);
        assert!(lock_by(&gate, Instant::now()).await.is_ok());
    }

    #[test]
    fn settings_the_daemon_cannot_use_are_refused() {
        assert!(validate(&DaemonSetting::default()).is_ok());
        assert!(
            validate(&DaemonSetting {
                dns_protocol: "carrier-pigeon".to_owned(),
                ..DaemonSetting::default()
            })
            .is_err()
        );
        assert!(
            validate(&DaemonSetting {
                dns_new_domain_max_age_days: 3,
                ..DaemonSetting::default()
            })
            .is_err()
        );
        assert!(
            validate(&DaemonSetting {
                update_check_interval_hours: 3,
                ..DaemonSetting::default()
            })
            .is_err()
        );
    }

    #[test]
    fn a_custom_upstream_the_resolver_cannot_dial_is_refused() {
        let custom = |url: &str| DaemonSetting {
            dns_protocol: "doh".to_owned(),
            doh_provider: "custom".to_owned(),
            doh_custom_url: url.to_owned(),
            ..DaemonSetting::default()
        };
        let error = validate(&custom("https://dns.example.test/dns-query"))
            .expect_err("an unknown upstream hostname cannot be dialled");
        assert!(error.contains("dns.example.test"), "{error}");
        assert!(validate(&custom("https://192.0.2.53/dns-query")).is_ok());
        assert!(validate(&custom("https://dns.quad9.net/dns-query")).is_ok());
    }
}
