//! macOS PF backend via `pfctl`.

use std::borrow::Cow;
use std::collections::BTreeMap;

use firew_core::{Error, ErrorKind, Exemption, Protocol, Rule, RuleKey};
use firew_sys::{
    unsupported_matcher, Backend, BackendConfig, BackendPreference, DriftTracker, HealthSnapshot,
    NativeRuleRef, RuleFilter,
};
use pfctl::AnchorKind;

use crate::pf_rules::{ensure_pf_enabled, map_pf_err_kind, open_pf, pf_enabled};
use crate::pf_table::AnchorListing;

/// macOS PF anchor backend.
pub struct MacOsBackend {
    config: BackendConfig,
    anchor: String,
    /// Legacy set anchor migrated on the next successful rewrite.
    legacy_set_anchor: String,
    rules: BTreeMap<RuleKey, Rule>,
    /// Anchor lines the last listing could not rebuild into `rules`, written
    /// back on every load so an anchor rewrite never deletes them.
    unrecognized: Vec<(Option<RuleKey>, String)>,
    drift: DriftTracker,
    transaction_snapshot: Option<PfSnapshot>,
}

/// What an aborted or failed transaction restores.
struct PfSnapshot {
    dirty: bool,
    rules: BTreeMap<RuleKey, Rule>,
    unrecognized: Vec<(Option<RuleKey>, String)>,
}

impl MacOsBackend {
    /// Opens the managed anchor only when the host has already enabled PF.
    ///
    /// # Errors
    ///
    /// Returns an error when `/dev/pf` cannot be accessed, PF is disabled, or the managed anchor cannot be initialized.
    pub fn open(config: &BackendConfig) -> Result<Self, Error> {
        if !matches!(
            config.prefer_backend,
            BackendPreference::Auto | BackendPreference::Pf
        ) {
            return Err(Error::new(
                ErrorKind::BackendUnavailable,
                "invalid backend preference for macos",
            ));
        }

        let anchor = format!("firew_rs/{}", config.managed_namespace().as_str());
        let legacy_set_anchor = format!("{anchor}_sets");
        let mut pf = open_pf()?;

        ensure_pf_enabled(&mut pf)?;

        pf.try_add_anchor(&anchor, AnchorKind::Filter)
            .map_err(|e| map_pf_err_kind(&e, ErrorKind::Internal))?;
        pf.try_add_anchor(&legacy_set_anchor, AnchorKind::Filter)
            .map_err(|e| map_pf_err_kind(&e, ErrorKind::Internal))?;

        let mut backend = Self {
            config: config.clone(),
            anchor,
            legacy_set_anchor,
            rules: BTreeMap::new(),
            unrecognized: Vec::new(),
            drift: DriftTracker::new(),
            transaction_snapshot: None,
        };
        backend.refresh_from_native()?;
        Ok(backend)
    }

    /// Lists the managed anchor, with the legacy set anchor folded in.
    fn read_listing(&self) -> Result<AnchorListing, Error> {
        let namespace = self.config.managed_namespace();
        let mut listing = crate::pf_table::query_anchor_rules(&self.anchor, &namespace)?;
        let legacy = crate::pf_table::query_anchor_rules(&self.legacy_set_anchor, &namespace)?;
        for (k, r) in legacy.rules {
            listing.rules.entry(k).or_insert(r);
        }
        listing.drifted.extend(legacy.drifted);
        // The legacy anchor is emptied on every load; carry its unparsed
        // lines into the main anchor rather than dropping them.
        listing.unrecognized.extend(legacy.unrecognized);
        Ok(listing)
    }

    fn refresh_from_native(&mut self) -> Result<(), Error> {
        if self.transaction_snapshot.is_some() {
            return Ok(());
        }
        let listing = self.read_listing()?;
        self.rules = listing.rules;
        self.unrecognized = listing.unrecognized;

        self.drift.observe(listing.drifted);
        Ok(())
    }

    /// Only an open transaction reads its staged view.
    fn visible_rules(&self) -> Result<Cow<'_, BTreeMap<RuleKey, Rule>>, Error> {
        if self.transaction_snapshot.is_some() {
            return Ok(Cow::Borrowed(&self.rules));
        }
        Ok(Cow::Owned(self.read_listing()?.rules))
    }

    fn native_ref(&self, key: RuleKey) -> NativeRuleRef {
        NativeRuleRef::new("pf", self.config.display_name(&key), key)
    }

    fn sync_or_stage(&mut self, undo: impl FnOnce(&mut Self)) -> Result<(), Error> {
        if let Some(snapshot) = &mut self.transaction_snapshot {
            snapshot.dirty = true;
            return Ok(());
        }
        match self.sync_anchor() {
            Err(error) if error.kind() == ErrorKind::PartialMutation => {
                self.refresh_from_native().map_err(|read| {
                    Error::new(
                        ErrorKind::PartialMutation,
                        format!("{error}; reading the resulting PF state failed"),
                    )
                    .with_source(read)
                })?;
                Err(error)
            }
            Err(error) => {
                undo(self);
                Err(error)
            }
            Ok(()) => Ok(()),
        }
    }

    fn sync_anchor(&self) -> Result<(), Error> {
        // Cleanup must remain possible if the host disabled PF after open.
        if !self.rules.is_empty() {
            ensure_pf_enabled(&mut open_pf()?)?;
        }
        let namespace = self.config.managed_namespace();
        let mut ruleset = crate::pf_table::render_full_anchor(&self.rules, &namespace)?;
        // Loading replaces the whole anchor. Lines that did not parse are
        // written back unchanged, except those of a key this owner now
        // holds a valid rule for, which the new rendering supersedes.
        for (key, line) in &self.unrecognized {
            if key.as_ref().is_some_and(|key| self.rules.contains_key(key)) {
                continue;
            }
            ruleset.push_str(line);
            ruleset.push('\n');
        }
        crate::pf_table::load_anchor(&self.anchor, &ruleset)?;
        crate::pf_table::load_anchor(&self.legacy_set_anchor, "").map_err(|e| {
            Error::new(
                ErrorKind::PartialMutation,
                "PF anchor updated but legacy anchor cleanup failed",
            )
            .with_source(e)
        })
    }

    fn snapshot(&self) -> PfSnapshot {
        PfSnapshot {
            dirty: false,
            rules: self.rules.clone(),
            unrecognized: self.unrecognized.clone(),
        }
    }

    fn restore(&mut self, snapshot: PfSnapshot) {
        self.rules = snapshot.rules;
        self.unrecognized = snapshot.unrecognized;
    }
}

impl Backend for MacOsBackend {
    fn open(config: &BackendConfig) -> Result<Self, Error> {
        Self::open(config)
    }

    fn name(&self) -> &'static str {
        "pf"
    }

    fn supports_transactions(&self) -> bool {
        true
    }

    fn max_address_set_entries(&self) -> Option<usize> {
        Some(crate::pf_table::MAX_TABLE_ENTRIES)
    }

    fn validate_rule(&self, rule: &Rule) -> Result<(), Error> {
        firew_sys::validate_native_rule(self, "PF", rule)?;
        firew_sys::reject_application_matchers("PF", "pf", rule)?;
        if matches!(rule.protocol(), Protocol::Other(_)) {
            return unsupported(rule, "custom protocol numbers");
        }
        firew_sys::reject_exemptions_other_than("PF", "pf", rule, |exemption| {
            matches!(exemption, Exemption::UnixUser(_))
        })?;
        // pf.conf(5), `user`: "Only TCP and UDP packets can be associated with users."
        if rule.exemption().is_some() && !matches!(rule.protocol(), Protocol::Tcp | Protocol::Udp) {
            return unsupported(rule, "an exempt user for a protocol other than TCP and UDP");
        }
        Ok(())
    }

    fn add_rule(&mut self, rule: &Rule) -> Result<NativeRuleRef, Error> {
        self.validate_rule(rule)?;
        // Every edit rewrites the whole anchor from `self.rules`, so it must
        // start from a listing that worked, never from a stale or empty map.
        self.refresh_from_native()?;

        let key = rule.logical_key().clone();
        if self.rules.contains_key(&key) {
            return Err(firew_sys::duplicate_rule(key));
        }

        self.rules.insert(key.clone(), rule.clone());
        self.sync_or_stage(|backend| {
            backend.rules.remove(&key);
        })?;
        Ok(self.native_ref(key))
    }

    fn update_rule(&mut self, id: &NativeRuleRef, rule: &Rule) -> Result<NativeRuleRef, Error> {
        self.validate_rule(rule)?;
        // Every edit rewrites the whole anchor from `self.rules`, so it must
        // start from a listing that worked, never from a stale or empty map.
        self.refresh_from_native()?;

        let key = id.logical_key().clone();
        if &key != rule.logical_key() {
            return Err(firew_sys::key_mismatch(rule));
        }
        let previous = self
            .rules
            .get(&key)
            .cloned()
            .ok_or_else(|| firew_sys::rule_not_found(&key))?;
        self.rules.insert(key.clone(), rule.clone());
        self.sync_or_stage(|backend| {
            backend.rules.insert(key.clone(), previous);
        })?;
        Ok(self.native_ref(key))
    }

    fn remove_rule(&mut self, id: &NativeRuleRef) -> Result<(), Error> {
        self.refresh_from_native()?;
        let key = id.logical_key();
        let has_fragments = self
            .unrecognized
            .iter()
            .any(|(line_key, _)| line_key.as_ref() == Some(key));
        if !self.rules.contains_key(key) && !has_fragments {
            return Err(firew_sys::rule_not_found(key));
        }
        let previous = self.snapshot();
        self.rules.remove(key);
        // Lines of this key that did not parse are kept on every rewrite, so
        // they have to go explicitly or they stay in the anchor.
        self.unrecognized
            .retain(|(line_key, _)| line_key.as_ref() != Some(key));
        self.sync_or_stage(|backend| {
            backend.restore(previous);
        })?;
        Ok(())
    }

    fn get_rule(&self, id: &NativeRuleRef) -> Result<Rule, Error> {
        self.visible_rules()?
            .get(id.logical_key())
            .cloned()
            .ok_or_else(|| firew_sys::rule_not_found(id.logical_key()))
    }

    fn list_rules(&self, filter: &RuleFilter) -> Result<Vec<(NativeRuleRef, Rule)>, Error> {
        Ok(self
            .visible_rules()?
            .iter()
            .filter(|(key, rule)| filter.matches(key, rule))
            .map(|(key, rule)| (self.native_ref(key.clone()), rule.clone()))
            .collect())
    }

    fn begin_transaction(&mut self) -> Result<(), Error> {
        if self.transaction_snapshot.is_some() {
            return Err(Error::new(
                ErrorKind::TransactionFailed,
                "transaction already open",
            ));
        }
        self.refresh_from_native()?;
        self.transaction_snapshot = Some(self.snapshot());
        Ok(())
    }

    fn commit_transaction(&mut self) -> Result<(), Error> {
        if let Some(snapshot) = self.transaction_snapshot.take() {
            if !snapshot.dirty {
                return Ok(());
            }
            return self.sync_or_stage(|backend| backend.restore(snapshot));
        }
        Ok(())
    }

    fn abort_transaction(&mut self) -> Result<(), Error> {
        if let Some(snapshot) = self.transaction_snapshot.take() {
            self.restore(snapshot);
        }
        Ok(())
    }

    fn health_probe(&self, expected_keys: &[RuleKey]) -> Result<HealthSnapshot, Error> {
        if !pf_enabled(&mut open_pf()?)? {
            return Ok(HealthSnapshot::from_present(
                std::iter::empty(),
                expected_keys,
            ));
        }
        Ok(HealthSnapshot::from_present(
            self.visible_rules()?.keys(),
            expected_keys,
        ))
    }

    fn remove_all_managed(&mut self) -> Result<(), Error> {
        let rules = std::mem::take(&mut self.rules);
        let unrecognized = std::mem::take(&mut self.unrecognized);
        self.sync_or_stage(|backend| {
            backend.rules = rules;
            backend.unrecognized = unrecognized;
        })?;
        self.drift.clear();
        Ok(())
    }

    fn take_drift(&mut self) -> Result<Vec<String>, Error> {
        self.refresh_from_native()?;
        Ok(self.drift.take())
    }

    fn incomplete_keys(&self) -> Result<Vec<RuleKey>, Error> {
        let fresh;
        let (rules, unrecognized) = if self.transaction_snapshot.is_none() {
            fresh = self.read_listing()?;
            (&fresh.rules, &fresh.unrecognized)
        } else {
            (&self.rules, &self.unrecognized)
        };
        let keys: std::collections::BTreeSet<RuleKey> = unrecognized
            .iter()
            .filter_map(|(key, _)| key.clone())
            .filter(|key| !rules.contains_key(key))
            .collect();
        Ok(keys.into_iter().collect())
    }
}

fn unsupported(rule: &Rule, field: &str) -> Result<(), Error> {
    Err(unsupported_matcher("PF", "pf", rule, field))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_commit_skips_anchor_load() {
        // Empty anchor names are rejected before pfctl can run.
        let mut backend = MacOsBackend {
            config: BackendConfig::new("readonly"),
            anchor: String::new(),
            legacy_set_anchor: String::new(),
            rules: BTreeMap::new(),
            unrecognized: Vec::new(),
            drift: DriftTracker::new(),
            transaction_snapshot: None,
        };
        backend.transaction_snapshot = Some(backend.snapshot());
        assert!(backend.list_rules(&RuleFilter::new()).unwrap().is_empty());
        backend.commit_transaction().unwrap();
        assert!(backend.transaction_snapshot.is_none());

        backend.transaction_snapshot = Some(backend.snapshot());
        backend.remove_all_managed().unwrap();
        assert!(backend.commit_transaction().is_err());
    }
}
