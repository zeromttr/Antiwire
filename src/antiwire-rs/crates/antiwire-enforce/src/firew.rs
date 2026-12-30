use std::collections::{HashMap, HashSet};
use std::path::Path;

use antiwire_policy::UserRule;
use firew_rs::{
    BulkExecution, BulkOperation, BulkOutcome, BulkRequest, BulkUpdate, ErrorKind, Firewall,
    ReconcileStatus, Rule, RuleKey,
};

use crate::country::BackendCaps;
use crate::filter::{DohBlock, FirewallFilter};
use crate::mapping::{DOH_KEY_PREFIX, native_rules};
use crate::packet_filter::{self, PacketFilter};
#[cfg(not(windows))]
use crate::program_rules::{ProgramRule, ProgramRules};
use crate::{EnforceError, Result};

/// [`FirewallFilter`] backed by [`firew_rs::Firewall`] on all supported platforms.
pub(crate) struct FirewFilter {
    /// Names its rules. It never sees or removes one with another prefix.
    prefix: String,
    firewall: Option<Firewall>,
    /// Kept running for as long as `firewall` is open, and longer for rules left installed.
    packet_filter: Box<dyn PacketFilter>,
    /// Last fully committed rules, even if native rollback needs another attempt.
    installed: HashMap<String, Rule>,
    owns_namespace: bool,
    needs_repair: bool,
    #[cfg(windows)]
    doh: Option<netmetrics::dns_divert::DohBlock>,
    #[cfg(not(windows))]
    doh_rule_keys: Vec<String>,
    /// The rules on programs, which the firewall itself cannot match here.
    #[cfg(not(windows))]
    programs: ProgramRules,
    /// Keys installed for each rule id.
    rule_keys: HashMap<i32, Vec<String>>,
    caps: BackendCaps,
    /// The open backend's rules go when this process ends, so it cannot
    /// leave them installed on a stop. See [`open_backend`].
    rules_end_with_process: bool,
}

impl FirewFilter {
    #[must_use]
    pub(crate) fn new(prefix: &str, packet_filter: Box<dyn PacketFilter>) -> Self {
        Self {
            prefix: prefix.to_owned(),
            firewall: None,
            packet_filter,
            installed: HashMap::new(),
            owns_namespace: false,
            needs_repair: false,
            #[cfg(windows)]
            doh: None,
            #[cfg(not(windows))]
            doh_rule_keys: Vec::new(),
            #[cfg(not(windows))]
            programs: ProgramRules::new(prefix),
            rule_keys: HashMap::new(),
            caps: BackendCaps::default(),
            rules_end_with_process: false,
        }
    }

    /// Make additions before retiring old chunks. Publish tracking only after both
    /// batches succeed. Sequential backends can partially apply even one batch.
    fn replace(&mut self, old: &[String], rules: Vec<(String, Rule)>) -> Result<Vec<String>> {
        self.replace_with(
            old,
            rules,
            |filter, request| {
                let firewall = filter.firewall.as_mut().ok_or(EnforceError::NotStarted)?;
                Ok(firewall.execute_bulk(request)?)
            },
            Self::repair,
        )
    }

    fn replace_with(
        &mut self,
        old: &[String],
        rules: Vec<(String, Rule)>,
        mut execute: impl FnMut(&mut Self, &BulkRequest) -> Result<BulkExecution>,
        restore: impl FnOnce(&mut Self) -> Result<usize>,
    ) -> Result<Vec<String>> {
        let mut create = Vec::new();
        let mut update = Vec::new();
        for (key, rule) in &rules {
            match self.installed.get(key) {
                Some(previous) if is_installed_as(previous, rule) => {}
                Some(_) => update.push(BulkUpdate {
                    logical_key: rule.logical_key().clone(),
                    rule: rule.clone(),
                }),
                None => create.push(rule.clone()),
            }
        }
        let keys: Vec<_> = rules.iter().map(|(key, _)| key.clone()).collect();
        let retained: HashSet<&str> = keys.iter().map(String::as_str).collect();
        let delete: Vec<_> = old
            .iter()
            .filter(|key| !retained.contains(key.as_str()))
            .filter_map(|key| self.installed.get(key))
            .map(|rule| rule.logical_key().clone())
            .collect();
        let mut writes = Vec::new();
        if !update.is_empty() {
            writes.push(BulkOperation::Update(update));
        }
        if !create.is_empty() {
            writes.push(BulkOperation::Create(create));
        }
        let mut changed = false;
        // Bulk requests sort deletes first. Use two requests to keep the old
        // generation enforcing until all additions have succeeded.
        let batches = (!writes.is_empty())
            .then(|| BulkRequest::prefer_native(writes))
            .into_iter()
            .chain(
                (!delete.is_empty()).then(|| BulkRequest::new(vec![BulkOperation::Delete(delete)])),
            );
        for batch in batches {
            let deleting = matches!(batch.operations.first(), Some(BulkOperation::Delete(_)));
            let result = execute(self, &batch).and_then(|execution| {
                let mut failure = None;
                // A sequential batch keeps going past failures. Inspect every result.
                for item in execution.results {
                    match item.outcome {
                        Ok(BulkOutcome::RolledBack) => {}
                        Ok(_) => changed = true,
                        Err(error) if deleting && error.kind() == ErrorKind::RuleNotFound => {
                            changed = true;
                        }
                        Err(error) => {
                            let error = EnforceError::Firewall(error);
                            changed |= error.is_inconsistent();
                            failure.get_or_insert(error);
                        }
                    }
                }
                failure.map_or(Ok(()), Err)
            });
            if let Err(error) = result {
                if changed || error.is_inconsistent() {
                    self.needs_repair = true;
                    if let Err(rollback) = restore(self) {
                        return Err(EnforceError::Inconsistent(format!(
                            "{error}. Recovery failed: {rollback}"
                        )));
                    }
                    self.needs_repair = false;
                }
                return Err(error);
            }
        }
        for key in old {
            self.installed.remove(key);
        }
        self.installed.extend(rules);
        Ok(keys)
    }

    fn clear_doh(&mut self) {
        #[cfg(windows)]
        {
            self.doh = None;
        }
        #[cfg(not(windows))]
        self.doh_rule_keys.clear();
    }

    /// The first of `rules` that is installed for another rule than the one that has the
    /// keys `own`.
    ///
    /// A country's keys name the country, so a second block on it has the keys of the
    /// first. Updating them would silently take over its rules.
    fn key_owned_elsewhere<'a>(
        &self,
        own: &[String],
        rules: &'a [(String, Rule)],
    ) -> Option<&'a str> {
        rules
            .iter()
            .map(|(key, _)| key)
            .find(|key| self.installed.contains_key(*key) && !own.contains(key))
            .map(String::as_str)
    }

    /// Finishes a rollback that failed, before anything else is changed.
    fn repair_if_needed(&mut self) -> Result<()> {
        if self.needs_repair {
            self.repair()?;
        }
        Ok(())
    }

    fn repair(&mut self) -> Result<usize> {
        // A freshly opened persistent backend can still contain another run's
        // rules. Only the explicit namespace reset authorizes full reconciliation.
        if !self.owns_namespace {
            return Err(EnforceError::InvalidOp(
                "firewall namespace has not been initialized".into(),
            ));
        }
        let desired: Vec<_> = self.installed.values().cloned().collect();
        let fw = self.firewall.as_mut().ok_or(EnforceError::NotStarted)?;
        let report = fw.reconcile(&desired)?.into_result()?;
        self.needs_repair = false;
        Ok(report
            .items
            .iter()
            .filter(|item| !matches!(item.status, ReconcileStatus::Unchanged))
            .count())
    }
}

/// A filter dropped while started removes its rules, as memory mode used to.
/// `stop_keeping_rules` detaches the backend before cleanup, so even a cleanup
/// failure cannot make this remove rules meant to persist.
impl Drop for FirewFilter {
    fn drop(&mut self) {
        if self.firewall.is_some()
            && let Err(error) = FirewallFilter::stop(self)
        {
            tracing::warn!(%error, "firewall rules could not be removed on drop");
        }
    }
}

impl FirewFilter {
    /// Detaches the backend, runs cleanup, and closes it even if cleanup fails.
    ///
    /// Never reattach it on error: worker shutdown and Drop call ordinary
    /// `stop`, which would delete rules the caller asked to keep. Outside
    /// memory mode, closing it leaves the remaining rules intact; see
    /// [`open_backend`] for the one case that uses memory mode.
    fn close(&mut self, cleanup: impl FnOnce(&mut Firewall) -> Result<()>) -> Result<()> {
        let firewall = self.firewall.take();
        self.owns_namespace = false;
        self.needs_repair = false;
        self.installed.clear();
        self.clear_doh();
        self.rule_keys.clear();

        if let Some(mut firewall) = firewall {
            let removed = cleanup(&mut firewall);
            let closed = firewall.close();
            removed?;
            closed?;
        }
        Ok(())
    }
}

/// Removes the rules that must not outlive Antiwire's resolver: the `DoH`
/// blocks.
///
/// They steer lookups onto the resolver. Once it stops and adapter DNS goes
/// back to its original servers, a `DoH` block left in place could cut off
/// the user's own encrypted DNS. Read from native state, so it also finds
/// rules a dead process installed.
fn remove_resolver_dependent_rules(firewall: &mut Firewall) -> Result<()> {
    let prefix = RuleKey::try_from(DOH_KEY_PREFIX)
        .map_err(|error| EnforceError::InvalidOp(error.to_string()))?;
    let rules = firewall.rule_ids_with_prefix(&prefix)?;
    let mut failure = None;
    for id in rules {
        if let Err(error) = firewall.remove_rule(&id) {
            failure.get_or_insert(error);
        }
    }
    failure.map_or(Ok(()), |error| Err(error.into()))
}

/// Opens the native backend. Returns it, and whether its rules go when this
/// process ends.
///
/// Memory mode makes `close` remove every managed rule, so a clean stop
/// could never leave rules in place for "persist rules offline"; `stop`
/// removes them explicitly instead. Antiwire installs no domain-backed rules,
/// the one feature that needs memory mode.
///
/// The exception is the WFP fallback on Windows. Without memory mode its
/// filters are persistent and survive a reboot; with it they belong to this
/// process's session and go when it dies, however it dies. So it uses memory
/// mode unless the rules are meant to stay. `INetFw`, tried first, keeps its
/// rules in the firewall policy either way, so it never needs memory mode.
#[cfg(windows)]
fn open_backend(
    prefix: &str,
    keep_rules_offline: bool,
) -> std::result::Result<(Firewall, bool), firew_rs::Error> {
    use firew_rs::BackendPreference;

    let builder = Firewall::builder().name_prefix(prefix);
    match builder
        .clone()
        .prefer_backend(BackendPreference::InetFw)
        .memory_mode(false)
        .build()
    {
        Ok(firewall) => Ok((firewall, false)),
        Err(inetfw) => {
            tracing::warn!(error = %inetfw, "INetFw firewall backend unavailable; trying WFP");
            let memory_mode = !keep_rules_offline;
            let firewall = builder
                .prefer_backend(BackendPreference::Wfp)
                .memory_mode(memory_mode)
                .build()?;
            Ok((firewall, memory_mode))
        }
    }
}

/// Opens the native backend. Returns it, and whether its rules go when this
/// process ends, which they never do here. See the Windows version.
#[cfg(not(windows))]
fn open_backend(
    prefix: &str,
    keep_rules_offline: bool,
) -> std::result::Result<(Firewall, bool), firew_rs::Error> {
    let _ = keep_rules_offline;
    let firewall = Firewall::builder()
        .name_prefix(prefix)
        .memory_mode(false)
        .build()?;
    Ok((firewall, false))
}

impl FirewallFilter for FirewFilter {
    fn start(&mut self) -> Result<()> {
        self.start_with_persistence(false)
    }

    fn start_with_persistence(&mut self, keep_rules_offline: bool) -> Result<()> {
        if self.firewall.is_some() {
            return Err(EnforceError::AlreadyStarted);
        }

        self.packet_filter.hold()?;
        match open_backend(&self.prefix, keep_rules_offline) {
            Ok((firewall, rules_end_with_process)) => {
                self.rules_end_with_process = rules_end_with_process;
                // The override exists so live tests can exercise the multi-part
                // path without generating tens of thousands of networks.
                let native = firewall.max_address_set_entries();
                let limit = std::env::var("FIREW_MAX_ADDRESS_SET_ENTRIES")
                    .ok()
                    .and_then(|raw| raw.parse::<usize>().ok())
                    .filter(|value| *value > 0)
                    .map_or(native, |value| Some(native.map_or(value, |n| n.min(value))));
                self.caps = BackendCaps {
                    max_address_set_entries: limit,
                    ipv4_only: !firewall.supports_ipv6(),
                };
                self.firewall = Some(firewall);
                #[cfg(not(windows))]
                self.programs.start(keep_rules_offline);
            }
            Err(error) => {
                if let Err(release) = self.packet_filter.release() {
                    tracing::warn!(error = %release, "packet filter left running");
                }
                return Err(error.into());
            }
        }

        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        if let Some(firewall) = self.firewall.as_mut() {
            firewall.remove_all_rules()?;
        }
        let closed = self.close(|_| Ok(()));
        #[cfg(not(windows))]
        let closed = closed.and(self.programs.stop(false));
        let released = self.packet_filter.release();
        closed.and(released)
    }

    fn stop_keeping_rules(&mut self) -> Result<()> {
        if self.firewall.is_some() && self.rules_end_with_process {
            tracing::warn!(
                "the WFP firewall backend was opened before rules were set to persist \
                 offline, so its rules end with this process; they persist from the next start"
            );
        }
        self.packet_filter.leave_running();
        let closed = self.close(remove_resolver_dependent_rules);
        #[cfg(not(windows))]
        let closed = closed.and(self.programs.stop(true));
        closed
    }

    fn is_enforcing(&self) -> bool {
        self.firewall.is_some()
    }

    /// Always uses the bulk path: pf rebuilds its whole anchor per add and nftables
    /// applies one batch per call, so a native transaction turns a country's many
    /// round trips into one.
    ///
    /// The new generation is installed before the old one is retired, so a failed
    /// replacement leaves the previous rule enforcing rather than none. A key both
    /// generations share is updated in place, and only the old keys the new one no
    /// longer uses are removed afterwards.
    fn set_rule(&mut self, rule: &UserRule) -> Result<()> {
        self.repair_if_needed()?;
        if !self.is_enforcing() {
            return Err(EnforceError::NotStarted);
        }
        #[cfg(not(windows))]
        if let Some(program) = ProgramRule::of(rule) {
            return self.programs.set(rule.id(), program);
        }
        let rules = native_rules(rule, self.caps)?;
        let old = self.rule_keys.get(&rule.id()).cloned().unwrap_or_default();
        if let Some(key) = self.key_owned_elsewhere(&old, &rules) {
            return Err(EnforceError::InvalidOp(format!(
                "another rule already has the firewall rule {key}"
            )));
        }
        let keys = self.replace(&old, rules)?;
        self.rule_keys.insert(rule.id(), keys);
        Ok(())
    }

    fn clear_rule(&mut self, id: i32) -> Result<()> {
        #[cfg(not(windows))]
        if self.programs.clear(id)? {
            return Ok(());
        }
        self.repair_if_needed()?;
        if let Some(keys) = self.rule_keys.get(&id).cloned() {
            self.replace(&keys, Vec::new())?;
            self.rule_keys.remove(&id);
        }
        Ok(())
    }

    fn set_doh_block(&mut self, block: Option<&DohBlock>) -> Result<()> {
        self.repair_if_needed()?;
        let Some(block) = block else {
            #[cfg(not(windows))]
            if !self.doh_rule_keys.is_empty() {
                self.replace(&self.doh_rule_keys.clone(), Vec::new())?;
            }
            self.clear_doh();
            return Ok(());
        };
        if !self.is_enforcing() {
            return Err(EnforceError::NotStarted);
        }
        #[cfg(windows)]
        {
            // A separate WFP sublayer keeps this permit out of user policy.
            let addresses = block
                .addresses
                .iter()
                .map(|ip| {
                    ip.parse()
                        .map_err(|_| EnforceError::InvalidOp(format!("invalid DoH address: {ip}")))
                })
                .collect::<Result<Vec<_>>>()?;
            netmetrics::dns_divert::DohBlock::replace(&mut self.doh, addresses, block.port)
                .map_err(EnforceError::InvalidOp)
        }
        #[cfg(not(windows))]
        {
            let addresses = self
                .caps
                .enforceable("DNS-over-HTTPS", &block.addresses, |ip| ip.contains(':'));
            let rules = crate::mapping::doh_rules(
                &addresses,
                block.port,
                #[cfg(target_os = "linux")]
                self.firewall
                    .as_ref()
                    .ok_or(EnforceError::NotStarted)?
                    .backend_name(),
            )?;
            self.doh_rule_keys = self.replace(&self.doh_rule_keys.clone(), rules)?;
            Ok(())
        }
    }

    fn remove_all_managed(&mut self) -> Result<()> {
        let firewall = self.firewall.as_mut().ok_or(EnforceError::NotStarted)?;
        self.owns_namespace = true;
        let result = firewall.remove_all_rules();
        // Retry cleanup in the periodic check without blocking unrelated installs.
        self.needs_repair = false;
        self.installed.clear();
        self.clear_doh();
        self.rule_keys.clear();
        #[cfg(not(windows))]
        self.programs.clear_all()?;
        result.map_err(Into::into)
    }

    fn check_rules(&mut self) -> Result<usize> {
        if !self.is_enforcing() || !self.owns_namespace {
            return Ok(0);
        }
        // While the packet filter was stopped, the rules in it were intact and did nothing.
        let unenforced = if self.packet_filter.restart_if_stopped()? {
            self.installed.len()
        } else {
            0
        };
        let repaired = self.repair()?.max(unenforced);
        #[cfg(windows)]
        let repaired = repaired
            + usize::from(
                self.doh
                    .as_mut()
                    .map(netmetrics::dns_divert::DohBlock::repair)
                    .transpose()
                    .map_err(EnforceError::InvalidOp)?
                    .unwrap_or(false),
            );
        #[cfg(not(windows))]
        self.programs.check()?;
        Ok(repaired)
    }

    fn supports_ipv6(&self) -> bool {
        !self.caps.ipv4_only
    }

    #[cfg(not(windows))]
    fn supports_application_rules(&self) -> bool {
        self.programs.are_supported()
    }

    fn persistence_requires_restart(&self) -> bool {
        self.rules_end_with_process && self.is_enforcing()
    }

    fn take_drift(&mut self) -> Result<Vec<String>> {
        match self.firewall.as_mut() {
            Some(firewall) => Ok(firewall.take_drift()?),
            None => Ok(Vec::new()),
        }
    }
}

/// Whether the rule tracked as `installed` is already what `wanted` asks for,
/// so writing it again would change nothing.
///
/// [`Rule`]'s equality covers what traffic a rule matches. The label and the
/// address set mode change the native rows too, so they are compared as well.
fn is_installed_as(installed: &Rule, wanted: &Rule) -> bool {
    installed == wanted
        && installed.label() == wanted.label()
        && installed.address_set_mode() == wanted.address_set_mode()
}

/// Clean up after a stopped daemon, whose rules `prefix` names and whose data directory is
/// `data_dir`.
///
/// The firewall opens only while the packet filter runs, and the daemon may have been the last
/// to need it.
pub(crate) fn purge_rules(prefix: &str, data_dir: &Path, keep_offline: bool) -> Result<()> {
    let mut packet_filter = packet_filter::on_host(data_dir);
    if let Err(error) = packet_filter.hold() {
        // Another program may keep it running, so the cleanup can still work.
        tracing::warn!(%error, "packet filter not held for the firewall cleanup");
    }
    let purged = purge_installed(prefix, keep_offline);
    if keep_offline {
        packet_filter.leave_running();
        return purged;
    }
    #[cfg(target_os = "linux")]
    let purged = purged.and(crate::program_rules::clear_leftover(prefix));
    purged.and(packet_filter.release())
}

/// Closes the backend even on failure.
fn purge_installed(prefix: &str, keep_offline: bool) -> Result<()> {
    let mut firewall = Firewall::builder()
        .name_prefix(prefix)
        .memory_mode(false)
        .build()?;
    let removed = if keep_offline {
        remove_resolver_dependent_rules(&mut firewall)
    } else {
        firewall.remove_all_rules().map_err(Into::into)
    };
    let closed = firewall.close();
    removed?;
    closed?;
    Ok(())
}

#[cfg(test)]
mod shutdown_tests;

#[cfg(test)]
mod tests {
    #[cfg(not(windows))]
    use super::shutdown_tests::NativeRules;
    use super::*;
    #[cfg(windows)]
    use crate::test_support::blocked_app;
    use crate::test_support::{blocked_country, blocked_ip, rule_prefix};
    use firew_rs::{Action, Direction};
    use std::sync::{Arc, Mutex};

    fn unopened_filter() -> FirewFilter {
        FirewFilter::new(
            &rule_prefix(),
            packet_filter::on_host(&std::env::temp_dir()),
        )
    }

    /// Notes what is asked of it. `hold` fails, so no test that starts the filter with it opens
    /// the real firewall.
    #[derive(Clone, Default)]
    struct PacketFilterCalls(Arc<Mutex<Vec<&'static str>>>);

    impl PacketFilterCalls {
        fn note(&self, call: &'static str) {
            self.0.lock().expect("calls").push(call);
        }

        fn take(&self) -> Vec<&'static str> {
            std::mem::take(&mut self.0.lock().expect("calls"))
        }
    }

    impl PacketFilter for PacketFilterCalls {
        fn hold(&mut self) -> Result<()> {
            self.note("hold");
            Err(EnforceError::InvalidOp("no packet filter".into()))
        }

        fn release(&mut self) -> Result<()> {
            self.note("release");
            Ok(())
        }

        fn leave_running(&mut self) {
            self.note("leave running");
        }
    }

    #[test]
    fn the_packet_filter_runs_from_before_the_firewall_opens_until_its_rules_are_gone() {
        let packet_filter = PacketFilterCalls::default();
        let mut filter = FirewFilter::new(&rule_prefix(), Box::new(packet_filter.clone()));

        filter
            .start()
            .expect_err("rules in a stopped packet filter do nothing");
        assert!(!filter.is_enforcing());
        assert_eq!(packet_filter.take(), ["hold"]);

        filter.stop().expect("stop");
        assert_eq!(packet_filter.take(), ["release"]);
        filter.stop_keeping_rules().expect("persistent stop");
        assert_eq!(packet_filter.take(), ["leave running"]);
    }

    #[test]
    fn partial_country_deletes_restore_the_committed_set_or_report_failed_recovery() {
        use firew_rs::{BulkItemResult, ExecutionAtomicity};
        let networks = vec![
            "192.0.2.0/24".parse().unwrap(),
            "198.51.100.0/24".parse().unwrap(),
        ];
        let rules = native_rules(
            &UserRule::Country(blocked_country(1, "US", networks)),
            BackendCaps {
                max_address_set_entries: Some(1),
                ipv4_only: false,
            },
        )
        .unwrap();
        assert_eq!(rules.len(), 2);
        let keys: Vec<_> = rules.iter().map(|(key, _)| key.clone()).collect();
        for fail in [false, true] {
            let mut filter = unopened_filter();
            filter.installed.extend(rules.clone());
            let before = filter.installed.clone();
            let mut restored = false;
            let error = filter
                .replace_with(
                    &keys,
                    Vec::new(),
                    |_, request| {
                        let [BulkOperation::Delete(chunk_keys)] = request.operations.as_slice()
                        else {
                            panic!("expected one delete batch")
                        };
                        Ok(BulkExecution {
                            atomicity: ExecutionAtomicity::SequentialBestEffort,
                            results: vec![
                                BulkItemResult {
                                    operation_index: 0,
                                    item_index: 0,
                                    outcome: Err(firew_rs::Error::new(
                                        ErrorKind::Internal,
                                        "delete failed",
                                    )),
                                },
                                BulkItemResult {
                                    operation_index: 0,
                                    item_index: 1,
                                    outcome: Ok(BulkOutcome::Deleted(chunk_keys[1].clone())),
                                },
                            ],
                        })
                    },
                    |state| {
                        assert_eq!(state.installed, before);
                        restored = true;
                        if fail {
                            Err(EnforceError::NotStarted)
                        } else {
                            Ok(1)
                        }
                    },
                )
                .unwrap_err();
            assert!(restored);
            assert_eq!(filter.installed, before);
            assert_eq!(error.is_inconsistent(), fail);
            assert_eq!(filter.needs_repair, fail);
        }
    }

    #[test]
    fn only_a_rule_that_differs_from_the_installed_one_is_written_again() {
        let block = || Rule::builder("dhtest", Action::Block, Direction::Outbound);
        let net = |address: &str| address.parse::<ipnet::IpNet>().expect("network");
        let build = |rule: firew_rs::RuleBuilder| rule.build().expect("rule");

        let installed = build(block().remote_address(net("192.0.2.1/32")));
        let same = build(block().remote_address(net("192.0.2.1/32")));
        assert!(is_installed_as(&installed, &same));

        let other_traffic = build(block().remote_address(net("192.0.2.2/32")));
        let other_label = build(block().remote_address(net("192.0.2.1/32")).label("renamed"));
        let other_rows = build(block().remote_address_set([net("192.0.2.1/32")]));
        // The library's own comparison does not see the last two.
        assert_eq!(installed, other_label);
        assert_eq!(installed, other_rows);
        for changed in [other_traffic, other_label, other_rows] {
            assert!(!is_installed_as(&installed, &changed), "{changed:?}");
        }
    }

    /// Applying the `DoH` block again must cost nothing where it has not changed.
    #[test]
    #[ignore = "requires administrator and native firewall access"]
    #[cfg(not(windows))]
    fn live_reapplied_doh_block_keeps_what_is_installed_and_changes_the_rest() {
        let doh = |ips: &[&str]| DohBlock {
            addresses: ips.iter().map(|&ip| ip.to_owned()).collect(),
            port: 443,
        };
        let (rules, mut filter) = NativeRules::seed();
        let seeded = rules.keys();
        let per_address = filter.doh_rule_keys.len();

        filter
            .set_doh_block(Some(&doh(&["192.0.2.2"])))
            .expect("same block");
        assert_eq!(rules.keys(), seeded);

        filter
            .set_doh_block(Some(&doh(&["192.0.2.2", "192.0.2.3"])))
            .expect("wider block");
        assert_eq!(rules.keys().len(), seeded.len() + per_address);
        assert_eq!(filter.doh_rule_keys.len(), 2 * per_address);

        filter
            .set_doh_block(Some(&doh(&["192.0.2.3"])))
            .expect("moved block");
        assert_eq!(rules.keys().len(), seeded.len());
        assert_ne!(rules.keys(), seeded);
        assert!(
            filter
                .doh_rule_keys
                .iter()
                .all(|key| filter.installed.contains_key(key))
        );

        filter.set_doh_block(None).expect("remove");
        assert_eq!(rules.keys().len(), seeded.len() - per_address);

        // Fifty addresses, as the daemon installs: the second apply must not
        // write them again.
        let addresses: Vec<String> = (1..=50).map(|host| format!("198.51.100.{host}")).collect();
        let fifty = DohBlock {
            addresses,
            port: 443,
        };
        let started = std::time::Instant::now();
        filter.set_doh_block(Some(&fifty)).expect("first apply");
        let first = started.elapsed();
        let started = std::time::Instant::now();
        filter.set_doh_block(Some(&fifty)).expect("second apply");
        let second = started.elapsed();
        println!("50 DoH addresses: first apply {first:?}, same again {second:?}");
        assert_eq!(rules.keys().len(), 1 + per_address * 50);
        assert!(second < first, "an unchanged block was written again");
    }

    /// Held by every test that opens the real firewall. All of them share the
    /// Antiwire rule namespace, and closing one filter removes every rule in it,
    /// including rules another test is still using.
    static SYSTEM_FIREWALL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn system_firewall() -> std::sync::MutexGuard<'static, ()> {
        SYSTEM_FIREWALL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Two rows for one country would otherwise share its firewall rules, and removing
    /// either would unblock it.
    #[test]
    fn a_second_block_on_a_country_does_not_take_over_the_first() {
        let country = |id| {
            let networks = vec!["192.0.2.0/24".parse().expect("net")];
            UserRule::Country(blocked_country(id, "US", networks))
        };
        let mut filter = unopened_filter();
        let first = native_rules(&country(1), filter.caps).expect("rules");
        let first_keys: Vec<String> = first.iter().map(|(key, _)| key.clone()).collect();
        filter.installed.extend(first);

        let second = native_rules(&country(2), filter.caps).expect("rules");
        assert_eq!(
            filter.key_owned_elsewhere(&[], &second),
            Some(first_keys[0].as_str())
        );
        assert_eq!(
            filter.key_owned_elsewhere(&first_keys, &second),
            None,
            "a rule may be set again"
        );
    }

    #[test]
    fn a_removal_from_a_firewall_that_is_not_started_has_nothing_to_do() {
        let mut filter = unopened_filter();
        filter.clear_rule(4).expect("no such rule");
        filter.set_doh_block(None).expect("no block");
        // Installing still needs the firewall.
        assert!(matches!(
            filter.set_rule(&blocked_ip(5, "203.0.113.5").into()),
            Err(EnforceError::NotStarted)
        ));
    }

    #[test]
    fn start_stop_lifecycle() {
        let _firewall = system_firewall();
        let mut filter = unopened_filter();
        assert!(!filter.is_enforcing());

        if filter.start().is_ok() {
            assert!(filter.is_enforcing());
            if let Err(EnforceError::Firewall(ref error)) = filter.stop() {
                if error.kind() == ErrorKind::PermissionDenied {
                    return;
                }
                panic!("stop: {error}");
            }
            assert!(!filter.is_enforcing());
        }
    }

    #[cfg(windows)]
    #[test]
    fn installs_app_rules() {
        let _firewall = system_firewall();
        let mut filter = unopened_filter();
        if filter.start().is_err() {
            return;
        }

        let rule = blocked_app(5, r"C:\Windows\System32\notepad.exe");
        if filter.set_rule(&rule.into()).is_err() {
            return;
        }

        assert!(filter.installed.contains_key("ar00005"));
    }
}
