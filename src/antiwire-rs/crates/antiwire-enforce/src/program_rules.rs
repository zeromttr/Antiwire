//! Rules on programs, for a host whose firewall cannot tell programs apart.
//!
//! Only the Windows firewall matches a program, so there a rule on one is a firewall rule like
//! any other. Elsewhere a [`ProgramFilter`] blocks programs beside the firewall. It lets
//! everything through that is not blocked, so an allow rule gives it nothing to do, and a
//! block wins over an allow as it does on Windows.

use std::collections::BTreeMap;

use antiwire_policy::{RuleDirection, TargetType, UserRule};

use crate::{EnforceError, Result};

#[cfg(target_os = "linux")]
#[path = "program_rules/linux.rs"]
mod host;

#[cfg(all(target_os = "macos", feature = "application-filter"))]
#[path = "program_rules/macos.rs"]
mod host;

/// This host has nothing that blocks programs.
#[cfg(not(any(
    target_os = "linux",
    all(target_os = "macos", feature = "application-filter")
)))]
mod host {
    const REASON: &str = "nothing here tells programs apart";
    pub(super) const UNSUPPORTED: Option<&str> = Some(REASON);

    pub(super) fn start(_: &str, _: bool) -> Result<Box<dyn super::ProgramFilter>, String> {
        Err(REASON.to_owned())
    }

    #[expect(clippy::unnecessary_wraps, reason = "it can fail on the other hosts")]
    pub(super) fn clear_leftover(_: &str) -> Result<(), String> {
        Ok(())
    }
}

/// The traffic blocked of each program, by the path of its executable.
type Blocked = BTreeMap<String, Traffic>;

/// Traffic of a program, by the end that opens the connection.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Traffic {
    outbound: bool,
    inbound: bool,
}

impl From<RuleDirection> for Traffic {
    fn from(direction: RuleDirection) -> Self {
        Self {
            outbound: direction != RuleDirection::Inbound,
            inbound: direction != RuleDirection::Outbound,
        }
    }
}

impl Traffic {
    fn and(self, other: Self) -> Self {
        Self {
            outbound: self.outbound || other.outbound,
            inbound: self.inbound || other.inbound,
        }
    }
}

/// Blocks programs while it lives. It starts with none blocked, and dropping it ends every
/// block. An error is the words to report it in.
trait ProgramFilter: Send {
    /// Whether it can block a program now. What it cannot do yet, it may do later.
    fn is_available(&self) -> bool {
        true
    }

    /// Blocks each program in `programs`, and no other. Changes nothing when it fails.
    fn block_only(&mut self, programs: &Blocked) -> std::result::Result<(), String>;

    /// Has the blocks cover what programs came by since, where it cannot see that happen.
    fn catch_up(&mut self) -> std::result::Result<(), String>;

    /// Ends, with every block still in place.
    fn leave_installed(self: Box<Self>) -> std::result::Result<(), String>;
}

/// The rules on programs, and what enforces them.
pub(crate) struct ProgramRules {
    /// Tells the blocks of a daemon from those of a test.
    prefix: String,
    /// What blocks the programs, while it is started.
    filter: Option<Box<dyn ProgramFilter>>,
    /// Why this host cannot block programs, as far as is known.
    unsupported: Option<String>,
    rules: BTreeMap<i32, ProgramRule>,
}

/// A rule on a program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProgramRule {
    path: String,
    /// The traffic it blocks. `None` for a rule that allows.
    blocks: Option<RuleDirection>,
}

impl ProgramRule {
    /// `rule` as a rule on a program, or `None` when it is on something else.
    pub(crate) fn of(rule: &UserRule) -> Option<Self> {
        match rule {
            UserRule::Simple(rule) if rule.target_type == TargetType::App => Some(Self {
                path: rule.target.clone(),
                blocks: rule.verdict.is_block().then_some(rule.direction),
            }),
            UserRule::Program(block) => Some(Self {
                path: block.path.clone(),
                blocks: Some(RuleDirection::Both),
            }),
            UserRule::Simple(_) | UserRule::Country(_) => None,
        }
    }

    /// The program it blocks and what of it, by each path the program can have. A symbolic
    /// link stands for the program it leads to, whose path is the one that runs.
    fn blocked(&self) -> impl Iterator<Item = (String, Traffic)> {
        let traffic = self.blocks.map(Traffic::from);
        let target = std::fs::canonicalize(&self.path)
            .ok()
            .and_then(|target| target.to_str().map(ToOwned::to_owned))
            .filter(|target| *target != self.path);
        [Some(self.path.clone()), target]
            .into_iter()
            .flatten()
            .filter_map(move |path| Some((path, traffic?)))
    }
}

impl ProgramRules {
    pub(crate) fn new(prefix: &str) -> Self {
        Self {
            prefix: prefix.to_owned(),
            filter: None,
            unsupported: host::UNSUPPORTED.map(ToOwned::to_owned),
            rules: BTreeMap::new(),
        }
    }

    /// Starts enforcing, with no rule. With `outlive_process` what it enforces stays when this
    /// process dies, where that can be arranged.
    ///
    /// A host that cannot block programs keeps its firewall, and refuses the rules it cannot
    /// enforce.
    pub(crate) fn start(&mut self, outlive_process: bool) {
        self.rules.clear();
        (self.filter, self.unsupported) = match host::start(&self.prefix, outlive_process) {
            Ok(filter) => (Some(filter), None),
            Err(reason) => {
                tracing::warn!(%reason, "programs cannot be blocked on this computer");
                (None, Some(reason))
            }
        };
    }

    /// Whether this host can block programs, as far as is known.
    pub(crate) fn are_supported(&self) -> bool {
        self.unsupported.is_none()
            && self
                .filter
                .as_ref()
                .is_none_or(|filter| filter.is_available())
    }

    /// Makes `rule` the one with `id`. On an error the rule from before is still enforced.
    pub(crate) fn set(&mut self, id: i32, rule: ProgramRule) -> Result<()> {
        if let Some(reason) = &self.unsupported {
            return Err(EnforceError::InvalidOp(format!(
                "programs cannot be blocked on this computer: {reason}"
            )));
        }
        if self.filter.is_none() {
            return Err(EnforceError::NotStarted);
        }
        let before = self.rules.insert(id, rule);
        self.enforce().inspect_err(|_| {
            match before {
                Some(before) => self.rules.insert(id, before),
                None => self.rules.remove(&id),
            };
        })
    }

    /// Takes the rule with `id` out. Returns whether there was one. On an error it is still
    /// enforced. A filter that is not available enforces none, and gets the rest once it is.
    pub(crate) fn clear(&mut self, id: i32) -> Result<bool> {
        let Some(before) = self.rules.remove(&id) else {
            return Ok(false);
        };
        match self.enforce() {
            Ok(()) => Ok(true),
            Err(_) if !self.are_supported() => Ok(true),
            Err(error) => {
                self.rules.insert(id, before);
                Err(error)
            }
        }
    }

    /// Takes every rule out.
    pub(crate) fn clear_all(&mut self) -> Result<()> {
        self.rules.clear();
        self.enforce()
    }

    /// Brings what is enforced up to date with the host: with links that lead elsewhere now,
    /// and with what programs came by.
    pub(crate) fn check(&mut self) -> Result<()> {
        if self.rules.is_empty() {
            return Ok(());
        }
        self.enforce()?;
        match &mut self.filter {
            Some(filter) => filter.catch_up().map_err(EnforceError::InvalidOp),
            None => Ok(()),
        }
    }

    /// Stops, with every rule still enforced if it is to `keep` them.
    pub(crate) fn stop(&mut self, keep: bool) -> Result<()> {
        self.rules.clear();
        match self.filter.take() {
            Some(filter) if keep => filter.leave_installed().map_err(EnforceError::InvalidOp),
            _ => Ok(()),
        }
    }

    fn enforce(&mut self) -> Result<()> {
        let Some(filter) = &mut self.filter else {
            return Ok(());
        };
        let mut programs = Blocked::new();
        for (path, traffic) in self.rules.values().flat_map(ProgramRule::blocked) {
            let blocked = programs.entry(path).or_default();
            *blocked = blocked.and(traffic);
        }
        filter
            .block_only(&programs)
            .map_err(EnforceError::InvalidOp)
    }
}

/// Ends the blocks a daemon left behind, which `prefix` names.
pub(crate) fn clear_leftover(prefix: &str) -> Result<()> {
    host::clear_leftover(prefix).map_err(EnforceError::InvalidOp)
}

#[cfg(test)]
pub(crate) mod tests;
