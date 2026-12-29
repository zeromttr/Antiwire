//! Blocks on single programs, each made for a program that is not signed as expected.
//!
//! Such a block is no rule of the user's. It is made, listed and lifted with the signer change
//! it belongs to, and whatever the user allowed stays saved beneath it.

use std::collections::HashMap;

use antiwire_policy::{ProgramBlock, TargetType};
use antiwire_store::{SignerBlock, SignerChange};
use time::OffsetDateTime;

use super::classify::normalize_target;
use super::error::Result;
use super::service::RuleService;

/// Whether the block on a program is in effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramBlockState {
    /// The firewall has the rule. That does not say that the firewall is on.
    Installed,
    /// The firewall does not have the rule, which is tried again.
    Failed,
    /// The settings keep all packet rules out of the firewall.
    Inactive,
}

impl RuleService {
    /// Blocks the program of `change`, whatever the user allowed it. Returns `false` when the
    /// change is no longer as it was read.
    ///
    /// A block that the firewall does not take is saved all the same, and tried again: see
    /// [`Self::program_blocks`] for whether it is in effect.
    ///
    /// # Errors
    ///
    /// A store failure, and [`RuleServiceError::Invalid`](super::RuleServiceError::Invalid)
    /// while packet rules are off. Nothing is saved then.
    pub(crate) fn block_program(&self, change: &SignerChange, block: SignerBlock) -> Result<bool> {
        let path = normalize_target(TargetType::App, &change.app_path)?;
        let guard = self.begin_change();
        self.require_packet_rules()?;
        let now = OffsetDateTime::now_utc();
        let saved = self
            .store
            .save_program_block(change.id, change.revision, &path, block, now)?;
        let Some(id) = saved else {
            return Ok(false);
        };
        match guard.put_in_effect(ProgramBlock { id, path }) {
            Ok(()) => self.clear_pending(id),
            Err(error) => {
                tracing::error!(rule_id = id, %error, "a program could not be blocked");
                self.retry_later(id);
            }
        }
        Ok(true)
    }

    /// Lifts the block that belongs to the change `change_id`. Whatever the user allowed or
    /// blocked themselves applies again. Returns `false` when there is none.
    ///
    /// It is on record that the user lifted it, or that the program is `as_expected` after all.
    ///
    /// # Errors
    ///
    /// A store or firewall failure. Unless only the record failed, the block stays.
    pub(crate) fn unblock_program(&self, change_id: i64, as_expected: bool) -> Result<bool> {
        let guard = self.begin_change();
        let Some(&id) = self.store.list_program_blocks()?.get(&change_id) else {
            return Ok(false);
        };
        guard.remove(id)?;
        self.store.note_program_unblocked(change_id, as_expected)?;
        Ok(true)
    }

    /// Every block on a program, by the change it belongs to. One that something else took out
    /// of the firewall counts as installed until [`Self::check_enforcement`], which puts it back.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub(crate) fn program_blocks(&self) -> Result<HashMap<i64, ProgramBlockState>> {
        let _gate = self.hold_gate();
        let blocks = self.store.list_program_blocks()?;
        if blocks.is_empty() {
            return Ok(HashMap::new());
        }
        let in_use = self.store.get_settings()?.uses_packet_rules();
        let verified = self.health.lock().is_verified();
        let engine = self.engine.read();
        let state = |id| {
            if !in_use {
                ProgramBlockState::Inactive
            } else if verified && engine.rule(id).is_some() {
                ProgramBlockState::Installed
            } else {
                ProgramBlockState::Failed
            }
        };
        Ok(blocks
            .into_iter()
            .map(|(change, id)| (change, state(id)))
            .collect())
    }
}
