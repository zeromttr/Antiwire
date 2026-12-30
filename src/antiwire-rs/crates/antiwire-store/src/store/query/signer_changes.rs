//! The signature each application is expected to carry, and programs that carry another.

use std::collections::HashMap;

use antiwire_policy::{RuleDirection, RuleTargetKind, Verdict, same_app_path};
use rusqlite::OptionalExtension;
use time::OffsetDateTime;

use crate::error::Result;
use crate::models::{
    AcceptedBy, AcceptedSignature, NewSignerChange, RecordedChange, RecordedSignature,
    SignatureStatus, SignerBlock, SignerChange, SignerChangeState, format_timestamp, to_unix_nanos,
};
use crate::store::{
    LISTED_DECISION_LIMIT, RESOLVED_SIGNER_CHANGE_LIMIT, get_stored, get_unix_nanos, row_id_to_i32,
};

macro_rules! select_changes {
    ($clause:literal) => {
        concat!(
            "SELECT id, app_id, app_path, baseline_revision, previous_status, previous_signer_key,
                    status, signer_key, sha256, certain, first_seen, last_seen, state, revision,
                    block, alerted
             FROM application_signer_changes ",
            $clause
        )
    };
}

impl crate::store::Store {
    /// The signature `app_id` is expected to carry, or `None` when none has been accepted.
    pub fn accepted_signature(&self, app_id: i32) -> Result<Option<AcceptedSignature>> {
        self.db.query_optional(
            "SELECT s.status, a.signature_fingerprint, s.in_file, s.accepted_by, s.accepted_at,
                    s.revision
             FROM application_signers s JOIN applications a ON a.id = s.app_id
             WHERE s.app_id = ?1",
            [app_id],
            map_accepted_signature,
        )
    }

    /// Expects `signature` of `app_id` from now on, if what is expected of it is still what
    /// `baseline_revision` stands for, 0 being nothing. Returns whether it was.
    pub fn accept_signature(
        &self,
        app_id: i32,
        baseline_revision: i64,
        signature: &RecordedSignature,
        in_file: bool,
        accepted_by: AcceptedBy,
        accepted_at: OffsetDateTime,
    ) -> Result<bool> {
        self.db.transaction(|tx| {
            if baseline_of(tx, app_id)? != baseline_revision {
                return Ok(false);
            }
            write_accepted(tx, app_id, signature, in_file, accepted_by, accepted_at)?;
            Ok(true)
        })
    }

    /// The changes nobody has decided on, those whose program is blocked, and the latest of
    /// those that were decided on, the latest first.
    pub fn list_signer_changes(&self) -> Result<Vec<SignerChange>> {
        self.db.query_map(
            select_changes!(
                "WHERE state = 'open'
                 OR id IN (SELECT signer_change_id FROM firewall_rules)
                 OR id IN (
                     SELECT id FROM application_signer_changes
                     WHERE state IN ('accepted', 'acknowledged')
                     ORDER BY id DESC LIMIT ?1
                 )
                 ORDER BY id DESC"
            ),
            [LISTED_DECISION_LIMIT],
            map_change,
        )
    }

    /// Expects the signature found with the change `id` from now on, as the user wants. The
    /// other open changes of the application for which `is_settled` holds are settled with it.
    ///
    /// Returns `false`, and does nothing, when the change is no longer at `revision`, or no
    /// signature was found with it.
    pub fn accept_signer_change(
        &self,
        id: i64,
        revision: i64,
        in_file: bool,
        accepted_at: OffsetDateTime,
        is_settled: impl Fn(&SignerChange) -> bool,
    ) -> Result<bool> {
        self.db.transaction(|tx| {
            let change = tx
                .query_row(select_changes!("WHERE id = ?1"), [id], map_change)
                .optional()?
                .filter(|change| change.revision == revision && change.state.stands());
            let Some((change, found)) =
                change.and_then(|change| change.found.clone().map(|found| (change, found)))
            else {
                return Ok(false);
            };
            write_accepted(
                tx,
                change.app_id,
                &found,
                in_file,
                AcceptedBy::User,
                accepted_at,
            )?;
            set_state(tx, id, SignerChangeState::Accepted)?;
            let others: Vec<SignerChange> = tx
                .prepare_cached(select_changes!("WHERE app_id = ?1 AND state = 'open'"))?
                .query_map([change.app_id], map_change)?
                .collect::<rusqlite::Result<_>>()?;
            for other in others {
                // One that stays open is compared with something else now, so whoever looks at
                // it has to look again.
                let state = if is_settled(&other) {
                    SignerChangeState::Accepted
                } else {
                    SignerChangeState::Open
                };
                set_state(tx, other.id, state)?;
            }
            Ok(true)
        })
    }

    /// Notes that the user knows of the change `id`, and that nothing else is to be expected.
    /// Returns `false` when it is no longer open at `revision`.
    pub fn acknowledge_signer_change(&self, id: i64, revision: i64) -> Result<bool> {
        let acknowledged = self.db.execute(
            "UPDATE application_signer_changes SET state = ?3, revision = revision + 1
             WHERE id = ?1 AND revision = ?2 AND state = 'open'",
            rusqlite::params![id, revision, SignerChangeState::Acknowledged.as_str()],
        )?;
        Ok(acknowledged > 0)
    }

    /// Records `change`, and returns what is on record for the program now. That is an earlier
    /// change when the program was last found the same way, for which `is_same` holds, and
    /// compared with the same expectation.
    ///
    /// A change that was still open is superseded when it is about this program, or about
    /// another version of the application by the same signer. A block on this program stays,
    /// and belongs to the new change.
    ///
    /// Records nothing when another signature has been accepted since the program was compared.
    pub fn record_signer_change(
        &self,
        change: &NewSignerChange,
        is_same: impl Fn(&SignerChange) -> bool,
    ) -> Result<Option<RecordedChange>> {
        let seen_at = to_unix_nanos(change.seen_at);
        self.db.transaction(|tx| {
            if baseline_of(tx, change.app_id)? != change.baseline_revision {
                return Ok(None);
            }
            let earlier: Vec<(SignerChange, bool)> = tx
                .prepare_cached(select_changes!("WHERE app_id = ?1 ORDER BY id DESC"))?
                .query_map([change.app_id], |row| Ok((map_change(row)?, row.get(15)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let is_here = |known: &SignerChange| same_app_path(&known.app_path, &change.app_path);
            if let Some((known, _)) = earlier.iter().find(|(known, _)| is_here(known))
                && known.state.stands()
                && known.baseline_revision == change.baseline_revision
                && is_same(known)
            {
                // A clock that was set back must not end it before it began.
                tx.execute(
                    "UPDATE application_signer_changes SET last_seen = MAX(first_seen, ?2)
                     WHERE id = ?1",
                    rusqlite::params![known.id, seen_at],
                )?;
                return Ok(Some(RecordedChange {
                    change: tx.query_row(
                        select_changes!("WHERE id = ?1"),
                        [known.id],
                        map_change,
                    )?,
                    is_news: false,
                }));
            }

            let mut alerted = false;
            for (known, known_alerted) in &earlier {
                let same = is_same(known);
                if known.state == SignerChangeState::Open && (same || is_here(known)) {
                    set_state(tx, known.id, SignerChangeState::Superseded)?;
                    alerted |= same && *known_alerted;
                }
            }
            tx.execute(
                "INSERT INTO application_signer_changes
                     (app_id, app_path, baseline_revision, previous_status, previous_signer_key,
                      status, signer_key, sha256, certain, first_seen, last_seen, state, revision,
                      alerted, block)
                 SELECT a.id, ?2, ?3, s.status, NULLIF(a.signature_fingerprint, ''),
                        ?4, ?5, ?6, ?7, ?8, ?8, ?9, 1, ?10, ?11
                 FROM applications a LEFT JOIN application_signers s ON s.app_id = a.id
                 WHERE a.id = ?1",
                rusqlite::params![
                    change.app_id,
                    change.app_path,
                    change.baseline_revision,
                    change.found.as_ref().map(|found| found.status.as_str()),
                    change
                        .found
                        .as_ref()
                        .and_then(|found| found.signer_key.as_deref()),
                    change.sha256,
                    change.certain,
                    seen_at,
                    SignerChangeState::Open.as_str(),
                    alerted,
                    change.block_due.then_some(SignerBlock::Due.as_str()),
                ],
            )?;
            let id = tx.last_insert_rowid();
            for (known, _) in earlier.iter().filter(|(known, _)| is_here(known)) {
                let taken_over = tx.execute(
                    "UPDATE firewall_rules SET signer_change_id = ?2 WHERE signer_change_id = ?1",
                    [known.id, id],
                )?;
                if taken_over > 0 {
                    tx.execute(
                        "UPDATE application_signer_changes SET block = ?2 WHERE id = ?1",
                        rusqlite::params![id, SignerBlock::Lasting.as_str()],
                    )?;
                }
            }
            tx.execute(
                "DELETE FROM application_signer_changes
                 WHERE app_id = ?1 AND state <> ?2
                 AND NOT EXISTS (
                     SELECT 1 FROM firewall_rules
                     WHERE signer_change_id = application_signer_changes.id
                 )
                 AND id NOT IN (
                     SELECT id FROM application_signer_changes
                     WHERE app_id = ?1 AND state <> ?2
                     ORDER BY id DESC LIMIT ?3
                 )",
                rusqlite::params![
                    change.app_id,
                    SignerChangeState::Open.as_str(),
                    RESOLVED_SIGNER_CHANGE_LIMIT
                ],
            )?;
            let change = tx.query_row(select_changes!("WHERE id = ?1"), [id], map_change)?;
            Ok(Some(RecordedChange {
                change,
                is_news: !alerted,
            }))
        })
    }

    /// Saves a block on the program of the change `id`, as a rule on `path`, the normalized
    /// spelling of its path. A rule that blocks that program already is taken over. A lasting
    /// block is a decision, and the change needs no other.
    ///
    /// Returns the id of the rule. `None` when the change is no longer at `revision` or
    /// answers for its program no more.
    pub fn save_program_block(
        &self,
        id: i64,
        revision: i64,
        path: &str,
        block: SignerBlock,
        now: OffsetDateTime,
    ) -> Result<Option<i32>> {
        self.db.transaction(|tx| {
            let change = tx
                .query_row(select_changes!("WHERE id = ?1"), [id], map_change)
                .optional()?
                .filter(|change| change.revision == revision && change.state.stands());
            let Some(change) = change else {
                return Ok(None);
            };
            let kind = RuleTargetKind::ProgramBlock.as_str();
            let known: Option<i32> = tx
                .query_row(
                    "UPDATE firewall_rules SET signer_change_id = ?3
                     WHERE target_type = ?1 AND target_value = ?2 RETURNING id",
                    rusqlite::params![kind, path, id],
                    |row| row.get(0),
                )
                .optional()?;
            let rule_id = if let Some(known) = known {
                known
            } else {
                tx.execute(
                    "INSERT INTO firewall_rules
                         (target_type, target_value, action, direction, created_at,
                          signer_change_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        kind,
                        path,
                        Verdict::Block.as_str(),
                        RuleDirection::Both.as_str(),
                        format_timestamp(now),
                        id,
                    ],
                )?;
                row_id_to_i32(tx.last_insert_rowid())?
            };
            let state = match block {
                SignerBlock::Lasting => SignerChangeState::Acknowledged,
                SignerBlock::Due | SignerBlock::Automatic | SignerBlock::Removed => change.state,
            };
            tx.execute(
                "UPDATE application_signer_changes SET block = ?2, state = ?3,
                     revision = revision + 1
                 WHERE id = ?1",
                rusqlite::params![id, block.as_str(), state.as_str()],
            )?;
            Ok(Some(rule_id))
        })
    }

    /// Notes that the block of the change `id` was lifted, by the user or because the program
    /// turned out to be `as_expected`.
    pub fn note_program_unblocked(&self, id: i64, as_expected: bool) -> Result<()> {
        self.db.execute(
            "UPDATE application_signer_changes
             SET block = ?2, state = IIF(?3, ?4, state), revision = revision + 1
             WHERE id = ?1",
            rusqlite::params![
                id,
                SignerBlock::Removed.as_str(),
                as_expected,
                SignerChangeState::Recovered.as_str()
            ],
        )?;
        Ok(())
    }

    /// The rule that blocks the program of each change, by the id of the change.
    pub fn list_program_blocks(&self) -> Result<HashMap<i64, i32>> {
        let rows = self.db.query_map(
            "SELECT signer_change_id, id FROM firewall_rules WHERE signer_change_id IS NOT NULL",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok(rows.into_iter().collect())
    }

    /// The changes of `app_id` whose program is blocked.
    pub fn list_blocked_changes(&self, app_id: i32) -> Result<Vec<SignerChange>> {
        self.db.query_map(
            select_changes!(
                "WHERE app_id = ?1 AND id IN (SELECT signer_change_id FROM firewall_rules)
                 ORDER BY id"
            ),
            [app_id],
            map_change,
        )
    }

    /// Whether the programs of `app_id` are never to be blocked without asking.
    pub fn is_never_blocked(&self, app_id: i32) -> Result<bool> {
        let never = self.db.query_optional(
            "SELECT never_block FROM applications WHERE id = ?1",
            [app_id],
            |row| row.get(0),
        )?;
        Ok(never.unwrap_or(false))
    }

    /// Notes whether the programs of `app_id` are never to be blocked without asking.
    pub fn set_never_blocked(&self, app_id: i32, never: bool) -> Result<()> {
        self.db.execute(
            "UPDATE applications SET never_block = ?2 WHERE id = ?1",
            rusqlite::params![app_id, never],
        )?;
        Ok(())
    }

    /// Marks what could not be checked about the program at `app_path` as past, now that it
    /// was checked and is as expected.
    pub fn recover_unchecked_program(&self, app_id: i32, app_path: &str) -> Result<()> {
        self.db.transaction(|tx| {
            let unchecked: Vec<SignerChange> = tx
                .prepare_cached(select_changes!(
                    "WHERE app_id = ?1 AND state = 'open' AND status IS NULL"
                ))?
                .query_map([app_id], map_change)?
                .collect::<rusqlite::Result<_>>()?;
            for change in unchecked {
                if same_app_path(&change.app_path, app_path) {
                    set_state(tx, change.id, SignerChangeState::Recovered)?;
                }
            }
            Ok(())
        })
    }

    /// The change `id`, or `None` when there is none.
    pub fn get_signer_change(&self, id: i64) -> Result<Option<SignerChange>> {
        self.db
            .query_optional(select_changes!("WHERE id = ?1"), [id], map_change)
    }

    /// The open changes whose alert was not saved, oldest first.
    pub fn list_unalerted_signer_changes(&self) -> Result<Vec<SignerChange>> {
        self.db.query_map(
            select_changes!("WHERE state = 'open' AND alerted = 0 ORDER BY id"),
            [],
            map_change,
        )
    }

    /// Records that the alert of the change `id` is saved.
    pub fn mark_signer_change_alerted(&self, id: i64) -> Result<()> {
        self.db.execute(
            "UPDATE application_signer_changes SET alerted = 1 WHERE id = ?1",
            [id],
        )?;
        Ok(())
    }
}

/// Has `app_id` expected to carry `signature`.
fn write_accepted(
    tx: &rusqlite::Transaction<'_>,
    app_id: i32,
    signature: &RecordedSignature,
    in_file: bool,
    accepted_by: AcceptedBy,
    accepted_at: OffsetDateTime,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO application_signers
             (app_id, status, in_file, accepted_by, accepted_at, revision)
         VALUES (?1, ?2, ?3, ?4, ?5, 1)
         ON CONFLICT (app_id) DO UPDATE SET
             status = excluded.status,
             in_file = excluded.in_file,
             accepted_by = excluded.accepted_by,
             accepted_at = excluded.accepted_at,
             revision = revision + 1",
        rusqlite::params![
            app_id,
            signature.status.as_str(),
            in_file,
            accepted_by.as_str(),
            to_unix_nanos(accepted_at),
        ],
    )?;
    tx.execute(
        "UPDATE applications SET signature_fingerprint = ?2 WHERE id = ?1",
        rusqlite::params![app_id, signature.signer_key.as_deref().unwrap_or_default()],
    )?;
    Ok(())
}

/// The revision of what is expected of `app_id`, or 0 when nothing is.
fn baseline_of(tx: &rusqlite::Transaction<'_>, app_id: i32) -> rusqlite::Result<i64> {
    let revision = tx
        .query_row(
            "SELECT revision FROM application_signers WHERE app_id = ?1",
            [app_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(revision.unwrap_or(0))
}

fn set_state(
    tx: &rusqlite::Transaction<'_>,
    id: i64,
    state: SignerChangeState,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE application_signer_changes SET state = ?2, revision = revision + 1 WHERE id = ?1",
        rusqlite::params![id, state.as_str()],
    )?;
    Ok(())
}

fn map_accepted_signature(row: &rusqlite::Row<'_>) -> rusqlite::Result<AcceptedSignature> {
    let signer_key: String = row.get(1)?;
    Ok(AcceptedSignature {
        signature: RecordedSignature {
            status: get_stored(row, 0, SignatureStatus::from_stored)?,
            signer_key: (!signer_key.is_empty()).then_some(signer_key),
        },
        in_file: row.get(2)?,
        accepted_by: get_stored(row, 3, AcceptedBy::from_stored)?,
        accepted_at: get_unix_nanos(row, 4)?,
        revision: row.get(5)?,
    })
}

row_mapper!(map_change(row) -> SignerChange {
    id: 0, app_id: 1, app_path: 2, baseline_revision: 3,
    previous: (get_optional_signature(row, 4, 5)?),
    found: (get_optional_signature(row, 6, 7)?),
    sha256: 8, certain: 9,
    first_seen: (get_unix_nanos(row, 10)?),
    last_seen: (get_unix_nanos(row, 11)?),
    state: (get_stored(row, 12, SignerChangeState::from_stored)?),
    revision: 13,
    block: (row.get::<_, Option<String>>(14)?
        .map(|_| get_stored(row, 14, SignerBlock::from_stored))
        .transpose()?),
});

fn get_optional_signature(
    row: &rusqlite::Row<'_>,
    status: usize,
    signer_key: usize,
) -> rusqlite::Result<Option<RecordedSignature>> {
    if row.get_ref(status)? == rusqlite::types::ValueRef::Null {
        return Ok(None);
    }
    Ok(Some(RecordedSignature {
        status: get_stored(row, status, SignatureStatus::from_stored)?,
        signer_key: row.get(signer_key)?,
    }))
}
