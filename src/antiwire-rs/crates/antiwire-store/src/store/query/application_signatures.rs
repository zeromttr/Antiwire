//! What signatures the programs of an application carried over time.

use rusqlite::OptionalExtension;
use time::OffsetDateTime;

use crate::error::Result;
use crate::models::{ApplicationSignature, RecordedSignature, SignatureStatus, to_unix_nanos};
use crate::store::{APPLICATION_SIGNATURE_LIMIT, get_stored, get_unix_nanos, same_app_path};

impl crate::store::Store {
    /// Records that the program of `app_id` at `app_path` carried `signature` at `seen_at`,
    /// and returns whether that is a change.
    ///
    /// It is none when `is_same` holds for the signature the program at that path had last, or,
    /// for a path with none on record, for the application's latest. Two versions that run side
    /// by side are so each compared with themselves, and not in turn with the other.
    pub fn record_application_signature(
        &self,
        app_id: i32,
        app_path: &str,
        signature: &RecordedSignature,
        seen_at: OffsetDateTime,
        is_same: impl Fn(&RecordedSignature) -> bool,
    ) -> Result<bool> {
        let seen_at = to_unix_nanos(seen_at);
        self.db.transaction(|tx| {
            // The newest row by its id, not its time: a clock that was set back must not make
            // every sighting a change.
            let latest = tx
                .query_row(
                    &format!(
                        "SELECT id, status, signer_key FROM application_signatures
                         WHERE app_id = ?1
                         ORDER BY {} DESC, id DESC LIMIT 1",
                        same_app_path("?2")
                    ),
                    rusqlite::params![app_id, app_path],
                    |row| Ok((row.get::<_, i64>(0)?, get_signature(row, 1, 2)?)),
                )
                .optional()?;
            if let Some((id, recorded)) = latest
                && is_same(&recorded)
            {
                // A clock that was set back must not end the period before it began.
                tx.execute(
                    "UPDATE application_signatures SET last_seen = MAX(first_seen, ?2)
                     WHERE id = ?1",
                    rusqlite::params![id, seen_at],
                )?;
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO application_signatures
                     (app_id, app_path, status, signer_key, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                rusqlite::params![
                    app_id,
                    app_path,
                    signature.status.as_str(),
                    signature.signer_key,
                    seen_at
                ],
            )?;
            tx.execute(
                "DELETE FROM application_signatures
                 WHERE app_id = ?1
                   AND id NOT IN (
                       SELECT id FROM application_signatures
                       WHERE app_id = ?1
                       ORDER BY id DESC
                       LIMIT ?2
                   )",
                rusqlite::params![app_id, APPLICATION_SIGNATURE_LIMIT],
            )?;
            Ok(true)
        })
    }

    /// The signatures on record for `app_id`, the latest change first.
    pub fn list_application_signatures(&self, app_id: i32) -> Result<Vec<ApplicationSignature>> {
        self.db.query_map(
            "SELECT app_path, status, signer_key, first_seen, last_seen
             FROM application_signatures
             WHERE app_id = ?1
             ORDER BY id DESC",
            [app_id],
            map_application_signature,
        )
    }
}

row_mapper!(map_application_signature(row) -> ApplicationSignature {
    app_path: 0,
    signature: (get_signature(row, 1, 2)?),
    first_seen: (get_unix_nanos(row, 3)?),
    last_seen: (get_unix_nanos(row, 4)?),
});

fn get_signature(
    row: &rusqlite::Row<'_>,
    status: usize,
    signer_key: usize,
) -> rusqlite::Result<RecordedSignature> {
    Ok(RecordedSignature {
        status: get_stored(row, status, SignatureStatus::from_stored)?,
        signer_key: row.get(signer_key)?,
    })
}

/// [`get_signature`] of columns that are NULL when there is none.
pub(super) fn get_optional_signature(
    row: &rusqlite::Row<'_>,
    status: usize,
    signer_key: usize,
) -> rusqlite::Result<Option<RecordedSignature>> {
    if row.get_ref(status)? == rusqlite::types::ValueRef::Null {
        return Ok(None);
    }
    get_signature(row, status, signer_key).map(Some)
}
