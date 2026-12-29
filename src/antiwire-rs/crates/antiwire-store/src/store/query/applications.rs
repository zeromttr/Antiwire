//! Application identity queries: version-family-keyed rows plus per-path history.

use antiwire_policy::{AppIdentity, AppKind};
use rusqlite::OptionalExtension;
use time::OffsetDateTime;

use crate::error::{Result, StoreError};
use crate::models::{
    Application, ApplicationPathHistoryEntry, ApplicationSighting, format_timestamp,
};
use crate::store::{
    APPLICATION_PATH_HISTORY_LIMIT, SAME_NAME_LIMIT, get_timestamp, row_id_to_i32, same_app_path,
};

impl crate::store::Store {
    /// Records that `app` was seen, and returns the row it is filed under.
    ///
    /// A program is identified by the version family of its path. An exact-path
    /// sighting refreshes its row; a path that is new but belongs to a known family (a
    /// version bump inside the same install root) joins that row and records
    /// the move. A path that shares nothing but the name stays its own row, so
    /// a binary that adopted another application's file name can neither share
    /// its row nor repoint its stored location.
    ///
    /// When a new program's name is already known from a different location, the
    /// returned [`ApplicationSighting`] carries that location in
    /// `previous_path` so the caller can raise the move (or the impersonation).
    /// An existing identity whose path moved reports the same way with
    /// `is_new_application` false.
    ///
    /// A process known by name only carries no location, so it joins only the row of
    /// processes known by that name, and never a program's: the name cannot tell which
    /// program of that name ran (#29).
    pub fn record_application_sighting(
        &self,
        app: &AppIdentity,
        seen_at: OffsetDateTime,
    ) -> Result<ApplicationSighting> {
        let app = AppIdentity {
            name: fallback_app_name(&app.name, &app.path),
            ..app.clone()
        };
        if app.name.is_empty() {
            return Err(StoreError::Database(
                "cannot record an application with no name".to_owned(),
            ));
        }
        let identity_key = app.stable_key();

        self.db.transaction(|tx| {
            // By name only, the key is the whole identity. Otherwise the path is looked
            // for first: a recased spelling is the same file where case does not count.
            let same_path = if app.kind == AppKind::NameOnly {
                None
            } else {
                find_row(tx, &same_app_path("?1"), &app.path)?
            };
            let known = match same_path {
                Some(row) => Some(row),
                None => find_row(tx, "identity_key = ?1", &identity_key)?,
            };
            if let Some(known) = known {
                // Refresh what the row reports without forking. The key is refreshed too,
                // so it tracks the spelling on record.
                tx.execute(
                    "UPDATE applications SET app_name = ?2, app_path = ?3, identity_key = ?4
                     WHERE id = ?1 AND (app_name, app_path, identity_key) IS NOT (?2, ?3, ?4)",
                    rusqlite::params![known.id, app.name, app.path, identity_key],
                )?;
                if app.kind != AppKind::NameOnly {
                    record_path_history(tx, known.id, &app.path, seen_at)?;
                }
                let moved = app.kind == AppKind::Program
                    && !antiwire_policy::same_app_path(&known.path, &app.path);
                return Ok(ApplicationSighting {
                    app_id: known.id,
                    is_new_application: false,
                    previous_path: moved.then_some(known.path),
                });
            }

            tx.execute(
                "INSERT INTO applications
                     (app_path, app_name, signature_fingerprint, identity_key, first_seen, kind)
                 VALUES (?1, ?2, '', ?3, ?4, ?5)",
                rusqlite::params![
                    app.path,
                    app.name,
                    identity_key,
                    format_timestamp(seen_at),
                    app.kind.as_str()
                ],
            )?;
            let app_id = row_id_to_i32(tx.last_insert_rowid())?;
            record_path_history(tx, app_id, &app.path, seen_at)?;

            // The name running from somewhere else is what makes a new program a move
            // worth raising rather than an ordinary first sighting.
            let previous_path = if app.kind == AppKind::Program {
                tx.query_row(
                    "SELECT app_path FROM applications
                     WHERE LOWER(app_name) = LOWER(?1) AND id != ?2 AND kind = ?3
                     ORDER BY id ASC LIMIT 1",
                    rusqlite::params![app.name, app_id, AppKind::Program.as_str()],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
            } else {
                None
            };

            Ok(ApplicationSighting {
                app_id,
                is_new_application: true,
                previous_path,
            })
        })
    }

    /// Startup-only cleanup, before application caches and active flows exist.
    /// During collection even an unreferenced row can have in-memory owners.
    /// Keep the reference check and deletion in a single atomic statement.
    pub(in crate::store) fn prune_startup_placeholders(&mut self) -> Result<()> {
        self.db.execute(
            "DELETE FROM applications
             WHERE kind IN (?1, ?2, ?3)
             AND NOT EXISTS (
                 SELECT 1 FROM connection_logs WHERE app_id = applications.id
             )",
            [
                AppKind::NameOnly.as_str(),
                AppKind::Unidentified.as_str(),
                AppKind::NoOwner.as_str(),
            ],
        )?;
        Ok(())
    }

    /// Returns the recent distinct locations `app_id` has run from, newest first.
    pub fn list_application_path_history(
        &self,
        app_id: i32,
    ) -> Result<Vec<ApplicationPathHistoryEntry>> {
        self.db.query_map(
            "SELECT app_path, first_seen, last_seen
             FROM application_path_history
             WHERE app_id = ?1
             ORDER BY last_seen DESC, id DESC",
            rusqlite::params![app_id],
            map_application_path_history,
        )
    }

    /// Records that `app_id`, a row that exists, ran from `app_path` at `seen_at`.
    ///
    /// Unlike [`Self::record_application_sighting`] it leaves the row as it is, so a known
    /// location can be refreshed without a say in which one is current.
    pub fn record_application_location(
        &self,
        app_id: i32,
        app_path: &str,
        seen_at: OffsetDateTime,
    ) -> Result<()> {
        self.db
            .transaction(|tx| record_path_history(tx, app_id, app_path, seen_at))
    }

    /// Inserts or updates an application and returns its id.
    ///
    /// Prefer [`Self::record_application_sighting`] on the live resolution path:
    /// it reports moves and maintains the path history.
    #[cfg(test)]
    pub(crate) fn upsert_application(&self, app: &Application) -> Result<i32> {
        if app.id > 0 {
            let updated = self.db.execute(
                "UPDATE applications
                 SET app_path = ?2, app_name = ?3, signature_fingerprint = ?4, first_seen = ?5
                 WHERE id = ?1",
                rusqlite::params![
                    app.id,
                    app.app_path,
                    app.app_name,
                    app.signature_fingerprint,
                    format_timestamp(app.first_seen),
                ],
            )?;
            if updated == 0 {
                return Err(StoreError::ApplicationNotFound(app.id));
            }
            return Ok(app.id);
        }

        let identity = AppIdentity {
            kind: app.kind,
            path: app.app_path.clone(),
            name: app.app_name.clone(),
        };
        let sighting = self.record_application_sighting(&identity, app.first_seen)?;
        if !app.signature_fingerprint.is_empty() {
            self.db.execute(
                "UPDATE applications SET signature_fingerprint = ?2 WHERE id = ?1",
                rusqlite::params![sighting.app_id, app.signature_fingerprint],
            )?;
        }
        Ok(sighting.app_id)
    }

    /// Returns a single application by id.
    #[cfg(test)]
    pub(crate) fn get_application(&self, id: i32) -> Result<Application> {
        self.db
            .query_optional(
                "SELECT id, app_path, app_name, signature_fingerprint, first_seen, kind
                 FROM applications
                 WHERE id = ?1",
                rusqlite::params![id],
                map_application,
            )?
            .ok_or(StoreError::ApplicationNotFound(id))
    }

    /// Returns an application by executable name, if present.
    ///
    /// A name may now match more than one row (the same binary name at several
    /// locations), so this returns the oldest. Use the application id, not the
    /// name, when a specific row is meant.
    #[cfg(any(test, feature = "test-support"))]
    pub fn find_application_by_name(&self, app_name: &str) -> Result<Option<Application>> {
        self.db.query_optional(
            "SELECT id, app_path, app_name, signature_fingerprint, first_seen, kind
             FROM applications
             WHERE LOWER(app_name) = LOWER(?1)
             ORDER BY id ASC LIMIT 1",
            rusqlite::params![app_name],
            map_application,
        )
    }

    /// Returns the programs that share `app`'s name and are not it, newest first.
    pub fn list_same_named_programs(&self, app: &Application) -> Result<Vec<Application>> {
        self.db.query_map(
            "SELECT id, app_path, app_name, signature_fingerprint, first_seen, kind
             FROM applications
             WHERE LOWER(app_name) = LOWER(?1) AND id != ?2 AND kind = ?3
             ORDER BY id DESC LIMIT ?4",
            rusqlite::params![
                app.app_name,
                app.id,
                AppKind::Program.as_str(),
                SAME_NAME_LIMIT
            ],
            map_application,
        )
    }

    /// Returns every known application ordered by path.
    pub fn list_applications(&self) -> Result<Vec<Application>> {
        self.db.query_map(
            "SELECT id, app_path, app_name, signature_fingerprint, first_seen, kind
             FROM applications
             ORDER BY app_path ASC, id ASC",
            [],
            map_application,
        )
    }

    /// Returns the applications matching `ids`, skipping unknown ones.
    ///
    /// Resolves just the rows a result page references instead of loading the
    /// whole applications table for every log query. Duplicate and out-of-range
    /// ids are harmless; the result is keyed by id at the call site.
    pub fn find_applications_by_ids(&self, ids: &[i32]) -> Result<Vec<Application>> {
        const CHUNK_SIZE: usize = 500;

        // `SQLite` caps bound parameters (32,766 by default) and a
        // 50,000-row page can reference more distinct applications than that,
        // so the lookup is chunked instead of expanding one `IN` list to the
        // page size. One statement shape shared by every chunk — short
        // tail chunks are padded with an unmatchable `id = -1` — keeps a
        // single cached plan.
        static SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
            let placeholders = vec!["?"; CHUNK_SIZE].join(", ");
            format!(
                "SELECT id, app_path, app_name, signature_fingerprint, first_seen, kind
             FROM applications
             WHERE id IN ({placeholders})"
            )
        });

        let unique: Vec<i32> = {
            let mut seen = std::collections::BTreeSet::from_iter(ids.iter().copied());
            seen.retain(|id| *id > 0);
            seen.into_iter().collect()
        };
        if unique.is_empty() {
            return Ok(Vec::new());
        }

        let mut found = Vec::new();
        for chunk in unique.chunks(CHUNK_SIZE) {
            let mut params = chunk.to_vec();
            // Autoincrement ids are never negative, so padding never matches.
            params.resize(CHUNK_SIZE, -1);
            found.extend(self.db.query_map(
                &SQL,
                rusqlite::params_from_iter(params.iter()),
                map_application,
            )?);
        }
        Ok(found)
    }
}

/// The oldest row that `condition`, on `value`, holds for.
fn find_row(
    tx: &rusqlite::Transaction<'_>,
    condition: &str,
    value: &str,
) -> rusqlite::Result<Option<KnownApplication>> {
    tx.query_row(
        &format!("SELECT id, app_path FROM applications WHERE {condition} ORDER BY id LIMIT 1"),
        [value],
        |row| {
            Ok(KnownApplication {
                id: row.get(0)?,
                path: row.get(1)?,
            })
        },
    )
    .optional()
}

/// The row a sighting was matched to, before the sighting refreshes it.
struct KnownApplication {
    id: i32,
    path: String,
}

/// Records `app_path` against `app_id`, refreshing it if already known, then
/// evicts everything past [`APPLICATION_PATH_HISTORY_LIMIT`].
fn record_path_history(
    tx: &rusqlite::Transaction<'_>,
    app_id: i32,
    app_path: &str,
    seen_at: OffsetDateTime,
) -> Result<()> {
    let seen_at = format_timestamp(seen_at);
    tx.execute(
        "INSERT INTO application_path_history (app_id, app_path, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?3)
         ON CONFLICT(app_id, app_path) DO UPDATE SET last_seen = excluded.last_seen",
        rusqlite::params![app_id, app_path, seen_at],
    )?;
    tx.execute(
        "DELETE FROM application_path_history
         WHERE app_id = ?1
           AND id NOT IN (
               SELECT id FROM application_path_history
               WHERE app_id = ?1
               ORDER BY last_seen DESC, id DESC
               LIMIT ?2
           )",
        rusqlite::params![app_id, APPLICATION_PATH_HISTORY_LIMIT],
    )?;
    Ok(())
}

/// Derives a usable identity when the resolver produced no process name.
///
/// Falls back to the executable's file name, then to the path itself, so a
/// nameless row can never collide with every other nameless row on `''`.
fn fallback_app_name(app_name: &str, app_path: &str) -> String {
    let name = app_name.trim();
    if !name.is_empty() {
        return name.to_owned();
    }
    let path = app_path.trim();
    let basename = path.rsplit(['\\', '/']).next().unwrap_or(path).trim();
    if basename.is_empty() {
        path.to_owned()
    } else {
        basename.to_owned()
    }
}

row_mapper!(map_application(row) -> Application {
    id: 0, app_path: 1, app_name: 2, signature_fingerprint: 3,
    first_seen: (get_timestamp(row, 4)?), kind: (get_kind(row, 5)?),
});

fn get_kind(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<AppKind> {
    let stored: String = row.get(index)?;
    AppKind::from_stored(&stored).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            format!("no application kind is called {stored:?}").into(),
        )
    })
}

row_mapper!(map_application_path_history(row) -> ApplicationPathHistoryEntry {
    app_path: 0,
    first_seen: (get_timestamp(row, 1)?),
    last_seen: (get_timestamp(row, 2)?),
});

#[cfg(test)]
mod id_lookup_tests {
    use super::*;
    use crate::models::Application;

    fn store() -> (tempfile::NamedTempFile, crate::store::Store) {
        let file = tempfile::NamedTempFile::new().expect("temp store file");
        let store = crate::store::Store::open(file.path()).expect("open store");
        (file, store)
    }

    fn app(name: &str) -> Application {
        Application {
            id: 0,
            kind: AppKind::Program,
            app_path: format!(r"C:\apps\{name}"),
            app_name: name.to_owned(),
            signature_fingerprint: String::new(),
            first_seen: OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn resolves_only_the_requested_ids_and_skips_unknown_or_invalid_ones() {
        let (_dir, store) = store();
        let first = store.upsert_application(&app("a.exe")).expect("a");
        let second = store.upsert_application(&app("b.exe")).expect("b");

        let found = store
            .find_applications_by_ids(&[first, second, 9999, 0, -1, first])
            .expect("lookup");
        let mut ids: Vec<i32> = found.iter().map(|application| application.id).collect();
        ids.sort_unstable();
        assert_eq!(ids, vec![first, second]);

        assert_eq!(
            store.find_applications_by_ids(&[]).expect("empty lookup"),
            []
        );
    }

    #[test]
    fn oversized_id_pages_chunk_without_hitting_the_parameter_limit() {
        let (_dir, store) = store();
        let first = store.upsert_application(&app("a.exe")).expect("a");
        let second = store.upsert_application(&app("b.exe")).expect("b");
        let third = store.upsert_application(&app("c.exe")).expect("c");

        // A 50,000-row page can reference this many distinct ids, more than
        // `SQLite`'s default 32,766 bound-parameter cap.
        let mut ids: Vec<i32> = (1..=50_000).collect();
        ids.extend([first, second, third]);

        let found = store
            .find_applications_by_ids(&ids)
            .expect("chunked lookup");
        let mut found_ids: Vec<i32> = found.iter().map(|application| application.id).collect();
        found_ids.sort_unstable();
        assert_eq!(found_ids, vec![first, second, third]);
    }
}
