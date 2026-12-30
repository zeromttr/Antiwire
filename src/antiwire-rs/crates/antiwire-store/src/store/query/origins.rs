//! What connections came from.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;

use ring::digest;
use rusqlite::{Connection, OptionalExtension as _, params};

use super::application_signatures::get_optional_signature;
use crate::error::Result;
use crate::models::{
    ConnectionLog, Origin, OriginParent, OriginSignatures, RecordedOrigin, RecordedSignature,
    Script, ScriptKind,
};
use crate::store::{Store, get_stored};

/// Deletes the origins that no connection names. The connections of an open flow name theirs
/// again with their next change.
const DELETE_UNNAMED: &str = "DELETE FROM origins WHERE NOT EXISTS (
    SELECT 1 FROM connection_logs WHERE origin_id = origins.id)";

impl Store {
    /// Records the signatures of what took part in `origin`, over any recorded before. Writes
    /// nothing when those are the same, which they are for most processes.
    ///
    /// # Errors
    ///
    /// Returns an error when a write fails; nothing is applied.
    pub fn record_origin_signatures(
        &self,
        origin: &Origin,
        signatures: &OriginSignatures,
    ) -> Result<()> {
        self.db.transaction(|tx| {
            let id = origin_id(tx, origin)?;
            let (program_status, program_signer) = columns(signatures.program.as_ref());
            let (script_status, script_signer) = columns(signatures.script.as_ref());
            tx.prepare_cached(
                "UPDATE origins SET program_status = ?2, program_signer_key = ?3,
                    script_status = ?4, script_signer_key = ?5
                 WHERE id = ?1
                    AND (program_status, program_signer_key, script_status, script_signer_key)
                        IS NOT (?2, ?3, ?4, ?5)",
            )?
            .execute(params![
                id,
                program_status,
                program_signer,
                script_status,
                script_signer
            ])?;
            let mut parent = tx.prepare_cached(
                "UPDATE origin_parents SET status = ?3, signer_key = ?4
                 WHERE origin_id = ?1 AND position = ?2
                    AND (status, signer_key) IS NOT (?3, ?4)",
            )?;
            for (position, signature) in (0_i64..).zip(&signatures.parents) {
                let (status, signer) = columns(signature.as_ref());
                parent.execute(params![id, position, status, signer])?;
            }
            Ok(())
        })
    }

    /// Deletes the origins that no connection names any more.
    pub(super) fn delete_unnamed_origins(&self) -> Result<()> {
        self.db.execute(DELETE_UNNAMED, [])?;
        Ok(())
    }
}

/// The row of `origin`, made if there is none.
pub(super) fn origin_id(tx: &Connection, origin: &Origin) -> rusqlite::Result<i64> {
    let key = key(origin);
    let recorded = tx
        .prepare_cached("SELECT id FROM origins WHERE key = ?1")?
        .query_row([key.as_ref()], |row| row.get(0))
        .optional()?;
    if let Some(id) = recorded {
        return Ok(id);
    }
    let script = origin.script.as_ref();
    tx.prepare_cached(
        "INSERT INTO origins (key, program, script_runtime, script_kind, script_name, script_path)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![
        key.as_ref(),
        origin.program,
        script.map(|script| &script.runtime),
        script.map(|script| script.kind.as_str()),
        script.map(|script| &script.name),
        script.map(|script| &script.path)
    ])?;
    let id = tx.last_insert_rowid();
    let mut insert = tx.prepare_cached(
        "INSERT INTO origin_parents (origin_id, position, name, path, script)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for (position, parent) in (0_i64..).zip(&origin.parents) {
        insert.execute(params![
            id,
            position,
            parent.name,
            parent.path,
            parent.script
        ])?;
    }
    Ok(id)
}

/// What tells `origin` from every other. Each part has its length in front of it, so no two
/// lists of parts read the same. A script always has a runtime, so none is told from any.
fn key(origin: &Origin) -> digest::Digest {
    let mut context = digest::Context::new(&digest::SHA256);
    let script = origin.script.as_ref().map_or([""; 4], |script| {
        [
            &script.runtime,
            script.kind.as_str(),
            &script.name,
            &script.path,
        ]
    });
    let parents = origin
        .parents
        .iter()
        .flat_map(|parent| [parent.name.as_str(), &parent.path, &parent.script]);
    for part in std::iter::once(origin.program.as_str())
        .chain(script)
        .chain(parents)
    {
        context.update(&(part.len() as u64).to_le_bytes());
        context.update(part.as_bytes());
    }
    context.finish()
}

fn columns(signature: Option<&RecordedSignature>) -> (Option<&'static str>, Option<&str>) {
    (
        signature.map(|signature| signature.status.as_str()),
        signature.and_then(|signature| signature.signer_key.as_deref()),
    )
}

/// Gives each of `logs` the origin it names, by the row ids in `ids`: that of the log at the same
/// place. Those that name the same share it.
pub(super) fn attach_origins(
    tx: &Connection,
    logs: &mut [ConnectionLog],
    ids: &[Option<i64>],
) -> rusqlite::Result<()> {
    let mut recorded = HashMap::new();
    for (log, id) in logs.iter_mut().zip(ids) {
        let Some(id) = *id else { continue };
        let origin = match recorded.entry(id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(recorded_origin(tx, id)?.map(Arc::new)),
        };
        log.origin.clone_from(origin);
    }
    Ok(())
}

fn recorded_origin(tx: &Connection, id: i64) -> rusqlite::Result<Option<RecordedOrigin>> {
    let mut parents = tx.prepare_cached(
        "SELECT name, path, script, status, signer_key FROM origin_parents
         WHERE origin_id = ?1 ORDER BY position",
    )?;
    let (parents, parent_signatures) = parents
        .query_map([id], |row| {
            let parent = OriginParent {
                name: row.get(0)?,
                path: row.get(1)?,
                script: row.get(2)?,
            };
            Ok((parent, get_optional_signature(row, 3, 4)?))
        })?
        .collect::<rusqlite::Result<(Vec<_>, Vec<_>)>>()?;
    tx.prepare_cached(
        "SELECT program, script_runtime, script_kind, script_name, script_path,
                program_status, program_signer_key, script_status, script_signer_key
         FROM origins WHERE id = ?1",
    )?
    .query_row([id], |row| {
        let runtime: Option<String> = row.get(1)?;
        let script = runtime.map(|runtime| {
            Ok::<_, rusqlite::Error>(Script {
                runtime,
                kind: get_stored(row, 2, ScriptKind::from_stored)?,
                name: row.get(3)?,
                path: row.get(4)?,
            })
        });
        Ok(RecordedOrigin {
            origin: Origin {
                program: row.get(0)?,
                script: script.transpose()?,
                parents,
            },
            signatures: OriginSignatures {
                program: get_optional_signature(row, 5, 6)?,
                script: get_optional_signature(row, 7, 8)?,
                parents: parent_signatures,
            },
        })
    })
    .optional()
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;
    use crate::models::{ConnectionLogQuery, NewConnectionLog};

    /// That of a script of this `name`.
    fn origin(name: &str) -> Origin {
        Origin {
            program: r"C:\bun\bun.exe".to_owned(),
            script: Some(Script {
                runtime: "bun".to_owned(),
                kind: ScriptKind::File,
                name: name.to_owned(),
                path: format!(r"C:\work\{name}"),
            }),
            parents: ["pwsh.exe", "WindowsTerminal.exe"]
                .map(|parent| OriginParent {
                    name: parent.to_owned(),
                    path: format!(r"C:\apps\{parent}"),
                    script: String::new(),
                })
                .to_vec(),
        }
    }

    fn signed(by: &str) -> RecordedSignature {
        RecordedSignature {
            status: crate::SignatureStatus::Verified,
            signer_key: Some(by.to_owned()),
        }
    }

    fn open() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(dir.path().join("db.sqlite")).expect("open");
        (dir, store)
    }

    /// That of a program that runs none.
    fn scriptless() -> Origin {
        Origin {
            script: None,
            ..origin("")
        }
    }

    /// A connection that comes from `origin`, whose row is `id`.
    fn log(id: i64, origin: Option<Origin>) -> NewConnectionLog {
        NewConnectionLog::blocked_query(
            id,
            1,
            String::new(),
            "example.com".to_owned(),
            datetime!(2026-01-01 00:00 UTC),
            String::new(),
            origin.map(Arc::new),
        )
    }

    /// The origin on record for the connection of each row, by row.
    fn origins(store: &Store, search: Option<&str>) -> Vec<(i32, Option<RecordedOrigin>)> {
        let page = store
            .query_connection_logs(&ConnectionLogQuery {
                order_by: Some("timestamp".to_owned()),
                sort_descending: false,
                search_query: search.map(str::to_owned),
                ..ConnectionLogQuery::default()
            })
            .expect("query");
        page.logs
            .into_iter()
            .map(|log| (log.id, log.origin.map(|origin| (*origin).clone())))
            .collect()
    }

    fn unsigned(origin: Origin) -> RecordedOrigin {
        RecordedOrigin {
            signatures: OriginSignatures {
                parents: vec![None; origin.parents.len()],
                ..OriginSignatures::default()
            },
            origin,
        }
    }

    fn count(store: &Store, table: &str) -> i64 {
        store
            .db
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .expect("count")
    }

    #[test]
    fn connections_name_their_origin_and_share_its_row() {
        let (_dir, store) = open();
        let logs = [
            log(1, Some(origin("test.mjs"))),
            log(2, None),
            log(3, Some(origin("test.mjs"))),
            log(4, Some(origin("other.mjs"))),
            log(5, Some(scriptless())),
        ];
        store.insert_connection_logs(&logs).expect("insert");
        assert_eq!(
            origins(&store, None),
            [
                (1, Some(unsigned(origin("test.mjs")))),
                (2, None),
                (3, Some(unsigned(origin("test.mjs")))),
                (4, Some(unsigned(origin("other.mjs")))),
                (5, Some(unsigned(scriptless()))),
            ]
        );
        assert_eq!(count(&store, "origins"), 3);

        // A connection whose owner turns out to be another names that one's origin.
        store
            .insert_connection_logs(&[log(1, None), log(2, Some(origin("other.mjs")))])
            .expect("update");
        let now = origins(&store, None);
        assert_eq!(now[0], (1, None));
        assert_eq!(now[1], (2, Some(unsigned(origin("other.mjs")))));
    }

    #[test]
    fn connections_from_before_origins_were_recorded_name_none_until_they_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::create_at_schema(dir.path().join("db.sqlite"), 17).expect("older");
        store
            .db
            .execute_batch(
                "INSERT INTO connection_logs (id, timestamp, last_seen) VALUES (1, 5, 6)",
            )
            .expect("older row");
        store.migrate().expect("upgrade");
        assert_eq!(origins(&store, None), [(1, None)]);

        store
            .insert_connection_logs(&[log(1, Some(origin("test.mjs")))])
            .expect("update");
        assert_eq!(
            origins(&store, None),
            [(1, Some(unsigned(origin("test.mjs"))))]
        );
    }

    /// Schema 18 kept them for scripts alone.
    #[test]
    fn an_upgrade_keeps_the_scripts_on_record_and_what_led_to_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::create_at_schema(dir.path().join("db.sqlite"), 18).expect("older");
        let known = origin("test.mjs");
        store
            .db
            .execute(
                "INSERT INTO script_runs
                 VALUES (7, ?1, 'C:\\bun\\bun.exe', 'bun', 'file', 'test.mjs', 'C:\\work\\test.mjs',
                    'verified', 'Oven', NULL, NULL)",
                [key(&known).as_ref()],
            )
            .expect("a script");
        store
            .db
            .execute_batch(
                "INSERT INTO script_run_parents VALUES
                    (7, 0, 'pwsh.exe', 'C:\\apps\\pwsh.exe', '', 'verified', 'Microsoft'),
                    (7, 1, 'WindowsTerminal.exe', 'C:\\apps\\WindowsTerminal.exe', '', NULL, NULL);
                 INSERT INTO connection_logs (id, timestamp, last_seen, script_run_id)
                 VALUES (1, 5, 6, 7), (2, 5, 6, NULL)",
            )
            .expect("its parents and connection");
        store.migrate().expect("upgrade");
        let kept = RecordedOrigin {
            origin: known.clone(),
            signatures: OriginSignatures {
                program: Some(signed("Oven")),
                script: None,
                parents: vec![Some(signed("Microsoft")), None],
            },
        };
        assert_eq!(origins(&store, None), [(1, Some(kept.clone())), (2, None)]);

        store
            .insert_connection_logs(&[log(2, Some(known))])
            .expect("the same script again");
        assert_eq!(
            origins(&store, None),
            [(1, Some(kept.clone())), (2, Some(kept))]
        );
        assert_eq!(count(&store, "origins"), 1);

        store.delete_history(None).expect("delete");
        assert_eq!(count(&store, "origin_parents"), 0);
    }

    #[test]
    fn signatures_are_kept_with_the_origin_whichever_is_recorded_first() {
        let (_dir, store) = open();
        let mut signatures = OriginSignatures {
            program: Some(signed("Oven")),
            script: None,
            parents: vec![Some(signed("Microsoft")), None],
        };
        store
            .record_origin_signatures(&origin("test.mjs"), &signatures)
            .expect("before the connection");
        store
            .insert_connection_logs(&[log(1, Some(origin("test.mjs")))])
            .expect("insert");
        let on_record = |signatures: &OriginSignatures| {
            [(
                1,
                Some(RecordedOrigin {
                    origin: origin("test.mjs"),
                    signatures: signatures.clone(),
                }),
            )]
        };
        assert_eq!(origins(&store, None), on_record(&signatures));

        signatures.program = None;
        signatures.script = Some(signed("Contoso"));
        signatures.parents = vec![None, Some(signed("Microsoft"))];
        store
            .record_origin_signatures(&origin("test.mjs"), &signatures)
            .expect("after it");
        assert_eq!(origins(&store, None), on_record(&signatures));

        let writes = || {
            store
                .db
                .query_row("SELECT total_changes()", [], |row| row.get::<_, i64>(0))
                .expect("writes")
        };
        let before = writes();
        store
            .record_origin_signatures(&origin("test.mjs"), &signatures)
            .expect("the same again");
        assert_eq!(writes(), before, "what is on record is not written again");
    }

    #[test]
    fn a_connection_is_found_by_the_name_and_folder_of_its_script() {
        let (_dir, store) = open();
        store
            .insert_connection_logs(&[
                log(1, Some(origin("test.mjs"))),
                log(2, None),
                log(3, Some(scriptless())),
            ])
            .expect("insert");
        for search in ["test.mjs", r"c:\work"] {
            let found = origins(&store, Some(search));
            assert_eq!(found.len(), 1, "{search}");
            assert_eq!(found[0].0, 1);
        }
        assert_eq!(origins(&store, Some("pwsh")), []);
    }

    /// What tells origins apart is all of each, and not how its parts are strung together.
    #[test]
    fn origins_that_differ_in_anything_have_rows_of_their_own() {
        let base = origin("test.mjs");
        let changed = |change: fn(&mut Script)| {
            let mut origin = base.clone();
            origin.script.as_mut().map(change);
            origin
        };
        let joined = changed(|script| {
            script.name = "test.mjsC:".to_owned();
            script.path = r"\work\test.mjs".to_owned();
        });
        let module = changed(|script| script.kind = ScriptKind::Module);
        let mut orphan = base.clone();
        orphan.parents.pop();
        let mut nested = base.clone();
        nested.parents[0].script = "build.ps1".to_owned();
        let origins = [&base, &joined, &module, &orphan, &nested, &scriptless()];
        let keys = origins.map(|origin| key(origin).as_ref().to_vec());
        assert_eq!(std::collections::HashSet::from(keys).len(), origins.len());
    }

    #[test]
    fn an_origin_goes_with_the_last_connection_that_names_it() {
        let (_dir, store) = open();
        let later = NewConnectionLog {
            timestamp: datetime!(2030-01-01 00:00 UTC),
            last_seen: datetime!(2030-01-01 00:00 UTC),
            ..log(2, Some(origin("kept.mjs")))
        };
        store
            .insert_connection_logs(&[log(1, Some(origin("test.mjs"))), later])
            .expect("insert");
        store
            .purge_history_before(datetime!(2029-01-01 00:00 UTC))
            .expect("purge");
        assert_eq!(
            origins(&store, None),
            [(2, Some(unsigned(origin("kept.mjs"))))]
        );
        assert_eq!(count(&store, "origins"), 1);
        assert_eq!(count(&store, "origin_parents"), 2);

        store.delete_history(None).expect("delete");
        assert_eq!(count(&store, "origins"), 0);
        assert_eq!(count(&store, "origin_parents"), 0);
    }
}
