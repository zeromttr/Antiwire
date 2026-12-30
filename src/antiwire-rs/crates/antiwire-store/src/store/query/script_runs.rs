//! The scripts that connections were made by.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;

use ring::digest;
use rusqlite::{Connection, OptionalExtension as _, params};

use super::application_signatures::get_optional_signature;
use crate::error::Result;
use crate::models::{
    ConnectionLog, RecordedScriptRun, RecordedSignature, Script, ScriptKind, ScriptParent,
    ScriptRun, ScriptSignatures,
};
use crate::store::{Store, get_stored};

/// Deletes the runs that no connection names. The connections of an open flow name theirs again
/// with their next change.
const DELETE_UNNAMED: &str = "DELETE FROM script_runs WHERE NOT EXISTS (
    SELECT 1 FROM connection_logs WHERE script_run_id = script_runs.id)";

impl Store {
    /// Records the signatures of what took part in `run`, over any recorded before.
    ///
    /// # Errors
    ///
    /// Returns an error when a write fails; nothing is applied.
    pub fn record_script_signatures(
        &self,
        run: &ScriptRun,
        signatures: &ScriptSignatures,
    ) -> Result<()> {
        self.db.transaction(|tx| {
            let id = script_run_id(tx, run)?;
            let (program_status, program_signer) = columns(signatures.program.as_ref());
            let (script_status, script_signer) = columns(signatures.script.as_ref());
            tx.prepare_cached(
                "UPDATE script_runs SET program_status = ?2, program_signer_key = ?3,
                    script_status = ?4, script_signer_key = ?5
                 WHERE id = ?1",
            )?
            .execute(params![
                id,
                program_status,
                program_signer,
                script_status,
                script_signer
            ])?;
            let mut parent = tx.prepare_cached(
                "UPDATE script_run_parents SET status = ?3, signer_key = ?4
                 WHERE run_id = ?1 AND position = ?2",
            )?;
            for (position, signature) in (0_i64..).zip(&signatures.parents) {
                let (status, signer) = columns(signature.as_ref());
                parent.execute(params![id, position, status, signer])?;
            }
            Ok(())
        })
    }

    /// Deletes the runs that no connection names any more.
    pub(super) fn delete_unnamed_script_runs(&self) -> Result<()> {
        self.db.execute(DELETE_UNNAMED, [])?;
        Ok(())
    }
}

/// The row of `run`, made if there is none.
pub(super) fn script_run_id(tx: &Connection, run: &ScriptRun) -> rusqlite::Result<i64> {
    let key = key(run);
    let recorded = tx
        .prepare_cached("SELECT id FROM script_runs WHERE key = ?1")?
        .query_row([key.as_ref()], |row| row.get(0))
        .optional()?;
    if let Some(id) = recorded {
        return Ok(id);
    }
    tx.prepare_cached(
        "INSERT INTO script_runs (key, program, runtime, kind, name, path)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![
        key.as_ref(),
        run.program,
        run.script.runtime,
        run.script.kind.as_str(),
        run.script.name,
        run.script.path
    ])?;
    let id = tx.last_insert_rowid();
    let mut insert = tx.prepare_cached(
        "INSERT INTO script_run_parents (run_id, position, name, path, script)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for (position, parent) in (0_i64..).zip(&run.parents) {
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

/// What tells `run` from every other. Each part has its length in front of it, so no two lists
/// of parts read the same.
fn key(run: &ScriptRun) -> digest::Digest {
    let mut context = digest::Context::new(&digest::SHA256);
    let own = [
        run.program.as_str(),
        &run.script.runtime,
        run.script.kind.as_str(),
        &run.script.name,
        &run.script.path,
    ];
    let parents = run
        .parents
        .iter()
        .flat_map(|parent| [parent.name.as_str(), &parent.path, &parent.script]);
    for part in own.into_iter().chain(parents) {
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

/// Gives each of `logs` the run it names, by the row ids in `runs`: that of the log at the same
/// place.
pub(super) fn attach_script_runs(
    tx: &Connection,
    logs: &mut [ConnectionLog],
    runs: &[Option<i64>],
) -> rusqlite::Result<()> {
    let mut recorded = HashMap::new();
    for (log, id) in logs.iter_mut().zip(runs) {
        let Some(id) = *id else { continue };
        let run = match recorded.entry(id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(recorded_script_run(tx, id)?.map(Arc::new)),
        };
        log.script_run.clone_from(run);
    }
    Ok(())
}

fn recorded_script_run(tx: &Connection, id: i64) -> rusqlite::Result<Option<RecordedScriptRun>> {
    let mut parents = tx.prepare_cached(
        "SELECT name, path, script, status, signer_key FROM script_run_parents
         WHERE run_id = ?1 ORDER BY position",
    )?;
    let (parents, parent_signatures) = parents
        .query_map([id], |row| {
            let parent = ScriptParent {
                name: row.get(0)?,
                path: row.get(1)?,
                script: row.get(2)?,
            };
            Ok((parent, get_optional_signature(row, 3, 4)?))
        })?
        .collect::<rusqlite::Result<(Vec<_>, Vec<_>)>>()?;
    tx.prepare_cached(
        "SELECT program, runtime, kind, name, path, program_status, program_signer_key,
                script_status, script_signer_key
         FROM script_runs WHERE id = ?1",
    )?
    .query_row([id], |row| {
        Ok(RecordedScriptRun {
            run: ScriptRun {
                program: row.get(0)?,
                script: Script {
                    runtime: row.get(1)?,
                    kind: get_stored(row, 2, ScriptKind::from_stored)?,
                    name: row.get(3)?,
                    path: row.get(4)?,
                },
                parents,
            },
            signatures: ScriptSignatures {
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

    fn run(name: &str) -> ScriptRun {
        ScriptRun {
            program: r"C:\bun\bun.exe".to_owned(),
            script: Script {
                runtime: "bun".to_owned(),
                kind: ScriptKind::File,
                name: name.to_owned(),
                path: format!(r"C:\work\{name}"),
            },
            parents: ["pwsh.exe", "WindowsTerminal.exe"]
                .map(|parent| ScriptParent {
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

    /// A connection made by `run`, whose row is `id`.
    fn log(id: i64, run: Option<ScriptRun>) -> NewConnectionLog {
        NewConnectionLog::blocked_query(
            id,
            1,
            String::new(),
            "example.com".to_owned(),
            datetime!(2026-01-01 00:00 UTC),
            String::new(),
            run.map(Arc::new),
        )
    }

    /// The script on record for the connection of each row, by row.
    fn scripts(store: &Store, search: Option<&str>) -> Vec<(i32, Option<RecordedScriptRun>)> {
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
            .map(|log| (log.id, log.script_run.map(|run| (*run).clone())))
            .collect()
    }

    fn unsigned(run: ScriptRun) -> RecordedScriptRun {
        RecordedScriptRun {
            signatures: ScriptSignatures {
                parents: vec![None; run.parents.len()],
                ..ScriptSignatures::default()
            },
            run,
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
    fn connections_name_the_script_that_made_them_and_share_its_row() {
        let (_dir, store) = open();
        let logs = [
            log(1, Some(run("test.mjs"))),
            log(2, None),
            log(3, Some(run("test.mjs"))),
            log(4, Some(run("other.mjs"))),
        ];
        store.insert_connection_logs(&logs).expect("insert");
        assert_eq!(
            scripts(&store, None),
            [
                (1, Some(unsigned(run("test.mjs")))),
                (2, None),
                (3, Some(unsigned(run("test.mjs")))),
                (4, Some(unsigned(run("other.mjs")))),
            ]
        );
        assert_eq!(count(&store, "script_runs"), 2);

        // A connection whose owner turns out to be another names that one's script.
        store
            .insert_connection_logs(&[log(1, None), log(2, Some(run("other.mjs")))])
            .expect("update");
        let named = |id: usize| {
            scripts(&store, None)[id]
                .1
                .as_ref()
                .map(|it| it.run.script.name.clone())
        };
        assert_eq!(named(0), None);
        assert_eq!(named(1).as_deref(), Some("other.mjs"));
    }

    #[test]
    fn connections_from_before_scripts_were_recorded_name_none_until_they_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::create_at_schema(dir.path().join("db.sqlite"), 17).expect("older");
        store
            .db
            .execute_batch(
                "INSERT INTO connection_logs (id, timestamp, last_seen) VALUES (1, 5, 6)",
            )
            .expect("older row");
        store.migrate().expect("upgrade");
        assert_eq!(scripts(&store, None), [(1, None)]);

        store
            .insert_connection_logs(&[log(1, Some(run("test.mjs")))])
            .expect("update");
        assert_eq!(
            scripts(&store, None),
            [(1, Some(unsigned(run("test.mjs"))))]
        );
    }

    #[test]
    fn signatures_are_kept_with_the_run_whichever_is_recorded_first() {
        let (_dir, store) = open();
        let mut signatures = ScriptSignatures {
            program: Some(signed("Oven")),
            script: None,
            parents: vec![Some(signed("Microsoft")), None],
        };
        store
            .record_script_signatures(&run("test.mjs"), &signatures)
            .expect("before the connection");
        store
            .insert_connection_logs(&[log(1, Some(run("test.mjs")))])
            .expect("insert");
        let on_record = |signatures: &ScriptSignatures| {
            [(
                1,
                Some(RecordedScriptRun {
                    run: run("test.mjs"),
                    signatures: signatures.clone(),
                }),
            )]
        };
        assert_eq!(scripts(&store, None), on_record(&signatures));

        signatures.program = None;
        signatures.script = Some(signed("Contoso"));
        store
            .record_script_signatures(&run("test.mjs"), &signatures)
            .expect("after it");
        assert_eq!(scripts(&store, None), on_record(&signatures));
    }

    #[test]
    fn a_connection_is_found_by_the_name_and_folder_of_its_script() {
        let (_dir, store) = open();
        store
            .insert_connection_logs(&[log(1, Some(run("test.mjs"))), log(2, None)])
            .expect("insert");
        for search in ["test.mjs", r"c:\work"] {
            let found = scripts(&store, Some(search));
            assert_eq!(found.len(), 1, "{search}");
            assert_eq!(found[0].0, 1);
        }
        assert_eq!(scripts(&store, Some("pwsh")), []);
    }

    /// What tells runs apart is all of a run, and not how its parts are strung together.
    #[test]
    fn runs_that_differ_in_anything_have_rows_of_their_own() {
        let base = run("test.mjs");
        let mut joined = base.clone();
        joined.script.name = "test.mjsC:".to_owned();
        joined.script.path = r"\work\test.mjs".to_owned();
        let mut module = base.clone();
        module.script.kind = ScriptKind::Module;
        let mut orphan = base.clone();
        orphan.parents.pop();
        let mut nested = base.clone();
        nested.parents[0].script = "build.ps1".to_owned();
        let keys =
            [&base, &joined, &module, &orphan, &nested].map(|run| key(run).as_ref().to_vec());
        assert_eq!(std::collections::HashSet::from(keys).len(), 5);
    }

    #[test]
    fn a_script_goes_with_the_last_connection_that_names_it() {
        let (_dir, store) = open();
        let later = NewConnectionLog {
            timestamp: datetime!(2030-01-01 00:00 UTC),
            last_seen: datetime!(2030-01-01 00:00 UTC),
            ..log(2, Some(run("kept.mjs")))
        };
        store
            .insert_connection_logs(&[log(1, Some(run("test.mjs"))), later])
            .expect("insert");
        store
            .purge_history_before(datetime!(2029-01-01 00:00 UTC))
            .expect("purge");
        assert_eq!(
            scripts(&store, None),
            [(2, Some(unsigned(run("kept.mjs"))))]
        );
        assert_eq!(count(&store, "script_runs"), 1);
        assert_eq!(count(&store, "script_run_parents"), 2);

        store.delete_history(None).expect("delete");
        assert_eq!(count(&store, "script_runs"), 0);
        assert_eq!(count(&store, "script_run_parents"), 0);
    }
}
