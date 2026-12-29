//! Embedded `SQLite` connection wrapper (libSQL/Turso-compatible file format).

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use antiwire_tuning::STORE_RECLAIM_BATCH_PAGES;
use parking_lot::{Mutex, MutexGuard};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, Transaction, TransactionBehavior};

use crate::error::{Result, StoreError};

/// Number of read-only WAL connections kept open for concurrent readers.
const READER_POOL_SIZE: usize = 4;

/// Embedded `SQLite` database handle using the libSQL-compatible on-disk format.
pub(crate) struct Db {
    // WAL readers see committed data without waiting for the writer's batch or
    // serializing short lookups behind a slow UI pagination query. Private
    // in-memory databases continue using their single connection.
    readers: Vec<Mutex<Connection>>,
    // After the readers, so it closes last: SQLite checkpoints the WAL and
    // removes the `-wal` and `-shm` files when the last connection closes, and
    // a read-only one cannot.
    conn: Mutex<Connection>,
    next_reader: AtomicUsize,
}

impl Db {
    /// Opens a local database file. Field-level encryption is applied in the store layer.
    pub(crate) fn open_local(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        let tables: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table'",
            [],
            |row| row.get(0),
        )?;
        if tables == 0 {
            conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
        }
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;",
        )?;

        let readers = if path == Path::new(":memory:") || path.as_os_str().is_empty() {
            Vec::new()
        } else {
            let mut pool = Vec::with_capacity(READER_POOL_SIZE);
            for _ in 0..READER_POOL_SIZE {
                let reader = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
                reader.execute_batch(
                    "PRAGMA query_only = ON;
                     PRAGMA busy_timeout = 5000;",
                )?;
                // Attach the WAL/SHM handles eagerly while the path is known live.
                let _: i64 = reader.query_row("PRAGMA schema_version;", [], |row| row.get(0))?;
                reader.set_prepared_statement_cache_capacity(128);
                pool.push(Mutex::new(reader));
            }
            pool
        };
        conn.set_prepared_statement_cache_capacity(128);
        Ok(Self {
            conn: Mutex::new(conn),
            readers,
            next_reader: AtomicUsize::new(0),
        })
    }

    /// No schema initialization, journal mode changes or file creation.
    pub(crate) fn open_existing(path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        Ok(Self {
            conn: Mutex::new(conn),
            readers: Vec::new(),
            next_reader: AtomicUsize::new(0),
        })
    }

    fn lock_reader(&self) -> MutexGuard<'_, Connection> {
        if self.readers.is_empty() {
            return self.conn.lock();
        }
        let start = self.next_reader.fetch_add(1, Ordering::Relaxed) % self.readers.len();
        for offset in 0..self.readers.len() {
            let index = (start + offset) % self.readers.len();
            if let Some(guard) = self.readers[index].try_lock() {
                return guard;
            }
        }
        self.readers[start].lock()
    }

    pub(crate) fn execute_batch(&self, sql: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute_batch(sql)?;
        Ok(())
    }

    /// Returns one batch of free pages to the filesystem, and says whether more
    /// are left. The connection is released in between, so that a caller with
    /// many to free does not hold up the writers.
    ///
    /// Once none are left it empties the WAL file too. A database that was not
    /// created with incremental auto-vacuum has nothing to return.
    pub(crate) fn reclaim_pages(&self) -> Result<bool> {
        let conn = self.conn.lock();
        let free_pages = || conn.query_row("PRAGMA freelist_count", [], |row| row.get::<_, i64>(0));
        let before = free_pages()?;
        if before > 0 {
            // Each step frees one page, so the statement has to run to its end.
            let mut vacuum = conn.prepare_cached(&format!(
                "PRAGMA incremental_vacuum({STORE_RECLAIM_BATCH_PAGES})"
            ))?;
            let mut steps = vacuum.query([])?;
            while steps.next()?.is_some() {}
            let left = free_pages()?;
            if left > 0 && left < before {
                return Ok(true);
            }
        }
        // Never wait for readers when attempting to release the WAL file.
        let timeout: i64 = conn.query_row("PRAGMA busy_timeout", [], |row| row.get(0))?;
        conn.execute_batch("PRAGMA busy_timeout = 0;")?;
        let checkpoint = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        conn.pragma_update(None, "busy_timeout", timeout)?;
        checkpoint?;
        Ok(false)
    }

    pub(crate) fn execute_durable(&self, sql: &str, params: impl rusqlite::Params) -> Result<()> {
        let conn = self.conn.lock();
        let previous: i64 = conn.pragma_query_value(None, "synchronous", |row| row.get(0))?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        let written = conn.execute(sql, params);
        let reset = conn.pragma_update(None, "synchronous", previous);
        written?;
        reset?;
        Ok(())
    }

    pub(crate) fn execute<P: rusqlite::Params>(&self, sql: &str, params: P) -> Result<u64> {
        let conn = self.conn.lock();
        let affected = conn.execute(sql, params)?;
        Ok(affected as u64)
    }

    /// Like [`Self::execute`] but reuses a cached prepared statement, for
    /// statements executed repeatedly on the write path.
    pub(crate) fn execute_cached<P: rusqlite::Params>(&self, sql: &str, params: P) -> Result<u64> {
        let conn = self.conn.lock();
        let mut statement = conn.prepare_cached(sql)?;
        let affected = statement.execute(params)?;
        Ok(affected as u64)
    }

    pub(crate) fn query_row<T, F, P>(&self, sql: &str, params: P, map: F) -> Result<T>
    where
        P: rusqlite::Params,
        F: FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    {
        let conn = self.lock_reader();
        let mut statement = conn.prepare_cached(sql)?;
        statement.query_row(params, map).map_err(StoreError::from)
    }

    pub(crate) fn query_optional<T, F, P>(&self, sql: &str, params: P, map: F) -> Result<Option<T>>
    where
        P: rusqlite::Params,
        F: FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    {
        let conn = self.lock_reader();
        let mut statement = conn.prepare_cached(sql)?;
        statement
            .query_row(params, map)
            .optional()
            .map_err(StoreError::from)
    }

    pub(crate) fn query_map<T, F, P>(&self, sql: &str, params: P, map: F) -> Result<Vec<T>>
    where
        P: rusqlite::Params,
        F: FnMut(&Row<'_>) -> rusqlite::Result<T>,
    {
        let conn = self.lock_reader();
        let mut stmt = conn.prepare_cached(sql)?;
        let rows = stmt.query_map(params, map)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(StoreError::from)
    }

    /// Reads multiple results from one committed WAL snapshot.
    pub(crate) fn read_snapshot<T, F>(&self, read: F) -> Result<T>
    where
        F: FnOnce(&Transaction<'_>) -> Result<T>,
    {
        let conn = self.lock_reader();
        let tx = conn.unchecked_transaction()?;
        let value = read(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    /// Runs `f` in a transaction and returns its value. An error from `f`
    /// undoes everything it wrote.
    ///
    /// The write lock is taken before `f` runs, waiting out another connection's
    /// write for as long as the busy timeout. Taken at the first write instead, it
    /// is refused without waiting when `f` has already read, since waiting could
    /// deadlock (<https://sqlite.org/c3ref/busy_handler.html>).
    pub(crate) fn transaction<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&Transaction<'_>) -> Result<T>,
    {
        let conn = self.conn.lock();
        let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
        let value = f(&tx)?;
        tx.commit()?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    #[test]
    fn closing_leaves_only_the_database_file() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open_local(dir.path().join("store.db")).unwrap();
        db.execute_batch("CREATE TABLE items (value INTEGER);")
            .unwrap();
        drop(db);
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["store.db"]);
    }

    #[test]
    fn reader_sees_committed_data_without_waiting_for_writer() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Db::open_local(dir.path().join("store.db")).unwrap());
        db.execute_batch("CREATE TABLE items (value INTEGER); INSERT INTO items VALUES (1);")
            .unwrap();
        let (entered, ready) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let writer_db = Arc::clone(&db);
        let writer = std::thread::spawn(move || {
            writer_db
                .transaction(|tx| {
                    tx.execute("UPDATE items SET value = 2", [])?;
                    entered.send(()).unwrap();
                    wait.recv_timeout(Duration::from_secs(5)).unwrap();
                    Ok(())
                })
                .unwrap();
        });
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        let (read_tx, read_rx) = mpsc::channel();
        let reader_db = Arc::clone(&db);
        let reader = std::thread::spawn(move || {
            read_tx
                .send(
                    reader_db.query_row("SELECT value FROM items", [], |row| row.get::<_, i64>(0)),
                )
                .unwrap();
        });
        let result = read_rx.recv_timeout(Duration::from_secs(1));
        release.send(()).unwrap();
        writer.join().unwrap();
        reader.join().unwrap();
        assert_eq!(result.unwrap().unwrap(), 1);
        assert_eq!(
            db.query_row("SELECT value FROM items", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            2
        );
    }

    /// `SQLite` refuses a write at once, whatever the busy timeout, when the
    /// transaction has already read and another connection is writing. Looking an
    /// application up and then saving it failed that way, and the connection it was
    /// for was saved without one.
    #[test]
    fn a_transaction_that_reads_first_waits_for_another_connections_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let db = Db::open_local(&path).unwrap();
        db.execute_batch("CREATE TABLE items (value INTEGER);")
            .unwrap();
        let other = Connection::open(&path).unwrap();
        let (locked, ready) = mpsc::channel();
        let writer = std::thread::spawn(move || {
            other
                .execute_batch("BEGIN IMMEDIATE; INSERT INTO items VALUES (1);")
                .unwrap();
            locked.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            other.execute_batch("COMMIT;").unwrap();
        });
        ready.recv_timeout(Duration::from_secs(5)).unwrap();

        let seen = db.transaction(|tx| {
            let seen: i64 = tx.query_row("SELECT COUNT(*) FROM items", [], |row| row.get(0))?;
            tx.execute("INSERT INTO items VALUES (2)", [])?;
            Ok(seen)
        });

        writer.join().unwrap();
        assert_eq!(seen.unwrap(), 1, "it reads what the other connection wrote");
    }

    fn free_pages(db: &Db) -> i64 {
        db.query_row("PRAGMA freelist_count", [], |row| row.get(0))
            .unwrap()
    }

    /// Fills and empties a table, leaving `pages` or more pages free.
    fn leave_free_pages(db: &Db, pages: u32) {
        db.execute_batch(&format!(
            "CREATE TABLE filler (value BLOB);
             WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM n WHERE x < {pages})
             INSERT INTO filler SELECT zeroblob(4096) FROM n;
             DELETE FROM filler;"
        ))
        .unwrap();
        assert!(free_pages(db) >= i64::from(pages));
    }

    #[test]
    fn reclaiming_returns_every_free_page_in_batches() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let db = Db::open_local(&path).unwrap();
        leave_free_pages(&db, 2 * STORE_RECLAIM_BATCH_PAGES);
        let before = free_pages(&db);

        assert!(db.reclaim_pages().unwrap(), "more than one batch is free");
        assert_eq!(
            free_pages(&db),
            before - i64::from(STORE_RECLAIM_BATCH_PAGES)
        );

        while db.reclaim_pages().unwrap() {}
        assert_eq!(free_pages(&db), 0);
        assert!(std::fs::metadata(&path).unwrap().len() < 64 * 1024);
    }

    #[test]
    fn reclaiming_ends_when_the_database_cannot_return_pages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE created_without_auto_vacuum (value INTEGER);")
            .unwrap();
        let db = Db::open_local(&path).unwrap();
        leave_free_pages(&db, STORE_RECLAIM_BATCH_PAGES);

        assert!(!db.reclaim_pages().unwrap());
        assert!(free_pages(&db) > 0);
    }

    #[test]
    fn cached_reads_preserve_optional_mapping_and_memory_databases() {
        let db = Db::open_local(":memory:").unwrap();
        db.execute_batch("CREATE TABLE items (value INTEGER); INSERT INTO items VALUES (1),(2);")
            .unwrap();
        for _ in 0..3 {
            assert_eq!(
                db.query_map("SELECT value FROM items ORDER BY value", [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                [1, 2]
            );
            assert_eq!(
                db.query_optional("SELECT value FROM items WHERE value = ?1", [3], |row| row
                    .get::<_, i64>(
                    0
                ))
                .unwrap(),
                None
            );
        }
        db.execute_batch("ALTER TABLE items ADD COLUMN extra INTEGER;")
            .unwrap();
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM items", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
}
