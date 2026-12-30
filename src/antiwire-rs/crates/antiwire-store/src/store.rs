use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicI64;

use antiwire_secrets::{DB_KEY_LEN, KeyStore, KeyStoreError, SecretBytes};
use parking_lot::Mutex;
use rusqlite::Row;
use time::OffsetDateTime;

use crate::db::Db;
use crate::error::{Result, StoreError};
use crate::models::{from_unix_nanos, parse_timestamp};

mod query;

pub use query::domain_decisions::normalize_domain_key;
pub use query::{
    DeletionFence, OutcomeRevision, Resident, ResidentDecision, SeenSubdomain, SyncedData,
};

/// Applied, in ascending order, to bring a database up to date.
///
/// The first entry is the baseline schema applied to fresh databases; every
/// entry after it is an incremental change. To ship a schema change: add
/// `migrations/NNN_description.sql`, then append one
/// `(version, include_str!(..))` pair here. Never edit, reorder or remove an
/// entry, the baseline included: databases stamp the version after each step
/// applies, so a rewrite silently diverges from the layouts already on disk.
const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/001_initial.sql")),
    (
        2,
        include_str!("../migrations/002_windivert_and_dns_bypass_blocking.sql"),
    ),
    (
        3,
        include_str!("../migrations/003_update_channel_version.sql"),
    ),
    (
        4,
        include_str!("../migrations/004_drop_redundant_indexes.sql"),
    ),
    (
        5,
        include_str!("../migrations/005_drop_scattered_indexes.sql"),
    ),
    (
        6,
        include_str!("../migrations/006_update_check_interval.sql"),
    ),
    (7, include_str!("../migrations/007_drop_dns_cache.sql")),
    (
        8,
        include_str!("../migrations/008_integer_history_times.sql"),
    ),
    (
        9,
        include_str!("../migrations/009_drop_wazuh_transport.sql"),
    ),
    (10, include_str!("../migrations/010_inferred_domains.sql")),
    (11, include_str!("../migrations/011_application_kind.sql")),
    (12, include_str!("../migrations/012_connection_row_key.sql")),
    (13, include_str!("../migrations/013_settings_groups.sql")),
    (14, include_str!("../migrations/014_rule_signer.sql")),
    (
        15,
        include_str!("../migrations/015_application_signatures.sql"),
    ),
    (16, include_str!("../migrations/016_signer_changes.sql")),
    (17, include_str!("../migrations/017_program_blocks.sql")),
    (18, include_str!("../migrations/018_script_runs.sql")),
    (19, include_str!("../migrations/019_origins.sql")),
];

/// Version a fresh database ends up at once every migration has applied.
pub(crate) fn latest_migration_version() -> i64 {
    MIGRATIONS[MIGRATIONS.len() - 1].0
}

/// How many distinct executable locations are retained per application.
///
/// Distinct rather than most-recent-sightings: an app alternating between two
/// paths would otherwise fill every slot with those two and evict the older
/// locations that make a relocation visible.
pub(crate) const APPLICATION_PATH_HISTORY_LIMIT: i64 = 10;

/// How many periods of one signature are retained per application. Few ever have a second.
pub(crate) const APPLICATION_SIGNATURE_LIMIT: i64 = 50;

/// How many changes of signer that nobody has to decide on any more are retained per
/// application.
pub(crate) const RESOLVED_SIGNER_CHANGE_LIMIT: i64 = 50;

/// How many changes of signer that the user decided on are listed beside the open ones.
pub(crate) const LISTED_DECISION_LIMIT: i64 = 30;

/// How many other programs of one name are listed beside an application.
pub(crate) const SAME_NAME_LIMIT: i64 = 50;

/// The condition that a row's `app_path` is the path in `parameter`, such as `?1`.
///
/// Compares as [`antiwire_policy::same_app_path`] does: only on Windows are two spellings
/// that differ in case one file.
fn same_app_path(parameter: &str) -> String {
    if cfg!(windows) {
        format!("LOWER(app_path) = LOWER({parameter})")
    } else {
        format!("app_path = {parameter}")
    }
}

/// Embedded `SQLite` persistence layer for the Antiwire daemon.
pub struct Store {
    path: PathBuf,
    db: Db,
    db_key: Option<SecretBytes>,
    decision_cache: crate::store::query::domain_decisions::DecisionCache,
    /// Orders decision writes and cache-miss fills without blocking cache hits.
    decision_write_lock: Mutex<()>,
    /// Serializes writes to the settings row, so a read-merge-write cannot
    /// overwrite a column saved in between.
    settings_write_lock: Mutex<()>,
    connection_rows: ConnectionRows,
}

impl Store {
    /// Opens (or creates) a database at `path` and applies pending migrations.
    /// Removes unreferenced resolution placeholders before runtime consumers
    /// can retain application IDs. Call only during database startup.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_local(path.as_ref(), None)
    }

    fn open_local(path: &Path, key: Option<SecretBytes>) -> Result<Self> {
        let mut store = Self::from_database(path, Db::open_local(path)?, key);
        store.migrate()?;
        store.connection_rows = ConnectionRows::after(store.last_connection_row()?);
        store.prune_startup_placeholders()?;
        Ok(store)
    }

    /// Opens the database with the key from secure storage, which encrypts the
    /// stored secrets: the AI API key and the SIEM auth token. Other columns,
    /// connection history included, are not encrypted; the database file's own
    /// ACL protects them.
    /// Performs the same startup placeholder cleanup as [`Self::open`].
    pub fn open_with_keystore(path: impl AsRef<Path>, keystore: &dyn KeyStore) -> Result<Self> {
        Self::open_local(path.as_ref(), Some(resolve_db_key(keystore)?))
    }

    /// Opens only an existing database, without running migrations or touching
    /// credentials. Recovery uses the unencrypted redirect and persistence
    /// columns, even when a failed upgrade left an older schema in place.
    ///
    /// # Errors
    /// Returns an error when the existing database cannot be opened.
    pub fn open_for_recovery(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        Ok(Self::from_database(path, Db::open_existing(path)?, None))
    }

    fn from_database(path: &Path, db: Db, db_key: Option<SecretBytes>) -> Self {
        Self {
            path: path.to_path_buf(),
            db,
            db_key,
            decision_cache: crate::store::query::domain_decisions::DecisionCache::new(),
            decision_write_lock: Mutex::new(()),
            settings_write_lock: Mutex::new(()),
            connection_rows: ConnectionRows::after(0),
        }
    }

    /// A domain-separated authentication key for the local blocklist cache.
    /// Stores opened without a keystore cannot trust persisted snapshots.
    #[must_use]
    pub fn blocklist_snapshot_key(&self) -> Option<ring::hmac::Key> {
        use ring::{hkdf, hmac};
        let master = self.db_key.as_ref()?;
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]);
        let prk = salt.extract(master.expose_secret());
        let key = prk
            .expand(&[b"antiwire/blocklist-snapshot/v1"], hmac::HMAC_SHA256)
            .ok()?;
        Some(key.into())
    }

    /// Returns the filesystem path backing this store.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Bytes the database occupies on disk: the main file plus its `-wal` and
    /// `-shm` companions, which hold recent writes until a checkpoint.
    ///
    /// `None` when the main file cannot be read, for example an in-memory store.
    #[must_use]
    pub fn disk_size_bytes(&self) -> Option<u64> {
        let main = std::fs::metadata(&self.path).ok()?.len();
        let companions = ["-wal", "-shm"].iter().map(|suffix| {
            let mut name = self.path.as_os_str().to_owned();
            name.push(suffix);
            std::fs::metadata(PathBuf::from(name)).map_or(0, |meta| meta.len())
        });
        Some(main + companions.sum::<u64>())
    }

    /// Highest applied migration version, or 0 for a fresh database.
    fn current_schema_version(&self) -> Result<i64> {
        self.db.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
    }

    /// Brings the database up to [`latest_migration_version`].
    ///
    /// A fresh database applies every migration from scratch. An existing one
    /// applies only the entries newer than its stamped version, each in its
    /// own transaction so a failed step leaves the previous version intact.
    ///
    /// Two mismatches are refused with actionable errors rather than guessed
    /// at: a database older than the baseline was written before the schema
    /// was consolidated and cannot be upgraded incrementally, and a database
    /// newer than this build must not be opened by older code.
    fn migrate(&self) -> Result<()> {
        self.create_migration_ledger()?;

        let baseline = MIGRATIONS[0].0;
        let latest = latest_migration_version();
        let current = self.current_schema_version()?;
        if current != 0 && current < baseline {
            return Err(StoreError::Database(format!(
                "database at {} has schema version {current}, which predates this \
                 build's baseline of {baseline}; delete the file so the next start \
                 recreates it",
                self.path.display()
            )));
        }
        if current > latest {
            return Err(StoreError::Database(format!(
                "database at {} has schema version {current}, but this build only \
                 knows up to {latest}; upgrade the daemon before opening it",
                self.path.display()
            )));
        }

        self.apply_new_migrations(MIGRATIONS)
    }

    fn create_migration_ledger(&self) -> Result<()> {
        self.db.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY NOT NULL,
                applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            );",
        )
    }

    /// Creates at `path` the database of a build whose newest migration was
    /// `version`, for tests of opening an older one.
    #[cfg(any(test, feature = "test-support"))]
    pub fn create_at_schema(path: impl AsRef<Path>, version: i64) -> Result<Self> {
        let path = path.as_ref();
        let store = Self::from_database(path, Db::open_local(path)?, None);
        store.create_migration_ledger()?;
        let known = MIGRATIONS.partition_point(|&(migration, _)| migration <= version);
        store.apply_new_migrations(&MIGRATIONS[..known])?;
        Ok(store)
    }

    /// Applies every entry newer than the stamped version, oldest first.
    ///
    /// Each step runs in its own transaction together with its version stamp,
    /// so a failed step leaves the database at its previous version.
    fn apply_new_migrations(&self, migrations: &[(i64, &str)]) -> Result<()> {
        let current = self.current_schema_version()?;
        for &(version, sql) in migrations {
            if version <= current {
                continue;
            }
            self.db.transaction(|tx| {
                tx.execute_batch(sql)?;
                tx.execute(
                    "INSERT INTO schema_migrations (version) VALUES (?1)",
                    [version],
                )?;
                Ok(())
            })?;
        }
        Ok(())
    }
}

/// The ids of `connection_logs` rows, handed out before the rows are written: a connection
/// has its row's id from the moment it opens, and every write for it names that row.
struct ConnectionRows {
    /// The first id handed out since the database was opened. A row before it is of a
    /// connection that an earlier run of the daemon followed, and nothing says how it ended.
    first: i64,
    next: AtomicI64,
}

impl ConnectionRows {
    fn after(last: i64) -> Self {
        Self {
            first: last + 1,
            next: AtomicI64::new(last + 1),
        }
    }
}

fn row_id_to_i32(row_id: i64) -> Result<i32> {
    i32::try_from(row_id)
        .map_err(|_| StoreError::Database(format!("SQLite row id {row_id} exceeds i32")))
}

/// Loads an existing database key or creates and persists a new one.
fn resolve_db_key(keystore: &dyn KeyStore) -> std::result::Result<SecretBytes, KeyStoreError> {
    if let Some(key) = keystore.load_key()? {
        return Ok(key);
    }

    let key = SecretBytes::new(random_key_bytes()?);
    keystore.save_key(key.expose_secret())?;
    Ok(key)
}

fn random_key_bytes() -> std::result::Result<Vec<u8>, KeyStoreError> {
    let mut key = vec![0_u8; DB_KEY_LEN];
    getrandom::fill(&mut key).map_err(|error| KeyStoreError::Entropy(error.to_string()))?;
    Ok(key)
}

fn get_timestamp(row: &Row<'_>, index: usize) -> rusqlite::Result<OffsetDateTime> {
    let raw: String = row.get(index)?;
    parse_timestamp(&raw).map_err(|_| rusqlite::Error::InvalidColumnIndex(index))
}

/// Reads a value stored by its name, which `parse` knows.
fn get_stored<T>(
    row: &Row<'_>,
    index: usize,
    parse: impl FnOnce(&str) -> Option<T>,
) -> rusqlite::Result<T> {
    let stored: String = row.get(index)?;
    parse(&stored).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            format!("this version does not know the name {stored:?}").into(),
        )
    })
}

/// Reads a time stored by [`to_unix_nanos`](crate::models::to_unix_nanos).
fn get_unix_nanos(row: &Row<'_>, index: usize) -> rusqlite::Result<OffsetDateTime> {
    row.get(index).map(from_unix_nanos)
}

#[cfg(test)]
mod tests;
