//! The database copy a swap takes.

use std::fs;

use super::{DB, FakeDaemonService, WAL, db, fixture, fixture_in, new, old, requested, version};
use crate::apply::apply;
use crate::apply::database::{PARTIAL, backup_database, restore_backup};
use crate::apply::files::{child_paths, with_suffix};

#[test]
fn a_backup_holds_the_database_and_the_sidecars_it_has() {
    let fx = fixture();
    let paths = &fx.paths;
    let file = |suffix: &str| paths.data_dir().join(format!("{DB}{suffix}"));
    fs::write(file("-wal"), "recent").expect("wal");
    backup_database(paths, &new()).expect("back up");

    for suffix in ["", "-wal", "-shm"] {
        fs::write(file(suffix), "migrated").expect("migrate");
    }
    restore_backup(paths, &new()).expect("restore");

    assert_eq!(db(paths), "schema-1");
    assert_eq!(fs::read_to_string(file("-wal")).expect("wal"), "recent");
    assert!(!file("-shm").exists());
    assert!(!file(".restoring").exists());
    assert!(paths.db_backup(&new()).exists(), "the caller discards it");
}

#[test]
fn only_a_database_that_was_copied_whole_is_backed_up() {
    let fx = fixture();
    let paths = &fx.paths;
    // Reading a directory as a file fails on every platform, and not because
    // it is missing.
    fs::create_dir(paths.data_dir().join(WAL)).expect("block the wal");
    backup_database(paths, &new()).expect_err("unreadable");
    assert!(!with_suffix(&paths.db_backup(&new()), PARTIAL).exists());

    fs::remove_file(paths.data_dir().join(DB)).expect("remove db");
    backup_database(paths, &new()).expect("nothing to back up");
    assert!(!paths.db_backup(&new()).exists());
}

/// The copy a failed restore left can be the only intact database.
#[test]
fn a_later_install_keeps_a_backup_that_was_never_restored() {
    let fx = fixture_in(&requested());
    let paths = &fx.paths;
    let backups = [new(), version("1.0.5")];
    for version in &backups {
        let backup = paths.db_backup(version);
        fs::create_dir_all(&backup).expect("backup");
        fs::write(backup.join(DB), version.to_string()).expect("backup db");
    }
    let partial = with_suffix(&paths.db_backup(&new()), PARTIAL);
    fs::create_dir_all(&partial).expect("partial");

    let service = FakeDaemonService::new(paths, &old());
    apply(paths, &new(), "req-1", &service).expect("apply");

    for version in &backups {
        assert!(!paths.db_backup(version).exists());
        let kept = paths.db_recovery().join(format!("{version}.unrestored-1"));
        let content = fs::read_to_string(kept.join(DB)).expect("kept");
        assert_eq!(content, version.to_string());
    }
    assert!(!partial.exists());
    assert_eq!(child_paths(&paths.db_recovery()).len(), 2);
}
