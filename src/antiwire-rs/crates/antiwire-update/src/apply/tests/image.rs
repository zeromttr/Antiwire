//! The files a swap replaces and prunes.

use std::fs;
use std::path::{Path, PathBuf};

use super::{fixture, live, new, old, version};
use crate::UpdateError;
use crate::apply::files::{child_paths, with_suffix};
#[cfg(windows)]
use crate::apply::image::point_current_link;
#[cfg(target_os = "macos")]
use crate::apply::image::publish_app_bundle;
use crate::apply::image::{NEW, OLD, install_live, live_leftovers, replace_beside};
use crate::apply::{prune, remove_dir_if_present};
use crate::error::IoResultExt as _;

#[test]
fn a_swap_keeps_the_replaced_daemon_until_it_is_recorded() {
    let fx = fixture();
    let paths = &fx.paths;
    let live = paths.live_daemon_exe();
    let read = |path: &Path| fs::read_to_string(path).expect("daemon");
    // An earlier swap cut short between its two renames.
    fs::rename(&live, with_suffix(&live, OLD)).expect("cut short");

    install_live(&paths.daemon_exe(&new()), &live).expect("swap");

    assert_eq!(read(&live), "1.1.0");
    assert_eq!(read(&with_suffix(&live, OLD)), "1.0.0");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&live).expect("live").permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
    }

    install_live(&paths.daemon_exe(&version("9.9.9")), &live).expect_err("not staged");
    assert_eq!(read(&live), "1.1.0", "a failed copy");
    assert!(!with_suffix(&live, NEW).exists());
}

#[test]
fn pruning_keeps_only_the_version_that_runs() {
    let fx = fixture();
    let paths = &fx.paths;
    let live_exe = paths.live_daemon_exe();
    for leftover in live_leftovers(&live_exe) {
        fs::write(leftover, "0.9.0").expect("leftover");
    }
    // The service can still run the daemon of an earlier version's tree.
    assert!(prune(paths, &new(), Some(&paths.daemon_exe(&old()))));
    assert!(paths.daemon_exe(&old()).exists());

    assert!(prune(paths, &new(), Some(&live_exe)));

    let trees = child_paths(&paths.versions_dir());
    assert_eq!(trees, [paths.version_root(&new())]);
    assert!(live(paths).is_some());
}

/// A failed publish leaves the Windows shortcut on the previous version.
#[cfg(windows)]
#[test]
fn pruning_keeps_the_tree_current_points_to() {
    let fx = fixture();
    let paths = &fx.paths;
    for (linked, kept) in [(old(), true), (new(), false)] {
        point_current_link(&paths.current_link(), &paths.version_root(&linked)).expect("link");
        assert!(prune(paths, &new(), None));
        assert_eq!(paths.version_root(&old()).exists(), kept);
        assert!(paths.daemon_exe(&new()).exists());
    }
}

/// A version tree at `dir/name` whose client holds `content`.
#[cfg(windows)]
fn tree(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::create_dir_all(&path).expect("tree");
    fs::write(path.join("antiwire.exe"), content).expect("tree file");
    path
}

#[cfg(windows)]
#[test]
fn repointing_the_current_link_keeps_the_trees() {
    let dir = tempfile::tempdir().expect("temp dir");
    let old_tree = tree(dir.path(), "1.0.0", b"old");
    let new_tree = tree(dir.path(), "1.1.0", b"new");
    let link = dir.path().join("current");

    point_current_link(&link, &old_tree).expect("first link");
    point_current_link(&link, &new_tree).expect("repoint");

    assert_eq!(
        fs::read(link.join("antiwire.exe")).expect("through"),
        b"new"
    );
    assert_eq!(
        fs::read(old_tree.join("antiwire.exe")).expect("old"),
        b"old"
    );
    assert!(fs::symlink_metadata(with_suffix(&link, ".new")).is_err());
}

#[cfg(windows)]
#[test]
fn a_failed_repoint_keeps_the_current_link() {
    let dir = tempfile::tempdir().expect("temp dir");
    let old_tree = tree(dir.path(), "1.0.0", b"old");
    let link = dir.path().join("current");
    point_current_link(&link, &old_tree).expect("first link");

    point_current_link(&link, &dir.path().join("absent")).expect_err("no tree");

    assert_eq!(
        fs::read(link.join("antiwire.exe")).expect("through"),
        b"old"
    );
    assert!(fs::symlink_metadata(with_suffix(&link, ".new")).is_err());
}

/// A bundle at `dir/name` holding one file with `content`.
fn bundle(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::create_dir_all(&path).expect("bundle");
    fs::write(path.join("Info.plist"), content).expect("bundle file");
    path
}

/// [`replace_beside`] for a bundle, made by moving `staged` there.
fn replace_bundle(app: &Path, staged: &Path) -> Result<(), UpdateError> {
    replace_beside(app, remove_dir_if_present, |new| {
        fs::rename(staged, new).at("stage", new)
    })
}

/// What the bundle `app` holds. Checks that nothing is left beside it.
fn held_by(app: &Path) -> String {
    for suffix in [NEW, OLD] {
        assert!(!with_suffix(app, suffix).exists(), "{suffix} was left");
    }
    fs::read_to_string(app.join("Info.plist")).expect("app")
}

#[test]
fn replacing_a_bundle_leaves_only_the_new_one() {
    let dir = tempfile::tempdir().expect("temp dir");
    let app = dir.path().join("Antiwire.app");
    for content in ["one", "two"] {
        let staged = bundle(dir.path(), "staged", content.as_bytes());
        replace_bundle(&app, &staged).expect("replace");
        assert_eq!(held_by(&app), content);
    }
}

#[test]
fn a_failed_replacement_keeps_the_old_bundle() {
    let dir = tempfile::tempdir().expect("temp dir");
    let app = dir.path().join("Antiwire.app");
    // Power was lost between the two renames, which the next one undoes.
    bundle(dir.path(), "Antiwire.app.old", b"old");
    bundle(dir.path(), "Antiwire.app.new", b"half");

    replace_bundle(&app, &dir.path().join("absent")).expect_err("nothing staged");
    assert_eq!(held_by(&app), "old");

    // Made, as far as it says, but not there to be moved into place.
    replace_beside(&app, remove_dir_if_present, |_| Ok(())).expect_err("nothing to move");
    assert_eq!(held_by(&app), "old");
}

#[cfg(target_os = "macos")]
#[test]
fn publishing_replaces_the_app_bundle() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundle = |name: &str, marker: &str| {
        let path = dir.path().join(name).join("Antiwire.app");
        fs::create_dir_all(path.join("Contents")).expect("bundle");
        fs::write(path.join("Contents").join("marker"), marker).expect("marker");
        path
    };
    let app = dir.path().join("Applications").join("Antiwire.app");
    fs::create_dir_all(app.parent().expect("parent")).expect("applications");

    publish_app_bundle(&bundle("v1", "one"), &app).expect("first publish");
    publish_app_bundle(&bundle("v2", "two"), &app).expect("second publish");

    let marker = fs::read_to_string(app.join("Contents").join("marker")).expect("marker");
    assert_eq!(marker, "two");
    assert!(!with_suffix(&app, ".new").exists());
    assert!(!with_suffix(&app, ".old").exists());
}
