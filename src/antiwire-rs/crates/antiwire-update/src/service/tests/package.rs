//! Package installs, and the package kept for a rollback.

use std::path::Path;

use semver::Version;

use super::{RecordingLauncher, hex, package_manifest, temp_paths};
use crate::UpdatePaths;
use crate::package::{InstalledPackage, PackageFile, PackageFormat};
use crate::service::package::{
    copy_installed_package, kept_package_matches, stage_package_request,
};
use crate::state::{ApplyPhase, InstallState};
use crate::version::product_version;

#[test]
fn package_request_records_the_running_version_and_launches() {
    let (_dir, paths) = temp_paths();
    let launcher = RecordingLauncher::default();
    let exe = Path::new("/usr/bin/antiwire-daemon");
    stage_package_request(&paths, &Version::new(9, 0, 0), exe, &launcher).expect("staged");

    let state = InstallState::load(&paths.install_state()).expect("state");
    assert_eq!(state.current, Some(product_version()));
    let pending = state.pending.expect("pending");
    assert_eq!(pending.phase, ApplyPhase::Requested);
    let applies = launcher.applies.lock();
    assert_eq!(applies.len(), 1);
    assert_eq!(applies[0].0, exe);
    assert_eq!(applies[0].3, pending.request_id);
}

#[test]
fn failed_package_launch_clears_pending() {
    let (_dir, paths) = temp_paths();
    let launcher = RecordingLauncher {
        fail: true,
        ..RecordingLauncher::default()
    };
    let exe = Path::new("/usr/bin/antiwire-daemon");
    assert!(stage_package_request(&paths, &Version::new(9, 0, 0), exe, &launcher).is_err());
    let state = InstallState::load(&paths.install_state()).expect("state");
    assert_eq!(state.pending, None);
}

/// The package and record the last update kept in `updates/installed`.
fn keep_package(paths: &UpdatePaths, version: &Version, bytes: &[u8]) -> PackageFile {
    let kept = paths.installed_packages();
    std::fs::create_dir_all(&kept).expect("installed dir");
    let file = PackageFile {
        platform: "linux-x86_64".to_owned(),
        format: PackageFormat::Deb,
        name: "antiwire_0.2.0_amd64.deb".to_owned(),
        sha256: hex(bytes),
        size: u64::try_from(bytes.len()).expect("size"),
    };
    std::fs::write(kept.join(&file.name), bytes).expect("package");
    InstalledPackage {
        version: version.clone(),
        file: file.clone(),
    }
    .store(&kept)
    .expect("record");
    file
}

/// Its release may be gone: nightly releases are pruned.
#[test]
fn a_rollback_takes_the_kept_package_without_its_release() {
    let (_dir, paths) = temp_paths();
    let running = Version::new(0, 2, 0);
    let file = keep_package(&paths, &running, b"old package");
    let dir = tempfile::tempdir().expect("dir");

    let name = copy_installed_package(
        &paths,
        &running,
        "linux-x86_64",
        PackageFormat::Deb,
        dir.path(),
    );

    assert_eq!(name.as_deref(), Some(file.name.as_str()));
    assert_eq!(
        std::fs::read(dir.path().join(&file.name)).expect("copy"),
        b"old package"
    );
}

#[test]
fn a_kept_package_is_taken_only_when_its_record_fits() {
    let (_dir, paths) = temp_paths();
    let running = Version::new(0, 2, 0);
    let file = keep_package(&paths, &running, b"old package");
    let dir = tempfile::tempdir().expect("dir");
    let copy = |version: &Version, format: PackageFormat| {
        copy_installed_package(&paths, version, "linux-x86_64", format, dir.path())
    };

    assert_eq!(copy(&Version::new(0, 2, 1), PackageFormat::Deb), None);
    assert_eq!(copy(&running, PackageFormat::Rpm), None);
    std::fs::write(
        paths.installed_packages().join(&file.name),
        b"another package",
    )
    .expect("replace");
    assert_eq!(
        copy(&running, PackageFormat::Deb),
        None,
        "it no longer hashes"
    );
}

#[test]
fn a_kept_package_is_reused_only_when_it_matches() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kept = dir.path().join("antiwire.deb");
    std::fs::write(&kept, b"package").expect("kept");
    let file = &package_manifest(Version::new(0, 2, 0), &[PackageFormat::Deb]).packages[0];
    assert!(kept_package_matches(&kept, file));
    std::fs::write(&kept, b"tampered").expect("kept");
    assert!(!kept_package_matches(&kept, file));
    assert!(!kept_package_matches(&dir.path().join("missing.deb"), file));
}
