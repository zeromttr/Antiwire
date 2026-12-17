//! Staging a version tree and starting the helper from it.

use std::path::PathBuf;

use semver::Version;

use super::{RecordingLauncher, manifest_for, temp_paths};
use crate::service::stage::stage_and_launch;
use crate::state::{ApplyPhase, InstallState};
use crate::{UpdateError, UpdatePaths};

/// The client as a release ships it: on Windows a zip of the app directory
/// made with the system `tar`, on macOS a zip of the `Antiwire.app` bundle
/// made as the release does, with `ditto`, elsewhere the executable.
fn client_payload(executable: &[u8]) -> Vec<u8> {
    #[cfg(windows)]
    {
        let dir = tempfile::tempdir().expect("app dir");
        let app = dir.path().join("win-unpacked");
        std::fs::create_dir_all(app.join("resources")).expect("app");
        std::fs::write(app.join("antiwire.exe"), executable).expect("app executable");
        std::fs::write(app.join("resources").join("app.asar"), b"asar").expect("app archive");
        let archive = dir.path().join("antiwire.zip");
        let status = std::process::Command::new("tar")
            .arg("-a")
            .arg("-c")
            .arg("-f")
            .arg(&archive)
            .arg("-C")
            .arg(&app)
            .arg(".")
            .status()
            .expect("tar");
        assert!(status.success(), "tar could not zip the app directory");
        std::fs::read(archive).expect("app archive")
    }
    #[cfg(target_os = "macos")]
    {
        let dir = tempfile::tempdir().expect("bundle dir");
        let bundle = dir.path().join("Antiwire.app");
        let macos = bundle.join("Contents").join("MacOS");
        std::fs::create_dir_all(&macos).expect("bundle");
        std::fs::write(macos.join("Antiwire"), executable).expect("bundle executable");
        let archive = dir.path().join("Antiwire.zip");
        let status = std::process::Command::new("/usr/bin/ditto")
            .args(["-c", "-k", "--keepParent"])
            .arg(&bundle)
            .arg(&archive)
            .status()
            .expect("ditto");
        assert!(status.success(), "ditto could not zip the bundle");
        std::fs::read(archive).expect("bundle archive")
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        executable.to_vec()
    }
}

fn write_verified(paths: &UpdatePaths, version: &Version, daemon: &[u8], client: &[u8]) -> PathBuf {
    let verified = paths.verified(version);
    std::fs::create_dir_all(&verified).expect("verified dir");
    std::fs::write(verified.join("antiwire-daemon.exe"), daemon).expect("daemon");
    std::fs::write(verified.join("antiwire.exe"), client).expect("client");
    verified
}

#[test]
fn stage_writes_version_tree_and_requests_launch() {
    let (_dir, paths) = temp_paths();
    let version = Version::new(0, 3, 0);
    let daemon = b"new daemon";
    let client = client_payload(b"new client");
    let verified = write_verified(&paths, &version, daemon, &client);
    let manifest = manifest_for(&version, daemon, &client);
    let launcher = RecordingLauncher::default();

    stage_and_launch(&paths, &manifest, &verified, &launcher).expect("stage");

    assert_eq!(
        std::fs::read(paths.daemon_exe(&version)).expect("daemon copy"),
        daemon
    );
    // The helper is started from the staged daemon. The verified copy was
    // written without the execute bit, as a download is.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(paths.daemon_exe(&version))
            .expect("daemon copy")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
    }
    // On macOS the bundle is unpacked, so its executable holds the content.
    let staged_client = if cfg!(target_os = "macos") {
        paths
            .client_exe(&version)
            .join("Contents")
            .join("MacOS")
            .join("Antiwire")
    } else {
        paths.client_exe(&version)
    };
    assert_eq!(
        std::fs::read(staged_client).expect("client copy"),
        b"new client"
    );
    // On Windows the whole Electron app directory arrives, not only the executable.
    if cfg!(windows) {
        let ui = paths.client_exe(&version);
        let asar = ui
            .parent()
            .expect("ui dir")
            .join("resources")
            .join("app.asar");
        assert!(asar.is_file(), "{} missing", asar.display());
    }
    let pending = InstallState::load(&paths.install_state())
        .expect("state")
        .pending
        .expect("pending");
    assert_eq!(pending.phase, ApplyPhase::Requested);
    assert_eq!(pending.version, version);
    let applies = launcher.applies.lock();
    assert_eq!(applies.len(), 1);
    assert_eq!(applies[0].0, paths.daemon_exe(&version));
    assert_eq!(applies[0].3, pending.request_id);
}

#[test]
fn hash_mismatch_writes_nothing_and_launches_nothing() {
    let (_dir, paths) = temp_paths();
    let version = Version::new(0, 3, 0);
    let verified = write_verified(&paths, &version, b"tampered", b"new client");
    let manifest = manifest_for(&version, b"new daemon", b"new client");
    let launcher = RecordingLauncher::default();

    let error =
        stage_and_launch(&paths, &manifest, &verified, &launcher).expect_err("mismatch must fail");

    assert!(matches!(error, UpdateError::HashMismatch { .. }));
    assert!(!paths.version_root(&version).exists());
    assert!(!paths.install_state().exists());
    assert!(launcher.applies.lock().is_empty());
}

#[test]
fn failed_launch_clears_pending() {
    let (_dir, paths) = temp_paths();
    let version = Version::new(0, 3, 0);
    // A real client payload, so staging succeeds and the launch is what fails.
    let client = client_payload(b"new client");
    let verified = write_verified(&paths, &version, b"new daemon", &client);
    let manifest = manifest_for(&version, b"new daemon", &client);
    let launcher = RecordingLauncher {
        fail: true,
        ..RecordingLauncher::default()
    };

    let error = stage_and_launch(&paths, &manifest, &verified, &launcher).expect_err("launch");

    assert!(
        matches!(
            error,
            UpdateError::Io {
                action: "start",
                ..
            }
        ),
        "failed for another reason: {error}"
    );
    assert_eq!(launcher.applies.lock().len(), 1);
    let state = InstallState::load(&paths.install_state()).expect("state");
    assert_eq!(state.pending, None);
}

/// A client that does not unpack leaves neither itself nor the daemon
/// staged before it.
#[cfg(any(windows, target_os = "macos"))]
#[test]
fn a_client_that_does_not_unpack_leaves_no_tree() {
    let (_dir, paths) = temp_paths();
    let version = Version::new(0, 3, 0);
    let verified = write_verified(&paths, &version, b"daemon", b"not a zip");
    let manifest = manifest_for(&version, b"daemon", b"not a zip");
    let launcher = RecordingLauncher::default();

    let error =
        stage_and_launch(&paths, &manifest, &verified, &launcher).expect_err("it does not unpack");

    assert!(matches!(error, UpdateError::BadManifest(_)), "{error}");
    assert!(!paths.version_root(&version).exists());
    assert!(launcher.applies.lock().is_empty());
}
