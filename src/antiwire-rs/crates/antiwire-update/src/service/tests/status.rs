//! The status the client is shown.

use std::sync::Arc;

use semver::Version;

use super::{RecordingLauncher, manifest_for, supported, temp_paths};
use crate::channel::Channel;
use crate::service::{Release, UpdateService, UpdateSupport};
use crate::status::{InstallStage, UpdateState};

#[test]
fn status_reports_unsupported_reason() {
    let service = UpdateService::new(
        UpdateSupport::Unsupported {
            reason: "this is a development build".to_owned(),
            trust: None,
        },
        Arc::new(RecordingLauncher::default()),
    );
    let status = service.status();
    assert_eq!(status.state, UpdateState::Unsupported);
    assert_eq!(status.detail, "this is a development build");
}

#[test]
fn status_moves_from_unknown_to_available_and_installing() {
    let (_dir, paths) = temp_paths();
    let service = UpdateService::new(supported(&paths), Arc::new(RecordingLauncher::default()));
    assert_eq!(service.status().state, UpdateState::Unknown);

    {
        let mut inner = service.inner.lock();
        inner.checked_channel = Some(Channel::Stable);
    }
    assert_eq!(service.status().state, UpdateState::UpToDate);

    service.inner.lock().available = Some(Release::Tree(manifest_for(
        &Version::new(0, 3, 0),
        b"a",
        b"b",
    )));
    let status = service.status();
    assert_eq!(status.state, UpdateState::Available);
    assert_eq!(
        status.available.map(|release| release.version),
        Some(Version::new(0, 3, 0))
    );

    service.inner.lock().installing = true;
    assert_eq!(service.status().state, UpdateState::Installing);
}

#[test]
fn an_install_reports_its_downloads_until_they_end() {
    let (_dir, paths) = temp_paths();
    let service = UpdateService::new(supported(&paths), Arc::new(RecordingLauncher::default()));
    assert_eq!(service.status().stage, None);
    service.inner.lock().installing = true;
    assert_eq!(service.status().stage, Some(InstallStage::Installing));

    let package = service.downloading(100);
    service.downloaded(60);
    let rollback = service.downloading(50);
    service.downloaded(40);
    let (downloaded, total) = (100, 150);
    assert_eq!(
        service.status().stage,
        Some(InstallStage::Downloading { downloaded, total })
    );

    // Also how a failed or cancelled download ends.
    drop((rollback, package));
    assert_eq!(service.status().stage, Some(InstallStage::Installing));
    let _again = service.downloading(7);
    let (downloaded, total) = (0, 7);
    assert_eq!(
        service.status().stage,
        Some(InstallStage::Downloading { downloaded, total })
    );
}
