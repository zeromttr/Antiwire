//! Update status conversion to protobuf IPC types.

use antiwire_proto::update_status::InstallStage as ProtoStage;
use antiwire_update::status::{InstallStage, UpdateState};

pub(crate) fn update_status_to_proto(
    status: antiwire_update::UpdateStatus,
) -> antiwire_proto::UpdateStatus {
    let state = match status.state {
        UpdateState::Unknown => antiwire_proto::update_status::State::UpdateStateUnknown,
        UpdateState::UpToDate => antiwire_proto::update_status::State::UpdateStateUpToDate,
        UpdateState::Available => antiwire_proto::update_status::State::UpdateStateAvailable,
        UpdateState::Installing => antiwire_proto::update_status::State::UpdateStateInstalling,
        UpdateState::Failed => antiwire_proto::update_status::State::UpdateStateFailed,
        UpdateState::Unsupported => antiwire_proto::update_status::State::UpdateStateUnsupported,
    };
    let (install_stage, downloaded_bytes, total_bytes) = match status.stage {
        None => (ProtoStage::Unspecified, 0, 0),
        Some(InstallStage::Downloading { downloaded, total }) => {
            (ProtoStage::Downloading, downloaded, total)
        }
        Some(InstallStage::Installing) => (ProtoStage::Installing, 0, 0),
    };
    let (available_version, notes) = status
        .available
        .map(|release| (release.version.to_string(), release.notes))
        .unwrap_or_default();
    let last_checked_at = status
        .last_checked
        .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|since| i64::try_from(since.as_secs()).ok())
        .unwrap_or_default();
    antiwire_proto::UpdateStatus {
        state: state as i32,
        current_version: status.current_version.to_string(),
        available_version,
        notes,
        detail: status.detail,
        channel: status.channel.name().to_owned(),
        last_checked_at,
        check_error: status.check_error,
        install_stage: install_stage as i32,
        downloaded_bytes,
        total_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antiwire_update::status::AvailableRelease;

    fn status(
        state: UpdateState,
        available: Option<AvailableRelease>,
    ) -> antiwire_update::UpdateStatus {
        antiwire_update::UpdateStatus {
            state,
            stage: None,
            current_version: "0.2.0".parse().expect("version"),
            available,
            detail: "reason".to_owned(),
            channel: antiwire_update::Channel::Beta,
            last_checked: Some(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
            ),
            check_error: "the beta feed could not be read".to_owned(),
        }
    }

    #[test]
    fn carries_the_channel_and_the_last_check() {
        let proto = update_status_to_proto(status(UpdateState::UpToDate, None));
        assert_eq!(proto.channel, "beta");
        assert_eq!(proto.last_checked_at, 1_700_000_000);
        assert_eq!(proto.check_error, "the beta feed could not be read");

        let never = antiwire_update::UpdateStatus {
            last_checked: None,
            ..status(UpdateState::Unknown, None)
        };
        assert_eq!(update_status_to_proto(never).last_checked_at, 0);
    }

    #[test]
    fn carries_the_install_stage_and_its_progress() {
        let downloading = InstallStage::Downloading {
            downloaded: 42,
            total: 100,
        };
        for (stage, expected) in [
            (None, (ProtoStage::Unspecified, 0, 0)),
            (Some(downloading), (ProtoStage::Downloading, 42, 100)),
            (
                Some(InstallStage::Installing),
                (ProtoStage::Installing, 0, 0),
            ),
        ] {
            let proto = update_status_to_proto(antiwire_update::UpdateStatus {
                stage,
                ..status(UpdateState::Installing, None)
            });
            let (stage, downloaded, total) = expected;
            assert_eq!(proto.install_stage, stage as i32);
            assert_eq!(
                (proto.downloaded_bytes, proto.total_bytes),
                (downloaded, total)
            );
        }
    }

    fn release() -> AvailableRelease {
        AvailableRelease {
            version: "0.3.0".parse().expect("version"),
            notes: "Faster DNS.".to_owned(),
        }
    }

    #[test]
    fn every_state_maps_to_its_proto_variant() {
        let cases = [
            (
                UpdateState::Unknown,
                antiwire_proto::update_status::State::UpdateStateUnknown,
            ),
            (
                UpdateState::UpToDate,
                antiwire_proto::update_status::State::UpdateStateUpToDate,
            ),
            (
                UpdateState::Available,
                antiwire_proto::update_status::State::UpdateStateAvailable,
            ),
            (
                UpdateState::Installing,
                antiwire_proto::update_status::State::UpdateStateInstalling,
            ),
            (
                UpdateState::Failed,
                antiwire_proto::update_status::State::UpdateStateFailed,
            ),
            (
                UpdateState::Unsupported,
                antiwire_proto::update_status::State::UpdateStateUnsupported,
            ),
        ];
        for (state, expected) in cases {
            let proto = update_status_to_proto(status(state, None));
            assert_eq!(proto.state, expected as i32, "state {state:?}");
        }
    }

    #[test]
    fn available_release_is_copied_for_every_state() {
        for state in [
            UpdateState::Unknown,
            UpdateState::UpToDate,
            UpdateState::Available,
            UpdateState::Installing,
            UpdateState::Failed,
            UpdateState::Unsupported,
        ] {
            let proto = update_status_to_proto(status(state, Some(release())));
            assert_eq!(proto.available_version, "0.3.0", "state {state:?}");
            assert_eq!(proto.notes, "Faster DNS.", "state {state:?}");
        }
    }

    #[test]
    fn no_available_release_leaves_version_and_notes_empty() {
        let proto = update_status_to_proto(status(UpdateState::UpToDate, None));
        assert_eq!(proto.current_version, "0.2.0");
        assert_eq!(proto.available_version, "");
        assert_eq!(proto.notes, "");
        assert_eq!(proto.detail, "reason");
    }
}
