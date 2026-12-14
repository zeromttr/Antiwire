//! Update status and install requests from the client.

use crate::proto_bridge::update_status_to_proto;
use crate::reply::{done, refused};
use crate::service::ServiceParts;
use antiwire_update::UpdateError;

impl ServiceParts {
    pub(super) fn get_update_status(
        &self,
        _request: antiwire_proto::Empty,
    ) -> antiwire_proto::UpdateStatus {
        update_status_to_proto(&self.updates.status())
    }

    /// Reads the release feeds now and returns the resulting status.
    pub(super) async fn check_for_updates(
        &self,
        _request: antiwire_proto::Empty,
    ) -> antiwire_proto::UpdateStatus {
        update_status_to_proto(&self.updates.check_now().await)
    }

    pub(super) fn install_update(
        &self,
        request: antiwire_proto::InstallUpdateRequest,
    ) -> antiwire_proto::ActionResponse {
        let version = request.version;
        let outcome = self.updates.request_install(&version);
        install_action_response(&version, outcome)
    }
}

/// Maps the outcome of an install request to the reply the client shows.
///
/// A request that is already running is not a failure, so it reports success.
fn install_action_response(
    version: &str,
    outcome: Result<(), UpdateError>,
) -> antiwire_proto::ActionResponse {
    match outcome {
        Ok(()) => done(format!("Installing {version}.")),
        Err(UpdateError::AlreadyInstalling) => done("An update is already being installed."),
        Err(error) => refused(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_install_reports_the_version() {
        let response = install_action_response("0.3.0", Ok(()));
        assert!(response.success);
        assert_eq!(response.message, "Installing 0.3.0.");
    }

    #[test]
    fn install_already_running_reports_success() {
        let response = install_action_response("0.3.0", Err(UpdateError::AlreadyInstalling));
        assert!(response.success);
        assert_eq!(response.message, "An update is already being installed.");
    }

    #[test]
    fn other_install_errors_report_failure_with_their_message() {
        let response = install_action_response(
            "0.3.0",
            Err(UpdateError::VersionMismatch {
                requested: "0.3.0".to_owned(),
            }),
        );
        assert!(!response.success);
        assert_eq!(
            response.message,
            "version 0.3.0 is not the available update"
        );

        let response = install_action_response(
            "0.3.0",
            Err(UpdateError::Unsupported("debug build".to_owned())),
        );
        assert!(!response.success);
        assert_eq!(
            response.message,
            "updates are not supported here: debug build"
        );
    }
}
