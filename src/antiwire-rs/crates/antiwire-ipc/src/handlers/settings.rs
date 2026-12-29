//! Daemon settings and on-demand database syncs.

use std::sync::Arc;

use crate::service::ServiceParts;
use antiwire_services::SettingsError;
use tonic::Status;

use crate::proto_bridge::{settings_merge_request, settings_to_proto};
use crate::reply::{action, query};

impl ServiceParts {
    pub(super) async fn get_settings(
        &self,
        _request: antiwire_proto::Empty,
    ) -> Result<antiwire_proto::SettingsResponse, Status> {
        let hosts_blocklist = Arc::clone(&self.services.hosts_blocklist);
        let synced = query("blocklist sync time", move || hosts_blocklist.last_synced()).await?;
        Ok(settings_to_proto(
            Arc::unwrap_or_clone(self.services.settings.current()),
            synced,
        ))
    }

    pub(super) async fn update_settings(
        &self,
        request: antiwire_proto::SettingsRequest,
    ) -> Result<antiwire_proto::UpdateSettingsResponse, Status> {
        let outcome = self
            .services
            .settings
            .update(move |saved| settings_merge_request(saved, request))
            .await;
        Ok(match outcome {
            // The settings are saved either way. What could not be put into
            // effect is reported, so the client can say so instead of
            // claiming everything took.
            Ok(update) => antiwire_proto::UpdateSettingsResponse {
                success: true,
                message: if update.not_applied.is_empty() {
                    "Settings updated".to_owned()
                } else {
                    "Settings saved, but some could not be applied".to_owned()
                },
                not_applied: update.not_applied,
            },
            // Not a refusal of these settings: the same request can succeed
            // once the earlier change is through, so the client is told why.
            Err(error @ SettingsError::Busy) => return Err(Status::aborted(error.to_string())),
            Err(error) => antiwire_proto::UpdateSettingsResponse {
                success: false,
                message: error.to_string(),
                not_applied: Vec::new(),
            },
        })
    }

    pub(super) async fn sync_hosts_blocklist(
        &self,
        _request: antiwire_proto::Empty,
    ) -> antiwire_proto::ActionResponse {
        action(
            self.services.hosts_blocklist.sync_now().await,
            |()| "Successfully synced hosts blocklists.",
        )
    }

    pub(super) async fn refresh_geo_database(
        &self,
        _request: antiwire_proto::Empty,
    ) -> antiwire_proto::ActionResponse {
        action(
            self.services.geo_database.sync_now().await,
            |()| "Successfully refreshed the GeoIP database.",
        )
    }
}
