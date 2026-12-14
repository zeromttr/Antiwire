//! Network discovery, scan ranges, and device watches.

use crate::service::ServiceParts;
use tonic::Status;

use crate::proto_bridge::{device_watch_request, netmap_overview_to_proto, scan_range_to_store};
use crate::reply::{action, done, internal, refused};
use antiwire_services::NetworkMappingWorkerError;

impl ServiceParts {
    pub(super) async fn get_network_mapping_state(
        &self,
        _request: antiwire_proto::Empty,
    ) -> Result<antiwire_proto::NetworkMappingState, Status> {
        let overview = self
            .services
            .network_mapping
            .overview()
            .await
            .map_err(internal)?;
        Ok(netmap_overview_to_proto(&overview))
    }

    pub(super) async fn scan_network(
        &self,
        request: antiwire_proto::NetworkMapRequest,
    ) -> Result<antiwire_proto::NetworkMapResponse, Status> {
        self.services
            .network_mapping
            .start_scan(request.cidr_ranges)
            .await
            .map_err(|error| scan_status(&error))?;
        Ok(antiwire_proto::NetworkMapResponse {
            success: true,
            message: "Network scan started".to_owned(),
            devices: Vec::new(),
            scanned_at: String::new(),
        })
    }

    pub(super) async fn stop_network_scan(
        &self,
        _request: antiwire_proto::Empty,
    ) -> antiwire_proto::ActionResponse {
        if self.services.network_mapping.stop_scan().await {
            done("Network scan stop requested")
        } else {
            refused("No network scan is running")
        }
    }

    pub(super) async fn clear_network_devices(
        &self,
        _request: antiwire_proto::Empty,
    ) -> antiwire_proto::ActionResponse {
        match self.services.network_mapping.clear_devices().await {
            Ok(true) => done("Network devices cleared"),
            Ok(false) => refused("Stop the active scan before clearing devices"),
            Err(error) => refused(error),
        }
    }

    pub(super) async fn save_network_scan_range(
        &self,
        request: antiwire_proto::NetworkScanRange,
    ) -> antiwire_proto::ActionResponse {
        let range = scan_range_to_store(&request);
        action(
            self.services.network_mapping.save_scan_range(range).await,
            |id| format!("Scan range saved with id {id}"),
        )
    }

    pub(super) async fn remove_network_scan_range(
        &self,
        request: antiwire_proto::NetworkScanRange,
    ) -> antiwire_proto::ActionResponse {
        action(
            self.services
                .network_mapping
                .remove_scan_range(request.id)
                .await,
            |()| "Scan range removed",
        )
    }

    pub(super) async fn save_network_device_watch(
        &self,
        request: antiwire_proto::NetworkDeviceWatch,
    ) -> antiwire_proto::ActionResponse {
        let watch = device_watch_request(request);
        action(
            self.services.network_mapping.save_device_watch(watch).await,
            |id| format!("Device watch saved with id {id}"),
        )
    }

    pub(super) async fn remove_network_device_watch(
        &self,
        request: antiwire_proto::NetworkDeviceWatch,
    ) -> antiwire_proto::ActionResponse {
        action(
            self.services
                .network_mapping
                .remove_device_watch(request.id)
                .await,
            |()| "Device watch removed",
        )
    }

    #[expect(
        clippy::unused_self,
        reason = "a handler is a method, so delegate_rpcs! can call it"
    )]
    pub(super) fn update_oui_database(
        &self,
        _request: antiwire_proto::Empty,
    ) -> antiwire_proto::ActionResponse {
        done("OUI vendor data is embedded in antiwire-geo; no manual update required.")
    }
}

/// `ScanNetwork` replies with data, so a refusal is a status.
fn scan_status(error: &NetworkMappingWorkerError) -> Status {
    match error {
        NetworkMappingWorkerError::Busy | NetworkMappingWorkerError::ShuttingDown => {
            Status::failed_precondition(error.to_string())
        }
        NetworkMappingWorkerError::Invalid(_)
        | NetworkMappingWorkerError::AlreadyWatched
        | NetworkMappingWorkerError::Scan(_) => Status::invalid_argument(error.to_string()),
        NetworkMappingWorkerError::Store(_) => Status::internal(error.to_string()),
    }
}
