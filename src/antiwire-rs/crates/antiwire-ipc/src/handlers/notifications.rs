//! Notification streaming and persisted alerts.

use super::ServerStream;
use crate::proto_bridge::{alert_to_proto, notification_to_proto};
use crate::reply::{blocking, done, query, refused};
use crate::service::ServiceParts;
use crate::stream::spawn_stream;
use antiwire_tuning::IPC_EVENT_STREAM_CAPACITY;
use std::sync::Arc;
use tonic::Status;

impl ServiceParts {
    pub(super) fn stream_notifications(
        &self,
        _request: antiwire_proto::Empty,
    ) -> ServerStream<antiwire_proto::NotificationEvent> {
        let mut subscription = self.alerts.subscribe();
        spawn_stream(
            IPC_EVENT_STREAM_CAPACITY,
            &self.shutdown,
            |sink| async move {
                while let Some(event) = subscription.recv().await {
                    if sink.send(notification_to_proto(event)).await.is_err() {
                        return;
                    }
                }
            },
        )
    }

    pub(super) async fn get_alerts(
        &self,
        _request: antiwire_proto::Empty,
    ) -> Result<antiwire_proto::AlertsResponse, Status> {
        const MAX_ALERTS: usize = 100;
        let store = Arc::clone(&self.store);
        let alerts = query("alert query", move || store.list_recent_alerts(MAX_ALERTS)).await?;
        Ok(antiwire_proto::AlertsResponse {
            alerts: alerts.into_iter().map(alert_to_proto).collect(),
        })
    }

    pub(super) async fn dismiss_alert(
        &self,
        request: antiwire_proto::AlertRequest,
    ) -> Result<antiwire_proto::ActionResponse, Status> {
        let Ok(id) = i64::try_from(request.id) else {
            return Ok(refused("Alert id is out of range."));
        };
        let store = Arc::clone(&self.store);
        // Dismissing is idempotent: an alert another window already dismissed
        // is gone, which is what was asked for.
        Ok(
            match blocking("alert dismissal", move || store.delete_alert(id)).await? {
                Ok(true) => done("Alert dismissed"),
                Ok(false) => done("Alert was already dismissed"),
                Err(error) => refused(format!("The alert could not be dismissed: {error}")),
            },
        )
    }

    pub(super) async fn clear_alerts(
        &self,
        _request: antiwire_proto::Empty,
    ) -> Result<antiwire_proto::ActionResponse, Status> {
        let store = Arc::clone(&self.store);
        Ok(
            match blocking("alert clearing", move || store.clear_alerts()).await? {
                Ok(_) => done("Alerts cleared"),
                Err(error) => refused(format!("The alerts could not be cleared: {error}")),
            },
        )
    }
}
