//! The history of an application to its wire form.

use super::timestamps::datetime_to_unix_secs;
use antiwire_proto::{
    ApplicationHistoryResponse, ApplicationLocation, ApplicationSignature, SameNamedApplication,
    SignatureStatus as ProtoStatus,
};
use antiwire_services::ApplicationHistory;
use antiwire_store::SignatureStatus;

pub(crate) fn application_history_to_proto(
    history: ApplicationHistory,
) -> ApplicationHistoryResponse {
    ApplicationHistoryResponse {
        app_name: history.application.app_name,
        app_path: history.application.app_path,
        first_seen: datetime_to_unix_secs(history.application.first_seen),
        locations: history
            .locations
            .into_iter()
            .map(|location| ApplicationLocation {
                app_path: location.app_path,
                first_seen: datetime_to_unix_secs(location.first_seen),
                last_seen: datetime_to_unix_secs(location.last_seen),
            })
            .collect(),
        signatures: history
            .signatures
            .into_iter()
            .map(|period| ApplicationSignature {
                app_path: period.app_path,
                status: signature_status_to_proto(period.status).into(),
                signer: period.signer.unwrap_or_default(),
                first_seen: datetime_to_unix_secs(period.first_seen),
                last_seen: datetime_to_unix_secs(period.last_seen),
            })
            .collect(),
        signatures_supported: antiwire_services::SIGNATURES_SUPPORTED,
        same_name: history
            .same_name
            .into_iter()
            .map(|app| SameNamedApplication {
                app_id: app.id,
                app_path: app.app_path,
                first_seen: datetime_to_unix_secs(app.first_seen),
            })
            .collect(),
    }
}

pub(super) fn signature_status_to_proto(status: SignatureStatus) -> ProtoStatus {
    match status {
        SignatureStatus::Verified => ProtoStatus::Verified,
        SignatureStatus::Expired => ProtoStatus::Expired,
        SignatureStatus::Unsigned => ProtoStatus::Unsigned,
        SignatureStatus::AdHoc => ProtoStatus::AdHoc,
        SignatureStatus::Invalid => ProtoStatus::Invalid,
        SignatureStatus::Untrusted => ProtoStatus::Untrusted,
        SignatureStatus::Distrusted => ProtoStatus::Distrusted,
    }
}
