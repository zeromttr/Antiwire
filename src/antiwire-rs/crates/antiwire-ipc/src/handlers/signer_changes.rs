//! Programs that are not signed by whoever had signed their application.

use crate::proto_bridge::{signer_change_to_proto, signer_decision_from_proto};
use crate::reply::{action, blocking, query, refused};
use crate::service::ServiceParts;
use antiwire_proto::{ActionResponse, Empty, SignerChangesResponse, SignerDecisionRequest};
use std::sync::Arc;
use tonic::Status;

impl ServiceParts {
    pub(super) async fn get_signer_changes(
        &self,
        _request: Empty,
    ) -> Result<SignerChangesResponse, Status> {
        let service = Arc::clone(&self.services.signer_changes);
        let changes = query("signer changes", move || service.list()).await?;
        Ok(SignerChangesResponse {
            changes: changes.into_iter().map(signer_change_to_proto).collect(),
        })
    }

    pub(super) async fn decide_signer_change(
        &self,
        request: SignerDecisionRequest,
    ) -> Result<ActionResponse, Status> {
        let Some(decision) = signer_decision_from_proto(&request) else {
            return Ok(refused("the request names no decision"));
        };
        let service = Arc::clone(&self.services.signer_changes);
        let decided = blocking("signer decision", move || {
            service.decide(request.id, request.revision, decision)
        })
        .await?;
        Ok(action(decided, |()| "Decision saved"))
    }
}
