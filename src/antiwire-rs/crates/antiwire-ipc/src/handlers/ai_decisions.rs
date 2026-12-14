//! Saved `TypeSafe` domain classification history.

use crate::proto_bridge::{
    ai_decision_page_to_response, ai_decisions_query_from_proto, domain_decision_to_proto,
};
use crate::reply::{done, internal, refused};
use crate::service::ServiceParts;
use antiwire_services::{AiDecisionError, Scan};
use tonic::Status;

impl ServiceParts {
    pub(super) async fn get_ai_decisions(
        &self,
        request: antiwire_proto::AiDecisionsRequest,
    ) -> Result<antiwire_proto::AiDecisionsResponse, Status> {
        let query = ai_decisions_query_from_proto(&request).map_err(Status::invalid_argument)?;
        let page = self
            .services
            .ai_decisions
            .page(query)
            .await
            .map_err(decision_status)?;
        Ok(ai_decision_page_to_response(&page))
    }

    pub(super) async fn delete_ai_decision(
        &self,
        request: antiwire_proto::DeleteAiDecisionRequest,
    ) -> antiwire_proto::ActionResponse {
        match self.services.ai_decisions.delete(&request.domain).await {
            Ok(true) => done("Decision deleted"),
            Ok(false) => refused("Decision not found"),
            Err(error) => refused(error),
        }
    }

    pub(super) async fn refresh_ai_decision(
        &self,
        request: antiwire_proto::RefreshAiDecisionRequest,
    ) -> Result<antiwire_proto::AiDecision, Status> {
        self.reclassify(&request.domain, Scan::Basic).await
    }

    pub(super) async fn advanced_ai_decision(
        &self,
        request: antiwire_proto::AdvancedAiDecisionRequest,
    ) -> Result<antiwire_proto::AiDecision, Status> {
        self.reclassify(&request.domain, Scan::Advanced).await
    }

    async fn reclassify(
        &self,
        domain: &str,
        scan: Scan,
    ) -> Result<antiwire_proto::AiDecision, Status> {
        let decision = self
            .services
            .ai_decisions
            .reclassify(domain, scan)
            .await
            .map_err(decision_status)?;
        Ok(domain_decision_to_proto(&decision))
    }
}

fn decision_status(error: AiDecisionError) -> Status {
    match error {
        AiDecisionError::EmptyDomain => Status::invalid_argument(error.to_string()),
        AiDecisionError::NotFound => Status::not_found(error.to_string()),
        AiDecisionError::NoApiKey | AiDecisionError::ClassifierUnavailable(_) => {
            Status::failed_precondition(error.to_string())
        }
        AiDecisionError::Registry(_)
        | AiDecisionError::Classification(_)
        | AiDecisionError::Store(_)
        | AiDecisionError::Interrupted(_) => internal(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_failure_has_its_status() {
        let cases = [
            (AiDecisionError::EmptyDomain, tonic::Code::InvalidArgument),
            (AiDecisionError::NotFound, tonic::Code::NotFound),
            (AiDecisionError::NoApiKey, tonic::Code::FailedPrecondition),
            (
                AiDecisionError::Registry(antiwire_lookup::Error::RateLimited),
                tonic::Code::Internal,
            ),
        ];
        for (error, code) in cases {
            assert_eq!(decision_status(error).code(), code);
        }
    }
}
