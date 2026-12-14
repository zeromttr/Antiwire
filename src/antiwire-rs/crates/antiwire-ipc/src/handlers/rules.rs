//! Firewall rules, country blocks, and domain-block explanations.

use std::sync::Arc;

use crate::service::ServiceParts;
use tonic::Status;

use crate::proto_bridge::{
    country_selector_from_proto, country_summary_to_proto, new_country_block_from_proto,
    new_rule_from_proto, rule_selector_from_proto, rule_to_proto,
};
use crate::reply::{action, blocking, done, query, refused};

impl ServiceParts {
    pub(super) async fn get_rules(
        &self,
        _request: antiwire_proto::Empty,
    ) -> Result<antiwire_proto::RulesResponse, Status> {
        let rules = Arc::clone(&self.services.rules);
        let listing = query("rule listing", move || rules.list()).await?;
        Ok(antiwire_proto::RulesResponse {
            rules: listing.rules.into_iter().map(rule_to_proto).collect(),
            country_rules: listing
                .countries
                .into_iter()
                .map(country_summary_to_proto)
                .collect(),
            enforcement_warning: listing.enforcement_warning,
            application_rules_unsupported: !antiwire_enforce::APPLICATION_RULES_SUPPORTED,
        })
    }

    pub(super) async fn add_rule(
        &self,
        request: antiwire_proto::Rule,
    ) -> Result<antiwire_proto::ActionResponse, Status> {
        let rule = match new_rule_from_proto(request) {
            Ok(rule) => rule,
            Err(problem) => return Ok(refused(problem)),
        };
        let rules = Arc::clone(&self.services.rules);
        let outcome = blocking("rule add", move || rules.add_rule(&rule)).await?;
        Ok(action(outcome, |saved| format!("Rule {} added", saved.id)))
    }

    pub(super) async fn remove_rule(
        &self,
        request: antiwire_proto::Rule,
    ) -> Result<antiwire_proto::ActionResponse, Status> {
        let selector = match rule_selector_from_proto(request) {
            Ok(selector) => selector,
            Err(problem) => return Ok(refused(problem)),
        };
        let rules = Arc::clone(&self.services.rules);
        let outcome = blocking("rule removal", move || rules.remove_rule(&selector)).await?;
        Ok(match outcome {
            Ok(true) => done("Rule removed"),
            Ok(false) => refused("Rule not found"),
            Err(error) => refused(error),
        })
    }

    pub(super) async fn add_country_rule(
        &self,
        request: antiwire_proto::CountryRule,
    ) -> Result<antiwire_proto::ActionResponse, Status> {
        let block = match new_country_block_from_proto(request) {
            Ok(block) => block,
            Err(problem) => return Ok(refused(problem)),
        };
        let rules = Arc::clone(&self.services.rules);
        // A large country writes tens of thousands of rows.
        let outcome = blocking("country block", move || rules.add_country_rule(&block)).await?;
        Ok(action(outcome, |summary| {
            format!(
                "Blocked {} ({} networks)",
                summary.code, summary.network_count
            )
        }))
    }

    pub(super) async fn remove_country_rule(
        &self,
        request: antiwire_proto::CountryRule,
    ) -> Result<antiwire_proto::ActionResponse, Status> {
        let selector = match country_selector_from_proto(request) {
            Ok(selector) => selector,
            Err(problem) => return Ok(refused(problem)),
        };
        let rules = Arc::clone(&self.services.rules);
        let outcome = blocking("country block removal", move || {
            rules.remove_country_rule(&selector)
        })
        .await?;
        Ok(match outcome {
            Ok(true) => done("Country block removed"),
            Ok(false) => refused("Country block not found"),
            Err(error) => refused(error),
        })
    }

    pub(super) fn explain_domain_block(
        &self,
        antiwire_proto::ExplainDomainBlockRequest { domain }: antiwire_proto::ExplainDomainBlockRequest,
    ) -> antiwire_proto::ExplainDomainBlockResponse {
        let block = self.services.rules.explain_domain_block(&domain);
        match block {
            Some(block) => antiwire_proto::ExplainDomainBlockResponse {
                blocked: true,
                source: block
                    .source
                    .map(antiwire_policy::DomainBlockSource::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                blocklist_names: block.blocklist_names,
            },
            None => antiwire_proto::ExplainDomainBlockResponse::default(),
        }
    }
}
