//! What the record inspector can learn about a domain on request.

use crate::proto_bridge::{
    certificate_lookup_to_proto, records_to_proto, registration_lookup_to_proto,
    seen_subdomains_to_proto,
};
use crate::reply::internal;
use crate::service::ServiceParts;
use antiwire_services::DomainLookupError;
use std::net::IpAddr;
use tonic::Status;

impl ServiceParts {
    /// Reads the registration record for one observed hostname. Anything
    /// that is not a record comes back as an outcome, not an error.
    pub(super) async fn lookup_domain(
        &self,
        request: antiwire_proto::LookupDomainRequest,
    ) -> antiwire_proto::LookupDomainResponse {
        let found = self
            .services
            .domain_lookup
            .registration(&request.domain)
            .await;
        registration_lookup_to_proto(&found)
    }

    pub(super) async fn lookup_dns_records(
        &self,
        request: antiwire_proto::DnsRecordsRequest,
    ) -> Result<antiwire_proto::DnsRecordsResponse, Status> {
        let address = request.address.trim().parse::<IpAddr>().ok();
        let lookup = self
            .services
            .domain_lookup
            .dns_records(&request.host, &request.domain, address)
            .await
            .map_err(lookup_status)?;
        Ok(records_to_proto(lookup))
    }

    pub(super) async fn get_seen_subdomains(
        &self,
        request: antiwire_proto::SeenSubdomainsRequest,
    ) -> Result<antiwire_proto::SeenSubdomainsResponse, Status> {
        let seen = self
            .services
            .domain_lookup
            .seen_subdomains(&request.host, &request.domain)
            .await
            .map_err(lookup_status)?;
        Ok(seen_subdomains_to_proto(seen))
    }

    pub(super) async fn search_certificates(
        &self,
        request: antiwire_proto::CertificateSearchRequest,
    ) -> Result<antiwire_proto::CertificateSearchResponse, Status> {
        let lookup = self
            .services
            .domain_lookup
            .certificates(&request.host, &request.domain)
            .await
            .map_err(lookup_status)?;
        Ok(certificate_lookup_to_proto(lookup))
    }
}

fn lookup_status(error: DomainLookupError) -> Status {
    match error {
        DomainLookupError::NotAHostname(message) => Status::invalid_argument(message),
        DomainLookupError::NoResolver(message) => Status::failed_precondition(message),
        DomainLookupError::Store(_) | DomainLookupError::Interrupted(_) => internal(error),
    }
}
