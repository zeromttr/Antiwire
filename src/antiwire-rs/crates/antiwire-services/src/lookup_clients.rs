//! The outside services the domain inspector and the AI review ask: the
//! registries, the Certificate Transparency index, and the classifier.
//!
//! Each is an enum rather than a trait object: production has one service of
//! each kind, and tests add a variant that answers from memory.

use std::sync::{Arc, OnceLock};

use antiwire_ai::{
    AdvancedAssessment, AiBackend, Connection, DomainAssessment, RegistrationEvidence,
};
use antiwire_dns::RegistrationDates;
use antiwire_lookup::{CertificateSearch, CertificateSearchResult, Lookup, Registration};

#[cfg(test)]
use crate::lookup_fakes::{FakeClassifier, FakeRegistry};

/// Reads a domain's official registration record.
#[derive(Clone)]
pub(crate) enum RegistryClient {
    Online(Arc<Lookup>),
    #[cfg(test)]
    Fake(Arc<FakeRegistry>),
}

impl RegistryClient {
    /// Why no record came back: not found, rate limited, no authority for
    /// the TLD, or the registry could not be reached or read.
    pub(crate) async fn lookup(
        &self,
        domain: &str,
    ) -> Result<Registration, antiwire_lookup::Error> {
        match self {
            Self::Online(lookup) => lookup.lookup(domain).await,
            #[cfg(test)]
            Self::Fake(registry) => registry.lookup(domain),
        }
    }
}

/// Lists the hostnames on a domain's logged TLS certificates.
#[derive(Clone)]
pub(crate) enum CertificateLog {
    Online(Arc<CertificateSearch>),
    /// An index that answers nothing.
    #[cfg(test)]
    Unavailable,
}

impl CertificateLog {
    /// Fails as [`CertificateSearch::search`] does.
    pub(crate) async fn search(
        &self,
        domain: &str,
    ) -> Result<CertificateSearchResult, antiwire_lookup::Error> {
        match self {
            Self::Online(search) => search.search(domain).await,
            #[cfg(test)]
            Self::Unavailable => Err(antiwire_lookup::Error::RateLimited),
        }
    }
}

/// Scores a domain against the AI categories.
pub(crate) enum DomainClassifier {
    Online(AiBackend),
    #[cfg(test)]
    Fake(FakeClassifier),
}

impl DomainClassifier {
    /// Fails as [`AiBackend::classify_domain`] does.
    pub(crate) async fn classify(
        &self,
        domain: &str,
    ) -> Result<DomainAssessment, antiwire_ai::Error> {
        match self {
            Self::Online(backend) => backend.classify_domain(domain).await,
            #[cfg(test)]
            Self::Fake(fake) => Ok(fake.classify(domain)),
        }
    }

    /// The category scores plus the registration signals. Fails as
    /// [`AiBackend::classify_domain_advanced`] does.
    pub(crate) async fn classify_advanced(
        &self,
        evidence: &RegistrationEvidence,
    ) -> Result<AdvancedAssessment, antiwire_ai::Error> {
        match self {
            Self::Online(backend) => backend.classify_domain_advanced(evidence).await,
            #[cfg(test)]
            Self::Fake(fake) => Ok(fake.classify_advanced(evidence)),
        }
    }
}

/// Builds a classifier for the saved API key, which the user can change at
/// any time.
#[derive(Clone)]
pub(crate) enum ClassifierSource {
    /// The `TypeSafe` backend, bounded like background classification and
    /// never retried. The connection pool is built on first use and kept, so
    /// a classifier for a new key does not set up TLS again.
    TypeSafe(Arc<OnceLock<Connection>>),
    #[cfg(test)]
    Fake(FakeClassifier),
}

impl ClassifierSource {
    /// Fails when no client can be built for `api_key`.
    pub(crate) fn connect(&self, api_key: &str) -> Result<DomainClassifier, antiwire_ai::Error> {
        match self {
            Self::TypeSafe(connection) => {
                let connection = if let Some(connection) = connection.get() {
                    connection
                } else {
                    let built = Connection::new()?;
                    connection.get_or_init(|| built)
                };
                let backend = AiBackend::connect(
                    connection,
                    api_key,
                    antiwire_tuning::DNS_AI_BACKGROUND_TIMEOUT,
                )?;
                Ok(DomainClassifier::Online(backend))
            }
            #[cfg(test)]
            Self::Fake(fake) => Ok(DomainClassifier::Fake(*fake)),
        }
    }
}

/// Every outside service, built once so their caches (the IANA bootstrap
/// among them) last for the daemon's lifetime.
#[derive(Clone)]
pub struct LookupClients {
    pub(crate) registry: RegistryClient,
    pub(crate) certificates: CertificateLog,
    pub(crate) classifiers: ClassifierSource,
    /// Registration dates for the resolver's new-domain block.
    pub(crate) registration_dates: RegistrationDates,
}

impl LookupClients {
    /// The real services.
    ///
    /// # Errors
    ///
    /// When an HTTP client cannot be built.
    pub fn online() -> Result<Self, antiwire_lookup::Error> {
        // One registry client, so the record inspector and the resolver
        // share its cached IANA bootstrap, and crt.sh shares its HTTP pool.
        let registry = Arc::new(Lookup::new()?);
        let certificates = Arc::new(CertificateSearch::with_client(registry.http_client()));
        Ok(Self {
            registration_dates: RegistrationDates::official(Arc::clone(&registry)),
            registry: RegistryClient::Online(registry),
            certificates: CertificateLog::Online(certificates),
            classifiers: ClassifierSource::TypeSafe(Arc::default()),
        })
    }
}
