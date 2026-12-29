//! Outside services that answer from memory, for tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use antiwire_ai::{AdvancedAssessment, DomainAssessment, RegistrationEvidence};
use antiwire_lookup::{Registration, test_support::registration};

use antiwire_store::{DaemonSetting, SecretBytes};

use crate::context::ServiceContext;
use crate::lookup_clients::{CertificateLog, ClassifierSource, LookupClients, RegistryClient};

/// A registry that knows one record, for whatever name is asked.
pub(crate) struct FakeRegistry {
    pub(crate) calls: AtomicUsize,
}

impl FakeRegistry {
    pub(crate) fn lookup(&self, domain: &str) -> Result<Registration, antiwire_lookup::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if domain == "unregistered.example" {
            return Err(antiwire_lookup::Error::NotFound(domain.to_owned()));
        }
        Ok(registration(domain))
    }
}

/// Scores every domain as advertising, with the given probability.
#[derive(Clone, Copy)]
pub(crate) struct FakeClassifier(pub(crate) f64);

impl FakeClassifier {
    pub(crate) fn classify(self, domain: &str) -> DomainAssessment {
        assessment(domain, self.0)
    }

    pub(crate) fn classify_advanced(self, evidence: &RegistrationEvidence) -> AdvancedAssessment {
        AdvancedAssessment {
            assessment: assessment(&evidence.domain, self.0),
            newly_registered: 0.9,
            registry_hold: 0.0,
            hidden_registrant: f64::from(u8::from(evidence.redacted)),
            abusive_registrar: 0.0,
        }
    }
}

fn assessment(domain: &str, advertising: f64) -> DomainAssessment {
    DomainAssessment {
        domain: domain.to_owned(),
        model: "fake".to_owned(),
        advertising,
        tracking: 0.0,
        telemetry: 0.0,
        analytics: 0.0,
        malicious: 0.0,
        security_fraud: 0.0,
        cryptomining: 0.0,
        tunnel: 0.0,
    }
}

/// A context over a fresh store, and fake outside services.
pub(crate) struct LookupHarness {
    pub(crate) context: ServiceContext,
    pub(crate) registry: Arc<FakeRegistry>,
    pub(crate) clients: LookupClients,
    // Last, so the store's files close before the directory is removed.
    _dir: tempfile::TempDir,
}

impl LookupHarness {
    pub(crate) fn new(advertising: f64) -> Self {
        let dir = antiwire_store::test_support::tempdir().expect("temp dir");
        let context = crate::test_support::temp_context(dir.path(), 4);
        let registry = Arc::new(FakeRegistry {
            calls: AtomicUsize::new(0),
        });
        let clients = LookupClients {
            registry: RegistryClient::Fake(Arc::clone(&registry)),
            certificates: CertificateLog::Unavailable,
            classifiers: ClassifierSource::Fake(FakeClassifier(advertising)),
            registration_dates: antiwire_dns::RegistrationDates::official(Arc::new(
                antiwire_lookup::Lookup::new().expect("lookup client"),
            )),
        };
        Self {
            _dir: dir,
            context,
            registry,
            clients,
        }
    }

    /// Saves an API key, and whether registration records are kept.
    pub(crate) fn configure(&self, api_key: &str, save_domain_lookups: bool) {
        self.context
            .settings
            .modify(|saved| {
                Ok(DaemonSetting {
                    ai_api_key: SecretBytes::from_string(api_key.to_owned()),
                    save_domain_lookups,
                    ..saved.clone()
                })
            })
            .expect("save settings");
    }

    pub(crate) fn registry_calls(&self) -> usize {
        self.registry.calls.load(Ordering::SeqCst)
    }
}
