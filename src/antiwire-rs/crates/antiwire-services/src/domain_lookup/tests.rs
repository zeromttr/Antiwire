use super::DomainLookupService;
use crate::lookup_fakes::LookupHarness;

#[tokio::test]
async fn a_registration_is_saved_only_when_the_setting_is_on() {
    for save_domain_lookups in [false, true] {
        let h = LookupHarness::new(0.0);
        h.configure("", save_domain_lookups);
        let lookups = DomainLookupService::new(
            &h.context,
            &h.clients,
            antiwire_dns::UpstreamAddresses::default(),
        );

        let found = lookups.registration(" example.com ").await.expect("record");

        assert_eq!(found.record.domain, "example.com");
        let saved = h
            .context
            .store
            .get_domain_lookup("example.com")
            .expect("read");
        assert_eq!(saved.is_some(), save_domain_lookups);
        if let Some(saved) = saved {
            assert_eq!(saved.source, "rdap");
            assert_eq!(saved.fetched_at, found.fetched_at);
        }
    }
}

#[tokio::test]
async fn a_lookup_that_finds_nothing_saves_nothing() {
    let h = LookupHarness::new(0.0);
    h.configure("", true);
    let lookups = DomainLookupService::new(
        &h.context,
        &h.clients,
        antiwire_dns::UpstreamAddresses::default(),
    );

    assert!(matches!(
        lookups.registration("unregistered.example").await,
        Err(antiwire_lookup::Error::NotFound(_))
    ));
    assert!(
        h.context
            .store
            .get_domain_lookup("unregistered.example")
            .expect("read")
            .is_none()
    );
}
