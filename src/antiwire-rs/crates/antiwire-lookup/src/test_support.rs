//! Registration fixtures for lookup consumers.
use crate::{Registration, Source};
use time::macros::datetime;

pub fn registration(domain: &str) -> Registration {
    Registration {
        domain: domain.to_owned(),
        queried: domain.to_owned(),
        source: Source::Rdap,
        registrar: Some("Example Registrar".to_owned()),
        registrar_id: None,
        statuses: vec!["client transfer prohibited".to_owned()],
        nameservers: vec!["a.iana-servers.net".to_owned()],
        registered_at: Some(datetime!(1995-08-14 04:00 UTC)),
        expires_at: None,
        updated_at: None,
        registrant_name: None,
        registrant_organization: None,
        redacted: true,
        dnssec: Some(true),
        ds_records: Vec::new(),
        nameserver_addresses: Vec::new(),
        handle: None,
        unicode_name: None,
        registrar_url: None,
        registrar_country: None,
        whois_server: None,
        abuse_email: None,
        abuse_phone: None,
        abuse_url: None,
        registrant_country: None,
        registrant_region: None,
        registrant_contact_url: None,
        registrar_expires_at: None,
        transferred_at: None,
        database_updated_at: None,
        registry_source: None,
        registrar_source: None,
    }
}
