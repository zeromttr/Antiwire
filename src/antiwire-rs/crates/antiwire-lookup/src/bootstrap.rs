//! IANA RDAP bootstrap (`https://data.iana.org/rdap/dns.json`).

use std::collections::{HashMap, HashSet};

use antiwire_http::Url;
use parking_lot::RwLock;
use serde::Deserialize;

use crate::error::Error;

/// HTTPS RDAP base URLs keyed by the lowercase suffix IANA published.
pub(crate) type Services = HashMap<String, String>;

#[derive(Deserialize)]
struct BootstrapFile {
    #[serde(default)]
    services: Vec<Vec<Vec<String>>>,
}

/// Parses the IANA bootstrap document into suffix → HTTPS base URL.
///
/// HTTP URLs are skipped. The first HTTPS URL for a suffix wins.
pub(crate) fn parse_bootstrap(body: &str) -> Result<Services, Error> {
    let file: BootstrapFile = serde_json::from_str(body).map_err(|_| Error::Malformed)?;
    let mut services = Services::new();
    for service in file.services {
        let (Some(suffixes), Some(urls)) = (service.first(), service.get(1)) else {
            continue;
        };
        let Some(base) = urls.iter().find(|url| url.starts_with("https://")) else {
            continue;
        };
        for suffix in suffixes {
            let suffix = suffix.trim().trim_start_matches('.').to_ascii_lowercase();
            if suffix.is_empty() {
                continue;
            }
            services.entry(suffix).or_insert_with(|| base.clone());
        }
    }
    Ok(services)
}

/// The hosts IANA names as a registry's RDAP or WHOIS server, as far as
/// lookups have learned them.
#[derive(Default)]
pub(crate) struct RegistryServers(RwLock<HashSet<String>>);

impl RegistryServers {
    pub(crate) fn add_rdap(&self, services: &Services) {
        let hosts = services
            .values()
            .filter_map(|base| Some(Url::parse(base).ok()?.host_str()?.to_owned()));
        self.0.write().extend(hosts);
    }

    pub(crate) fn add_whois(&self, host: String) {
        self.0.write().insert(host);
    }

    pub(crate) fn contains(&self, host: &str) -> bool {
        self.0.read().contains(host)
    }
}

/// Longest published suffix of `domain`, and its RDAP base URL.
pub(crate) fn match_service<'a>(services: &'a Services, domain: &str) -> Option<&'a str> {
    let mut suffix = domain;
    loop {
        if let Some(base) = services.get(suffix) {
            return Some(base);
        }
        suffix = suffix.split_once('.')?.1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
        "services": [
            [["uk"], ["https://rdap.nominet.uk/uk/"]],
            [["co.uk"], ["https://rdap.nominet.uk/co.uk/"]],
            [["com", "net"], ["http://insecure.example/", "https://rdap.verisign.com/com/v1/"]],
            [["example"], ["http://insecure.example/only"]]
        ]
    }"#;

    #[test]
    fn keeps_the_first_https_url_and_prefers_the_longest_suffix() {
        let services = parse_bootstrap(SAMPLE).unwrap();
        assert_eq!(
            match_service(&services, "example.com"),
            Some("https://rdap.verisign.com/com/v1/")
        );
        assert_eq!(
            match_service(&services, "example.co.uk"),
            Some("https://rdap.nominet.uk/co.uk/")
        );
        assert_eq!(
            match_service(&services, "www.example.net"),
            Some("https://rdap.verisign.com/com/v1/")
        );
        assert!(match_service(&services, "only.example").is_none());
    }

    #[test]
    fn only_the_hosts_iana_names_are_registry_servers() {
        let servers = RegistryServers::default();
        assert!(!servers.contains("rdap.nominet.uk"), "nothing learned yet");

        servers.add_rdap(&parse_bootstrap(SAMPLE).unwrap());
        servers.add_whois("whois.nic.example".to_owned());
        for host in ["rdap.nominet.uk", "rdap.verisign.com", "whois.nic.example"] {
            assert!(servers.contains(host), "{host}");
        }
        for host in [
            "nominet.uk",
            "a.rdap.nominet.uk",
            "rdap.attacker.com",
            "insecure.example",
        ] {
            assert!(!servers.contains(host), "{host}");
        }
    }
}
