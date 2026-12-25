//! WHOIS (RFC 3912) against the server IANA refers, then one registrar referral.

use std::time::Duration;

use antiwire_http::Destinations;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::bootstrap::RegistryServers;
use crate::error::Error;
use crate::rdap::{is_redacted, parse_time, published, web_url};
use crate::record::{Registration, Source};

const IANA_WHOIS: &str = "whois.iana.org";
/// Each connect, write and read.
const WHOIS_TIMEOUT: Duration = Duration::from_secs(10);
/// The whole chain: IANA, the registry and the registrar.
const WHOIS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_WHOIS_BYTES: u64 = 64 * 1024;

/// Reads a registration from WHOIS when the TLD has no HTTPS RDAP service,
/// and when an RDAP request fails before the registry answers.
///
/// The server IANA refers to is added to `registry_servers`. The registrar's
/// is not: the registrar picks it, and IANA does not vouch for it.
pub(crate) async fn lookup_whois(
    domain: &str,
    registry_servers: &RegistryServers,
) -> Result<Registration, Error> {
    let deadline = Instant::now() + WHOIS_LOOKUP_TIMEOUT;
    let tld = domain.rsplit('.').next().ok_or(Error::InvalidDomain)?;
    let referral = query(IANA_WHOIS, tld, deadline).await?;
    let server = referred_server(&referral).ok_or_else(|| Error::NoAuthority(tld.to_owned()))?;
    registry_servers.add_whois(server.clone());
    let registry_text = query(&server, domain, deadline).await?;
    let fields = Fields::parse(&registry_text);
    let mut registry = fields.registration(domain)?;
    registry.registry_source = Some(server.clone());
    let Some(registrar_host) = fields.server("registrar whois server") else {
        return Ok(registry);
    };
    if registrar_host.eq_ignore_ascii_case(&server) {
        return Ok(registry);
    }
    let Ok(registrar_text) = query(&registrar_host, domain, deadline).await else {
        return Ok(registry);
    };
    let referred = Fields::parse(&registrar_text);
    let Some(referred_domain) = referred.domain() else {
        return Ok(registry);
    };
    if !referred_domain.eq_ignore_ascii_case(domain) {
        return Ok(registry);
    }
    let Ok(mut registrar) = referred.registration(domain) else {
        return Ok(registry);
    };
    registrar.registry_source = Some(registrar_host);
    Ok(registry.merge_registrar(registrar))
}

/// One WHOIS exchange. Each step gets [`WHOIS_TIMEOUT`], and none runs past `deadline`.
async fn query(host: &str, question: &str, deadline: Instant) -> Result<String, Error> {
    if !valid_host(host) {
        return Err(Error::Transport(format!("refused WHOIS host {host}")));
    }
    let step = || deadline.min(Instant::now() + WHOIS_TIMEOUT);
    let connect = connect_public(host);
    let mut stream = tokio::time::timeout_at(step(), connect)
        .await
        .map_err(|_| Error::Transport(format!("{host} timed out")))??;
    let payload = format!("{question}\r\n");
    tokio::time::timeout_at(step(), stream.write_all(payload.as_bytes()))
        .await
        .map_err(|_| Error::Transport(format!("{host} timed out")))?
        .map_err(|error| Error::Transport(error.to_string()))?;
    let mut limited = stream.take(MAX_WHOIS_BYTES);
    let mut body = Vec::new();
    tokio::time::timeout_at(step(), limited.read_to_end(&mut body))
        .await
        .map_err(|_| Error::Transport(format!("{host} timed out")))?
        .map_err(|error| Error::Transport(error.to_string()))?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Connects to port 43 on `host`, using only its public addresses.
///
/// The registrar server comes from the registry's answer, which the registrar
/// controls, so it must not be able to send this machine to a local service.
async fn connect_public(host: &str) -> Result<TcpStream, Error> {
    let addresses = tokio::net::lookup_host((host, 43))
        .await
        .map_err(|error| Error::Transport(error.to_string()))?;
    let mut last_error = None;
    for address in addresses.filter(|address| Destinations::Public.allows(address.ip())) {
        match TcpStream::connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(Error::Transport(last_error.map_or_else(
        || format!("refused WHOIS host {host}: no public address"),
        |error| error.to_string(),
    )))
}

/// A public WHOIS server name. Local-only names (`localhost`, `*.local`, single
/// labels) are refused before the OS resolver could send them to LLMNR or mDNS.
fn valid_host(host: &str) -> bool {
    Destinations::Public.allows_hostname(host)
        && !host.contains(['/', '\\', ':', '@', ' '])
        && host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// `whois:` line from an IANA TLD referral.
pub(crate) fn referred_server(text: &str) -> Option<String> {
    Fields::parse(text).server("whois")
}

fn host_only(value: &str) -> Option<String> {
    let host = value
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split(['/', ' '])
        .next()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    valid_host(&host).then_some(host)
}

#[derive(Default)]
struct Fields<'a> {
    values: std::collections::HashMap<String, Vec<&'a str>>,
    negative: bool,
    updated: Option<time::OffsetDateTime>,
}

impl<'a> Fields<'a> {
    fn parse(text: &'a str) -> Self {
        let mut fields = Self::default();
        for line in text.lines() {
            if !fields.negative {
                let lower = line.to_ascii_lowercase();
                fields.negative = ["no match", "not found", "no data found", "no entries found"]
                    .iter()
                    .any(|needle| lower.contains(needle));
            }
            let Some((label, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            let label = label
                .trim()
                .trim_start_matches('>')
                .trim()
                .to_ascii_lowercase();
            if label == "last update of whois database" && fields.updated.is_none() {
                fields.updated = parse_time(value.trim_end_matches('<').trim());
            }
            fields.values.entry(label).or_default().push(value);
        }
        fields
    }

    fn all(&self, key: &str) -> impl Iterator<Item = &'a str> {
        self.values.get(key).into_iter().flatten().copied()
    }
    fn first(&self, keys: &[&str]) -> Option<String> {
        keys.iter()
            .find_map(|key| self.all(key).next())
            .map(str::to_owned)
    }
    fn time(&self, keys: &[&str]) -> Option<time::OffsetDateTime> {
        keys.iter()
            .find_map(|key| self.all(key).find_map(parse_time))
    }
    fn domain(&self) -> Option<String> {
        self.first(&["domain name", "domain"])
            .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
            .filter(|name| !name.is_empty())
    }
    fn server(&self, key: &str) -> Option<String> {
        self.all(key).find_map(host_only)
    }

    fn registration(&self, queried: &str) -> Result<Registration, Error> {
        if self.negative && !self.values.contains_key("domain name") {
            return Err(Error::NotFound(queried.to_owned()));
        }
        let domain = self.domain().unwrap_or_else(|| queried.to_owned());
        let registrant_name = published(self.first(&["registrant name"]));
        let registrant_organization = published(
            self.first(&["registrant organization", "registrant org"])
                .or_else(|| self.first(&["organisation", "organization"])),
        );
        // Some registrars publish a contact form URL where the email would be.
        let registrant_contact_url = self
            .first(&["registrant email", "registrant contact"])
            .filter(|value| value.to_ascii_lowercase().starts_with("http"))
            .and_then(|url| web_url(&url));
        let dnssec = self.first(&["dnssec"]).map(|value| {
            let value = value.to_ascii_lowercase();
            value.contains("signed") && !value.contains("unsigned")
        });
        Ok(Registration {
            domain,
            queried: queried.to_owned(),
            source: Source::Whois,
            registrar: self.first(&["registrar"]),
            registrar_id: self.first(&["registrar iana id"]),
            statuses: self
                .all("domain status")
                .filter_map(|status| {
                    let code = status.split_whitespace().next()?.to_ascii_lowercase();
                    (!code.is_empty()).then_some(code)
                })
                .collect(),
            nameservers: self
                .all("name server")
                .chain(self.all("nserver"))
                .filter_map(|server| {
                    let host = server
                        .split_whitespace()
                        .next()?
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    (!host.is_empty()).then_some(host)
                })
                .collect(),
            registered_at: self.time(&["creation date", "created", "registered"]),
            expires_at: self.time(&[
                "registry expiry date",
                "registrar registration expiration date",
                "expiry date",
                "expiration date",
            ]),
            updated_at: self.time(&["updated date", "last updated", "changed"]),
            registrant_name,
            registrant_organization,
            redacted: [
                "registrant name",
                "registrant organization",
                "organisation",
                "organization",
            ]
            .iter()
            .any(|key| self.all(key).any(|value| is_redacted(Some(value)))),
            dnssec,
            ds_records: Vec::new(),
            nameserver_addresses: Vec::new(),
            handle: self.first(&["registry domain id"]),
            unicode_name: None,
            registrar_url: self.first(&["registrar url"]).and_then(|url| web_url(&url)),
            registrar_country: None,
            whois_server: self.first(&["registrar whois server"]),
            abuse_email: published(self.first(&["registrar abuse contact email"])),
            abuse_phone: published(self.first(&["registrar abuse contact phone"])),
            abuse_url: None,
            registrant_country: published(self.first(&["registrant country"])),
            registrant_region: published(
                self.first(&["registrant state/province", "registrant state"]),
            ),
            registrant_contact_url,
            registrar_expires_at: self.time(&["registrar registration expiration date"]),
            transferred_at: None,
            database_updated_at: self.updated,
            registry_source: None,
            registrar_source: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IANA: &str = "\
refer:        whois.verisign-grs.com\n\
whois:        whois.verisign-grs.com\n\
status:       ACTIVE\n";

    const REGISTRY: &str = "\
   Domain Name: EXAMPLE.COM\n\
   Registry Domain ID: 2336799_DOMAIN_COM-VRSN\n\
   Registrar WHOIS Server: whois.iana.org\n\
   Registrar URL: http://res-dom.iana.org\n\
   Registrar Abuse Contact Email: abuse@iana.org\n\
   Registrar Abuse Contact Phone: +1.3108239358\n\
   Updated Date: 2026-08-14T08:01:43Z\n\
   Creation Date: 1995-08-14T04:00:00Z\n\
   Registry Expiry Date: 2027-08-13T04:00:00Z\n\
   Registrar: RESERVED-Internet Assigned Numbers Authority\n\
   Registrar IANA ID: 376\n\
   Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited\n\
   Name Server: ELLIOTT.NS.CLOUDFLARE.COM\n\
   DNSSEC: signedDelegation\n\
>>> Last update of whois database: 2026-09-28T21:45:43Z <<<\n";

    #[test]
    fn reads_an_iana_referral_and_a_registry_record() {
        assert_eq!(
            referred_server(IANA).as_deref(),
            Some("whois.verisign-grs.com")
        );
        let record = Fields::parse(REGISTRY).registration("example.com").unwrap();
        assert_eq!(record.domain, "example.com");
        assert_eq!(record.source, Source::Whois);
        assert_eq!(record.registrar_id.as_deref(), Some("376"));
        assert_eq!(record.statuses, ["clientdeleteprohibited"]);
        assert_eq!(record.nameservers, ["elliott.ns.cloudflare.com"]);
        assert_eq!(
            record.registered_at.unwrap().date().to_string(),
            "1995-08-14"
        );
        assert_eq!(record.dnssec, Some(true));
        assert_eq!(
            Fields::parse(REGISTRY)
                .server("registrar whois server")
                .as_deref(),
            Some("whois.iana.org")
        );
        assert_eq!(record.handle.as_deref(), Some("2336799_DOMAIN_COM-VRSN"));
        assert_eq!(
            record.registrar_url.as_deref(),
            Some("http://res-dom.iana.org")
        );
        assert_eq!(record.abuse_email.as_deref(), Some("abuse@iana.org"));
        assert_eq!(record.abuse_phone.as_deref(), Some("+1.3108239358"));
        assert_eq!(record.whois_server.as_deref(), Some("whois.iana.org"));
        assert_eq!(
            record.database_updated_at.unwrap().date().to_string(),
            "2026-09-28"
        );
    }

    #[test]
    fn registrant_placeholders_are_not_published_values() {
        let text = "\
Domain Name: EXAMPLE.COM\n\
Registrant Name: REDACTED FOR PRIVACY\n\
Registrant Organization: Example Org LLC\n\
Registrant State/Province: CA\n\
Registrant Country: US\n\
Registrant Email: https://domains.registrar.example/contact/example.com\n";
        let record = Fields::parse(text).registration("example.com").unwrap();
        assert_eq!(record.registrant_name, None);
        assert!(record.redacted);
        assert_eq!(
            record.registrant_organization.as_deref(),
            Some("Example Org LLC")
        );
        assert_eq!(record.registrant_region.as_deref(), Some("CA"));
        assert_eq!(record.registrant_country.as_deref(), Some("US"));
        assert_eq!(
            record.registrant_contact_url.as_deref(),
            Some("https://domains.registrar.example/contact/example.com")
        );
    }

    #[tokio::test]
    #[ignore = "queries whois.iana.org and the .com WHOIS server"]
    async fn example_com_whois_comes_from_the_registry() {
        let registry_servers = RegistryServers::default();
        let record = lookup_whois("example.com", &registry_servers)
            .await
            .unwrap();
        assert!(registry_servers.contains("whois.verisign-grs.com"));
        assert_eq!(record.source, Source::Whois);
        assert_eq!(record.domain, "example.com");
        assert_eq!(record.registrar_id.as_deref(), Some("376"));
        assert_eq!(
            record.registered_at.unwrap().date().to_string(),
            "1995-08-14"
        );
    }

    #[test]
    fn a_registrar_referral_does_not_replace_registry_dates() {
        let referral = "\
domain:       EXAMPLE.COM\n\
organisation: Internet Assigned Numbers Authority\n\
created:      1992-01-01\n\
source:       IANA\n";
        let merged = Fields::parse(REGISTRY)
            .registration("example.com")
            .unwrap()
            .merge_registrar(Fields::parse(referral).registration("example.com").unwrap());
        assert_eq!(
            merged.registered_at.unwrap().date().to_string(),
            "1995-08-14"
        );
        assert_eq!(merged.registrar_id.as_deref(), Some("376"));
        assert_eq!(
            merged.registrant_organization.as_deref(),
            Some("Internet Assigned Numbers Authority")
        );
    }

    #[test]
    fn a_negative_reply_is_not_a_registration() {
        assert!(matches!(
            Fields::parse("No match for MISSING.EXAMPLE.\n").registration("missing.example"),
            Err(Error::NotFound(_))
        ));
    }

    #[test]
    fn local_only_whois_names_are_refused() {
        for host in [
            "localhost",
            "whois",
            "printer.local",
            "api.localhost",
            "a..b",
            "",
        ] {
            assert!(!valid_host(host), "{host}");
        }
        assert!(valid_host("whois.verisign-grs.com"));
        assert_eq!(host_only("https://whois.local/"), None);
    }

    /// The regression this guards: a registrar referral naming a local host made
    /// the daemon connect to it.
    #[tokio::test]
    async fn local_whois_hosts_are_refused() {
        for host in ["localhost", "127.0.0.1", "10.0.0.1", "169.254.169.254"] {
            let error = connect_public(host).await.expect_err("refused");
            assert!(
                error.to_string().contains("no public address"),
                "{host}: {error}"
            );
        }
    }
}
