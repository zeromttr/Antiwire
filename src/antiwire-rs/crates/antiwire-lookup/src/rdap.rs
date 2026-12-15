//! RDAP domain documents (RFC 9083).

use serde::{Deserialize, de::IgnoredAny};
use time::format_description::well_known::Rfc3339;
use time::{Date, OffsetDateTime};

use crate::error::Error;
use crate::record::{DsRecord, NameserverAddresses, Registration, Source};

/// `{base}/domain/{name}`, with one slash between the base and `domain`.
pub(crate) fn domain_url(base: &str, domain: &str) -> String {
    format!("{}/domain/{domain}", base.trim_end_matches('/'))
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Document {
    error_code: Option<ErrorCode>,
    ldh_name: String,
    handle: Option<String>,
    unicode_name: Option<String>,
    port43: Option<String>,
    links: Vec<Link>,
    status: Vec<String>,
    entities: Vec<Entity>,
    events: Vec<Event>,
    nameservers: Vec<Server>,
    redacted: Vec<IgnoredAny>,
    #[serde(rename = "secureDNS")]
    secure_dns: Security,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Link {
    rel: String,
    href: String,
    #[serde(rename = "type")]
    kind: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Event {
    event_action: String,
    event_date: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Server {
    ldh_name: String,
    ip_addresses: Addresses,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Addresses {
    v4: Vec<String>,
    v6: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Security {
    delegation_signed: Option<bool>,
    ds_data: Vec<DsData>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct DsData {
    key_tag: Option<u64>,
    algorithm: Option<u64>,
    digest_type: Option<u64>,
    digest: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Entity {
    roles: Vec<String>,
    entities: Vec<Entity>,
    public_ids: Vec<PublicId>,
    links: Vec<Link>,
    vcard_array: Option<(IgnoredAny, Vec<Property>)>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct PublicId {
    #[serde(rename = "type")]
    kind: String,
    identifier: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Parameters {
    cc: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ErrorCode {
    Number(u64),
    Text(String),
}

// A multi-valued jCard extension may have more than four elements.
#[derive(Deserialize)]
#[serde(untagged)]
enum Property {
    Entry(CardEntry),
    Extension(IgnoredAny),
}

type CardEntry = (String, Parameters, IgnoredAny, CardValue);
#[derive(Deserialize)]
#[serde(untagged)]
enum CardValue {
    Text(String),
    Parts(Vec<CardPart>),
    Other(IgnoredAny),
}
#[derive(Deserialize)]
#[serde(untagged)]
enum CardPart {
    Text(String),
    Other(IgnoredAny),
}
impl CardPart {
    fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Other(_) => None,
        }
    }
}

fn clean(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn server_names(servers: Vec<Server>) -> (Vec<String>, Vec<NameserverAddresses>) {
    let mut nameservers = Vec::new();
    let mut nameserver_addresses = Vec::new();
    for server in servers {
        let name = server.ldh_name.trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        let ips = server.ip_addresses;
        let addresses: Vec<_> = ips
            .v4
            .iter()
            .chain(&ips.v6)
            .filter_map(|ip| clean(ip))
            .collect();
        if !addresses.is_empty() {
            nameserver_addresses.push(NameserverAddresses {
                name: name.clone(),
                addresses,
            });
        }
        nameservers.push(name);
    }
    (nameservers, nameserver_addresses)
}

fn read_document(body: &str, queried: &str) -> Result<(Document, String), Error> {
    let value: Document = serde_json::from_str(body).map_err(|_| Error::Malformed)?;
    if let Some(code) = &value.error_code {
        let missing = match code {
            ErrorCode::Number(n) => *n == 404,
            ErrorCode::Text(text) => text.parse::<u64>() == Ok(404),
        };
        return Err(if missing {
            Error::NotFound(queried.to_owned())
        } else {
            Error::Malformed
        });
    }
    let domain = value.ldh_name.trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return Err(Error::Malformed);
    }
    Ok((value, domain))
}

/// Reads the registration and its optional registrar referral together.
pub(crate) fn parse_rdap(
    body: &str,
    queried: &str,
    url: &str,
) -> Result<(Registration, Option<String>), Error> {
    let (value, domain) = read_document(body, queried)?;
    let referral = registrar_link(&value.links);
    let entities = &value.entities;
    let registrar = first_role(entities, "registrar");
    let registrant = first_role(entities, "registrant");
    let abuse = registrar
        .and_then(|entity| {
            entity
                .entities
                .iter()
                .find(|nested| has_role(nested, "abuse"))
        })
        .or_else(|| first_role(entities, "abuse"));

    let registrant_name = registrant.and_then(|entity| vcard_text(entity, "fn"));
    let registrant_organization = registrant.and_then(|entity| vcard_text(entity, "org"));
    let registrant_address = registrant.and_then(vcard_address);
    let redacted = !value.redacted.is_empty() || registrant.is_some_and(entity_has_redactions);

    let (nameservers, nameserver_addresses) = server_names(value.nameservers);
    let event_time = |action: &str| {
        value
            .events
            .iter()
            .find(|event| event.event_action.eq_ignore_ascii_case(action))
            .and_then(|event| parse_time(&event.event_date))
    };
    Ok((
        Registration {
            domain,
            queried: queried.to_owned(),
            source: Source::Rdap,
            registrar: registrar
                .and_then(|entity| vcard_text(entity, "fn").or_else(|| vcard_text(entity, "org"))),
            registrar_id: registrar.and_then(registrar_id),
            statuses: value
                .status
                .iter()
                .filter_map(|s| clean(s))
                .map(|status| status.to_ascii_lowercase())
                .collect(),
            nameservers,
            registered_at: event_time("registration"),
            expires_at: event_time("expiration"),
            updated_at: event_time("last changed"),
            registrant_name: published(registrant_name),
            registrant_organization: published(registrant_organization),
            redacted,
            dnssec: value.secure_dns.delegation_signed,
            ds_records: value
                .secure_dns
                .ds_data
                .into_iter()
                .filter_map(|item| {
                    Some(DsRecord {
                        key_tag: u32::try_from(item.key_tag?).ok()?,
                        algorithm: u8::try_from(item.algorithm?).ok()?,
                        digest_type: u8::try_from(item.digest_type?).ok()?,
                        digest: item.digest?.trim().to_ascii_uppercase(),
                    })
                })
                .collect(),
            nameserver_addresses,
            handle: value.handle.as_deref().and_then(clean),
            unicode_name: value
                .unicode_name
                .as_deref()
                .and_then(clean)
                .map(|name| name.trim_end_matches('.').to_owned())
                .filter(|name| !name.eq_ignore_ascii_case(&value.ldh_name)),
            registrar_url: registrar.and_then(|entity| {
                link(entity, "about")
                    .or_else(|| vcard_text(entity, "url"))
                    .and_then(|url| web_url(&url))
            }),
            registrar_country: registrar.and_then(vcard_address).and_then(|a| a.country),
            whois_server: value.port43.as_deref().and_then(clean),
            abuse_email: published(abuse.and_then(|entity| vcard_text(entity, "email"))),
            abuse_phone: published(abuse.and_then(|entity| vcard_text(entity, "tel")))
                .map(|tel| tel.trim_start_matches("tel:").to_owned()),
            abuse_url: abuse
                .and_then(|entity| vcard_text(entity, "contact-uri"))
                .and_then(|url| web_url(&url)),
            registrant_country: registrant_address.as_ref().and_then(|a| a.country.clone()),
            registrant_region: registrant_address.and_then(|a| a.region),
            registrant_contact_url: registrant
                .and_then(|entity| vcard_text(entity, "contact-uri"))
                .and_then(|url| web_url(&url)),
            registrar_expires_at: event_time("registrar expiration"),
            transferred_at: event_time("transfer"),
            database_updated_at: event_time("last update of RDAP database"),
            registry_source: Some(url.to_owned()),
            registrar_source: None,
        },
        referral,
    ))
}

/// The registrar's own RDAP record for this domain, linked from the registry's.
///
/// Thin registries publish it as a `related` link; only an HTTPS URL for a
/// domain object is followed.
fn registrar_link(links: &[Link]) -> Option<String> {
    links.iter().find_map(|item| {
        let rel = &item.rel;
        let href = item.href.trim();
        let rdap_type = item
            .kind
            .as_deref()
            .is_none_or(|kind| kind.contains("rdap") || kind.contains("json"));
        (rel.eq_ignore_ascii_case("related")
            && rdap_type
            && href.starts_with("https://")
            && href.to_ascii_lowercase().contains("/domain/"))
        .then(|| href.to_owned())
    })
}

fn link(entity: &Entity, rel: &str) -> Option<String> {
    entity
        .links
        .iter()
        .find(|item| item.rel.eq_ignore_ascii_case(rel))
        .map(|item| item.href.clone())
}

/// A web address a person can open; anything but `http`/`https` is dropped.
pub(crate) fn web_url(text: &str) -> Option<String> {
    let text = text.trim();
    let lower = text.to_ascii_lowercase();
    let url = if lower.starts_with("https://") || lower.starts_with("http://") {
        text.to_owned()
    } else if !text.is_empty() && !text.contains([' ', ':', '@']) && text.contains('.') {
        format!("https://{text}")
    } else {
        return None;
    };
    (!url.contains(char::is_whitespace)).then_some(url)
}

fn first_role<'a>(entities: &'a [Entity], role: &str) -> Option<&'a Entity> {
    entities
        .iter()
        .chain(entities.iter().flat_map(|entity| &entity.entities))
        .find(|entity| has_role(entity, role))
}
fn has_role(entity: &Entity, role: &str) -> bool {
    entity.roles.iter().any(|r| r.eq_ignore_ascii_case(role))
}
fn registrar_id(entity: &Entity) -> Option<String> {
    entity
        .public_ids
        .iter()
        .find(|id| id.kind.eq_ignore_ascii_case("IANA Registrar ID"))
        .and_then(|id| id.identifier.clone())
}
fn vcard_entries(entity: &Entity) -> impl Iterator<Item = &CardEntry> {
    entity
        .vcard_array
        .iter()
        .flat_map(|(_, entries)| entries)
        .filter_map(|property| match property {
            Property::Entry(entry) => Some(entry),
            Property::Extension(_) => None,
        })
}

fn vcard_text(entity: &Entity, key: &str) -> Option<String> {
    vcard_entries(entity).find_map(|(name, _, _, value)| match value {
        CardValue::Text(text) if name.eq_ignore_ascii_case(key) => clean(text),
        _ => None,
    })
}

/// The coarse part of a vCard address: country and region. The street,
/// city and postcode are never read.
struct Address {
    country: Option<String>,
    region: Option<String>,
}

fn vcard_address(entity: &Entity) -> Option<Address> {
    let (_, params, _, value) =
        vcard_entries(entity).find(|(name, ..)| name.eq_ignore_ascii_case("adr"))?;
    let code = params.cc.as_ref().map(|s| s.trim().to_ascii_uppercase());
    let part = |index: usize| match value {
        CardValue::Parts(parts) => {
            published(parts.get(index).and_then(CardPart::text).and_then(clean))
        }
        _ => None,
    };
    let address = Address {
        country: published(code.filter(|code| !code.is_empty())).or_else(|| part(6)),
        region: part(4),
    };
    (address.country.is_some() || address.region.is_some()).then_some(address)
}

/// True when any vCard value on the entity is marked as withheld.
fn entity_has_redactions(entity: &Entity) -> bool {
    vcard_entries(entity).any(|(_, _, _, value)| match value {
        CardValue::Text(text) => is_redacted(Some(text)),
        CardValue::Parts(parts) => parts.iter().any(|part| is_redacted(part.text())),
        CardValue::Other(_) => false,
    })
}

/// True for the placeholders registries publish in place of withheld data.
pub(crate) fn is_redacted(value: Option<&str>) -> bool {
    value.is_some_and(|text| {
        let text = text.to_ascii_lowercase();
        [
            "redacted",
            "for privacy",
            "privacy service",
            "not disclosed",
            "withheld",
            "data protected",
            "gdpr masked",
        ]
        .iter()
        .any(|marker| text.contains(marker))
    })
}

/// `None` for a value the source marked as withheld.
pub(crate) fn published(value: Option<String>) -> Option<String> {
    value.filter(|text| !is_redacted(Some(text)))
}

pub(crate) fn parse_time(text: &str) -> Option<OffsetDateTime> {
    let text = text.trim();
    if let Ok(parsed) = OffsetDateTime::parse(text, &Rfc3339) {
        return Some(parsed);
    }
    if let Some((date, time)) = text.split_once(' ') {
        let candidate = if time.ends_with('Z') || time.contains('+') || time.contains('-') {
            format!("{date}T{time}")
        } else {
            format!("{date}T{time}Z")
        };
        if let Ok(parsed) = OffsetDateTime::parse(&candidate, &Rfc3339) {
            return Some(parsed);
        }
    }
    let date_only = text.get(..10)?;
    let date = Date::parse(
        date_only,
        time::macros::format_description!("[year]-[month]-[day]"),
    )
    .ok()?;
    Some(date.midnight().assume_utc())
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://rdap.verisign.com/com/v1/domain/example.com";

    const SAMPLE: &str = r#"{
        "ldhName": "EXAMPLE.COM",
        "handle": "2336799_DOMAIN_COM-VRSN",
        "links": [
            {"rel": "self", "href": "https://rdap.verisign.com/com/v1/domain/EXAMPLE.COM"},
            {"rel": "related", "type": "application/rdap+json",
             "href": "https://rdap.registrar.example/rdap/domain/EXAMPLE.COM"}
        ],
        "status": ["client delete prohibited", "client transfer prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2026-08-14T08:01:43Z"},
            {"eventAction": "transfer", "eventDate": "2011-01-05T10:00:00Z"},
            {"eventAction": "last update of RDAP database", "eventDate": "2026-09-23T08:32:35Z"}
        ],
        "entities": [{
            "roles": ["registrar"],
            "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
            "links": [{"rel": "about", "href": "http://www.iana.org"}],
            "vcardArray": ["vcard", [
                ["fn", {}, "text", "RESERVED-Internet Assigned Numbers Authority"]
            ]],
            "entities": [{
                "roles": ["abuse"],
                "vcardArray": ["vcard", [
                    ["fn", {}, "text", ""],
                    ["tel", {"type": "voice"}, "uri", "tel:+1.3108239358"],
                    ["email", {}, "text", "abuse@iana.org"]
                ]]
            }]
        }],
        "nameservers": [
            {"ldhName": "ELLIOTT.NS.CLOUDFLARE.COM",
             "ipAddresses": {"v4": ["192.0.2.53"], "v6": ["2001:db8::53"]}},
            {"ldhName": "HERA.NS.CLOUDFLARE.COM"}
        ],
        "secureDNS": {"delegationSigned": true, "dsData": [
            {"keyTag": 370, "algorithm": 13, "digestType": 2,
             "digest": "be74359954660069d5c63d200c39f5603827d7dd02b56f120ee9f3a86764247c"}
        ]},
        "redacted": []
    }"#;

    /// Registrar record, trimmed from a real thick-registrar response.
    const REGISTRAR: &str = r#"{
        "ldhName": "example.com",
        "port43": "whois.registrar.example",
        "events": [
            {"eventAction": "registrar expiration", "eventDate": "2027-08-14T07:00:00.000+00:00"},
            {"eventAction": "registration", "eventDate": "1995-08-14T07:00:00.000+00:00"}
        ],
        "entities": [
            {"roles": ["registrant"], "vcardArray": ["vcard", [
                ["contact-uri", {}, "uri", "https://domains.registrar.example/contact/example.com"],
                ["fn", {}, "text", "REDACTED REGISTRANT"],
                ["org", {"type": "work"}, "text", "Example Org LLC"],
                ["adr", {"cc": "US"}, "text",
                    ["", "", "REDACTED FOR PRIVACY", "REDACTED FOR PRIVACY", "CA", "REDACTED FOR PRIVACY", ""]],
                ["tel", {"type": "voice"}, "text", "REDACTED FOR PRIVACY"],
                ["email", {}, "text", "REDACTED FOR PRIVACY"]
            ]]},
            {"roles": ["registrar"], "vcardArray": ["vcard", [
                ["org", {"type": "work"}, "text", "Registrar Inc."],
                ["adr", {"cc": "us"}, "text", ["", "", "1 Main St", "Town", "ID", "83646", ""]]
            ]], "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [
                ["contact-uri", {"type": "work"}, "uri", "https://registrar.example/abuse-report"]
            ]]}]}
        ]
    }"#;

    #[test]
    fn reads_the_registry_record() {
        let (record, _) = parse_rdap(SAMPLE, "www.example.com", URL).unwrap();
        assert_eq!(record.domain, "example.com");
        assert_eq!(record.queried, "www.example.com");
        assert_eq!(record.source, Source::Rdap);
        assert_eq!(
            record.registrar.as_deref(),
            Some("RESERVED-Internet Assigned Numbers Authority")
        );
        assert_eq!(record.registrar_id.as_deref(), Some("376"));
        assert_eq!(
            record.statuses,
            ["client delete prohibited", "client transfer prohibited"]
        );
        assert_eq!(
            record.nameservers,
            ["elliott.ns.cloudflare.com", "hera.ns.cloudflare.com"]
        );
        assert_eq!(
            record.registered_at.unwrap().date().to_string(),
            "1995-08-14"
        );
        assert_eq!(record.expires_at.unwrap().date().to_string(), "2027-08-13");
        assert_eq!(record.dnssec, Some(true));
        assert!(!record.redacted);
    }

    #[test]
    fn reads_the_registry_extras() {
        let (record, referral) = parse_rdap(SAMPLE, "example.com", URL).unwrap();
        assert_eq!(record.handle.as_deref(), Some("2336799_DOMAIN_COM-VRSN"));
        assert_eq!(record.registrar_url.as_deref(), Some("http://www.iana.org"));
        assert_eq!(record.abuse_email.as_deref(), Some("abuse@iana.org"));
        assert_eq!(record.abuse_phone.as_deref(), Some("+1.3108239358"));
        assert_eq!(
            record.transferred_at.unwrap().date().to_string(),
            "2011-01-05"
        );
        assert_eq!(
            record.database_updated_at.unwrap().date().to_string(),
            "2026-09-23"
        );
        assert_eq!(
            record.ds_records,
            [DsRecord {
                key_tag: 370,
                algorithm: 13,
                digest_type: 2,
                digest: "BE74359954660069D5C63D200C39F5603827D7DD02B56F120EE9F3A86764247C"
                    .to_owned(),
            }]
        );
        assert_eq!(
            record.nameserver_addresses,
            [NameserverAddresses {
                name: "elliott.ns.cloudflare.com".to_owned(),
                addresses: vec!["192.0.2.53".to_owned(), "2001:db8::53".to_owned()],
            }]
        );
        assert_eq!(record.registry_source.as_deref(), Some(URL));
        assert_eq!(
            referral.as_deref(),
            Some("https://rdap.registrar.example/rdap/domain/EXAMPLE.COM")
        );
    }

    #[test]
    fn the_registrar_record_adds_registrant_details_but_never_personal_contacts() {
        let (registry, _) = parse_rdap(SAMPLE, "example.com", URL).unwrap();
        let registrar_url = "https://rdap.registrar.example/rdap/domain/EXAMPLE.COM";
        let (registrar, _) = parse_rdap(REGISTRAR, "example.com", registrar_url).unwrap();
        assert_eq!(
            registrar.registrant_name, None,
            "a redacted name is dropped"
        );
        assert!(registrar.redacted);

        let merged = registry.merge_registrar(registrar);
        assert_eq!(
            merged.registrant_organization.as_deref(),
            Some("Example Org LLC")
        );
        assert_eq!(merged.registrant_country.as_deref(), Some("US"));
        assert_eq!(merged.registrant_region.as_deref(), Some("CA"));
        assert_eq!(
            merged.registrant_contact_url.as_deref(),
            Some("https://domains.registrar.example/contact/example.com")
        );
        assert_eq!(merged.registrar_country.as_deref(), Some("US"));
        assert_eq!(
            merged.whois_server.as_deref(),
            Some("whois.registrar.example")
        );
        assert_eq!(
            merged.abuse_url.as_deref(),
            Some("https://registrar.example/abuse-report")
        );
        assert_eq!(
            merged.registrar_expires_at.unwrap().date().to_string(),
            "2027-08-14"
        );
        // Registry facts win.
        assert_eq!(merged.expires_at.unwrap().date().to_string(), "2027-08-13");
        assert_eq!(merged.abuse_email.as_deref(), Some("abuse@iana.org"));
        assert_eq!(merged.handle.as_deref(), Some("2336799_DOMAIN_COM-VRSN"));
        assert_eq!(merged.registry_source.as_deref(), Some(URL));
        assert_eq!(merged.registrar_source.as_deref(), Some(registrar_url));
    }

    #[test]
    fn only_https_domain_links_are_followed() {
        let plain =
            r#"{"links": [{"rel": "related", "href": "http://rdap.example/domain/a.com"}]}"#;
        let other = r#"{"links": [{"rel": "related", "href": "https://rdap.example/entity/1"}]}"#;
        let html = r#"{"links": [{"rel": "related", "type": "text/html",
            "href": "https://rdap.example/domain/a.com"}]}"#;
        for body in [plain, other, html] {
            let document: Document = serde_json::from_str(body).unwrap();
            assert_eq!(registrar_link(&document.links), None);
        }
    }

    #[test]
    fn only_web_addresses_are_kept_as_links() {
        assert_eq!(
            web_url("www.example.com").as_deref(),
            Some("https://www.example.com")
        );
        assert_eq!(web_url("javascript:alert(1)"), None);
        assert_eq!(web_url("mailto:a@example.com"), None);
    }

    #[test]
    fn extra_card_values_do_not_discard_the_registration() {
        let body = r#"{"ldhName":"example.com","entities":[{"roles":["registrant"],
        "vcardArray":["vcard",[["categories",{},"text","a","b"],["fn",{},"text","Example"]]]}]}"#;
        let (record, link) = parse_rdap(body, "example.com", URL).unwrap();
        assert_eq!(record.registrant_name.as_deref(), Some("Example"));
        assert!(link.is_none());
    }

    #[test]
    fn an_error_document_is_not_a_registration() {
        let body = r#"{"errorCode": 404, "title": "Not Found"}"#;
        assert!(matches!(
            parse_rdap(body, "missing.example", URL),
            Err(Error::NotFound(_))
        ));
    }

    #[test]
    fn joins_the_domain_path_once() {
        assert_eq!(
            domain_url("https://rdap.verisign.com/com/v1/", "example.com"),
            "https://rdap.verisign.com/com/v1/domain/example.com"
        );
    }
}
