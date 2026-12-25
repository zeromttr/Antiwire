//! Addresses of public `DoH` resolvers to block so applications cannot bypass
//! the local resolver with their own encrypted DNS.
//!
//! The daemon is itself a `DoH` client, so the addresses its configured
//! upstreams dial are never blocked: a rule matching `1.1.1.1:443` for every
//! process would cut the daemon off from Cloudflare too, and on Windows a block
//! rule cannot be overridden by a per-application allow. Only those addresses
//! are spared. A provider's other services stay blocked, so choosing its family
//! filter does not leave its unfiltered resolver open to other applications.
//!
//! The dialled addresses come from the same endpoint parsing the resolver
//! starts with, and the blocked addresses from the resolver services in
//! `providers`, so neither can drift from what the resolver uses. The address
//! of a custom upstream given by hostname is known only once the resolver has
//! looked it up, so the targets can change while the settings do not.

use std::collections::BTreeSet;
use std::net::IpAddr;

use antiwire_store::DaemonSetting;

use super::dialled_addresses;
use super::providers::{RESOLVER_SERVICES, ResolverService, upstreams_for_settings};

/// Port `DoH` runs on. HTTP/3 `DoH` uses the same port over UDP.
pub const DOH_PORT: u16 = 443;

/// Every resolver service address, without duplicates, sorted.
fn resolver_addresses() -> BTreeSet<&'static str> {
    RESOLVER_SERVICES
        .iter()
        .copied()
        .flat_map(ResolverService::addresses)
        .collect()
}

/// Resolver addresses to block on [`DOH_PORT`], sparing the ones the upstreams
/// of `in_use` dial.
///
/// Pass both the old and new settings while a resolver change is in flight, so
/// neither upstream is blocked until the switch has completed.
#[must_use]
pub fn doh_block_targets(in_use: &[&DaemonSetting]) -> Vec<String> {
    let dialled: Vec<IpAddr> = in_use
        .iter()
        .flat_map(|settings| {
            let (protocol, upstreams) = upstreams_for_settings(settings);
            dialled_addresses(protocol, &upstreams)
        })
        .collect();
    resolver_addresses()
        .into_iter()
        .filter(|address| {
            !address
                .parse::<IpAddr>()
                .is_ok_and(|address| dialled.contains(&address))
        })
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::providers::service_for_host;
    use super::super::resolver::remember;
    use super::super::upstream_host;
    use super::*;
    use crate::dns_name::is_at_or_below;

    fn settings(protocol: &str, provider: &str, custom_url: &str) -> DaemonSetting {
        DaemonSetting {
            dns_protocol: protocol.to_owned(),
            doh_provider: provider.to_owned(),
            doh_custom_url: custom_url.to_owned(),
            ..DaemonSetting::default()
        }
    }

    fn blocks(targets: &[String], ip: &str) -> bool {
        targets.iter().any(|target| target == ip)
    }

    #[test]
    fn every_resolver_address_parses() {
        for address in resolver_addresses() {
            assert!(address.parse::<IpAddr>().is_ok(), "{address}");
        }
    }

    #[test]
    fn quad9_secondary_addresses_are_blocked() {
        let targets = doh_block_targets(&[&settings("doh", "cloudflare", "")]);
        for ip in [
            "9.9.9.10",
            "149.112.112.10",
            "9.9.9.11",
            "149.112.112.11",
            "2620:fe::11",
            "2620:fe::fe:11",
        ] {
            assert!(blocks(&targets, ip), "{ip} left open");
        }
    }

    #[test]
    fn the_configured_provider_is_never_blocked() {
        for (provider, own, other) in [
            ("cloudflare", "1.1.1.1", "8.8.8.8"),
            ("google", "8.8.8.8", "1.1.1.1"),
            ("quad9", "9.9.9.9", "1.1.1.1"),
            ("adguard", "94.140.14.14", "8.8.8.8"),
            ("opendns", "208.67.222.222", "8.8.8.8"),
            ("cleanbrowsing", "185.228.168.9", "8.8.8.8"),
        ] {
            let targets = doh_block_targets(&[&settings("doh", provider, "")]);
            assert!(!blocks(&targets, own), "{provider} blocked its own {own}");
            assert!(blocks(&targets, other), "{provider} left {other} open");
        }
    }

    #[test]
    fn every_built_in_upstream_belongs_to_a_spared_family() {
        // The safety property: no provider the daemon can be configured with
        // resolves into an address this module would block.
        for protocol in ["doh", "doq", "dot"] {
            for provider in [
                "cloudflare",
                "cloudflare-fam",
                "cloudflare-sec",
                "google",
                "quad9",
                "quad9-ecs",
                "quad9-unfiltered",
                "adguard",
                "adguard-fam",
                "adguard-unfiltered",
                "opendns",
                "opendns-fam",
                "cleanbrowsing",
                "cleanbrowsing-fam",
                "cleanbrowsing-adult",
                "",
            ] {
                let setting = settings(protocol, provider, "");
                let targets = doh_block_targets(&[&setting]);
                for url in upstreams_for_settings(&setting).1 {
                    let host = upstream_host(&url).expect("upstream host");
                    let service = service_for_host(&host).expect("a built-in service");
                    for ip in service.addresses() {
                        assert!(
                            !blocks(&targets, ip),
                            "{protocol}/{provider} upstream {url} reaches blocked {ip}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn custom_upstreams_spare_the_addresses_they_dial() {
        for (url, spared) in [
            ("https://1.1.1.1/dns-query", "1.1.1.1"),
            ("https://dns.google/dns-query", "8.8.8.8"),
            ("https://dns.google/dns-query", "8.8.4.4"),
            (
                "https://[2606:4700:4700::1111]/dns-query",
                "2606:4700:4700::1111",
            ),
        ] {
            let targets = doh_block_targets(&[&settings("doh", "custom", url)]);
            assert!(!blocks(&targets, spared), "{url} blocked {spared}");
        }
    }

    #[test]
    fn a_filtering_provider_leaves_its_unfiltered_siblings_blocked() {
        let targets = doh_block_targets(&[&settings("doh", "cloudflare-fam", "")]);
        for spared in ["1.1.1.3", "1.0.0.3"] {
            assert!(!blocks(&targets, spared), "{spared} is dialled");
        }
        for sibling in ["1.1.1.1", "1.1.1.2", "2606:4700:4700::1111"] {
            assert!(
                blocks(&targets, sibling),
                "{sibling} lets other applications bypass the family filter"
            );
        }
    }

    #[test]
    fn an_unrelated_custom_upstream_spares_nothing() {
        let targets =
            doh_block_targets(&[&settings("doh", "custom", "https://dns.example.test/q")]);
        assert_eq!(targets.len(), resolver_addresses().len());
    }

    /// A hostname of the user's own can lead to a built-in provider's server,
    /// as `one.one.one.one` does.
    #[test]
    fn a_custom_hostname_spares_the_addresses_it_was_found_at() {
        let host = "alias.doh-block.example";
        let setting = settings("doh", "custom", &format!("https://{host}/dns-query"));
        assert!(blocks(&doh_block_targets(&[&setting]), "1.1.1.1"));

        let found = vec!["1.1.1.1".parse().expect("address")];
        remember(host, found, std::time::Duration::from_secs(60));
        let targets = doh_block_targets(&[&setting]);
        assert!(!blocks(&targets, "1.1.1.1"));
        assert!(
            blocks(&targets, "1.0.0.1"),
            "only what is dialled is spared"
        );
    }

    #[test]
    fn a_provider_change_spares_both_sides() {
        let before = settings("doh", "cloudflare", "");
        let after = settings("doh", "google", "");
        let targets = doh_block_targets(&[&before, &after]);
        assert!(!blocks(&targets, "1.1.1.1"));
        assert!(!blocks(&targets, "8.8.8.8"));
        assert!(blocks(&targets, "9.9.9.9"));
    }

    #[test]
    fn hosts_are_extracted_from_every_upstream_shape() {
        assert_eq!(
            upstream_host("https://Dns.Quad9.net/dns-query").as_deref(),
            Some("dns.quad9.net")
        );
        assert_eq!(
            upstream_host("dns.quad9.net").as_deref(),
            Some("dns.quad9.net")
        );
        assert_eq!(upstream_host("1.1.1.1:853").as_deref(), Some("1.1.1.1"));
        // The endpoint parser reads a scheme-less `host/path` as `DoH`.
        assert_eq!(
            upstream_host("Dns.Quad9.net/dns-query").as_deref(),
            Some("dns.quad9.net")
        );
        assert_eq!(
            upstream_host("[2620:fe::fe]/dns-query").as_deref(),
            Some("2620:fe::fe")
        );
        assert_eq!(upstream_host("2620:fe::fe").as_deref(), Some("2620:fe::fe"));
        assert_eq!(
            upstream_host("[2620:fe::fe]:853").as_deref(),
            Some("2620:fe::fe")
        );
        assert_eq!(
            upstream_host("https://[2620:fe::fe]/dns-query").as_deref(),
            Some("2620:fe::fe")
        );
        assert!(!is_at_or_below("evilquad9.net", "quad9.net"));
        assert!(is_at_or_below("dns11.quad9.net", "quad9.net"));
    }
}
