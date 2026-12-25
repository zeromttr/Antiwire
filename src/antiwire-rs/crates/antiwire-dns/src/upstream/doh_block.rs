//! Addresses of public `DoH` resolvers to block so applications cannot bypass
//! the local resolver with their own encrypted DNS.
//!
//! The daemon is itself a `DoH` client of these resolvers. The firewall rules
//! leave its own connections alone, so no address is spared here for the
//! upstream in use: every other program is kept from that one too.

use std::collections::BTreeSet;

use super::providers::{RESOLVER_SERVICES, ResolverService};

/// Port `DoH` runs on. HTTP/3 `DoH` uses the same port over UDP.
pub const DOH_PORT: u16 = 443;

/// Every address of a known resolver service, to block on [`DOH_PORT`].
#[must_use]
pub fn doh_block_targets() -> Vec<String> {
    RESOLVER_SERVICES
        .iter()
        .copied()
        .flat_map(ResolverService::addresses)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    #[test]
    fn every_target_is_an_address() {
        for target in doh_block_targets() {
            assert!(target.parse::<IpAddr>().is_ok(), "{target}");
        }
    }

    #[test]
    fn the_default_provider_and_secondary_addresses_are_blocked() {
        let targets = doh_block_targets();
        for ip in [
            "1.1.1.1",
            "1.1.1.3",
            "2606:4700:4700::1111",
            "8.8.8.8",
            "9.9.9.10",
            "149.112.112.10",
            "9.9.9.11",
            "149.112.112.11",
            "2620:fe::11",
            "2620:fe::fe:11",
        ] {
            assert!(targets.iter().any(|target| target == ip), "{ip} left open");
        }
    }
}
