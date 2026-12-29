use antiwire_policy::{
    CountrySnapshot, ProgramBlock, RuleDirection, TargetType, UserRule, Verdict,
};
use firew_rs::AddressSetMode;

use crate::country::{BackendCaps, plan_country_chunks};
use firew_rs::{Action, Direction, Rule};
#[cfg(not(windows))]
use firew_rs::{Exemption, PortRange, Protocol};
use ipnet::IpNet;

use crate::EnforceError;

/// The firewall rules that enforce `rule`, by key: none for a rule on a domain, and as many
/// as the active backend needs to hold a country.
pub(crate) fn native_rules(
    rule: &UserRule,
    caps: BackendCaps,
) -> Result<Vec<(String, Rule)>, EnforceError> {
    let rule = match rule {
        UserRule::Simple(rule) => rule,
        UserRule::Country(country) => return country_rules(country, caps),
        UserRule::Program(block) => {
            let key = program_block_key(block.id);
            let native = program_block_rule(&key, block)?;
            return Ok(vec![(key, native)]);
        }
    };
    let (key, native) = match rule.target_type {
        TargetType::Dns => return Ok(Vec::new()),
        TargetType::App => {
            let key = app_rule_key(rule.id);
            let native = app_policy_rule(&key, &rule.target, rule.verdict, rule.direction)?;
            (key, native)
        }
        TargetType::Ip => {
            let net = network(&rule.target)?;
            let key = ip_rule_key(rule.id, net);
            let native = ip_policy_rule(&key, net, rule.verdict, rule.direction, caps)?;
            (key, native)
        }
    };
    Ok(vec![(key, native)])
}

/// Expands a country block into the rules the active backend can hold.
///
/// A set-capable backend usually yields one rule; others yield one per chunk of
/// networks.
fn country_rules(
    country: &CountrySnapshot,
    caps: BackendCaps,
) -> Result<Vec<(String, Rule)>, EnforceError> {
    let code = &country.code;
    let networks = caps.enforceable(code, &country.networks, |network| network.addr().is_ipv6());
    let chunks = plan_country_chunks(&networks, caps);
    if chunks.is_empty() {
        return Err(EnforceError::InvalidOp(format!(
            "country {code} has no networks to install"
        )));
    }
    let total = chunks.len();
    let mut rules = Vec::with_capacity(total);
    for (index, chunk) in chunks.into_iter().enumerate() {
        let chunk_index = u16::try_from(index).map_err(|_| {
            EnforceError::InvalidOp(format!("country {code} needs more than 65535 rules"))
        })?;
        let key = country_block_key(code, chunk_index);
        let rule = country_block_rule(&key, country, chunk, caps, index + 1, total)?;
        rules.push((key, rule));
    }
    Ok(rules)
}

/// Human-readable key for one part of a country block.
///
/// Deliberately readable rather than compact: the logical key is embedded in
/// the native rule name, so this is what someone sees when they open Windows
/// Firewall or run `nft list ruleset`. Numbering is 1-based to match the
/// "part N of M" wording in the description.
///
/// Example: `antiwire-us-rules-1`, `antiwire-us-rules-2`, ... — 19 characters
/// for a two-letter code, well inside the 32-byte key limit.
fn country_block_key(code: &str, chunk: u16) -> String {
    format!("{}{}", country_key_prefix(code), u32::from(chunk) + 1)
}

/// Shared prefix of every rule installed for one country.
///
/// Keyed by country code rather than database id so the name stays meaningful
/// and stable if the row is recreated.
#[must_use]
pub(crate) fn country_key_prefix(code: &str) -> String {
    format!(
        "{}-{}-rules-",
        crate::MANAGER_PREFIX,
        code.to_ascii_lowercase()
    )
}

fn country_block_rule(
    key: &str,
    country: &CountrySnapshot,
    networks: &[IpNet],
    caps: BackendCaps,
    part: usize,
    total: usize,
) -> Result<Rule, EnforceError> {
    // Becomes the rule's description in the Windows Firewall UI. Naming the
    // part makes it obvious that several rows belong to one country rather
    // than looking like duplicates.
    let code = &country.code;
    let label = if total > 1 {
        format!("Antiwire {code} country block (part {part} of {total})")
    } else {
        format!("Antiwire {code} country block")
    };
    let mut builder = Rule::builder(
        key,
        verdict_action(country.verdict),
        rule_direction(country.direction),
    )
    .label(label);
    if caps.supports_sets() {
        builder = builder.remote_address_set(networks.iter().copied());
    } else {
        for network in networks {
            builder = builder.remote_address(*network);
        }
    }
    let rule = builder
        .build()
        .map_err(|error| EnforceError::InvalidOp(error.to_string()))?;
    debug_assert_eq!(
        caps.supports_sets(),
        rule.address_set_mode() == AddressSetMode::Set
    );
    Ok(rule)
}

fn ip_rule_key(rule_id: i32, net: IpNet) -> String {
    format!("ir{rule_id:05}{}", encode_ip_suffix(net))
}

fn app_rule_key(rule_id: i32) -> String {
    format!("ar{rule_id:05}")
}

fn program_block_key(rule_id: i32) -> String {
    format!("pb{rule_id:05}")
}

/// Key prefix of every `DoH` block rule.
///
/// Those rules exist to keep lookups on Antiwire's resolver, so they are the
/// ones that must not outlive it. See [`crate::firew`].
pub(crate) const DOH_KEY_PREFIX: &str = "dh";

/// Compact ASCII suffix within the native rule key length limit.
fn encode_ip_suffix(net: IpNet) -> String {
    match net {
        IpNet::V4(v4) => {
            let octets = v4.addr().octets();
            format!(
                "{:03}{:03}{:03}{:03}{:02}",
                octets[0],
                octets[1],
                octets[2],
                octets[3],
                v4.prefix_len()
            )
        }
        IpNet::V6(v6) => {
            // All 16 octets plus the prefix length, packed six bits per
            // character. Hex over half the address would fit the key budget but
            // makes distinct prefixes sharing a high half collide, silently
            // overwriting one another in the installed-rule map.
            let mut bytes = [0u8; 17];
            bytes[..16].copy_from_slice(&v6.addr().octets());
            bytes[16] = v6.prefix_len();
            pack_key_bits(&bytes)
        }
    }
}

/// Alphabet accepted by [`firew_rs::RuleKey`], six bits per character.
const KEY_ALPHABET: &[u8; 64] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_";

/// Losslessly packs bytes into rule-key-safe characters.
///
/// 17 bytes become 23 characters, which keeps an IPv6 rule key inside the
/// 32-byte limit while preserving every bit of the address.
fn pack_key_bits(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut accumulator: u32 = 0;
    let mut bits = 0u32;
    for byte in bytes {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            let index = ((accumulator >> bits) & 0x3F) as usize;
            out.push(char::from(KEY_ALPHABET[index]));
        }
    }
    if bits > 0 {
        let index = ((accumulator << (6 - bits)) & 0x3F) as usize;
        out.push(char::from(KEY_ALPHABET[index]));
    }
    out
}

fn network(ip: &str) -> Result<IpNet, EnforceError> {
    antiwire_policy::parse_ip_net(ip)
        .ok_or_else(|| EnforceError::InvalidOp(format!("invalid IP/CIDR {ip}")))
}

fn verdict_action(verdict: Verdict) -> Action {
    if verdict.is_block() {
        Action::Block
    } else {
        Action::Allow
    }
}

/// Maps a policy-level direction onto the portable firewall direction.
fn rule_direction(direction: RuleDirection) -> Direction {
    match direction {
        RuleDirection::Inbound => Direction::Inbound,
        RuleDirection::Outbound => Direction::Outbound,
        RuleDirection::Both => Direction::Both,
    }
}

/// The firewall rule for an IP rule, which never covers this machine's loopback range.
///
/// Windows Firewall does not filter loopback, and macOS ships PF with `set skip on lo0`,
/// but nftables and iptables do see it: there a block on `0.0.0.0/0` also dropped the
/// queries every program sends to Antiwire's resolver on `127.0.0.1`. So the range is taken
/// out of the rule's network on every platform, and a rule is the same rule everywhere.
///
/// Most networks hold no loopback address and stay one address. One that does is split
/// around the range: into an address set where the backend has them, or else one row per
/// part.
fn ip_policy_rule(
    key: &str,
    ip: IpNet,
    verdict: Verdict,
    direction: RuleDirection,
    caps: BackendCaps,
) -> Result<Rule, EnforceError> {
    let parts = outside_loopback(ip);
    let builder = Rule::builder(key, verdict_action(verdict), rule_direction(direction));
    let builder = match parts.as_slice() {
        [] => {
            return Err(EnforceError::InvalidOp(format!(
                "{ip} is this machine's loopback range, which firewall rules do not cover"
            )));
        }
        [net] => builder.remote_address(*net),
        _ if caps.supports_sets() => builder.remote_address_set(parts),
        _ => parts
            .into_iter()
            .fold(builder, firew_rs::RuleBuilder::remote_address),
    };
    builder
        .build()
        .map_err(|error| EnforceError::InvalidOp(error.to_string()))
}

/// The parts of `net` outside the loopback range of its address family: `127.0.0.0/8`, or
/// `::1`. Empty when `net` lies inside the range.
fn outside_loopback(net: IpNet) -> Vec<IpNet> {
    let loopback = match net {
        IpNet::V4(_) => IpNet::V4(ipnet::Ipv4Net::new_assert(
            std::net::Ipv4Addr::new(127, 0, 0, 0),
            8,
        )),
        IpNet::V6(_) => IpNet::V6(ipnet::Ipv6Net::new_assert(
            std::net::Ipv6Addr::LOCALHOST,
            128,
        )),
    };
    let mut parts = Vec::new();
    collect_outside(net.trunc(), loopback, &mut parts);
    parts
}

/// Adds the parts of `net` that lie outside `hole` to `parts`: `net` itself when the two do
/// not meet, and otherwise what each of its halves leaves, down to `hole`.
fn collect_outside(net: IpNet, hole: IpNet, parts: &mut Vec<IpNet>) {
    if hole.contains(&net) {
        return;
    }
    if !net.contains(&hole) {
        parts.push(net);
        return;
    }
    // `net` holds `hole` and is larger, so it has a longer prefix to split at.
    if let Ok(halves) = net.subnets(net.prefix_len() + 1) {
        for half in halves {
            collect_outside(half, hole, parts);
        }
    }
}

fn app_policy_rule(
    key: &str,
    app_path: &str,
    verdict: Verdict,
    direction: RuleDirection,
) -> Result<Rule, EnforceError> {
    Rule::builder(key, verdict_action(verdict), rule_direction(direction))
        .application_path(app_path)
        .build()
        .map_err(|error| EnforceError::InvalidOp(error.to_string()))
}

fn program_block_rule(key: &str, block: &ProgramBlock) -> Result<Rule, EnforceError> {
    Rule::builder(key, Action::Block, Direction::Both)
        .application_path(&block.path)
        .label("Antiwire block of a program with another signer")
        .build()
        .map_err(|error| EnforceError::InvalidOp(error.to_string()))
}

/// A socket must pass every block. Root owns the installed service on Unix.
/// nftables also checks `SO_MARK` directly, so a non-root process with
/// `CAP_NET_RAW` cannot qualify, nor can an unrelated unmarked root socket.
/// iptables and PF can check only the owner.
#[cfg(not(windows))]
pub(crate) fn doh_rules(
    ips: &[String],
    port: u16,
    #[cfg(target_os = "linux")] backend: &str,
) -> Result<Vec<(String, Rule)>, EnforceError> {
    let mut rules = Vec::new();
    for ip in ips {
        let net = network(ip)?;
        let suffix = encode_ip_suffix(net);
        for (protocol, tag) in [(Protocol::Tcp, 't'), (Protocol::Udp, 'u')] {
            let key = format!("{DOH_KEY_PREFIX}{suffix}{port:05}{tag}");
            let mut add = |key: String, exemption| -> Result<(), EnforceError> {
                let rule = doh_block_rule(&key, net, port, protocol, exemption)?;
                rules.push((key, rule));
                Ok(())
            };
            #[cfg(target_os = "linux")]
            if backend == "nftables" {
                add(
                    format!("{key}m"),
                    Exemption::SocketMark(netmetrics::dns_divert::EXEMPT_SOCKET_MARK),
                )?;
            }
            add(key, Exemption::UnixUser(0))?;
        }
    }
    Ok(rules)
}

#[cfg(not(windows))]
fn doh_block_rule(
    key: &str,
    net: IpNet,
    port: u16,
    protocol: Protocol,
    daemon: Exemption,
) -> Result<Rule, EnforceError> {
    let port_range =
        PortRange::single(port).map_err(|error| EnforceError::InvalidOp(error.to_string()))?;
    Rule::builder(key, Action::Block, Direction::Outbound)
        .protocol(protocol)
        .remote_address(net)
        .remote_port(port_range)
        .exempt(daemon)
        .build()
        .map_err(|error| EnforceError::InvalidOp(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{blocked_app, blocked_country, blocked_ip};
    use antiwire_policy::RuleSnapshot;
    use firew_rs::Action;

    #[test]
    fn a_rule_on_a_domain_and_a_country_without_networks_have_no_firewall_rules() {
        let domain = UserRule::Simple(RuleSnapshot {
            target_type: TargetType::Dns,
            ..blocked_ip(1, "blocked.test")
        });
        assert_eq!(
            native_rules(&domain, BackendCaps::default()).expect("domain rule"),
            []
        );

        let ipv4_only = BackendCaps {
            ipv4_only: true,
            ..BackendCaps::default()
        };
        let networks = vec!["2001:db8::/32".parse().expect("net")];
        let country = UserRule::Country(blocked_country(1, "KP", networks));
        assert!(matches!(
            native_rules(&country, ipv4_only),
            Err(EnforceError::InvalidOp(_))
        ));
    }

    #[test]
    fn a_blocked_program_has_one_rule_ahead_of_every_allow() {
        let block = ProgramBlock {
            id: 7,
            path: r"c:\contoso\app.exe".to_owned(),
        };
        let rules = native_rules(&block.into(), BackendCaps::default()).expect("rules");
        let [(key, rule)] = rules.as_slice() else {
            panic!("expected one rule, got {rules:?}");
        };
        assert_eq!(key, "pb00007");
        assert_eq!(rule.action(), Action::Block);
        assert_eq!(rule.direction(), Direction::Both);
        assert_eq!(rule.protocol(), firew_rs::Protocol::Any);
        assert!(rule.remote_addresses().is_empty() && rule.remote_ports().is_empty());
    }

    #[test]
    fn maps_ip_allow_rule() {
        let rule = UserRule::Simple(RuleSnapshot {
            id: 7,
            target_type: TargetType::Ip,
            target: "10.0.0.0/8".to_owned(),
            verdict: Verdict::Allow,
            direction: RuleDirection::Outbound,
        });
        let rules = native_rules(&rule, BackendCaps::default()).expect("valid ip rule");

        assert_eq!(rules[0].1.action(), Action::Allow);
        assert_eq!(rules[0].0, "ir0000701000000000008");
    }

    fn ip_rule(ip: &str, caps: BackendCaps) -> Result<Rule, EnforceError> {
        let net = network(ip)?;
        ip_policy_rule(
            &ip_rule_key(1, net),
            net,
            Verdict::Block,
            RuleDirection::Both,
            caps,
        )
    }

    fn nets(rule: &Rule) -> Vec<String> {
        rule.remote_addresses()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    const SETS: BackendCaps = BackendCaps {
        max_address_set_entries: Some(65_536),
        ipv4_only: false,
    };

    /// Blocking every address used to drop the queries programs send to the resolver on
    /// `127.0.0.1` wherever the firewall filters loopback.
    #[test]
    fn a_rule_for_every_ipv4_address_leaves_loopback_out() {
        let rule = ip_rule("0.0.0.0/0", SETS).expect("rule");
        assert_eq!(rule.address_set_mode(), AddressSetMode::Set);
        assert_eq!(
            nets(&rule),
            [
                "0.0.0.0/2",
                "64.0.0.0/3",
                "96.0.0.0/4",
                "112.0.0.0/5",
                "120.0.0.0/6",
                "124.0.0.0/7",
                "126.0.0.0/8",
                "128.0.0.0/1"
            ]
        );

        // The same parts as single rows where the backend has no address sets.
        let rows = ip_rule("0.0.0.0/0", BackendCaps::default()).expect("rule");
        assert_eq!(rows.address_set_mode(), AddressSetMode::Cartesian);
        assert_eq!(nets(&rows), nets(&rule));
    }

    #[test]
    fn a_rule_for_every_ipv6_address_leaves_loopback_out() {
        let rule = ip_rule("::/0", SETS).expect("rule");
        let loopback: IpNet = "::1/128".parse().expect("net");
        assert_eq!(rule.remote_addresses().len(), 128);
        assert!(
            rule.remote_addresses()
                .iter()
                .all(|net| !net.contains(&loopback))
        );
        // Every other address is still covered: the parts add up to all but one.
        let covered: u128 = rule
            .remote_addresses()
            .iter()
            .map(|net| 1u128 << (128 - u32::from(net.prefix_len())))
            .fold(0, u128::wrapping_add);
        assert_eq!(covered, u128::MAX);
    }

    #[test]
    fn a_network_without_loopback_stays_one_address() {
        for target in ["10.0.0.0/8", "203.0.113.7", "128.0.0.0/1", "2001:db8::/32"] {
            let rule = ip_rule(target, SETS).expect("rule");
            assert_eq!(
                rule.address_set_mode(),
                AddressSetMode::Cartesian,
                "{target}"
            );
            assert_eq!(rule.remote_addresses().len(), 1, "{target}");
        }
    }

    #[test]
    fn a_rule_inside_loopback_is_refused() {
        for target in ["127.0.0.1", "127.0.0.0/8", "127.8.0.0/16", "::1"] {
            let error = ip_rule(target, SETS).expect_err(target);
            assert!(matches!(error, EnforceError::InvalidOp(_)), "{target}");
        }
    }

    #[test]
    fn honours_inbound_and_bidirectional_rules() {
        let inbound = UserRule::Simple(RuleSnapshot {
            direction: RuleDirection::Inbound,
            ..blocked_ip(11, "203.0.113.0/24")
        });
        let inbound = native_rules(&inbound, BackendCaps::default()).expect("inbound ip rule");
        assert_eq!(inbound[0].1.direction(), Direction::Inbound);

        let both = UserRule::Simple(RuleSnapshot {
            direction: RuleDirection::Both,
            ..blocked_app(12, "/bin/curl")
        });
        let both = native_rules(&both, BackendCaps::default()).expect("bidirectional app rule");
        assert_eq!(both[0].1.direction(), Direction::Both);
    }

    #[test]
    #[cfg(not(windows))]
    fn maps_doh_block_to_tcp_and_udp_rules() {
        let addresses = ["1.1.1.1".to_owned(), "8.8.8.8".to_owned()];
        let rules = doh_rules(
            &addresses,
            443,
            #[cfg(target_os = "linux")]
            "iptables",
        )
        .unwrap();
        assert_eq!(rules.len(), 4);
        assert!(rules.iter().all(|(_, rule)| rule.action() == Action::Block
            && rule.exemption() == Some(&Exemption::UnixUser(0))));
        assert!(rules.iter().any(|(key, _)| key == "dh0010010010013200443t"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn nftables_requires_both_the_owner_and_the_socket_mark() {
        let rules = doh_rules(&["2001:db8::1".into()], 443, "nftables").unwrap();
        assert_eq!(rules.len(), 4);
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            let exemptions: Vec<_> = rules
                .iter()
                .filter(|(_, r)| r.protocol() == protocol)
                .map(|(_, r)| r.exemption().unwrap())
                .collect();
            assert!(exemptions.contains(&&Exemption::UnixUser(0)));
            assert!(exemptions.contains(&&Exemption::SocketMark(
                netmetrics::dns_divert::EXEMPT_SOCKET_MARK
            )));
        }
    }

    #[test]
    fn maps_app_rules_to_firewall_rules() {
        let rule = UserRule::Simple(RuleSnapshot {
            verdict: Verdict::Allow,
            ..blocked_app(2, "/bin/curl")
        });
        let app_rules = native_rules(&rule, BackendCaps::default()).expect("app rule");
        assert_eq!(app_rules.len(), 1);
        assert_eq!(
            app_rules[0].1.application_path(),
            Some(std::path::Path::new("/bin/curl"))
        );
        assert_eq!(app_rules[0].1.action(), Action::Allow);
    }

    #[test]
    fn ipv6_keys_no_longer_collide_on_a_shared_high_half() {
        // These differ only in the low 8 octets. Encoding just the first half
        // made them the same key, so one rule silently replaced the other.
        let a = ip_rule_key(1, network("2001:db8::1/128").expect("key a"));
        let b = ip_rule_key(1, network("2001:db8::2/128").expect("key b"));
        assert_ne!(a, b);

        // Same high half, different prefix length.
        let c = ip_rule_key(1, network("2001:db8::/64").expect("key c"));
        let d = ip_rule_key(1, network("2001:db8::/48").expect("key d"));
        assert_ne!(c, d);
    }

    #[test]
    fn ipv6_keys_fit_the_rule_key_limit_and_charset() {
        for target in [
            "2001:db8::1/128",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
            "::/0",
        ] {
            let key = ip_rule_key(99_999, network(target).expect("key"));
            assert!(key.len() <= 32, "{key} is {} chars", key.len());
            assert!(
                key.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
                "{key} has characters a RuleKey rejects"
            );
            assert!(firew_rs::RuleKey::try_from(key.as_str()).is_ok());
        }
    }

    #[test]
    fn country_keys_read_as_names_a_person_can_recognise() {
        // The logical key is embedded in the native rule name, so this is what
        // shows up in the Windows Firewall UI.
        assert_eq!(country_block_key("US", 0), "antiwire-us-rules-1");
        assert_eq!(country_block_key("US", 1), "antiwire-us-rules-2");
        assert_eq!(country_block_key("kp", 0), "antiwire-kp-rules-1");

        for key in [
            country_block_key("US", 0),
            country_block_key("US", u16::MAX),
        ] {
            assert!(key.starts_with(&country_key_prefix("US")));
            assert!(key.len() <= 32, "{key} is {} chars", key.len());
            assert!(firew_rs::RuleKey::try_from(key.as_str()).is_ok());
        }
    }

    #[test]
    fn a_split_country_names_each_part_in_its_description() {
        let country = blocked_country(1, "US", crate::test_support::nets(3));
        let caps = BackendCaps {
            max_address_set_entries: Some(1),
            ipv4_only: false,
        };

        let rules = country_rules(&country, caps).expect("country rules");

        assert_eq!(
            rules
                .iter()
                .map(|(key, _)| key.as_str())
                .collect::<Vec<_>>(),
            vec![
                "antiwire-us-rules-1",
                "antiwire-us-rules-2",
                "antiwire-us-rules-3"
            ]
        );
        assert_eq!(
            rules[0].1.label(),
            Some("Antiwire US country block (part 1 of 3)")
        );
        assert_eq!(
            rules[2].1.label(),
            Some("Antiwire US country block (part 3 of 3)")
        );
    }

    #[test]
    fn a_single_part_country_omits_the_part_suffix() {
        let networks = vec!["203.0.113.0/24".parse::<IpNet>().expect("net")];
        let rules = country_rules(
            &blocked_country(1, "KP", networks),
            BackendCaps {
                max_address_set_entries: Some(10_000),
                ipv4_only: false,
            },
        )
        .expect("country rules");

        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].0, "antiwire-kp-rules-1");
        assert_eq!(rules[0].1.label(), Some("Antiwire KP country block"));
    }

    #[test]
    fn a_set_capable_backend_maps_a_country_to_one_rule() {
        let country = blocked_country(1, "US", crate::test_support::nets(5_000));
        let caps = BackendCaps {
            max_address_set_entries: Some(65_536),
            ipv4_only: false,
        };

        let rules = country_rules(&country, caps).expect("country rules");

        assert_eq!(rules.len(), 1);
        let (_, rule) = &rules[0];
        assert_eq!(rule.address_set_mode(), AddressSetMode::Set);
        assert_eq!(rule.remote_addresses().len(), 5_000);
        assert_eq!(rule.direction(), Direction::Both);
        assert_eq!(rule.action(), Action::Block);
        assert_eq!(rule.label(), Some("Antiwire US country block"));
    }

    #[test]
    fn a_backend_without_sets_chunks_the_country() {
        let country = blocked_country(1, "US", crate::test_support::nets(200));

        let rules = country_rules(&country, BackendCaps::default()).expect("country rules");

        assert!(rules.len() > 1);
        assert_eq!(
            rules
                .iter()
                .map(|(_, rule)| rule.remote_addresses().len())
                .sum::<usize>(),
            200
        );
        assert!(
            rules
                .iter()
                .all(|(_, rule)| rule.address_set_mode() == AddressSetMode::Cartesian)
        );
        // Keys must stay distinct or chunks would overwrite one another.
        let keys: std::collections::HashSet<&String> = rules.iter().map(|(k, _)| k).collect();
        assert_eq!(keys.len(), rules.len());
    }
}
