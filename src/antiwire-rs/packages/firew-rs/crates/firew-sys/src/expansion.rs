//! Matcher expansion shared by backends that emit one native row per combination.

use firew_core::{AddressSetMode, Direction, PortRange, Rule};
use ipnet::IpNet;

/// Each value as `Some`, or a single `None` meaning "any" when there are none.
#[must_use]
pub fn alternatives<T>(values: &[T]) -> Vec<Option<&T>> {
    if values.is_empty() {
        vec![None]
    } else {
        values.iter().map(Some).collect()
    }
}

/// Every remote/local address pair one native row can match.
///
/// A row cannot mix address families, so pairs with one IPv4 and one IPv6
/// address are left out. An absent side matches either family.
#[must_use]
pub fn address_pairs(rule: &Rule) -> Vec<(Option<&IpNet>, Option<&IpNet>)> {
    family_compatible_pairs(
        &alternatives(rule.remote_addresses()),
        &alternatives(rule.local_addresses()),
    )
}

/// Every pair from `remote` × `local` whose addresses share a family.
#[must_use]
pub fn family_compatible_pairs<'a>(
    remote: &[Option<&'a IpNet>],
    local: &[Option<&'a IpNet>],
) -> Vec<(Option<&'a IpNet>, Option<&'a IpNet>)> {
    remote
        .iter()
        .flat_map(|&r| local.iter().map(move |&l| (r, l)))
        .filter(|(r, l)| match (r, l) {
            (Some(rem), Some(loc)) => rem.addr().is_ipv4() == loc.addr().is_ipv4(),
            _ => true,
        })
        .collect()
}

/// One direction and one alternative from each matcher field.
#[derive(Clone, Copy, Debug)]
pub struct RuleRow<'a> {
    /// A single direction, never Both.
    pub direction: Direction,
    /// Absent for a wildcard or a named set.
    pub remote_address: Option<&'a IpNet>,
    /// Local network, if constrained.
    pub local_address: Option<&'a IpNet>,
    /// Remote port or range, if constrained.
    pub remote_port: Option<&'a PortRange>,
    /// Local port or range, if constrained.
    pub local_port: Option<&'a PortRange>,
}

/// Expands a rule for backends that keep both address families in one set.
#[must_use]
pub fn rule_rows(rule: &Rule) -> Vec<RuleRow<'_>> {
    let pairs = if rule.address_set_mode() == AddressSetMode::Set {
        let v4 = rule.remote_addresses().iter().any(|n| n.addr().is_ipv4());
        let v6 = rule.remote_addresses().iter().any(|n| n.addr().is_ipv6());
        alternatives(rule.local_addresses())
            .into_iter()
            .filter(|net| net.is_none_or(|n| if n.addr().is_ipv4() { v4 } else { v6 }))
            .map(|local| (None, local))
            .collect()
    } else {
        address_pairs(rule)
    };
    expand_rows(rule, crate::split_directions(rule.direction()), &pairs)
}

/// Expands compatible address pairs in native marker order. nftables
/// numbers outbound rows first and expands each set family separately.
#[must_use]
pub fn expand_rows<'a>(
    rule: &'a Rule,
    directions: &[Direction],
    pairs: &[(Option<&'a IpNet>, Option<&'a IpNet>)],
) -> Vec<RuleRow<'a>> {
    let remote = alternatives(rule.remote_ports());
    let local = alternatives(rule.local_ports());
    let mut rows = Vec::with_capacity(directions.len() * pairs.len() * remote.len() * local.len());
    for &direction in directions {
        for &(remote_address, local_address) in pairs {
            for &remote_port in &remote {
                for &local_port in &local {
                    rows.push(RuleRow {
                        direction,
                        remote_address,
                        local_address,
                        remote_port,
                        local_port,
                    });
                }
            }
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expansion_preserves_marker_order_and_skips_incompatible_local_networks() {
        use firew_core::{Action, Protocol};

        let local = "192.0.2.1/32".parse().unwrap();
        let remote = "198.51.100.0/24".parse().unwrap();
        let base = Rule::builder("order", Action::Block, Direction::Both)
            .protocol(Protocol::Tcp)
            .local_address(local)
            .local_address("2001:db8::1/128".parse().unwrap())
            .remote_port(PortRange::single(443).unwrap())
            .remote_port(PortRange::single(80).unwrap());
        for rule in [
            base.clone().remote_address(remote).build().unwrap(),
            base.remote_address_set([remote]).build().unwrap(),
        ] {
            let rows = rule_rows(&rule);
            assert_eq!(rows.len(), rule.native_expansion().unwrap());
            let expected_remote =
                (rule.address_set_mode() == AddressSetMode::Cartesian).then_some(&remote);
            for row in &rows {
                assert_eq!(row.local_address, Some(&local));
                assert_eq!(row.remote_address, expected_remote);
                assert!(row.local_port.is_none());
            }
            let order: Vec<_> = rows
                .iter()
                .map(|row| (row.direction, row.remote_port.unwrap().start()))
                .collect();
            assert_eq!(
                order,
                [
                    (Direction::Inbound, 80),
                    (Direction::Inbound, 443),
                    (Direction::Outbound, 80),
                    (Direction::Outbound, 443),
                ]
            );
        }
    }

    #[test]
    fn alternatives_stand_in_for_an_empty_list() {
        assert_eq!(alternatives::<u8>(&[]), vec![None]);
        assert_eq!(alternatives(&[1, 2]), vec![Some(&1), Some(&2)]);
    }

    #[test]
    fn pairs_skip_mixed_families() {
        let v4: IpNet = "192.0.2.0/24".parse().expect("v4");
        let v6: IpNet = "2001:db8::/32".parse().expect("v6");
        let pairs = family_compatible_pairs(&[Some(&v4), Some(&v6)], &[Some(&v4), None]);
        assert_eq!(
            pairs,
            vec![(Some(&v4), Some(&v4)), (Some(&v4), None), (Some(&v6), None)]
        );
    }
}
