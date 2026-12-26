//! Rendering managed rules as PF anchor text.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use firew_core::{
    Action, AddressSetMode, Direction, Error, ErrorKind, Exemption, PortRange, Protocol, Rule,
    RuleKey,
};
use firew_sys::{rule_rows, ManagedNamespace, PartMarkers, RuleRow};
use ipnet::IpNet;

use super::{table_name_for, MAX_TABLE_ENTRIES};

/// Renders the complete anchor ruleset for all managed rules (both Set and Cartesian)
/// in `namespace`.
///
/// Emitting tables and all filter rules into one anchor ruleset allows `pfctl -a <anchor> -f -`
/// to commit both representations in a single atomic kernel load.
///
/// # Errors
///
/// Returns an error when a rule exceeds PF table or marker limits.
pub fn render_full_anchor(
    rules: &BTreeMap<RuleKey, Rule>,
    namespace: &ManagedNamespace,
) -> Result<String, Error> {
    let mut text = String::new();

    for (key, rule) in rules {
        if rule.address_set_mode() != AddressSetMode::Set {
            continue;
        }
        if rule.remote_addresses().len() > MAX_TABLE_ENTRIES {
            return Err(Error::new(
                ErrorKind::LimitExceeded,
                format!(
                    "pf table would hold {} entries; maximum is {MAX_TABLE_ENTRIES}",
                    rule.remote_addresses().len()
                ),
            )
            .with_logical_key(key));
        }
        let table = table_name_for(namespace, key);
        writeln!(text, "table <{table}> persist {{ {} }}", join_nets(rule))
            .expect("writing to a String cannot fail");
    }

    for (key, rule) in rules {
        super::validate_exemption(rule)?;
        let table = (rule.address_set_mode() == AddressSetMode::Set)
            .then(|| format!("<{}>", table_name_for(namespace, key)));
        let rows = rule_rows(rule);
        let mut markers = PartMarkers::new("PF", rule.logical_key(), namespace, rows.len())?;
        for row in rows {
            write_rule(
                &mut text,
                rule,
                row,
                table.as_deref(),
                &markers.encode_next()?,
            );
        }
    }

    Ok(text)
}

/// Renders the anchor ruleset for every set-mode rule in `namespace`.
///
/// # Errors
///
/// Returns an error when a rule holds more addresses than a table may contain.
#[cfg(test)]
pub fn render_anchor(
    rules: &BTreeMap<RuleKey, Rule>,
    namespace: &ManagedNamespace,
) -> Result<String, Error> {
    let set_only: BTreeMap<RuleKey, Rule> = rules
        .iter()
        .filter(|(_, rule)| rule.address_set_mode() == AddressSetMode::Set)
        .map(|(k, r)| (k.clone(), r.clone()))
        .collect();
    render_full_anchor(&set_only, namespace)
}

fn join_nets(rule: &Rule) -> String {
    let mut out = String::with_capacity(rule.remote_addresses().len() * 20);
    for (index, net) in rule.remote_addresses().iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        out.push_str(&render_net(*net));
    }
    out
}

/// pf writes a host address without its `/32` or `/128` suffix.
fn render_net(net: IpNet) -> String {
    let canonical = net.trunc();
    let max_prefix = if canonical.addr().is_ipv4() { 32 } else { 128 };
    if canonical.prefix_len() == max_prefix {
        canonical.addr().to_string()
    } else {
        canonical.to_string()
    }
}

pub(super) fn set_addr_family_word(rule: &Rule, local_net: Option<&IpNet>) -> Option<&'static str> {
    if let Some(local) = local_net {
        return Some(if local.addr().is_ipv4() {
            "inet"
        } else {
            "inet6"
        });
    }
    match rule.protocol() {
        Protocol::IcmpV4 => return Some("inet"),
        Protocol::IcmpV6 => return Some("inet6"),
        _ => {}
    }
    let all_v4 = rule.remote_addresses().iter().all(|n| n.addr().is_ipv4());
    let all_v6 = rule.remote_addresses().iter().all(|n| n.addr().is_ipv6());
    if all_v4 && !rule.remote_addresses().is_empty() {
        Some("inet")
    } else if all_v6 && !rule.remote_addresses().is_empty() {
        Some("inet6")
    } else {
        None
    }
}

pub(super) fn cartesian_addr_family_word(
    protocol: Protocol,
    remote_net: Option<&IpNet>,
    local_net: Option<&IpNet>,
) -> Option<&'static str> {
    if let Some(net) = remote_net.or(local_net) {
        return Some(if net.addr().is_ipv4() {
            "inet"
        } else {
            "inet6"
        });
    }
    match protocol {
        Protocol::IcmpV4 => Some("inet"),
        Protocol::IcmpV6 => Some("inet6"),
        _ => None,
    }
}

fn write_rule(line: &mut String, rule: &Rule, row: RuleRow<'_>, table: Option<&str>, marker: &str) {
    let RuleRow {
        direction,
        remote_address,
        local_address,
        remote_port,
        local_port,
    } = row;
    let protocol = rule.protocol();
    let addr_family = if table.is_some() {
        set_addr_family_word(rule, local_address)
    } else {
        cartesian_addr_family_word(protocol, remote_address, local_address)
    };
    let remote = remote_address.copied().map(render_net);
    let local = local_address.copied().map(render_net);
    let remote_target = table.or(remote.as_deref()).unwrap_or("any");
    let local_target = local.as_deref().unwrap_or("any");
    let action_word = match rule.action() {
        Action::Allow => "pass",
        Action::Block => "block drop",
        Action::Reject => "block return",
    };
    let dir_word = match direction {
        Direction::Inbound => "in",
        Direction::Outbound | Direction::Both => "out",
    };

    write!(line, "{action_word} {dir_word} quick").expect("writing to a String cannot fail");
    if let Some(af) = addr_family {
        write!(line, " {af}").expect("writing to a String cannot fail");
    }
    match protocol {
        Protocol::Any => {}
        Protocol::Tcp => line.push_str(" proto tcp"),
        Protocol::Udp => line.push_str(" proto udp"),
        Protocol::IcmpV4 => line.push_str(" proto icmp"),
        Protocol::IcmpV6 => line.push_str(" proto icmp6"),
        Protocol::Other(number) => {
            write!(line, " proto {number}").expect("writing to a String cannot fail");
        }
    }

    let (from_target, from_port, to_target, to_port) = match direction {
        Direction::Inbound => (remote_target, remote_port, local_target, local_port),
        Direction::Outbound | Direction::Both => {
            (local_target, local_port, remote_target, remote_port)
        }
    };

    write!(line, " from {from_target}").expect("writing to a String cannot fail");
    if let Some(port) = from_port {
        write_port_clause(line, *port);
    }
    write!(line, " to {to_target}").expect("writing to a String cannot fail");
    if let Some(port) = to_port {
        write_port_clause(line, *port);
    }
    if let Some(Exemption::UnixUser(user)) = rule.exemption() {
        write!(line, " user != {user}").expect("writing to a String cannot fail");
    }
    writeln!(line, " label \"{marker}\"").expect("writing to a String cannot fail");
}

fn write_port_clause(line: &mut String, port: PortRange) {
    if port.is_single() {
        write!(line, " port = {}", port.start()).expect("writing to a String cannot fail");
    } else {
        write!(line, " port {}:{}", port.start(), port.end())
            .expect("writing to a String cannot fail");
    }
}
