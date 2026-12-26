//! Rendering rules as `iptables` rule specifications.

use std::fmt::Write as _;

use firew_core::{Action, Direction, Error, Exemption, Protocol, Rule};
use firew_sys::{rule_rows, PartMarkers, RuleRow};

use super::IptablesBackend;

impl IptablesBackend {
    fn build_rule_spec(
        &self,
        rule: &Rule,
        variant: RuleRow<'_>,
        set: Option<&str>,
        marker: &str,
    ) -> String {
        let inbound = variant.direction == Direction::Inbound;
        let mut spec = String::with_capacity(
            64 + self.config.name_prefix.len()
                + self.config.application_name.len()
                + rule.logical_key().as_str().len(),
        );

        if let Some(set_name) = set {
            let direction = if inbound { "src" } else { "dst" };
            write!(spec, "-m set --match-set {set_name} {direction}")
                .expect("writing to a String cannot fail");
        } else if let Some(net) = variant.remote_address {
            let flag = if inbound { "-s" } else { "-d" };
            write!(spec, "{flag} {net}").expect("writing to a String cannot fail");
        }
        if let Some(net) = variant.local_address {
            push_separator(&mut spec);
            let flag = if inbound { "-d" } else { "-s" };
            write!(spec, "{flag} {net}").expect("writing to a String cannot fail");
        }

        if let Some(proto) = rule.protocol().number() {
            push_separator(&mut spec);
            match rule.protocol() {
                Protocol::Tcp => spec.push_str("-p tcp"),
                Protocol::Udp => spec.push_str("-p udp"),
                Protocol::IcmpV4 => spec.push_str("-p icmp"),
                Protocol::IcmpV6 => spec.push_str("-p ipv6-icmp"),
                Protocol::Any => unreachable!("Protocol::Any has no protocol number"),
                Protocol::Other(_) => {
                    write!(spec, "-p {proto}").expect("writing to a String cannot fail");
                }
            }
        }

        for (port, source) in [
            (variant.remote_port, inbound),
            (variant.local_port, !inbound),
        ] {
            if let Some(port) = port {
                push_separator(&mut spec);
                let flag = if source { "--sport" } else { "--dport" };
                write!(spec, "{flag} {}", port.start()).expect("writing to a String cannot fail");
                if !port.is_single() {
                    write!(spec, ":{}", port.end()).expect("writing to a String cannot fail");
                }
            }
        }

        if let Some(Exemption::UnixUser(uid)) = rule.exemption() {
            push_separator(&mut spec);
            // iptables-extensions(8), owner: the UID of the originating socket.
            write!(spec, "-m owner ! --uid-owner {uid}").expect("writing to a String cannot fail");
        }

        push_separator(&mut spec);
        spec.push_str("-m comment --comment \"");
        spec.push_str(marker);
        spec.push('"');

        push_separator(&mut spec);
        match rule.action() {
            Action::Allow => spec.push_str("-j ACCEPT"),
            Action::Block => spec.push_str("-j DROP"),
            Action::Reject => spec.push_str("-j REJECT"),
        }

        spec
    }

    pub(crate) fn build_rule_rows(
        &self,
        rule: &Rule,
        set: Option<&str>,
    ) -> Result<Vec<(String, String)>, Error> {
        let rows = rule_rows(rule);
        let namespace = self.config.managed_namespace();
        let mut markers = PartMarkers::new("iptables", rule.logical_key(), &namespace, rows.len())?;
        rows.into_iter()
            .map(|row| {
                let chain = self.chain(row.direction == Direction::Inbound);
                let spec = self.build_rule_spec(rule, row, set, &markers.encode_next()?);
                Ok((chain.to_owned(), spec))
            })
            .collect()
    }
}

fn push_separator(output: &mut String) {
    if !output.is_empty() {
        output.push(' ');
    }
}
