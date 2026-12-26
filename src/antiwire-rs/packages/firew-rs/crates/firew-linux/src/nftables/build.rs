//! Translating rules into nftables statements, sets, and batch entries.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use firew_core::{
    Action, AddressSetMode, Direction, Error, Exemption, PortRange, Protocol, Rule, RuleKey,
};
use firew_sys::{address_pairs, expand_rows, PartMarkers, RuleRow};
use ipnet::IpNet;
use nftables::batch::Batch;
use nftables::expr::{
    Expression, Meta, MetaKey, NamedExpression, Payload, PayloadField, Prefix, Socket, SocketAttr,
};
use nftables::schema::{NfListObject, Rule as NftRule, Set, SetFlag, SetType, SetTypeValue};
use nftables::stmt::{Match, Operator, Statement};

use super::{NftHandle, NftablesBackend, SetInstall, FAMILY, TABLE_NAME};

impl NftablesBackend {
    pub(super) fn build_statements(
        rule: &Rule,
        row: RuleRow<'_>,
        set: Option<(&str, bool)>,
    ) -> Vec<Statement<'static>> {
        let RuleRow {
            direction,
            remote_address,
            local_address,
            remote_port,
            local_port,
        } = row;
        let inbound = direction == Direction::Inbound;
        let mut statements = Vec::with_capacity(8);
        if let Some((name, v4)) = set {
            let protocol = if v4 { "ip" } else { "ip6" };
            let field = if inbound { "saddr" } else { "daddr" };
            statements.push(Statement::Match(Match {
                left: payload_field(protocol, field),
                right: Expression::String(Cow::Owned(format!("@{name}"))),
                op: Operator::EQ,
            }));
        } else if let Some(net) = remote_address {
            statements.push(address_match(net, inbound, false));
        }
        if let Some(net) = local_address {
            statements.push(address_match(net, inbound, true));
        }

        if statements.is_empty() && matches!(rule.protocol(), Protocol::IcmpV4 | Protocol::IcmpV6) {
            let family = if rule.protocol() == Protocol::IcmpV4 {
                "ipv4"
            } else {
                "ipv6"
            };
            statements.push(Statement::Match(Match {
                left: Expression::Named(NamedExpression::Meta(Meta {
                    key: MetaKey::Nfproto,
                })),
                right: Expression::String(Cow::Borrowed(family)),
                op: Operator::EQ,
            }));
        }

        if let Some(proto) = rule.protocol().number() {
            statements.push(Statement::Match(Match {
                left: Expression::Named(NamedExpression::Meta(Meta {
                    key: MetaKey::L4proto,
                })),
                right: Expression::Number(u32::from(proto)),
                op: Operator::EQ,
            }));
        }

        if let Some(port) = remote_port {
            statements.extend(port_matches(*port, rule.protocol(), inbound, false));
        }
        if let Some(port) = local_port {
            statements.extend(port_matches(*port, rule.protocol(), inbound, true));
        }
        if let Some(exemption) = rule.exemption() {
            // nft(8), SOCKET and META EXPRESSIONS. A routing rule can rewrite
            // meta mark before OUTPUT filtering, but cannot change SO_MARK.
            let (field, value) = match exemption {
                Exemption::SocketMark(mark) => (
                    NamedExpression::Socket(Socket {
                        key: Cow::Borrowed(&SocketAttr::Mark),
                    }),
                    *mark,
                ),
                Exemption::UnixUser(uid) => (
                    NamedExpression::Meta(Meta {
                        key: MetaKey::Skuid,
                    }),
                    *uid,
                ),
                _ => unreachable!("validated nftables exemption"),
            };
            statements.push(Statement::Match(Match {
                left: Expression::Named(field),
                right: Expression::Number(value),
                op: Operator::NEQ,
            }));
        }

        match rule.action() {
            Action::Allow => statements.push(Statement::Accept(None)),
            Action::Block => statements.push(Statement::Drop(None)),
            Action::Reject => statements.push(Statement::Reject(None)),
        }

        statements
    }

    // Keep the established marker order for existing dual-direction rules.
    fn directions(rule: &Rule) -> &[Direction] {
        match rule.direction() {
            Direction::Both => &[Direction::Outbound, Direction::Inbound],
            one => firew_sys::split_directions(one),
        }
    }

    fn build_row(
        &self,
        rule: &Rule,
        row: RuleRow<'_>,
        set: Option<(&str, bool)>,
        marker: String,
    ) -> NftRule<'static> {
        let chain = if row.direction == Direction::Inbound {
            &self.in_chain
        } else {
            &self.out_chain
        };
        managed_rule(chain, Self::build_statements(rule, row, set), marker)
    }

    pub(crate) fn build_set_objects(&self, rule: &Rule) -> Result<SetInstall, Error> {
        let key = rule.logical_key();
        let namespace = self.config.managed_namespace();
        let plans = family_plans(rule);
        let total = plans.iter().map(|plan| plan.rows.len()).sum();
        let mut markers = PartMarkers::new("nftables", key, &namespace, total)?;
        let mut install = SetInstall {
            sets: Vec::with_capacity(plans.len()),
            rules: Vec::with_capacity(total),
            set_names: Vec::with_capacity(plans.len()),
        };
        for plan in plans {
            let name = set_name_for(&namespace, key, plan.is_v4);
            install
                .sets
                .push(set_object(&name, plan.is_v4, Some(&plan.nets)));
            for row in plan.rows {
                install.rules.push(self.build_row(
                    rule,
                    row,
                    Some((&name, plan.is_v4)),
                    markers.encode_next()?,
                ));
            }
            install.set_names.push(name);
        }
        Ok(install)
    }

    pub(crate) fn build_cartesian_rules(
        &self,
        rule: &Rule,
    ) -> Result<Vec<NftRule<'static>>, Error> {
        firew_sys::reject_unresolved_domains(rule)?;
        crate::reject_unsupported_matchers("nftables", rule, true)?;
        let rows = expand_rows(rule, Self::directions(rule), &address_pairs(rule));
        let namespace = self.config.managed_namespace();
        let mut markers = PartMarkers::new("nftables", rule.logical_key(), &namespace, rows.len())?;
        rows.into_iter()
            .map(|row| Ok(self.build_row(rule, row, None, markers.encode_next()?)))
            .collect()
    }

    pub(super) fn append_rule_install_to_batch(
        &self,
        batch: &mut Batch<'static>,
        rule: &Rule,
    ) -> Result<Vec<String>, Error> {
        if rule.address_set_mode() == AddressSetMode::Set {
            let install = self.build_set_objects(rule)?;
            for set in install.sets {
                batch.add(NfListObject::Set(Box::new(set)));
            }
            for nft_rule in install.rules {
                batch.add(NfListObject::Rule(nft_rule));
            }
            Ok(install.set_names)
        } else {
            let nft_rules = self.build_cartesian_rules(rule)?;
            for nft_rule in nft_rules {
                batch.add(NfListObject::Rule(nft_rule));
            }
            Ok(Vec::new())
        }
    }

    pub(super) fn append_record_deletion_to_batch(
        batch: &mut Batch<'static>,
        handles: &[NftHandle],
        sets: &[String],
    ) {
        for nft_handle in handles {
            batch.delete(NfListObject::Rule(NftRule {
                family: FAMILY,
                table: Cow::Borrowed(TABLE_NAME),
                chain: Cow::Owned(nft_handle.chain.clone()),
                handle: Some(nft_handle.handle),
                ..Default::default()
            }));
        }
        for set_name in sets {
            // A delete names the set; its type and elements do not matter.
            batch.delete(NfListObject::Set(Box::new(set_object(
                set_name, true, None,
            ))));
        }
    }
}
/// One address family's share of a set-mode rule: its remote set and the
/// local addresses of the same family it pairs with.
struct FamilyPlan<'a> {
    is_v4: bool,
    nets: Vec<IpNet>,
    rows: Vec<RuleRow<'a>>,
}

/// Splits a set-mode rule by address family, pairing each family's remote set
/// only with compatible local addresses. A family with no compatible local
/// address is dropped.
fn family_plans(rule: &Rule) -> Vec<FamilyPlan<'_>> {
    let (v4, v6): (Vec<IpNet>, Vec<IpNet>) = rule
        .remote_addresses()
        .iter()
        .partition(|net| net.addr().is_ipv4());
    let mut plans = Vec::new();
    for (is_v4, nets) in [(true, v4), (false, v6)] {
        if nets.is_empty() {
            continue;
        }
        let pairs: Vec<_> = if rule.local_addresses().is_empty() {
            vec![(None, None)]
        } else {
            rule.local_addresses()
                .iter()
                .filter(|local| local.addr().is_ipv4() == is_v4)
                .map(|net| (None, Some(net)))
                .collect()
        };
        if pairs.is_empty() {
            continue;
        }
        // A set-mode rule's addresses are already canonical: truncated, sorted,
        // and with nested networks collapsed into the outer one, which an
        // interval set requires. Neighbours are not merged, so the kernel lists
        // back exactly the rule that was installed.
        plans.push(FamilyPlan {
            is_v4,
            nets,
            rows: expand_rows(rule, NftablesBackend::directions(rule), &pairs),
        });
    }
    plans
}

/// A named set in the `firew_rs` table. With `nets` it is the interval set to
/// install; without, a reference by name, as a delete needs.
pub(super) fn set_object(name: &str, is_v4: bool, nets: Option<&[IpNet]>) -> Set<'static> {
    Set {
        family: FAMILY,
        table: Cow::Borrowed(TABLE_NAME),
        name: Cow::Owned(name.to_owned()),
        handle: None,
        set_type: SetTypeValue::Single(if is_v4 {
            SetType::Ipv4Addr
        } else {
            SetType::Ipv6Addr
        }),
        policy: None,
        flags: nets.map(|_| HashSet::from([SetFlag::Interval])),
        elem: nets.map(|nets| Cow::Owned(nets.iter().map(ip_expression).collect())),
        timeout: None,
        gc_interval: None,
        size: None,
        comment: None,
    }
}

/// A managed rule in `chain`, carrying its ownership marker as the comment.
pub(super) fn managed_rule(
    chain: &str,
    expr: Vec<Statement<'static>>,
    marker: String,
) -> NftRule<'static> {
    NftRule {
        family: FAMILY,
        table: Cow::Borrowed(TABLE_NAME),
        chain: Cow::Owned(chain.to_owned()),
        expr: Cow::Owned(expr),
        comment: Some(Cow::Owned(marker)),
        ..Default::default()
    }
}

/// The combined entries of the sets a rule's rows reference: `None` for rows
/// without sets, and an empty list when any set is missing or empty.
pub(super) fn set_entries(
    sets: &[String],
    set_elements: &HashMap<String, Vec<IpNet>>,
) -> Option<Vec<IpNet>> {
    if sets.is_empty() {
        return None;
    }
    let mut combined = Vec::new();
    for set_name in sets {
        match set_elements.get(set_name) {
            Some(nets) if !nets.is_empty() => combined.extend(nets.iter().copied()),
            _ => return Some(Vec::new()),
        }
    }
    Some(combined)
}

/// Derives an nftables set name from a rule key and address family.
pub(super) fn set_name_for(
    namespace: &firew_sys::ManagedNamespace,
    key: &RuleKey,
    is_v4: bool,
) -> String {
    let token = namespace.native_object_token(key);
    let suffix = if is_v4 { "v4" } else { "v6" };
    format!("fw_{token}_{suffix}")
}

fn payload_field(protocol: &str, field: &str) -> Expression<'static> {
    Expression::Named(NamedExpression::Payload(Payload::PayloadField(
        PayloadField {
            protocol: Cow::Owned(protocol.to_owned()),
            field: Cow::Owned(field.to_owned()),
        },
    )))
}

fn address_match(net: &IpNet, inbound: bool, local: bool) -> Statement<'static> {
    let source = inbound != local;
    let (protocol, field) = if net.addr().is_ipv4() {
        if source {
            ("ip", "saddr")
        } else {
            ("ip", "daddr")
        }
    } else if source {
        ("ip6", "saddr")
    } else {
        ("ip6", "daddr")
    };

    Statement::Match(Match {
        left: payload_field(protocol, field),
        right: ip_expression(net),
        op: Operator::EQ,
    })
}

fn port_matches(
    port: PortRange,
    protocol: Protocol,
    inbound: bool,
    local: bool,
) -> Vec<Statement<'static>> {
    let protocol = if protocol == Protocol::Udp {
        "udp"
    } else {
        "tcp"
    };
    let source = inbound != local;
    let field = if source { "sport" } else { "dport" };
    let left = payload_field(protocol, field);
    if port.is_single() {
        vec![Statement::Match(Match {
            left,
            right: Expression::Number(u32::from(port.start())),
            op: Operator::EQ,
        })]
    } else {
        vec![
            Statement::Match(Match {
                left: left.clone(),
                right: Expression::Number(u32::from(port.start())),
                op: Operator::GEQ,
            }),
            Statement::Match(Match {
                left,
                right: Expression::Number(u32::from(port.end())),
                op: Operator::LEQ,
            }),
        ]
    }
}

pub(crate) fn ip_expression(net: &IpNet) -> Expression<'static> {
    let network = net.network();
    let max_prefix = if network.is_ipv4() { 32 } else { 128 };
    if net.prefix_len() == max_prefix {
        Expression::String(Cow::Owned(network.to_string()))
    } else {
        Expression::Named(NamedExpression::Prefix(Prefix {
            addr: Box::new(Expression::String(Cow::Owned(network.to_string()))),
            len: u32::from(net.prefix_len()),
        }))
    }
}
