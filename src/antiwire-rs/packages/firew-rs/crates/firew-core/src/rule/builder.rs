//! Building rules.

use std::path::PathBuf;

use ipnet::IpNet;

use crate::action::Action;
use crate::direction::Direction;
use crate::domain::normalize_domain;
use crate::error::Error;
use crate::exemption::Exemption;
use crate::port_range::PortRange;
use crate::protocol::Protocol;
use crate::rule_key::RuleKey;

use super::{AddressSetMode, Rule, RuleInner};

impl Rule {
    /// Creates a rule builder with required fields.
    #[must_use]
    pub fn builder(
        logical_key: impl Into<String>,
        action: Action,
        direction: Direction,
    ) -> RuleBuilder {
        RuleBuilder::new(logical_key, action, direction)
    }

    /// A builder holding every field of this rule, for deriving a changed copy.
    #[must_use]
    pub fn to_builder(&self) -> RuleBuilder {
        RuleBuilder((*self.inner).clone().map_key(String::from))
    }
}

/// Builder for [`Rule`].
#[derive(Clone, Debug)]
pub struct RuleBuilder(RuleInner<String>);

// Keep the unvalidated key in the builder until build(), sharing every other
// field with the validated rule and preserving the serialized representation.
impl<K> RuleInner<K> {
    fn map_key<T>(self, convert: impl FnOnce(K) -> T) -> RuleInner<T> {
        RuleInner {
            logical_key: convert(self.logical_key),
            label: self.label,
            action: self.action,
            direction: self.direction,
            protocol: self.protocol,
            remote_addresses: self.remote_addresses,
            local_addresses: self.local_addresses,
            remote_ports: self.remote_ports,
            local_ports: self.local_ports,
            application_path: self.application_path,
            package_sid: self.package_sid,
            remote_domains: self.remote_domains,
            address_set_mode: self.address_set_mode,
            exemption: self.exemption,
        }
    }
}

impl RuleBuilder {
    #[must_use]
    fn new(logical_key: impl Into<String>, action: Action, direction: Direction) -> Self {
        Self(RuleInner {
            logical_key: logical_key.into(),
            label: None,
            action,
            direction,
            protocol: Protocol::Any,
            remote_addresses: Vec::new(),
            local_addresses: Vec::new(),
            remote_ports: Vec::new(),
            local_ports: Vec::new(),
            application_path: None,
            package_sid: None,
            remote_domains: Vec::new(),
            address_set_mode: AddressSetMode::Cartesian,
            exemption: None,
        })
    }

    /// Replaces the direction.
    #[must_use]
    pub fn direction(mut self, direction: Direction) -> Self {
        self.0.direction = direction;
        self
    }

    /// Drops every remote address and returns to [`AddressSetMode::Cartesian`].
    #[must_use]
    pub fn without_remote_addresses(mut self) -> Self {
        self.0.remote_addresses.clear();
        self.0.address_set_mode = AddressSetMode::Cartesian;
        self
    }

    /// Drops every remote domain.
    #[must_use]
    pub fn without_remote_domains(mut self) -> Self {
        self.0.remote_domains.clear();
        self
    }

    /// Sets a non-semantic human-readable label.
    #[must_use]
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.0.label = Some(label.into());
        self
    }

    /// Sets protocol matcher.
    #[must_use]
    pub fn protocol(mut self, protocol: Protocol) -> Self {
        self.0.protocol = protocol.canonicalize();
        self
    }

    /// Adds a remote IP or CIDR matcher.
    #[must_use]
    pub fn remote_address(mut self, net: IpNet) -> Self {
        self.0.remote_addresses.push(net);
        self
    }

    /// Adds remote addresses as one native set matcher.
    ///
    /// Switches the rule to [`AddressSetMode::Set`], lifting the
    /// [`MAX_MATCHERS_PER_FIELD`](super::MAX_MATCHERS_PER_FIELD) cap in favour
    /// of [`MAX_ADDRESS_SET_ENTRIES`](super::MAX_ADDRESS_SET_ENTRIES) and
    /// collapsing the remote-address factor in [`Rule::native_expansion`].
    /// Backends that cannot express a set reject the rule at validation, so
    /// callers should consult the backend's capability before using this.
    ///
    /// Addresses are sorted and deduplicated by [`Self::build`].
    #[must_use]
    pub fn remote_address_set(mut self, nets: impl IntoIterator<Item = IpNet>) -> Self {
        self.0.remote_addresses.extend(nets);
        self.0.address_set_mode = AddressSetMode::Set;
        self
    }

    /// Adds a local IP or CIDR matcher.
    #[must_use]
    pub fn local_address(mut self, net: IpNet) -> Self {
        self.0.local_addresses.push(net);
        self
    }

    /// Adds a remote port matcher.
    #[must_use]
    pub fn remote_port(mut self, range: PortRange) -> Self {
        self.0.remote_ports.push(range);
        self
    }

    /// Adds a local port matcher.
    #[must_use]
    pub fn local_port(mut self, range: PortRange) -> Self {
        self.0.local_ports.push(range);
        self
    }

    /// Sets application executable path matcher.
    #[must_use]
    pub fn application_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.0.application_path = Some(path.into());
        self
    }

    /// Sets Windows package SID matcher.
    #[must_use]
    pub fn package_sid(mut self, sid: impl Into<String>) -> Self {
        self.0.package_sid = Some(sid.into());
        self
    }

    /// Leaves traffic of `exemption` alone although the matchers cover it.
    ///
    /// Only an outbound rule can have one: the sender of an inbound packet is
    /// on another host.
    #[must_use]
    pub fn exempt(mut self, exemption: Exemption) -> Self {
        self.0.exemption = Some(exemption);
        self
    }

    /// Adds a remote domain matcher.
    ///
    /// # Errors
    /// Returns an error when the domain name is invalid.
    pub fn remote_domain(mut self, domain: impl AsRef<str>) -> Result<Self, Error> {
        let normalized = normalize_domain(domain.as_ref())?;
        self.0.remote_domains.push(normalized);
        Ok(self)
    }

    /// Builds and validates the rule.
    ///
    /// # Errors
    /// Returns an error when rule validation fails.
    pub fn build(self) -> Result<Rule, Error> {
        let key = RuleKey::try_from(self.0.logical_key.as_str())?;
        Rule::construct_and_validate(self.0.map_key(|_| key))
    }
}
