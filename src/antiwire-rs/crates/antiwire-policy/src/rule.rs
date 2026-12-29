use std::sync::Arc;

use ipnet::IpNet;

/// Firewall action for a matched rule or blocklist entry.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, strum::Display, strum::IntoStaticStr, strum::EnumString,
)]
#[strum(serialize_all = "UPPERCASE", ascii_case_insensitive)]
pub enum Verdict {
    Allow,
    Block,
}

impl Verdict {
    #[must_use]
    pub const fn is_block(self) -> bool {
        matches!(self, Self::Block)
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }

    /// Parses a wire/database action string, case-insensitively.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        value.trim().parse().ok()
    }
}

/// Traffic direction a rule applies to.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Default,
    strum::Display,
    strum::IntoStaticStr,
    strum::EnumString,
)]
#[strum(ascii_case_insensitive)]
pub enum RuleDirection {
    /// Traffic arriving at this host.
    #[strum(to_string = "INBOUND", serialize = "IN")]
    Inbound,
    /// Traffic leaving this host.
    #[default]
    #[strum(to_string = "OUTBOUND", serialize = "OUT")]
    Outbound,
    /// Both directions.
    #[strum(to_string = "BOTH", serialize = "ANY")]
    Both,
}

impl RuleDirection {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }

    /// Parses a wire/database direction string, case-insensitively.
    ///
    /// An empty value maps to [`RuleDirection::Outbound`] so rows and clients
    /// predating the direction field keep their original behaviour.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        if value.is_empty() {
            return Some(Self::Outbound);
        }
        value.parse().ok()
    }
}

/// Rule target category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, strum::Display, strum::IntoStaticStr)]
#[strum(serialize_all = "UPPERCASE")]
pub enum TargetType {
    #[strum(to_string = "APPLICATION")]
    App,
    Dns,
    Ip,
}

impl TargetType {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Immutable rule snapshot used on evaluation hot paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSnapshot {
    pub id: i32,
    pub target_type: TargetType,
    pub target: String,
    pub verdict: Verdict,
    pub direction: RuleDirection,
}

impl RuleSnapshot {
    #[must_use]
    pub(crate) fn new(
        id: i32,
        target_type: TargetType,
        target: impl Into<String>,
        verdict: Verdict,
        direction: RuleDirection,
    ) -> Self {
        Self {
            id,
            target_type,
            target: target.into(),
            verdict,
            direction,
        }
    }
}

/// A country block: one logical rule covering many networks.
///
/// Deliberately not a [`TargetType`] variant — that enum drives a three-way
/// dispatch keyed on a single target string, and a country is a set of
/// networks rather than one target.
///
/// `networks` is an [`Arc`] slice so handing a copy to the firewall is a refcount
/// bump rather than copying tens of thousands of entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountrySnapshot {
    pub id: i32,
    /// ISO-3166-1 alpha-2 code, uppercase.
    pub code: String,
    /// Normalized, deduplicated, sorted networks.
    pub networks: Arc<[IpNet]>,
    pub verdict: Verdict,
    pub direction: RuleDirection,
}

impl CountrySnapshot {
    #[must_use]
    pub fn new(
        id: i32,
        code: impl Into<String>,
        networks: Arc<[IpNet]>,
        verdict: Verdict,
        direction: RuleDirection,
    ) -> Self {
        Self {
            id,
            code: code.into(),
            networks,
            verdict,
            direction,
        }
    }
}

/// A block on one program, in both directions, that no allow rule overrides.
///
/// It is for a program that is not signed by whoever had signed its application, so it is on
/// the file at this very path and carries over to no other version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramBlock {
    pub id: i32,
    /// Normalized, as the target of an application rule is.
    pub path: String,
}

/// One of the user's rules, as it is evaluated and enforced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserRule {
    /// A rule on one application, address or domain.
    Simple(RuleSnapshot),
    Country(CountrySnapshot),
    Program(ProgramBlock),
}

impl UserRule {
    #[must_use]
    pub const fn id(&self) -> i32 {
        match self {
            Self::Simple(rule) => rule.id,
            Self::Country(country) => country.id,
            Self::Program(block) => block.id,
        }
    }

    /// Whether the rule is on a domain. The resolver enforces such a rule by its
    /// answers, so the firewall is given none for it.
    #[must_use]
    pub fn is_on_domain(&self) -> bool {
        matches!(self, Self::Simple(rule) if rule.target_type == TargetType::Dns)
    }
}

impl From<RuleSnapshot> for UserRule {
    fn from(rule: RuleSnapshot) -> Self {
        Self::Simple(rule)
    }
}

impl From<CountrySnapshot> for UserRule {
    fn from(country: CountrySnapshot) -> Self {
        Self::Country(country)
    }
}

impl From<ProgramBlock> for UserRule {
    fn from(block: ProgramBlock) -> Self {
        Self::Program(block)
    }
}

/// What a stored firewall rule targets: one of the [`TargetType`]s, a country, or the program
/// of a [`ProgramBlock`].
///
/// Parsing accepts the `APP` and `IP_CIDR` aliases older clients and rows use.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, strum::Display, strum::IntoStaticStr, strum::EnumString,
)]
#[strum(serialize_all = "UPPERCASE", ascii_case_insensitive)]
pub enum RuleTargetKind {
    #[strum(to_string = "APPLICATION", serialize = "APP")]
    Application,
    Dns,
    #[strum(to_string = "IP", serialize = "IP_CIDR")]
    Ip,
    Country,
    #[strum(to_string = "PROGRAM_BLOCK")]
    ProgramBlock,
}

impl RuleTargetKind {
    /// The name the store and the wire use.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }

    /// Parses a stored or wire name, case-insensitively.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        value.trim().parse().ok()
    }

    /// The single-target type of a simple rule, or `None` for any other.
    #[must_use]
    pub const fn target_type(self) -> Option<TargetType> {
        match self {
            Self::Application => Some(TargetType::App),
            Self::Dns => Some(TargetType::Dns),
            Self::Ip => Some(TargetType::Ip),
            Self::Country | Self::ProgramBlock => None,
        }
    }
}

impl From<TargetType> for RuleTargetKind {
    fn from(target_type: TargetType) -> Self {
        match target_type {
            TargetType::App => Self::Application,
            TargetType::Dns => Self::Dns,
            TargetType::Ip => Self::Ip,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_kinds_round_trip_and_accept_legacy_aliases() {
        for kind in [
            RuleTargetKind::Application,
            RuleTargetKind::Dns,
            RuleTargetKind::Ip,
            RuleTargetKind::Country,
            RuleTargetKind::ProgramBlock,
        ] {
            assert_eq!(RuleTargetKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(
            RuleTargetKind::parse(" app "),
            Some(RuleTargetKind::Application)
        );
        assert_eq!(RuleTargetKind::parse("ip_cidr"), Some(RuleTargetKind::Ip));
        assert_eq!(RuleTargetKind::parse("PORT"), None);
        assert_eq!(RuleTargetKind::Country.target_type(), None);
        assert_eq!(RuleTargetKind::ProgramBlock.target_type(), None);
        assert_eq!(RuleTargetKind::from(TargetType::Dns), RuleTargetKind::Dns);
        assert_eq!(RuleTargetKind::Application.to_string(), "APPLICATION");
        assert_eq!(TargetType::App.as_str(), "APPLICATION");
    }

    #[test]
    fn directions_and_verdicts_round_trip_and_accept_short_forms() {
        for direction in [
            RuleDirection::Inbound,
            RuleDirection::Outbound,
            RuleDirection::Both,
        ] {
            assert_eq!(RuleDirection::parse(direction.as_str()), Some(direction));
        }
        assert_eq!(RuleDirection::Inbound.to_string(), "INBOUND");
        assert_eq!(RuleDirection::parse(" in "), Some(RuleDirection::Inbound));
        assert_eq!(RuleDirection::parse("out"), Some(RuleDirection::Outbound));
        assert_eq!(RuleDirection::parse("Any"), Some(RuleDirection::Both));
        assert_eq!(RuleDirection::parse(""), Some(RuleDirection::Outbound));
        assert_eq!(RuleDirection::parse("sideways"), None);

        assert_eq!(Verdict::Block.as_str(), "BLOCK");
        assert_eq!(Verdict::parse(" allow "), Some(Verdict::Allow));
        assert_eq!(Verdict::parse("deny"), None);
    }
}
