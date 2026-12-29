//! Firewall rules.

use antiwire_policy::{RuleDirection, RuleTargetKind, Verdict};
use time::OffsetDateTime;

/// Firewall rule targeting an application path, IP/CIDR, or DNS name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallRule {
    pub id: i32,
    pub target_type: RuleTargetKind,
    pub target_value: String,
    pub action: Verdict,
    pub direction: RuleDirection,
    pub created_at: OffsetDateTime,
}
