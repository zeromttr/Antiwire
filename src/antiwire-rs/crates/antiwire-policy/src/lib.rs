//! Pure policy evaluation: firewall rules, blocklists, and hosts parsing.

mod app_identity;
mod blocklist;
mod blocklist_catalog;
mod blocklist_display;
mod blocklist_line;
mod blocklist_sync_frequency;
mod display;
mod hash;
mod hosts;
mod normalize;
mod recent;
mod rule;
mod rule_engine;
mod rule_index;

pub use app_identity::{
    AppIdentity, AppKind, UNKNOWN_APP_NAME, app_path_key, app_rule_identity, is_app_path_below,
    same_app_path,
};
pub use blocklist::{BlocklistBuilder, PreparedBlocklist};
pub use blocklist_catalog::{
    SYSTEM_HOSTS_LIST_ID, SyncTarget, blocklist_sync_allow_hosts, is_builtin_list_id,
    resolve_sync_targets,
};
pub use blocklist_sync_frequency::blocklist_sync_interval_hours;
pub use display::display_text;
pub use hosts::{HostsParser, HostsParserMode};
pub use normalize::{normalize_rule, parse_ip_net};
pub use recent::RecentLru;
pub use rule::{
    CountrySnapshot, ProgramBlock, RuleDirection, RuleSnapshot, RuleTargetKind, TargetType,
    UserRule, Verdict,
};
pub use rule_engine::{
    AI_BLOCK_LABEL, DnsPolicyView, DomainBlockSource, DomainDecision, FIREWALL_RULE_LABEL,
    LOADING_BLOCKLISTS_LABEL, PolicyEngine, PublishedDnsPolicyHandle, RuleEngine,
};
