//! DNS resolver stub with policy-aware blocking and upstream caching.

pub(crate) mod ai;
pub(crate) mod ai_support;
mod answers;
mod block;
mod dns_name;
mod domain_key;
mod ede;
mod error;
mod interceptor;
mod lifecycle;
mod listener;
mod messages;
mod network_watch;
mod new_domain;
mod owner_worker;
mod policy_adapter;
mod port53_divert;
mod port_mapper;
mod provider_block;
mod query_engine;
mod query_guard;
mod rebinding;
mod records;
mod response_cache;
mod service;
mod settings;
mod special_use;
mod tcp_server;
mod udp_server;
#[cfg(windows)]
mod udp_socket;
mod upstream;
#[cfg(windows)]
mod windivert;

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench_support;

#[cfg(test)]
mod integration_tests;
#[cfg(test)]
mod test_support;

pub use ai::decision::canonical_ai_key;
pub use ai_support::{advanced_decision, apply_verdict_change, refreshed_decision};
pub use block::forget_cached_answers;
pub use block::DnsBlockSink;
pub use block::DnsHintSink;
pub use error::DnsError;
pub(crate) use error::Result;
pub use lifecycle::{
    apply_dns_settings_change, attach_dns_hint_sink, bootstrap_dns_interceptor,
    shutdown_dns_interceptor, DnsDependencies, DnsInterceptorSlot,
};
pub use new_domain::{is_supported_new_domain_max_age, RegistrationDates, NEW_DOMAIN_MAX_AGE_DAYS};
pub use records::{
    find_domain, lookup_records, RecordAnswer, RecordLookup, RecordPurpose, RecordSet,
};
pub use settings::{check_upstream_settings, is_known_dns_protocol};

/// Removes a port-53 divert left behind by a process that did not shut down.
///
/// `data_dir` is that process's data directory, where its divert kept what this needs to
/// finish the removal: on macOS, the token of the pf reference it held.
pub fn clear_port53_divert(data_dir: &std::path::Path) {
    port53_divert::clear_leftover(data_dir);
}

/// Allows or forbids `WinDivert` for this process, as `settings` say. It is forbidden
/// until this allows it, and Windows is the only place it does anything.
///
/// Both users of the driver follow it: the flow collector's connect-time owners, at once,
/// and the port 53 divert, when the resolver next starts: with the driver it sends DNS
/// that bypasses the resolver back to it, and without it Windows can only refuse that DNS,
/// which it does when the settings ask. So call this before either starts, and before
/// [`apply_dns_settings_change`] when the setting changes.
///
/// # Errors
///
/// When the settings allow `WinDivert` and it could not be turned on, because the
/// directory its package is kept in cannot be named: `LOCALAPPDATA` is not set, is not an
/// absolute path, or names no drive letter. The driver is then not used. The collector
/// goes without connect-time owners, and the resolver does not send DNS that bypasses it
/// back: it refuses that DNS if the settings ask for that as well, and otherwise leaves it
/// alone and raises the alert for filtering that is incomplete.
#[cfg(windows)]
pub fn apply_windivert_setting(
    settings: &antiwire_store::DaemonSetting,
) -> std::result::Result<(), String> {
    windivert::apply(settings.windivert_enabled)
}

/// Does nothing: `WinDivert` is a Windows driver, and `netmetrics` has no switch for it
/// elsewhere.
///
/// # Errors
///
/// Never, off Windows.
#[cfg(not(windows))]
pub fn apply_windivert_setting(
    _settings: &antiwire_store::DaemonSetting,
) -> std::result::Result<(), String> {
    Ok(())
}

/// Whether this build can use `WinDivert`, so whether the setting that allows it is worth
/// offering: only the Windows build for `x86_64` can.
#[must_use]
pub const fn windivert_supported() -> bool {
    netmetrics::windivert::is_supported()
}

pub use upstream::{doh_block_targets, DOH_PORT};

#[cfg(test)]
pub(crate) use block::BlockResponseMode;
#[cfg(test)]
pub(crate) use listener::DnsListener;
#[cfg(test)]
pub(crate) use messages::encode_message;
#[cfg(test)]
pub(crate) use query_engine::QueryEngine;
#[cfg(test)]
pub(crate) use response_cache::{CacheKey, CacheProbe, ResponseCache};
#[cfg(test)]
pub(crate) use settings::{DnsConfig, DnsProtocol};
