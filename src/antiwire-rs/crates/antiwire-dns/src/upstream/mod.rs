//! Upstream resolver construction, provider tables, and admission.

mod admission;
mod doh_block;
mod error;
mod providers;
mod resolver;

pub(crate) use admission::{AdmissionClass, SharedUpstreamAdmission, UpstreamAdmission};
pub use doh_block::{DOH_PORT, doh_block_targets};
pub(crate) use error::{LookupFailure, NotSent, ServerFailure, UpstreamError};
#[cfg(any(test, feature = "bench-internals"))]
pub(crate) use providers::resolve_upstream_urls;
pub(crate) use providers::upstreams_for_settings;
pub(crate) use providers::{WithholdShape, withhold_shape};
#[cfg(test)]
pub(crate) use resolver::{MAX_IN_FLIGHT_PER_TIER, RecoveryHold};
pub(crate) use resolver::{
    UpstreamAnswer, UpstreamDns, build_upstream_dns, check_upstream_endpoints, dialled_addresses,
};

/// The lowercase host of a configured upstream: a URL, a bare host or IP
/// address, `host:port`, or a bracketed `[IPv6]:port`, each optionally
/// followed by a path as in `dns.example/dns-query`.
pub(crate) fn upstream_host(upstream: &str) -> Option<String> {
    let upstream = upstream.trim();
    let url;
    let host = if upstream.contains("://") {
        url = url::Url::parse(upstream).ok()?;
        url.host_str()?
    } else {
        let authority = upstream.split('/').next().unwrap_or(upstream);
        if let Some(rest) = authority.strip_prefix('[') {
            rest.split_once(']')?.0
        } else if authority.matches(':').count() == 1 {
            authority.split_once(':')?.0
        } else {
            authority
        }
    };
    // `url` keeps the brackets around an IPv6 host.
    let host = host.trim_start_matches('[').trim_end_matches(']');
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}
