//! Native attribution diagnostics.

use netmetrics_core::{ATTRIBUTION, AttributionStats, DnsFlushStats};
use std::time::Duration;

/// How flows and DNS questions were attributed since the process started, and what the
/// sources did along the way, counted across every collector in the process.
#[must_use]
pub fn attribution_stats() -> AttributionStats {
    ATTRIBUTION.snapshot()
}

/// Asks the DNS event source to deliver the events it has logged so far now,
/// instead of on its own timer. Returns at once.
///
/// Call it after answering a DNS query on another process's behalf: the event
/// naming the process that asked is then delivered within tens of
/// milliseconds, and so are the flows opened meanwhile. Only the Windows ETW
/// session buffers events this way; elsewhere, and while no session is running,
/// this does nothing.
pub fn request_dns_event_flush() {
    #[cfg(windows)]
    crate::platform::request_dns_event_flush();
}

/// Requests made with [`request_dns_event_flush`] and how the flushes went.
#[must_use]
pub fn dns_event_flush_stats() -> DnsFlushStats {
    #[cfg(windows)]
    {
        crate::platform::dns_event_flush_stats()
    }
    #[cfg(not(windows))]
    {
        DnsFlushStats::default()
    }
}

/// How long after they happened the event source's events are decoded: the least of them in
/// the last minute measured. Only Windows kernel ETW is measured; elsewhere it is `None`.
#[must_use]
pub fn event_clock_lag() -> Option<Duration> {
    #[cfg(windows)]
    {
        crate::platform::etw_clock_lag()
    }
    #[cfg(not(windows))]
    {
        None
    }
}
