//! DNS answers and hints: naming connections, and confirming a name for
//! the process that asked for it.

use std::net::IpAddr;
use std::time::Instant;

use antiwire_policy::AppKind;
use netmetrics_core::Owner;

use super::FlowProcessor;
use super::hint_scopes::executable_key;
use super::owner_pid;
use crate::domain_stats::{HintOwner, HintSource};
use crate::sanitize;
#[cfg(windows)]
use crate::system_services::hosts_dns_client;

impl FlowProcessor {
    /// Records a stub answer against the querying process.
    ///
    /// Records `answers` as addresses of `query` for naming connections,
    /// without attributing them to any process.
    pub fn record_stub_resolution(&self, query: &str, answers: &[IpAddr]) {
        self.record_dns_resolution(query, answers);
    }

    /// Records a stub answer served to `pid` at `answered_at` and valid for
    /// `ttl_ms` from then. Pid zero is a shared hint, the same shape as an
    /// answer whose client socket had no owner.
    ///
    /// The time is when the client was given the address, not when this is
    /// called: the client's owner is found afterwards, and a connection the
    /// client opened in between must still find the hint valid at its opening.
    pub fn record_stub_hint(
        &self,
        pid: u32,
        query: &str,
        answers: &[IpAddr],
        ttl_ms: u64,
        answered_at: Instant,
    ) {
        // The hint can arrive after a short-lived client has exited, when another
        // process may have the PID.
        let client = self.owners().at(pid, answered_at);
        self.record_hint(
            HintSource::Stub,
            &client,
            query,
            answers,
            ttl_ms,
            answered_at,
        );
    }

    /// Records an answer for naming connections, and as a hint for `client`, the process
    /// it was given to.
    pub(super) fn record_hint(
        &self,
        source: HintSource,
        client: &Owner,
        query: &str,
        addresses: &[IpAddr],
        ttl_ms: u64,
        observed_at: Instant,
    ) {
        // The hint map feeds connection-log domains directly, so the
        // name must be cleaned before it enters either store.
        let query = sanitize::trimmed(query, sanitize::MAX_DOMAIN_CHARS);
        // What this newly names is noted below with every other address, once
        // the hint is in place too.
        self.record_answers(&query, addresses);
        let process = self.hint_process(client);
        // The stub saw the DNS Client service ask on an application's behalf.
        // Only that service's own events name the application, and they wait
        // on a one-second timer unless asked for.
        if source == HintSource::Stub && process.owner == HintOwner::DnsClient {
            netmetrics::request_dns_event_flush();
        }
        self.domain_stats.record_hint(source, process.owner);
        // A hint from a process that asks on others' behalf, such as the DNS
        // Client service, is not evidence about that process's application.
        let shared_with = if process.owner == HintOwner::Application {
            process.executable
        } else {
            0
        };
        self.dns_hints.write().insert(
            process.pid,
            shared_with,
            &query,
            addresses,
            netmetrics::counting_sleep(observed_at),
            ttl_ms,
        );
        // The hint is now where a lookup reads it. The connections it may
        // name, open or closed, are looked up on the tracker's next flush.
        self.note_named(addresses.iter().copied());
    }

    /// The kind of process `client` is, and which executable it runs.
    pub(super) fn hint_process(&self, client: &Owner) -> HintProcess {
        let identity = self.app_resolver.processes().identity_of(client);
        let pid = owner_pid(client);
        // Only Windows has a DNS Client that asks on applications' behalf.
        #[cfg(windows)]
        let dns_client = hosts_dns_client(&identity);
        #[cfg(not(windows))]
        let dns_client = false;
        let owner = match identity.kind {
            AppKind::NoOwner => HintOwner::Unowned,
            AppKind::System => HintOwner::System,
            _ if pid == std::process::id() => HintOwner::Daemon,
            _ if dns_client => HintOwner::DnsClient,
            _ => HintOwner::Application,
        };
        HintProcess {
            owner,
            pid,
            executable: identity.executable().map_or(0, executable_key),
        }
    }
}

/// The process a DNS hint is recorded under.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct HintProcess {
    /// What kind of process it is.
    pub(super) owner: HintOwner,
    /// Its PID, zero for a shared hint.
    pub(super) pid: u32,
    /// [`executable_key`] of its image, zero when it names no real executable.
    pub(super) executable: u64,
}
