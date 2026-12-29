//! DNS answers and hints: naming connections, and confirming a name for
//! the process that asked for it.

use std::net::IpAddr;
use std::time::Instant;

use antiwire_policy::{AppIdentity, AppKind};
use netmetrics::{Owner, Ownership};

use super::FlowProcessor;
use crate::domain_stats::{HintOwner, HintSource};
use crate::sanitize;
#[cfg(windows)]
use crate::system_services::hosts_dns_client;

impl FlowProcessor {
    /// Records a stub answer served to the owner of the socket `client` at
    /// `answered_at`, valid for `ttl_ms` from then. One whose client socket
    /// has no single owner is a hint no process is known for.
    ///
    /// The time is when the client was given the address, not when this is
    /// called: the client's owner is found afterwards, and a connection the
    /// client opened in between must still find the hint valid at its opening.
    pub fn record_stub_hint(
        &self,
        client: Ownership,
        query: &str,
        answers: &[IpAddr],
        ttl_ms: u64,
        answered_at: Instant,
    ) {
        // The hint can arrive after a short-lived client has exited, when another
        // process may have the PID.
        let client = self.owners().at(client, answered_at);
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
        // name must be cleaned before it enters either table.
        let query = sanitize::trimmed(query, sanitize::MAX_DOMAIN_CHARS);
        // What this newly names is noted below with every other address, once
        // the hint is in place too.
        self.dns_answers.record(&query, addresses);
        let identity = self.app_resolver.processes().identity_of(client);
        let owner = hint_owner(client, &identity);
        // The stub saw the DNS Client service ask on an application's behalf.
        // Only that service's own events name the application. They come before
        // the connection the answer leads to, and both wait on a one-second
        // timer unless asked for.
        if source == HintSource::Stub && owner == HintOwner::DnsClient {
            netmetrics::request_dns_event_flush();
        }
        self.domain_stats.record_hint(source, owner);
        // A hint from a process that asks on others' behalf, such as the DNS
        // Client service, is not evidence about that process's application.
        let program = identity
            .executable()
            .filter(|_| owner == HintOwner::Application);
        self.dns_hints
            .write()
            .record(client, program, &query, addresses, observed_at, ttl_ms);
        // The hint is now where a lookup reads it. The connections it may
        // name, open or closed, are looked up on the tracker's next flush.
        self.note_named(addresses.iter().copied());
    }
}

/// The kind of process `client` is, which runs `identity`.
pub(super) fn hint_owner(client: &Owner, identity: &AppIdentity) -> HintOwner {
    // Only Windows has a DNS Client that asks on applications' behalf.
    #[cfg(windows)]
    let dns_client = hosts_dns_client(identity);
    #[cfg(not(windows))]
    let dns_client = false;
    match identity.kind {
        AppKind::NoOwner => HintOwner::Unowned,
        AppKind::System => HintOwner::System,
        _ if client.pid() == Some(std::process::id()) => HintOwner::Daemon,
        _ if dns_client => HintOwner::DnsClient,
        _ => HintOwner::Application,
    }
}
