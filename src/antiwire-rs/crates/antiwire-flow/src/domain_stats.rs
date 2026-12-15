//! Counters explaining how connection domains are named, logged at debug level.
//!
//! A connection's domain is confirmed only when a DNS answer was recorded for the
//! same process. These counters show which lookup step named each connection,
//! which process kind each DNS hint was recorded under, and what was shed.
//! Lookups are counted every time they run, so a long-lived connection that is
//! retried weighs more than a short one.

use std::sync::atomic::{AtomicU64, Ordering};

/// Which step of the domain lookup named a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LookupOutcome {
    /// A live hint recorded for the connection's own process: confirmed.
    ProcessHint,
    /// A live hint recorded for another process of the same executable: confirmed.
    ApplicationHint,
    /// A hint for the connection's own process that was not valid when the
    /// connection opened, and is the only one kept: confirmed.
    RetainedProcessHint,
    /// Likewise for another process of the same executable: confirmed.
    RetainedApplicationHint,
    /// Of several live hints for the connection's own process, the one
    /// recorded just before the connection opened: inferred.
    NearestHint,
    /// A live hint recorded without a process: inferred.
    SharedHint,
    /// An answer buffered for the store, keyed by address only: inferred.
    Pending,
    /// The persisted address-to-name cache: inferred.
    Store,
    /// Several live names compete for the address: left blank.
    Ambiguous,
    /// Nothing named the address.
    Unresolved,
}

impl LookupOutcome {
    const COUNT: usize = 10;

    /// Whether the hints decided the answer, by a name or by names that
    /// competed, and not the address-only tables.
    pub(crate) fn decided_by_hints(self) -> bool {
        !matches!(self, Self::Pending | Self::Store | Self::Unresolved)
    }
}

/// Where a DNS hint came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HintSource {
    /// The Antiwire DNS stub, attributed by the client socket's owner.
    Stub,
    /// The ETW DNS-Client provider, attributed by its caller fields.
    Etw,
}

/// The kind of process a DNS hint was recorded under.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HintOwner {
    /// No process: a shared hint.
    Unowned,
    /// The Windows DNS Client service host, resolving on an application's behalf.
    DnsClient,
    /// This daemon.
    Daemon,
    /// Any other process.
    Application,
    /// The kernel's `System` process, PID 4, which makes no user connections.
    System,
}

impl HintOwner {
    const COUNT: usize = 5;
}

/// Point-in-time copy of [`DomainLookupStats`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct DomainLookupSnapshot {
    /// Lookups answered by a hint for the connection's own process.
    pub process_hint: u64,
    /// Lookups answered by a hint for another process of the same executable.
    pub application_hint: u64,
    /// Lookups answered by the only hint kept for the connection's own
    /// process, which was not valid when the connection opened.
    pub retained_process_hint: u64,
    /// Likewise for another process of the same executable.
    pub retained_application_hint: u64,
    /// Lookups answered by the nearest of the process's competing hints.
    pub nearest_hint: u64,
    /// Lookups answered by a shared hint.
    pub shared_hint: u64,
    /// Lookups answered by the pending store buffer.
    pub pending: u64,
    /// Lookups answered by the persisted cache.
    pub store: u64,
    /// Lookups left blank because several names compete.
    pub ambiguous: u64,
    /// Lookups nothing answered.
    pub unresolved: u64,
    /// Stub hints by owner kind: unowned, DNS Client, daemon, application, System.
    pub stub_hints: [u64; HintOwner::COUNT],
    /// ETW hints by owner kind: unowned, DNS Client, daemon, application, System.
    pub etw_hints: [u64; HintOwner::COUNT],
    /// Names written to closed connections' rows after they closed.
    pub late_upgrades: u64,
    /// Closed connections whose name could still change but which were not
    /// held, because as many as are held at once already were.
    pub closed_names_shed: u64,
    /// DNS answers dropped because the store was failing and the buffer was full.
    pub dns_answers_shed: u64,
}

/// Lock-free counters.
#[derive(Debug, Default)]
pub(crate) struct DomainLookupStats {
    outcomes: [AtomicU64; LookupOutcome::COUNT],
    hints: [[AtomicU64; HintOwner::COUNT]; 2],
    late_upgrades: AtomicU64,
    closed_names_shed: AtomicU64,
    dns_answers_shed: AtomicU64,
}

impl DomainLookupStats {
    /// Counts a hint from `source` recorded under a process of kind `owner`.
    pub(crate) fn record_hint(&self, source: HintSource, owner: HintOwner) {
        self.hints[source as usize][owner as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one lookup that ended in `outcome`.
    pub(crate) fn record_lookup(&self, outcome: LookupOutcome) {
        self.outcomes[outcome as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_late_upgrade(&self) {
        self.late_upgrades.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a closed connection that could not be held for a later name.
    pub(crate) fn record_closed_name_shed(&self) {
        self.closed_names_shed.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts DNS answers dropped instead of buffered, returning the new total.
    pub(crate) fn record_dns_answers_shed(&self, count: u64) -> u64 {
        self.dns_answers_shed.fetch_add(count, Ordering::Relaxed) + count
    }

    pub(crate) fn snapshot(&self) -> DomainLookupSnapshot {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let outcome = |outcome: LookupOutcome| load(&self.outcomes[outcome as usize]);
        let hints = |source: HintSource| self.hints[source as usize].each_ref().map(load);
        DomainLookupSnapshot {
            process_hint: outcome(LookupOutcome::ProcessHint),
            application_hint: outcome(LookupOutcome::ApplicationHint),
            retained_process_hint: outcome(LookupOutcome::RetainedProcessHint),
            retained_application_hint: outcome(LookupOutcome::RetainedApplicationHint),
            nearest_hint: outcome(LookupOutcome::NearestHint),
            shared_hint: outcome(LookupOutcome::SharedHint),
            pending: outcome(LookupOutcome::Pending),
            store: outcome(LookupOutcome::Store),
            ambiguous: outcome(LookupOutcome::Ambiguous),
            unresolved: outcome(LookupOutcome::Unresolved),
            stub_hints: hints(HintSource::Stub),
            etw_hints: hints(HintSource::Etw),
            late_upgrades: load(&self.late_upgrades),
            closed_names_shed: load(&self.closed_names_shed),
            dns_answers_shed: load(&self.dns_answers_shed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_land_in_their_snapshot_fields() {
        let stats = DomainLookupStats::default();
        stats.record_lookup(LookupOutcome::Unresolved);
        stats.record_lookup(LookupOutcome::ProcessHint);
        stats.record_hint(HintSource::Etw, HintOwner::System);
        stats.record_hint(HintSource::Stub, HintOwner::Unowned);
        assert_eq!(stats.record_dns_answers_shed(2), 2);
        assert_eq!(stats.record_dns_answers_shed(3), 5);

        let snapshot = stats.snapshot();
        assert_eq!((snapshot.process_hint, snapshot.unresolved), (1, 1));
        assert_eq!(snapshot.etw_hints, [0, 0, 0, 0, 1]);
        assert_eq!(snapshot.stub_hints, [1, 0, 0, 0, 0]);
        assert_eq!(snapshot.dns_answers_shed, 5);
    }
}
