//! How flows and DNS questions were attributed since the process started.

use crate::{Owner, UnknownCause};
use std::sync::atomic::{AtomicU64, Ordering};

/// How flows and DNS questions were attributed since the process started, and what the
/// sources did along the way. Every count only grows; take two readings and subtract to
/// see an interval.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct AttributionStats {
    /// Flows that closed owned by a process named by the path of its program.
    pub flows_process: u64,
    /// Flows that closed owned by a process known only in part.
    pub flows_partial: u64,
    /// Flows that closed owned by the kernel (Windows only).
    pub flows_kernel: u64,
    /// Flows that closed with no owner, no source having named one.
    pub flows_unknown_no_source: u64,
    /// Flows that closed with no owner because a socket-table fallback reported them.
    pub flows_unknown_fallback_mode: u64,
    /// Flows that closed with no owner because their process was outside the collector's
    /// PID namespace (Linux only).
    pub flows_unknown_outside_namespace: u64,
    /// DNS questions and answers whose sender was a system resolver asking for others
    /// (Linux only). Not flows: a resolver's own flows are its own.
    pub dns_via_system_resolver: u64,
    /// Times a flow owned by a process known only in part learned its program's path.
    pub partial_filled: u64,
    /// Times a flow named for one process with its PID was renamed for the process that
    /// had the PID when it opened.
    pub generation_corrected: u64,
    /// Kernel events whose own user PID differed from the user owner the flow listener
    /// recorded for their flow (Windows only).
    pub user_pid_disagreements: u64,
    /// Owner records dropped because their time could not be placed on the lookup clock
    /// (Linux and macOS).
    pub clock_drops: u64,
    /// Scans of every process's open files for the owner of a DNS socket (Linux only).
    pub procfs_fd_scans: u64,
}

/// The counters behind [`AttributionStats`], which the collector and the backends add to.
#[doc(hidden)]
#[derive(Debug)]
pub struct AttributionCounters {
    flows_process: AtomicU64,
    flows_partial: AtomicU64,
    flows_kernel: AtomicU64,
    flows_unknown_no_source: AtomicU64,
    flows_unknown_fallback_mode: AtomicU64,
    flows_unknown_outside_namespace: AtomicU64,
    /// See [`AttributionStats::dns_via_system_resolver`].
    pub dns_via_system_resolver: AtomicU64,
    pub(crate) partial_filled: AtomicU64,
    pub(crate) generation_corrected: AtomicU64,
    /// See [`AttributionStats::user_pid_disagreements`].
    pub user_pid_disagreements: AtomicU64,
    /// See [`AttributionStats::clock_drops`].
    pub clock_drops: AtomicU64,
    /// See [`AttributionStats::procfs_fd_scans`].
    pub procfs_fd_scans: AtomicU64,
}

/// The process's attribution counters.
#[doc(hidden)]
pub static ATTRIBUTION: AttributionCounters = AttributionCounters::new();

impl AttributionCounters {
    const fn new() -> Self {
        Self {
            flows_process: AtomicU64::new(0),
            flows_partial: AtomicU64::new(0),
            flows_kernel: AtomicU64::new(0),
            flows_unknown_no_source: AtomicU64::new(0),
            flows_unknown_fallback_mode: AtomicU64::new(0),
            flows_unknown_outside_namespace: AtomicU64::new(0),
            dns_via_system_resolver: AtomicU64::new(0),
            partial_filled: AtomicU64::new(0),
            generation_corrected: AtomicU64::new(0),
            user_pid_disagreements: AtomicU64::new(0),
            clock_drops: AtomicU64::new(0),
            procfs_fd_scans: AtomicU64::new(0),
        }
    }

    /// Adds one to `counter`.
    pub fn count(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a flow that closed owned by `owner`.
    pub fn flow_closed(&self, owner: &Owner) {
        Self::count(match owner {
            Owner::Process(_) => &self.flows_process,
            Owner::Partial { .. } => &self.flows_partial,
            Owner::Kernel => &self.flows_kernel,
            // No flow is named for a system resolver's asker.
            Owner::Unknown(UnknownCause::NoSource | UnknownCause::ViaSystemResolver) => {
                &self.flows_unknown_no_source
            }
            Owner::Unknown(UnknownCause::FallbackMode) => &self.flows_unknown_fallback_mode,
            Owner::Unknown(UnknownCause::OutsideNamespace) => &self.flows_unknown_outside_namespace,
        });
    }

    /// What the counters hold now.
    #[must_use]
    pub fn snapshot(&self) -> AttributionStats {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        AttributionStats {
            flows_process: load(&self.flows_process),
            flows_partial: load(&self.flows_partial),
            flows_kernel: load(&self.flows_kernel),
            flows_unknown_no_source: load(&self.flows_unknown_no_source),
            flows_unknown_fallback_mode: load(&self.flows_unknown_fallback_mode),
            flows_unknown_outside_namespace: load(&self.flows_unknown_outside_namespace),
            dns_via_system_resolver: load(&self.dns_via_system_resolver),
            partial_filled: load(&self.partial_filled),
            generation_corrected: load(&self.generation_corrected),
            user_pid_disagreements: load(&self.user_pid_disagreements),
            clock_drops: load(&self.clock_drops),
            procfs_fd_scans: load(&self.procfs_fd_scans),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AttributionCounters, AttributionStats};
    use crate::{Owner, ProcessIdentity, ProcessInfo, UnknownCause};

    /// Each flow is counted once, under its owner, and a system resolver's asker, which
    /// names no flow, counts as no source.
    #[test]
    fn a_closed_flow_is_counted_under_its_owner() {
        let counters = AttributionCounters::new();
        let process = Owner::Process(ProcessInfo {
            pid: 7,
            identity: ProcessIdentity {
                executable: "/bin/example".to_owned(),
                name: "example".to_owned(),
                start_ts: 5,
                replaced: false,
            },
        });
        let partial = Owner::Partial {
            pid: 8,
            name: None,
            start_ts: 0,
        };
        for owner in [
            process.clone(),
            process,
            partial,
            Owner::Kernel,
            Owner::Unknown(UnknownCause::NoSource),
            Owner::Unknown(UnknownCause::ViaSystemResolver),
            Owner::Unknown(UnknownCause::FallbackMode),
            Owner::Unknown(UnknownCause::OutsideNamespace),
        ] {
            counters.flow_closed(&owner);
        }
        AttributionCounters::count(&counters.clock_drops);
        let expected = AttributionStats {
            flows_process: 2,
            flows_partial: 1,
            flows_kernel: 1,
            flows_unknown_no_source: 2,
            flows_unknown_fallback_mode: 1,
            flows_unknown_outside_namespace: 1,
            clock_drops: 1,
            ..AttributionStats::default()
        };
        assert_eq!(counters.snapshot(), expected);
    }
}
