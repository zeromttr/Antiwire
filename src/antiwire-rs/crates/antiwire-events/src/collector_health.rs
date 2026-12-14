//! Collector capability status surfaced to the dashboard.
//!
//! The flow collector degrades rather than failing when the host denies it a data source.
//! The most consequential loss is byte accounting: on Windows the kernel ETW session needs
//! Administrator, and the IP Helper fallback reports connections but no byte counts at all.
//! Without somewhere to record that, the UI shows zeros with no explanation.

use parking_lot::Mutex;

/// Shared, cheap-to-read view of what the flow collector can currently observe.
///
/// A healthy collector reports nothing, so every capability starts available and is only
/// ever cleared when a backend says it lost one.
///
/// The causes are tracked separately because they recover differently. A collector that was
/// denied elevation stays denied for the life of the process; a collector polling snapshots
/// returns to its native source when that source can start again; a store that is rejecting
/// writes usually comes back; shed records at a full queue come back once it drains. Folding
/// them into one flag meant a transient disk problem left the UI permanently claiming byte
/// accounting was unavailable, and one subsystem's recovery could retract another's fault.
#[derive(Debug, Default)]
pub struct CollectorHealth {
    /// One slot per [`Fault`], so a reader sees every fault as of one moment.
    faults: Mutex<[Option<String>; FAULTS]>,
}

/// The causes [`CollectorHealth`] tracks, in the order they are explained.
///
/// A stopped tracker leads, then a stalled one: nothing downstream of either can run
/// while they last. The collector's faults are next, a missing privilege first: the user
/// can act on it, and it is the cause of the fallback that usually follows it. All of
/// those outrank late events and a store or shed fault, which usually clear themselves.
#[derive(Debug, Clone, Copy)]
enum Fault {
    /// Why the flow tracker itself stopped, if it did. Never cleared: only a daemon
    /// restart can bring the tracker task back.
    Tracker,
    /// Why the flow tracker is not making progress, if it is not. Cleared when it
    /// resumes, so a slow flush does not leave the dashboard wrong forever.
    Stalled,
    /// Why a native collector source refused access, if one did. Never cleared: the daemon
    /// lacks the privilege until it restarts with it.
    Elevation,
    /// Why the collector is polling socket snapshots instead of its native source, if it is.
    /// Cleared when the native source is back.
    Fallback,
    /// Why the collector's events are arriving late, if they are. Cleared when they are
    /// on time again.
    Delayed,
    /// Why local persistence is failing, if it is. Cleared on recovery.
    Store,
    /// Why recorded events are being shed, if they are. Kept apart from `Store` so the
    /// flow tracker and the DNS block recorder cannot clear each other's fault.
    Shed,
}

const FAULTS: usize = Fault::Shed as usize + 1;

/// What the dashboard shows about the collector, read under one lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorStatus {
    /// False when sent/received figures will stay at zero or records are being dropped.
    pub byte_accounting_available: bool,
    /// The user-facing explanation of the leading fault, empty while nothing is degraded.
    pub detail: String,
}

impl CollectorHealth {
    /// Records that the flow tracker stopped while the daemon was still running.
    ///
    /// Unlike a store outage this never clears: the task is gone, so every later
    /// connection goes unrecorded until the process restarts.
    pub fn mark_flow_tracker_stopped(&self, detail: impl Into<String>) {
        self.mark(Fault::Tracker, detail);
    }

    /// Records that the flow tracker has not made progress for a sustained period.
    ///
    /// A wedged task records nothing else — no panic, no flush failure — so without
    /// this the dashboard would keep reporting healthy while no flow is processed.
    /// Cleared by [`Self::clear_flow_tracker_stalled`] once progress resumes.
    pub fn mark_flow_tracker_stalled(&self, detail: impl Into<String>) {
        self.mark(Fault::Stalled, detail);
    }

    /// Clears a stall report after the tracker makes progress again.
    ///
    /// Leaves a stopped-tracker fault in place: a task that died mid-stall never
    /// resumes, so clearing here would only hide it.
    pub fn clear_flow_tracker_stalled(&self) {
        self.clear(Fault::Stalled);
    }

    /// Records that a native collector source refused access for lack of privilege.
    ///
    /// Connection lifecycle and attribution still work through a fallback; the sent/received
    /// counters are what is lost. There is no way to clear this: a daemon that lacks the
    /// privilege keeps lacking it until it restarts with it, whatever its fallback does.
    pub fn mark_collector_needs_elevation(&self, detail: impl Into<String>) {
        self.mark(Fault::Elevation, detail);
    }

    /// Records that the collector is polling socket snapshots, which carry no byte counts,
    /// because its native source is down.
    pub fn mark_snapshot_fallback(&self, detail: impl Into<String>) {
        self.mark(Fault::Fallback, detail);
    }

    /// Clears a snapshot fallback after the collector's native source is back.
    ///
    /// Leaves a missing privilege in place: the source coming back does not grant it.
    pub fn clear_snapshot_fallback(&self) {
        self.clear(Fault::Fallback);
    }

    /// Records that the collector's source is delivering its events late.
    ///
    /// Nothing is lost while it lasts, but what the dashboard shows is behind: connections
    /// appear late, and one whose process has long exited may go unnamed.
    pub fn mark_events_delayed(&self, detail: impl Into<String>) {
        self.mark(Fault::Delayed, detail);
    }

    /// Clears a delay report once events arrive on time again.
    pub fn clear_events_delayed(&self) {
        self.clear(Fault::Delayed);
    }

    /// Records that observed traffic cannot be written to the local database.
    ///
    /// Separate from the collector's faults so that [`Self::clear_store_unavailable`] cannot
    /// erase one it did not cause.
    pub fn mark_store_unavailable(&self, detail: impl Into<String>) {
        self.mark(Fault::Store, detail);
    }

    /// Clears a store fault after writes start succeeding again.
    ///
    /// Leaves any collector fault in place — a daemon that needs elevation still needs it
    /// no matter what the database is doing.
    pub fn clear_store_unavailable(&self) {
        self.clear(Fault::Store);
    }

    /// Records that observed events are being dropped because a bounded queue is full or
    /// its worker could not start.
    ///
    /// Distinct from [`Self::mark_store_unavailable`]: shedding is a local capacity
    /// failure. The two are tracked separately so a recovery in one subsystem cannot
    /// retract an outage that belongs to the other.
    pub fn mark_records_shed(&self, detail: impl Into<String>) {
        self.mark(Fault::Shed, detail);
    }

    /// Clears a shed report after events are being persisted again.
    pub fn clear_records_shed(&self) {
        self.clear(Fault::Shed);
    }

    /// The collector's status as of one moment. The fault [`Fault`] lists first is
    /// the one explained.
    pub fn snapshot(&self) -> CollectorStatus {
        let faults = self.faults.lock();
        let leading = faults.iter().flatten().next();
        CollectorStatus {
            byte_accounting_available: leading.is_none(),
            detail: leading.cloned().unwrap_or_default(),
        }
    }

    /// Keeps the first explanation of a fault that is already reported.
    fn mark(&self, fault: Fault, detail: impl Into<String>) {
        let mut faults = self.faults.lock();
        let slot = &mut faults[fault as usize];
        if slot.is_none() {
            *slot = Some(detail.into());
        }
    }

    fn clear(&self, fault: Fault) {
        self.faults.lock()[fault as usize] = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_healthy() {
        let health = CollectorHealth::default();
        assert!(health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "");
    }

    /// The missing privilege is what the user can act on, so it is explained ahead of the
    /// fallback it caused, whichever was reported first.
    #[test]
    fn the_actionable_cause_leads_the_fallback_it_caused() {
        let health = CollectorHealth::default();
        health.mark_snapshot_fallback("snapshot only");
        health.mark_collector_needs_elevation("needs Administrator");

        assert!(!health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "needs Administrator");
    }

    /// A native source can come back, so its fallback has to be retractable, and a later
    /// loss has to be reported again.
    #[test]
    fn a_snapshot_fallback_clears_when_the_native_source_is_back() {
        let health = CollectorHealth::default();
        health.mark_snapshot_fallback("snapshot only");
        assert!(!health.snapshot().byte_accounting_available);

        health.clear_snapshot_fallback();
        assert!(health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "");

        health.mark_snapshot_fallback("snapshot only again");
        assert!(!health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "snapshot only again");
    }

    /// The source coming back does not grant the privilege.
    #[test]
    fn clearing_the_fallback_leaves_a_missing_privilege_alone() {
        let health = CollectorHealth::default();
        health.mark_collector_needs_elevation("needs Administrator");
        health.mark_snapshot_fallback("snapshot only");
        health.clear_snapshot_fallback();
        assert_eq!(health.snapshot().detail, "needs Administrator");
    }

    /// A store outage is transient, so its report has to be retractable — otherwise a
    /// few seconds of disk trouble leaves the UI wrong until the daemon restarts.
    #[test]
    fn a_store_fault_clears_once_writes_recover() {
        let health = CollectorHealth::default();
        health.mark_store_unavailable("database is unwritable");

        assert!(!health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "database is unwritable");

        health.clear_store_unavailable();
        assert!(health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "");
    }

    /// Clearing the store fault must not resurrect a collector that is still degraded.
    #[test]
    fn clearing_a_store_fault_leaves_a_collector_fault_alone() {
        let health = CollectorHealth::default();
        health.mark_collector_needs_elevation("needs Administrator");
        health.mark_store_unavailable("database is unwritable");

        health.clear_store_unavailable();

        assert!(
            !health.snapshot().byte_accounting_available,
            "the collector is still degraded"
        );
        assert_eq!(health.snapshot().detail, "needs Administrator");
    }

    /// Order must not matter: a store fault reported first cannot mask, or be masked by,
    /// a later collector fault.
    #[test]
    fn a_collector_fault_leads_regardless_of_report_order() {
        let health = CollectorHealth::default();
        health.mark_store_unavailable("database is unwritable");
        health.mark_collector_needs_elevation("needs Administrator");

        assert_eq!(health.snapshot().detail, "needs Administrator");

        health.clear_store_unavailable();
        assert!(!health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "needs Administrator");
    }

    /// A dead tracker is total loss, so it has to be reported and can never be
    /// retracted: only a restart brings the task back.
    #[test]
    fn a_stopped_tracker_is_reported_and_never_clears() {
        let health = CollectorHealth::default();
        health.mark_flow_tracker_stopped("flow recording stopped");
        health.mark_flow_tracker_stopped("another explanation");

        assert!(!health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "flow recording stopped");
    }

    /// The tracker leads over every other fault: nothing downstream of it runs.
    #[test]
    fn a_tracker_fault_leads_over_a_store_fault() {
        let health = CollectorHealth::default();
        health.mark_store_unavailable("database is unwritable");
        health.mark_flow_tracker_stopped("flow recording stopped");

        assert!(!health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "flow recording stopped");
    }

    /// A stall is reported while it lasts and retracted as soon as progress resumes.
    #[test]
    fn a_stalled_tracker_is_reported_and_cleared_on_recovery() {
        let health = CollectorHealth::default();
        health.mark_flow_tracker_stalled("flow tracking is not making progress");

        assert!(!health.snapshot().byte_accounting_available);
        assert_eq!(
            health.snapshot().detail,
            "flow tracking is not making progress"
        );

        health.clear_flow_tracker_stalled();
        assert!(health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "");
    }

    /// Clearing a stall must not retract a tracker that actually died.
    #[test]
    fn clearing_a_stall_leaves_a_stopped_tracker_alone() {
        let health = CollectorHealth::default();
        health.mark_flow_tracker_stopped("flow recording stopped");
        health.mark_flow_tracker_stalled("flow tracking is not making progress");

        health.clear_flow_tracker_stalled();

        assert!(!health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "flow recording stopped");
    }

    /// Late events are reported while they last, behind a fault of the collector itself.
    #[test]
    fn late_events_are_reported_and_cleared_when_on_time_again() {
        let health = CollectorHealth::default();
        health.mark_events_delayed("events are arriving late");
        assert!(!health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "events are arriving late");

        health.mark_snapshot_fallback("snapshot only");
        assert_eq!(health.snapshot().detail, "snapshot only");

        health.clear_snapshot_fallback();
        health.clear_events_delayed();
        assert!(health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "");
    }

    /// A shed report is a degradation the user has to see, and it clears independently.
    #[test]
    fn a_shed_report_is_surfaced_and_recovered() {
        let health = CollectorHealth::default();
        health.mark_records_shed("blocked DNS history is incomplete");

        assert!(!health.snapshot().byte_accounting_available);
        assert_eq!(
            health.snapshot().detail,
            "blocked DNS history is incomplete"
        );

        health.clear_records_shed();
        assert!(health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "");
    }

    /// Clearing a shed report must not disturb an unrelated store fault.
    #[test]
    fn clearing_a_shed_report_leaves_a_store_fault_alone() {
        let health = CollectorHealth::default();
        health.mark_store_unavailable("database is unwritable");
        health.mark_records_shed("blocked DNS history is incomplete");

        health.clear_records_shed();

        assert!(!health.snapshot().byte_accounting_available);
        assert_eq!(health.snapshot().detail, "database is unwritable");
    }
}
