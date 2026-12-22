//! Degradation and health reporting for the flow tracker, de-duplicated by reason.

use super::FlowTracker;
use crate::store::FlowStore;
use antiwire_events::CollectorHealth;
use antiwire_tuning::{FLOW_ATTRIBUTION_REPORT_INTERVAL, FLOW_EVENT_LAG_REPORT};
use netmetrics_core::{AttributionStats, ClockLag, DegradeReason, PROCESS_CLOCK_SKEW_MS};
use std::time::Instant;

/// When attribution was last reported at info level, and the counts it showed.
///
/// Maintenance runs every few seconds; the report comes at most once per
/// [`FLOW_ATTRIBUTION_REPORT_INTERVAL`], and only when flows went unowned, the owner
/// sources disagreed, or owner records or process lifecycle events were dropped since the
/// last one.
#[derive(Default)]
pub(super) struct AttributionReport {
    reported_at: Option<Instant>,
    counts: [u64; 7],
}

impl AttributionReport {
    /// Whether `stats` is to be reported at `now`, remembering it when it is.
    pub(super) fn due(&mut self, stats: &AttributionStats, now: Instant) -> bool {
        let counts = [
            stats.flows_unknown_no_source,
            stats.flows_unknown_shared_port,
            stats.flows_unknown_fallback_mode,
            stats.flows_unknown_outside_namespace,
            stats.user_pid_disagreements,
            stats.clock_drops,
            stats.lifecycle_events_lost,
        ];
        let rested = self
            .reported_at
            .is_none_or(|at| now.duration_since(at) >= FLOW_ATTRIBUTION_REPORT_INTERVAL);
        if !rested || counts == self.counts {
            return false;
        }
        self.reported_at = Some(now);
        self.counts = counts;
        true
    }
}

/// Tells `health` whether the collector's source delivers its events late, by the latest
/// `lag` it measured: the smallest gap between an event and its delivery over a minute, so
/// one slow event does not count, and a minute in which every event was late does.
///
/// It measures the source alone (Windows kernel ETW; elsewhere nothing is measured and
/// nothing is reported), not the queues between it and the tracker, and it measures only
/// while events arrive: a report stays until a later minute's events are on time.
fn report_event_lag(health: &CollectorHealth, lag: &ClockLag) {
    let limit_ms = i64::try_from(FLOW_EVENT_LAG_REPORT.as_millis()).unwrap_or(i64::MAX);
    match lag.latest_ms.filter(|latest_ms| *latest_ms >= limit_ms) {
        Some(latest_ms) => {
            tracing::warn!(latest_ms, "network events are arriving late");
            health.mark_events_delayed(
                "Network events are reaching Antiwire late. Recent connections appear after a \
                 delay, and some may show no application until it catches up.",
            );
        }
        None => health.clear_events_delayed(),
    }
}

impl<S: FlowStore> FlowTracker<S> {
    /// Logs identity telemetry at debug level, so the rate of unresolved
    /// processes can be measured, and reports events that arrive late.
    pub(super) fn log_identity_telemetry(&self) {
        let closed_owners = self.closed_owner_stats();
        let attribution = netmetrics::attribution_stats();
        let system_folds = self
            .processor
            .as_ref()
            .map(|processor| processor.system_attribution_stats());
        tracing::debug!(
            ?closed_owners,
            inferred_opens = self.inferred_opens(),
            ?attribution,
            ?system_folds,
            "flow identity telemetry"
        );
        if self
            .attribution_report
            .lock()
            .due(&attribution, Instant::now())
        {
            tracing::info!(?attribution, "flow attribution");
        }
        // Creation-time checks allow one second of skew between event times and
        // process start times; this shows how much of it clock drift uses up.
        let lag = netmetrics::event_clock_lag();
        if lag.windows > 0 {
            tracing::debug!(
                latest_ms = lag.latest_ms,
                baseline_ms = lag.baseline_ms,
                drift_ms = lag.drift_ms(),
                windows = lag.windows,
                "event clock lag"
            );
        }
        if let Some(health) = &self.collector_health {
            report_event_lag(health, &lag);
        }
        self.report_event_lead(&lag);
        if let Some(processor) = &self.processor {
            let domains = processor.domain_lookup_stats();
            let dns_event_flushes = netmetrics::dns_event_flush_stats();
            tracing::debug!(?domains, ?dns_event_flushes, "connection domain telemetry");
        }
    }

    /// Logs, once until it ends, that the collector's source stamps its events ahead of the
    /// system clock by more than the clocks may disagree. The collector allows for it when
    /// it looks owners up, but the times it gives flows are ahead too.
    fn report_event_lead(&self, lag: &ClockLag) {
        const REPORTED: &str = "event_clock_ahead";
        let lead_ms = lag
            .latest_ms
            .and_then(|latest_ms| u64::try_from(latest_ms.saturating_neg()).ok())
            .filter(|lead_ms| *lead_ms > PROCESS_CLOCK_SKEW_MS);
        let mut reported = self.reported_degradations.lock();
        let Some(lead_ms) = lead_ms else {
            reported.remove(REPORTED);
            return;
        };
        if reported.insert(REPORTED.to_owned()) {
            tracing::warn!(
                lead_ms,
                "network events are stamped ahead of the system clock, which was probably set back"
            );
        }
    }

    /// Reports a collector capability loss, once per stable reason category.
    ///
    /// Byte accounting is the capability most often lost. When the collector's native source
    /// is down (on Windows, kernel ETW without Administrator) it falls back to socket
    /// snapshots, which report connections but emit no byte events at all. That leaves every
    /// sent/received figure in the UI at zero, and until now nothing said why.
    pub(super) fn on_degraded(&self, reason: &DegradeReason) {
        if !self
            .reported_degradations
            .lock()
            .insert(degradation_key(reason))
        {
            return;
        }
        match reason {
            DegradeReason::PermissionDenied { source } => {
                tracing::warn!(
                    source = %source,
                    "collector source needs elevation; run the daemon as Administrator for byte accounting"
                );
                if let Some(health) = &self.collector_health {
                    health.mark_collector_needs_elevation(
                        "Traffic volume needs elevated access. Run the Antiwire daemon as \
                         Administrator to record sent and received bytes.",
                    );
                }
            }
            DegradeReason::SnapshotOnly { source } => {
                tracing::warn!(
                    source = %source,
                    "collector is snapshot-only: connections are tracked but sent/received byte counts stay at zero"
                );
                if let Some(health) = &self.collector_health {
                    health.mark_snapshot_fallback(
                        "The collector is running in snapshot-only mode. Connections are \
                         still tracked, but sent and received byte counts are unavailable.",
                    );
                }
            }
            other => tracing::warn!(reason = ?other, "collector degraded"),
        }
    }

    /// Clears the snapshot-only fallback the collector reported for `source`, now that its
    /// native source is back, and forgets the report so a later fallback is reported again.
    ///
    /// A missing privilege stays reported: the collector reports one before its fallback,
    /// and only a restart with the privilege ends it.
    pub(super) fn on_restored(&self, source: &str) {
        let ended = DegradeReason::SnapshotOnly {
            source: source.to_owned(),
        };
        if !self
            .reported_degradations
            .lock()
            .remove(&degradation_key(&ended))
        {
            return;
        }
        tracing::info!(
            source = %source,
            "collector's native source is back: sent/received byte counts resume"
        );
        if let Some(health) = &self.collector_health {
            health.clear_snapshot_fallback();
        }
    }

    /// Reports that observed traffic is not reaching the database.
    ///
    /// Not a collector fault: a store outage is usually transient, and has its own slot
    /// that clears when writes recover.
    pub(super) fn report_store_unavailable(&self, detail: &str) {
        if let Some(health) = &self.collector_health {
            health.mark_store_unavailable(detail);
        }
    }

    pub(super) fn report_store_recovered(&self) {
        if let Some(health) = &self.collector_health {
            health.clear_store_unavailable();
        }
    }
}

/// Returns a stable degradation category for log de-duplication.
///
/// Overflow and capacity reports carry cumulative deltas, so using their full `Debug`
/// representation as a key would make every report appear to be a new reason and would
/// amplify warnings exactly when the system is under load. Keep source/backend identity
/// for actionable diagnostics while intentionally ignoring the changing counters/details.
pub(super) fn degradation_key(reason: &DegradeReason) -> String {
    match reason {
        DegradeReason::PermissionDenied { source } => format!("permission_denied:{source}"),
        DegradeReason::SessionLost { backend, .. } => format!("session_lost:{backend}"),
        DegradeReason::BufferOverflow { .. } => "buffer_overflow".to_owned(),
        DegradeReason::CapacityExceeded { .. } => "capacity_exceeded".to_owned(),
        DegradeReason::SourceUnavailable { source, .. } => {
            format!("source_unavailable:{source}")
        }
        DegradeReason::SnapshotOnly { source } => format!("snapshot_only:{source}"),
        DegradeReason::DecodeError { source, .. } => format!("decode_error:{source}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{AttributionReport, FlowTracker, report_event_lag};
    use antiwire_events::CollectorHealth;
    use antiwire_store::NewConnectionLog;
    use antiwire_tuning::FLOW_ATTRIBUTION_REPORT_INTERVAL;
    use netmetrics_core::{AttributionStats, ClockLag};
    use std::time::Instant;

    /// A source with no measurement (every host but Windows) reports nothing; one whose
    /// events all came late for a minute is reported until a minute's events are on time.
    #[test]
    fn late_events_are_reported_until_they_are_on_time_again() {
        let health = CollectorHealth::default();
        let measured = |latest_ms| ClockLag {
            latest_ms: Some(latest_ms),
            baseline_ms: Some(3),
            windows: 2,
        };

        report_event_lag(&health, &ClockLag::default());
        report_event_lag(&health, &measured(9_999));
        assert_eq!(health.snapshot().detail, "");

        report_event_lag(&health, &measured(98_000));
        let detail = health.snapshot().detail;
        assert!(detail.contains("late"), "{detail}");
        assert!(!detail.contains("  "), "one space between words: {detail}");

        report_event_lag(&health, &measured(4));
        assert_eq!(health.snapshot().detail, "");
    }

    /// Events stamped ahead by no more than the clocks may disagree are no news, nor are late
    /// ones. A greater lead is reported until a minute's events no longer have it.
    #[test]
    fn events_ahead_of_the_system_clock_are_reported_until_they_no_longer_are() {
        let tracker = FlowTracker::new(|_: &[NewConnectionLog]| Ok(()));
        let reported = |latest_ms| {
            tracker.report_event_lead(&ClockLag {
                latest_ms,
                ..ClockLag::default()
            });
            !tracker.reported_degradations.lock().is_empty()
        };
        for (latest_ms, ahead) in [
            (None, false),
            (Some(98_000), false),
            (Some(-1_000), false),
            (Some(-1_001), true),
            (Some(-3_600_000), true),
            (Some(4), false),
        ] {
            assert_eq!(reported(latest_ms), ahead, "{latest_ms:?}");
        }
    }

    #[test]
    fn attribution_is_reported_once_a_minute_and_only_when_its_failures_changed() {
        let start = Instant::now();
        let mut report = AttributionReport::default();
        let mut stats = AttributionStats::default();
        stats.flows_process = 10;
        assert!(!report.due(&stats, start), "nothing went wrong yet");

        stats.flows_unknown_no_source = 1;
        assert!(report.due(&stats, start));
        stats.clock_drops = 1;
        let soon = start + FLOW_ATTRIBUTION_REPORT_INTERVAL / 2;
        assert!(!report.due(&stats, soon), "a minute has not passed");

        let later = start + FLOW_ATTRIBUTION_REPORT_INTERVAL;
        assert!(report.due(&stats, later));
        stats.flows_process = 20;
        stats.procfs_fd_scans = 5;
        let after = later + FLOW_ATTRIBUTION_REPORT_INTERVAL;
        assert!(
            !report.due(&stats, after),
            "only successes and scans changed"
        );

        for failure in [
            |stats: &mut AttributionStats| stats.flows_unknown_shared_port += 1,
            |stats: &mut AttributionStats| stats.flows_unknown_fallback_mode += 1,
            |stats: &mut AttributionStats| stats.flows_unknown_outside_namespace += 1,
            |stats: &mut AttributionStats| stats.user_pid_disagreements += 1,
            |stats: &mut AttributionStats| stats.lifecycle_events_lost += 1,
        ] {
            failure(&mut stats);
            let at = report.reported_at.unwrap() + FLOW_ATTRIBUTION_REPORT_INTERVAL;
            assert!(report.due(&stats, at));
        }
    }
}
