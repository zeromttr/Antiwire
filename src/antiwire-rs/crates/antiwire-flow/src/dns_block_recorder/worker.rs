//! The thread that decides who asked for each blocked query, hands its row over and
//! announces it.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Instant;

use antiwire_events::{Alert, AlertKind, Severity};
use antiwire_policy::AppIdentity;
use antiwire_store::NewConnectionLog;
use antiwire_tuning::{DNS_BLOCK_DEDUP_WINDOW, RECENT_DNS_BLOCKS_CAP};
use time::OffsetDateTime;
use tracing::warn;

use super::attribution::{
    attributed_owner_pid, attributed_requesting_pid, correlate_block, sent_its_own_query,
};
use super::{
    BLOCK_QUEUE_CAPACITY, DnsBlockKey, DnsBlockWorker, PendingBlock, RecentLru,
    is_daemon_executable,
};
use crate::correlator::{DnsAttributionStatus, DnsCorrelationResult};
use crate::history::{FlowStore, RowChange};
use crate::system_services::ResolverHost;
use crate::timestamps::{from_unix_ms, unix_secs};

impl DnsBlockWorker {
    /// Records the blocks that come until the recorder closes the queue, then those left.
    pub(super) fn run(&self, blocks: &mpsc::Receiver<PendingBlock>) {
        let mut recent = RecentLru::new(RECENT_DNS_BLOCKS_CAP);
        // Blocks that wait for the evidence of who asked, by when each has waited enough.
        let mut waiting: VecDeque<(Instant, PendingBlock)> = VecDeque::new();
        loop {
            let received = match waiting.front() {
                Some((ready_at, _)) => {
                    blocks.recv_timeout(ready_at.saturating_duration_since(Instant::now()))
                }
                None => blocks.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match received {
                Ok(block) => self.receive(block, &mut waiting, &mut recent),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            let now = Instant::now();
            while waiting
                .front()
                .is_some_and(|(ready_at, _)| *ready_at <= now)
            {
                self.record_oldest(&mut waiting, &mut recent);
            }
        }
        while !waiting.is_empty() {
            self.record_oldest(&mut waiting, &mut recent);
        }
    }

    fn receive(
        &self,
        item: PendingBlock,
        waiting: &mut VecDeque<(Instant, PendingBlock)>,
        recent: &mut RecentLru,
    ) {
        // A sender no process start has named yet may still be named by the
        // time its block is written, so the block waits rather than take
        // caller-only evidence, which may name another caller of the name.
        let Some(direct) = self.sent_by_its_owner(&item) else {
            self.put_off(item, waiting, recent);
            return;
        };
        let correlation = correlate_block(&self.correlator, &item, direct);
        if direct || attributed_requesting_pid(correlation).is_some() {
            self.record(&item, correlation, recent);
        } else {
            self.put_off(item, waiting, recent);
        }
    }

    /// Whether `item`'s socket owner, the process that had its PID when the
    /// query was sent, is taken to have sent the query itself (see
    /// [`sent_its_own_query`]), so its block need not wait for caller
    /// evidence. `None` when no process is known to have had the PID then:
    /// its start may not have been heard of yet.
    fn sent_by_its_owner(&self, item: &PendingBlock) -> Option<bool> {
        let Some(pid) = item.ownership.resolved_pid() else {
            return Some(false);
        };
        self.app_resolver
            .processes()
            .identity_at(pid, item.blocked_at.at)
            .map(|owner| sent_its_own_query(ResolverHost::CURRENT, &owner.app))
    }

    /// Leaves `item` to wait for the evidence that names who asked, and asks
    /// for that evidence. Windows logged it before the query was sent, but
    /// would otherwise deliver it up to a second later, half the wait.
    pub(super) fn put_off(
        &self,
        item: PendingBlock,
        waiting: &mut VecDeque<(Instant, PendingBlock)>,
        recent: &mut RecentLru,
    ) {
        if waiting.len() >= BLOCK_QUEUE_CAPACITY {
            self.note_early_reconciliation();
            self.record_oldest(waiting, recent);
        }
        waiting.push_back((Instant::now() + self.reconciliation_delay, item));
        self.pending_reconciliations.fetch_add(1, Ordering::Relaxed);
        // The queries of one lookup, and of others within milliseconds, share a flush.
        netmetrics::request_dns_event_flush();
    }

    /// Records the block that has waited longest, by the evidence there is now.
    fn record_oldest(
        &self,
        waiting: &mut VecDeque<(Instant, PendingBlock)>,
        recent: &mut RecentLru,
    ) {
        let Some((_, item)) = waiting.pop_front() else {
            return;
        };
        self.pending_reconciliations.fetch_sub(1, Ordering::Relaxed);
        // A block waits because it could not be judged at once or because its
        // sender was not known yet. The second kind was never judged, so the
        // sender is asked for again. One still unknown is not taken as direct.
        let direct = self.sent_by_its_owner(&item).unwrap_or(false);
        let correlation = correlate_block(&self.correlator, &item, direct);
        self.record(&item, correlation, recent);
    }

    /// Counts a block written before late evidence could reach it. The record
    /// is kept, so this is not shedding, but its attribution may be weaker.
    fn note_early_reconciliation(&self) {
        let early = self.early_reconciliations.fetch_add(1, Ordering::Relaxed) + 1;
        if early.is_power_of_two() {
            warn!(
                early,
                "dns block reconciliation queue full; recording blocks before late evidence arrives"
            );
        }
    }

    /// Hands over the row of `item`, unless another query of the same lookup has one, and
    /// announces it.
    pub(super) fn record(
        &self,
        item: &PendingBlock,
        correlation: DnsCorrelationResult,
        recent: &mut RecentLru,
    ) {
        let owner_pid = attributed_owner_pid(correlation, item.ownership);
        let key = DnsBlockKey {
            pid: owner_pid,
            domain: item.domain.clone(),
        };
        // The other queries of a lookup that has its row add nothing to history,
        // SIEM or the activity totals: see `DNS_BLOCK_COLLAPSE_WINDOW`.
        if recent.repeats_recorded(&key, item.blocked_at.at) {
            return;
        }
        // The owner is named after the reconciliation delay, as the process that
        // had the PID when the query was sent: by now the PID may belong to a
        // later process, which must not be credited with it.
        let app = self
            .app_resolver
            .processes()
            .identity_at(owner_pid, item.blocked_at.at)
            .map_or(
                if owner_pid > 0 {
                    AppIdentity::unidentified()
                } else {
                    AppIdentity::no_owner()
                },
                |identity| identity.app,
            );
        let log = NewConnectionLog::blocked_query(
            self.history.reserve_row(),
            self.app_resolver.get_or_create_app_id(&app),
            app.path.clone(),
            item.domain.clone(),
            from_unix_ms(item.blocked_at.unix_ms).unwrap_or_else(OffsetDateTime::now_utc),
            antiwire_store::encode_blocklist_names(&item.blocklist_names),
        );
        // A later lookup inside the dedup window keeps its row, SIEM event and
        // sighting: that window only throttles the user notification.
        if recent.should_admit(key, Instant::now(), DNS_BLOCK_DEDUP_WINDOW) {
            self.notify(item, correlation, &app, log.timestamp);
        }
        self.siem.queue_connection_event(&log, &app.name, &app.path);
        self.sightings.note(&item.domain, log.timestamp, &app);
        self.history.save(vec![RowChange::new(log, &app)]);
    }

    /// Tells the user of the block of `item`, asked for by `app`, if that is wanted.
    fn notify(
        &self,
        item: &PendingBlock,
        correlation: DnsCorrelationResult,
        app: &AppIdentity,
        at: OffsetDateTime,
    ) {
        // The daemon's own lookups are recorded either way; `log_daemon_connections`
        // only decides whether they notify the user. Suppressing the row itself let a
        // process that adopted the daemon's file name erase its blocked-DNS history.
        let own_lookup = !self.settings.log_daemon_connections.load(Ordering::Relaxed)
            && is_daemon_executable(self.daemon_path.as_deref(), &app.path);
        if own_lookup || !self.settings.notify_threat_detected.load(Ordering::Relaxed) {
            return;
        }

        let owner_pid = attributed_owner_pid(correlation, item.ownership);
        let caller = match correlation.status {
            _ if owner_pid > 0 => format!("'{}'", app.name),
            DnsAttributionStatus::Ambiguous => "an ambiguous caller".to_owned(),
            DnsAttributionStatus::Correlated | DnsAttributionStatus::Inferred => {
                format!("'{}'", app.name)
            }
            DnsAttributionStatus::Unattributed => "an unknown application".to_owned(),
        };
        // The resolver adds something only when the record's owner is a different process;
        // the fallback owner *is* the resolver. It names the process that had the PID when
        // the query was sent, as for the owner.
        let via = correlation
            .resolver_pid
            .filter(|resolver| *resolver > 0 && *resolver != owner_pid)
            .and_then(|resolver| {
                self.app_resolver
                    .processes()
                    .identity_at(resolver, item.blocked_at.at)
            })
            .filter(|resolver| !resolver.app.is_unknown())
            .map_or_else(String::new, |resolver| {
                format!(" (via {})", resolver.app.name)
            });
        let lists = if item.blocklist_names.is_empty() {
            String::new()
        } else {
            format!(" ({})", item.blocklist_names.join(", "))
        };
        self.alerts.publish(
            Alert::new(
                AlertKind::MaliciousFlow,
                Severity::Critical,
                "Blocked DNS Request",
                format!(
                    "Blocked DNS request to '{}' from {caller}{via}{lists}.",
                    item.domain
                ),
            )
            .at(unix_secs(at)),
        );
    }
}
