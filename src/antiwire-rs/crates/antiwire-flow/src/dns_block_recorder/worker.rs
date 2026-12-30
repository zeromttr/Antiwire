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
use netmetrics::{Asker, Owner, UnknownCause};
use time::OffsetDateTime;
use tracing::warn;

use super::{
    BLOCK_QUEUE_CAPACITY, DnsBlockKey, DnsBlockWorker, PendingBlock, RecentLru,
    is_daemon_executable,
};
use crate::app_resolver::ResolvedApplication;
use crate::history::{FlowStore, RowChange};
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
        let asker = self.asker(&item);
        if asker.settled {
            self.record(&item, &asker, recent);
        } else {
            self.put_off(item, waiting, recent);
        }
    }

    /// Who asked for `item`, by what netmet has heard so far.
    pub(super) fn asker(&self, item: &PendingBlock) -> Asker {
        let owners = self.app_resolver.processes().owners();
        owners.asker(&item.domain, item.ownership, item.blocked_at.at)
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
        #[cfg(test)]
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
        #[cfg(test)]
        self.pending_reconciliations.fetch_sub(1, Ordering::Relaxed);
        self.record(&item, &self.asker(&item), recent);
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

    /// Hands over the row of `item`, which `asker` asked for, unless another query of the same
    /// lookup has one, and announces it.
    pub(super) fn record(&self, item: &PendingBlock, asker: &Asker, recent: &mut RecentLru) {
        let key = DnsBlockKey {
            asker: asker.owner.clone(),
            domain: item.domain.clone(),
        };
        // The other queries of a lookup that has its row add nothing to history,
        // SIEM or the activity totals: see `DNS_BLOCK_COLLAPSE_WINDOW`.
        if recent.repeats_recorded(&key, item.blocked_at.at) {
            return;
        }
        let identity = self.app_resolver.processes().identity_of(&asker.owner);
        let ResolvedApplication {
            app_id,
            app,
            script_run,
        } = self.app_resolver.application_for(identity, &asker.owner);
        let log = NewConnectionLog::blocked_query(
            self.history.reserve_row(),
            app_id,
            app.path.clone(),
            item.domain.clone(),
            from_unix_ms(item.blocked_at.unix_ms).unwrap_or_else(OffsetDateTime::now_utc),
            antiwire_store::encode_blocklist_names(&item.blocklist_names),
            script_run,
        );
        // A later lookup inside the dedup window keeps its row, SIEM event and
        // sighting: that window only throttles the user notification.
        if recent.should_admit(key, Instant::now(), DNS_BLOCK_DEDUP_WINDOW) {
            self.notify(item, asker, &app, &log);
        }
        self.siem.queue_connection_event(&log, &app.name, &app.path);
        self.sightings.note(&item.domain, log.timestamp, &app);
        self.history.save(vec![RowChange::new(log, &app)]);
    }

    /// Tells the user of the block of `item`, asked for by `asker`, which is `app`, and whose row
    /// is `log`, if that is wanted.
    fn notify(
        &self,
        item: &PendingBlock,
        asker: &Asker,
        app: &AppIdentity,
        log: &NewConnectionLog,
    ) {
        // The daemon's own lookups are recorded either way; `log_daemon_connections`
        // only decides whether they notify the user. Suppressing the row itself let a
        // process that adopted the daemon's file name erase its blocked-DNS history.
        let settings = self.settings.current();
        let own_lookup = !settings.log_daemon_connections
            && is_daemon_executable(self.daemon_path.as_deref(), &app.path);
        if own_lookup || !settings.notify_threat_detected {
            return;
        }

        let caller = match &asker.owner {
            Owner::Unknown(UnknownCause::SeveralAsked | UnknownCause::SharedPort) => {
                "an ambiguous caller".to_owned()
            }
            Owner::Unknown(_) => "an unknown application".to_owned(),
            _ => format!("'{}'", log.made_by(&app.name)),
        };
        let via = asker
            .via
            .as_ref()
            .map(|resolver| self.app_resolver.processes().identity_of(resolver))
            .filter(|resolver| !resolver.is_unknown())
            .map_or_else(String::new, |resolver| format!(" (via {})", resolver.name));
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
            .at(unix_secs(log.timestamp)),
        );
    }
}
