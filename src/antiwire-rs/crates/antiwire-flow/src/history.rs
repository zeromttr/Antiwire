//! The one writer of what the daemon records of the network: connections, the names judged
//! for them once they had closed, and DNS answers.
//!
//! The tracker, the processor and the blocked-query recorder hand over what a row is to be
//! given and go on with their work. One thread gives it to the store, in the order the
//! connections opened. So a connection's changes cannot overtake each other, and one place
//! decides what a store that says no means: when to ask again, which row is at fault, what
//! to drop, and what to tell the user.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use antiwire_events::CollectorHealth;
use antiwire_policy::AppIdentity;
use antiwire_store::{NewConnectionLog, RemoteName, Store};
use antiwire_tuning::{
    Backoff, FLOW_DNS_ANSWER_WRITE_AT, FLOW_FLUSH_FAILURES_BEFORE_DEGRADED, FLOW_ISOLATION_BUDGET,
    FLOW_ISOLATION_MAX_REJECTIONS, FLOW_PENDING_WRITE_HARD_CAP, FLOW_WRITE_BATCH_SIZE,
    FLOW_WRITE_COALESCE_WINDOW,
};
use parking_lot::{Condvar, Mutex};
use time::OffsetDateTime;
use tracing::{info, warn};

use crate::app_resolver::AppIdResolver;
use crate::error::{FlowError, Result};
use crate::worker_join::join_stopped;

mod answers;
use answers::Answers;

/// Rows one transaction writes. The database's only writer is held for a few milliseconds
/// at a time, not for a whole backlog.
const WRITE_CHUNK: usize = 128;

/// The wait after a pass the store did not take all of.
const RETRY: Backoff = Backoff::new(Duration::from_millis(100), Duration::from_secs(1));

/// Passes over what is still waiting when the writer is told to stop.
const PASSES_AT_STOP: u32 = 4;

/// What is done once a row is written.
pub type Then = Box<dyn FnOnce() + Send>;

/// What a connection's row is to be given.
pub struct RowChange {
    log: NewConnectionLog,
    /// The application to file the row under, where the store has not said which it is.
    unfiled: Option<AppIdentity>,
    then: Vec<Then>,
}

impl RowChange {
    /// Gives the row of `log` what `log` says. It is filed under `app` if the log names no
    /// application: the store had none to give when the connection's owner was resolved.
    #[must_use]
    pub fn new(log: NewConnectionLog, app: &AppIdentity) -> Self {
        Self {
            unfiled: (log.app_id <= 0).then(|| app.clone()),
            log,
            then: Vec::new(),
        }
    }

    /// Does `then` once the row is written.
    pub(crate) fn then(&mut self, then: Then) {
        self.then.push(then);
    }

    /// This change and the `newer` one to the same row, as one.
    fn followed_by(self, newer: Self) -> Self {
        let Self {
            log: older,
            mut then,
            ..
        } = self;
        then.extend(newer.then);
        let either = |older: String, newer: &str| {
            if older.is_empty() {
                newer.to_owned()
            } else {
                older
            }
        };
        Self {
            unfiled: newer.unfiled,
            log: NewConnectionLog {
                timestamp: older.timestamp,
                bytes_sent: older.bytes_sent.saturating_add(newer.log.bytes_sent),
                bytes_received: older
                    .bytes_received
                    .saturating_add(newer.log.bytes_received),
                updates: older.updates.saturating_add(newer.log.updates),
                country_code: either(older.country_code, &newer.log.country_code),
                isp: either(older.isp, &newer.log.isp),
                blocklist_names: either(newer.log.blocklist_names, &older.blocklist_names),
                ..newer.log
            },
            then,
        }
    }
}

/// Where the rows of connections go.
pub trait FlowStore: Send + Sync {
    /// Reserves the row of a connection that has just opened.
    fn reserve_row(&self) -> i64;

    /// Takes over `changes`, to be written soon. Never waits for the store.
    fn save(&self, changes: Vec<RowChange>);

    /// Waits until everything taken over so far has been written, or the store was asked
    /// to and would not.
    fn flush(&self);
}

/// The writer. Clones are the same one, and dropping the last tells its thread to finish.
#[derive(Clone)]
pub struct HistoryWriter(Arc<Handle>);

struct Handle {
    shared: Arc<Shared>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

/// Dropping the writer stops its thread without waiting for it. The last reference can be
/// released on an async runtime thread, which must not park behind a `SQLite` write.
/// [`HistoryWriter::shutdown`] waits.
impl Drop for Handle {
    fn drop(&mut self) {
        self.shared.stop();
    }
}

struct Shared {
    store: Arc<Store>,
    applications: Arc<AppIdResolver>,
    health: Arc<CollectorHealth>,
    waiting: Mutex<Waiting>,
    /// Signalled when the thread has something to do sooner than it would.
    wake: Condvar,
    /// Signalled after each pass.
    passed: Condvar,
    /// Changes dropped because too much was waiting.
    shed: AtomicU64,
}

/// What has been handed over and is not in the store.
#[derive(Default)]
struct Waiting {
    /// By row, which is by when the connection opened. Written in that order, rows that
    /// open together lie together in the table and its indexes. In any other each lands on
    /// pages of its own, and a burst takes several times as long to write.
    rows: BTreeMap<i64, RowChange>,
    /// Names for connections whose last change is written, or is being.
    names: BTreeMap<i64, (RemoteName, Then)>,
    answers: Answers,
    /// Flushes asked for, and how many of those a pass has since been made for.
    asked: u64,
    done: u64,
    /// The thread writes what is waiting and ends.
    stop: bool,
    /// The thread has ended.
    ended: bool,
}

impl Waiting {
    fn is_empty(&self) -> bool {
        self.rows.is_empty() && self.names.is_empty() && self.answers.is_empty()
    }

    /// Whether enough is waiting to be written without letting more join it.
    fn is_full(&self) -> bool {
        self.rows.len() >= FLOW_WRITE_BATCH_SIZE || self.answers.len() >= FLOW_DNS_ANSWER_WRITE_AT
    }

    /// Whether someone waits for the next pass.
    fn is_hurried(&self) -> bool {
        self.stop || self.asked > self.done
    }

    /// Adds `change` behind what its row is already to be given.
    fn add(&mut self, change: RowChange) {
        let id = change.log.id;
        let change = match self.rows.remove(&id) {
            Some(older) => older.followed_by(change),
            None => change,
        };
        self.rows.insert(id, change);
    }

    /// Returns `changes` that were not written, ahead of what came for their rows since.
    fn put_back(&mut self, changes: impl IntoIterator<Item = RowChange>) {
        for change in changes {
            let id = change.log.id;
            let mut change = match self.rows.remove(&id) {
                Some(newer) => change.followed_by(newer),
                None => change,
            };
            if let Some((name, then)) = self.names.remove(&id) {
                change.log.dst_domain = name;
                change.then(then);
            }
            self.rows.insert(id, change);
        }
    }
}

impl HistoryWriter {
    /// Starts the writer over `store`. What it cannot write is reported to `health`.
    ///
    /// # Errors
    ///
    /// When the host refuses the thread.
    pub fn start(
        store: Arc<Store>,
        applications: Arc<AppIdResolver>,
        health: Arc<CollectorHealth>,
    ) -> Result<Self> {
        let shared = Arc::new(Shared {
            store,
            applications,
            health,
            waiting: Mutex::default(),
            wake: Condvar::new(),
            passed: Condvar::new(),
            shed: AtomicU64::new(0),
        });
        let worker = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("antiwire-history".to_owned())
            .spawn(move || {
                let _ended = Ended(&worker);
                worker.run();
            })
            .map_err(FlowError::WorkerSpawn)?;
        Ok(Self(Arc::new(Handle {
            shared,
            thread: Mutex::new(Some(thread)),
        })))
    }

    /// Gives the row `id` of a connection that has closed another name, and does `then`
    /// once it has it.
    pub(crate) fn rename(&self, id: i64, name: RemoteName, then: Then) {
        self.hand_over(|waiting| {
            if let Some(change) = waiting.rows.get_mut(&id) {
                change.log.dst_domain = name;
                change.then(then);
            } else {
                waiting.names.insert(id, (name, then));
            }
        });
    }

    /// Takes `addresses` as answers for `domain`, seen at `seen`, and returns those there
    /// was room for.
    pub(crate) fn record_answers(
        &self,
        domain: &str,
        addresses: &[IpAddr],
        seen: OffsetDateTime,
    ) -> Vec<IpAddr> {
        self.hand_over(|waiting| waiting.answers.record(domain, addresses, seen))
    }

    /// The domain last answered with `ip`, if that answer is not in the store yet.
    pub(crate) fn answered_with(&self, ip: &IpAddr) -> Option<String> {
        self.0.shared.waiting.lock().answers.domain_of(ip)
    }

    /// Reports that something never reached the writer, as if it had dropped it itself.
    pub(crate) fn note_shed(&self) {
        self.0.shared.note_shed(1);
    }

    /// Writes what is waiting and stops the thread, waiting a bounded time for it.
    ///
    /// Call it once nothing is handed over any more: after the resolver, the tracker and
    /// the recorder have stopped.
    pub async fn shutdown(&self) {
        self.0.shared.stop();
        let thread = self.0.thread.lock().take();
        if let Some(thread) = thread {
            join_stopped(thread, "history writer").await;
        }
    }

    /// Changes what is waiting, and wakes the thread if that gives it something to do.
    fn hand_over<T>(&self, change: impl FnOnce(&mut Waiting) -> T) -> T {
        let shared = &self.0.shared;
        let (value, wake) = {
            let mut waiting = shared.waiting.lock();
            let (idle, full) = (waiting.is_empty(), waiting.is_full());
            let value = change(&mut waiting);
            (value, idle || (!full && waiting.is_full()))
        };
        // Signalled with the lock released, so the thread does not wake into it.
        if wake {
            shared.wake.notify_one();
        }
        value
    }
}

impl FlowStore for HistoryWriter {
    fn reserve_row(&self) -> i64 {
        self.0.shared.store.reserve_connection_row()
    }

    fn save(&self, changes: Vec<RowChange>) {
        let shed = self.hand_over(|waiting| {
            let mut shed = 0;
            for change in changes {
                let room = waiting.rows.len() < FLOW_PENDING_WRITE_HARD_CAP
                    || waiting.rows.contains_key(&change.log.id);
                if room && !waiting.stop {
                    waiting.add(change);
                } else {
                    shed += 1;
                }
            }
            shed
        });
        self.0.shared.note_shed(shed);
    }

    fn flush(&self) {
        let shared = &self.0.shared;
        let mut waiting = shared.waiting.lock();
        waiting.asked += 1;
        let asked = waiting.asked;
        shared.wake.notify_one();
        while waiting.done < asked && !waiting.ended {
            shared.passed.wait(&mut waiting);
        }
    }
}

/// Says the thread has ended, however it does, to whoever waits for a pass.
struct Ended<'a>(&'a Shared);

impl Drop for Ended<'_> {
    fn drop(&mut self) {
        self.0.waiting.lock().ended = true;
        self.0.passed.notify_all();
    }
}

/// What the store made of what one pass offered it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Pass {
    /// It took something.
    accepted: bool,
    /// It would not take something, which is waiting again.
    refused: bool,
}

impl Shared {
    fn stop(&self) {
        self.waiting.lock().stop = true;
        self.wake.notify_one();
    }

    /// The thread: a pass whenever something is due, until it is told to stop, and then
    /// passes until nothing is left or the store will not take it.
    fn run(&self) {
        let mut failures = 0;
        while let Some(asked) = self.wait_until_due(failures) {
            // A chunk is one transaction, so a single row the store always rejects fails
            // the chunk it sits in every time. Once failures have lasted long enough to
            // report an outage, a failed chunk is tried a row at a time to find that row.
            let pass = self.pass(failures + 1 >= FLOW_FLUSH_FAILURES_BEFORE_DEGRADED);
            self.report(pass, &mut failures);
            self.waiting.lock().done = asked;
            self.passed.notify_all();
        }
        for attempt in 1..=PASSES_AT_STOP {
            if !self.pass(attempt > 1).refused {
                return;
            }
            if attempt < PASSES_AT_STOP {
                std::thread::sleep(RETRY.delay(attempt));
            }
        }
        let waiting = self.waiting.lock();
        warn!(
            rows = waiting.rows.len(),
            names = waiting.names.len(),
            answers = waiting.answers.len(),
            "the store would not take the last of the network history"
        );
    }

    /// Waits until the next pass is due, and returns how many flushes had been asked for
    /// by then. `None` when the thread is to stop.
    ///
    /// A pass comes a moment after something was handed over, so that what follows shares
    /// its transactions, and later than that after `failures` passes in a row the store
    /// did not take all of.
    fn wait_until_due(&self, failures: u32) -> Option<u64> {
        let mut waiting = self.waiting.lock();
        while waiting.is_empty() && !waiting.is_hurried() {
            self.wake.wait(&mut waiting);
        }
        let rest = if failures == 0 {
            FLOW_WRITE_COALESCE_WINDOW
        } else {
            RETRY.delay(failures)
        };
        let due = Instant::now() + rest;
        while !waiting.is_hurried() && (failures > 0 || !waiting.is_full()) {
            if self.wake.wait_until(&mut waiting, due).timed_out() {
                break;
            }
        }
        (!waiting.stop).then_some(waiting.asked)
    }

    /// Offers the store everything waiting. With `isolate`, a chunk of rows it rejects is
    /// offered again a row at a time.
    fn pass(&self, isolate: bool) -> Pass {
        let mut pass = Pass::default();
        self.write_answers(&mut pass);
        self.write_rows(isolate, &mut pass);
        self.write_names(&mut pass);
        pass
    }

    /// Counts `pass` toward `failures`, the passes in a row the store refused something
    /// in, and tells the user of an outage and of its end.
    fn report(&self, pass: Pass, failures: &mut u32) {
        if pass.refused {
            *failures = failures.saturating_add(1);
            if *failures >= FLOW_FLUSH_FAILURES_BEFORE_DEGRADED {
                self.health.mark_store_unavailable(
                    "Traffic could not be written to the local database. Connection history and \
                     sent/received totals will stay incomplete until the daemon can write again.",
                );
            }
        } else if pass.accepted {
            if std::mem::take(failures) > 0 {
                info!("network history is being written again");
            }
            self.health.clear_store_unavailable();
            self.health.clear_records_shed();
        }
    }

    /// Writes the rows waiting, those of the connections that opened first before others.
    ///
    /// A chunk the store will not take does not keep it from the chunks behind it, until
    /// what it rejected since it last accepted something reads as an outage
    /// ([`isolation_spent`]). With `isolate`, a row it rejects is dropped once it accepts
    /// one after it: it is evidently writable, so the fault is the row's. Any number of
    /// rows side by side can be dropped that way. Rows rejected with none accepted after
    /// them wait for the next pass, because that is what an outage looks like too.
    fn write_rows(&self, isolate: bool, pass: &mut Pass) {
        let mut from = i64::MIN;
        let mut rejected: Vec<RowChange> = Vec::new();
        let mut refusals = 0;
        let mut since = Instant::now();
        let mut offers = Vec::new();
        loop {
            let changes = match offers.pop() {
                Some(change) => vec![change],
                None => self.take_rows(from),
            };
            let Some(last) = changes.last() else { break };
            from = from.max(last.log.id + 1);
            let asked = Instant::now();
            match self.write_chunk(changes) {
                Ok(()) => {
                    pass.accepted = true;
                    refusals = 0;
                    if isolate {
                        for change in rejected.drain(..) {
                            warn!(
                                row = change.log.id,
                                "dropping a connection log the store keeps rejecting"
                            );
                        }
                    }
                }
                Err((changes, _)) if isolate && changes.len() > 1 => {
                    offers = changes;
                    offers.reverse();
                    continue;
                }
                Err((changes, error)) => {
                    if refusals == 0 {
                        since = asked;
                        warn!(%error, rows = changes.len(), "the store rejected connection logs");
                    }
                    refusals += 1;
                    rejected.extend(changes);
                }
            }
            if refusals > 0 && isolation_spent(since, refusals) {
                break;
            }
            std::thread::yield_now();
        }
        rejected.extend(offers);
        if !rejected.is_empty() {
            pass.refused = true;
            self.waiting.lock().put_back(rejected);
        }
    }

    /// Takes the next rows to write, of those from `from` on.
    fn take_rows(&self, from: i64) -> Vec<RowChange> {
        let mut waiting = self.waiting.lock();
        let ids: Vec<i64> = waiting
            .rows
            .range(from..)
            .take(WRITE_CHUNK)
            .map(|(id, _)| *id)
            .collect();
        ids.iter()
            .filter_map(|id| waiting.rows.remove(id))
            .collect()
    }

    /// Writes `changes` in one transaction and does what was to follow, or returns them
    /// with the reason.
    fn write_chunk(
        &self,
        mut changes: Vec<RowChange>,
    ) -> std::result::Result<(), (Vec<RowChange>, String)> {
        for change in &mut changes {
            if let Some(app) = &change.unfiled {
                change.log.app_id = self.applications.get_or_create_app_id(app);
                if change.log.app_id <= 0 {
                    return Err((changes, "its application could not be saved".to_owned()));
                }
                change.unfiled = None;
            }
        }
        let written = attempt(|| {
            self.store
                .insert_connection_logs(changes.iter().map(|change| &change.log))
        });
        if let Err(error) = written {
            return Err((changes, error));
        }
        for then in changes.into_iter().flat_map(|change| change.then) {
            then();
        }
        Ok(())
    }

    /// Writes the names waiting for connections whose last change is written.
    fn write_names(&self, pass: &mut Pass) {
        let names = std::mem::take(&mut self.waiting.lock().names);
        if names.is_empty() {
            return;
        }
        match attempt(|| {
            self.store
                .rename_connections(names.iter().map(|(id, (name, _))| (*id, name)))
        }) {
            Ok(()) => {
                pass.accepted = true;
                for (_, then) in names.into_values() {
                    then();
                }
            }
            Err(error) => {
                warn!(%error, names = names.len(), "the store rejected late connection names");
                pass.refused = true;
                let mut waiting = self.waiting.lock();
                for (id, name) in names {
                    // One judged since is newer.
                    waiting.names.entry(id).or_insert(name);
                }
            }
        }
    }

    /// Saves the DNS answers waiting, which lookups still find while they are written.
    fn write_answers(&self, pass: &mut Pass) {
        let answers = self.waiting.lock().answers.take();
        if answers.is_empty() {
            return;
        }
        let entries: Vec<_> = answers.values().cloned().collect();
        let saved = attempt(|| self.store.upsert_dns_cache_batch(&entries));
        if let Err(error) = &saved {
            warn!(%error, entries = entries.len(), "the store rejected dns answers");
        }
        pass.accepted |= saved.is_ok();
        pass.refused |= saved.is_err();
        self.waiting.lock().answers.settle(saved.is_ok());
    }

    fn note_shed(&self, count: u64) {
        if count == 0 {
            return;
        }
        let total = self.shed.fetch_add(count, Ordering::Relaxed) + count;
        if (total - count).checked_ilog2() != total.checked_ilog2() {
            warn!(
                shed = total,
                "too much network history is waiting to be written; dropping records"
            );
        }
        self.health.mark_records_shed(
            "Some network activity could not be recorded. History will be incomplete until \
             Antiwire can write to its database again.",
        );
    }
}

/// Asks the store for one write. A panic must not end the only writer: the write's
/// transaction was rolled back, so it is offered again like one the store refused.
fn attempt(write: impl FnOnce() -> antiwire_store::Result<()>) -> std::result::Result<(), String> {
    match catch_unwind(AssertUnwindSafe(write)) {
        Ok(written) => written.map_err(|error| error.to_string()),
        Err(_) => Err("the write panicked".to_owned()),
    }
}

/// Whether a pass has seen enough of the store saying no: `refusals` since it last said yes,
/// or refusals slow enough to use up the pass's time, the first of them at `since`. Either
/// reads as an outage, which the next pass tries again.
fn isolation_spent(since: Instant, refusals: usize) -> bool {
    refusals >= FLOW_ISOLATION_MAX_REJECTIONS || since.elapsed() >= FLOW_ISOLATION_BUDGET
}

#[cfg(test)]
mod tests;
