//! DNS answers waiting to be saved to the store's address cache.
//!
//! Answers are recorded on the DNS reply path, on the DNS attribution worker
//! and on the flow tracker, and none of those may wait on a `SQLite`
//! transaction. Recording therefore only buffers. One thread, started with
//! the buffer, does every write: as soon as the buffer holds
//! [`FLOW_DNS_ANSWER_WRITE_AT`] answers, and once an interval otherwise.

use std::collections::HashMap;
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use antiwire_store::DnsCacheEntry;
use antiwire_tuning::{FLOW_DNS_ANSWER_HARD_CAP, FLOW_DNS_ANSWER_WRITE_AT};
use parking_lot::{Condvar, Mutex};
use time::OffsetDateTime;
use tracing::warn;

use crate::domain_stats::DomainLookupStats;
use crate::store::DomainStore;
use crate::worker_join::join_stopped;

type Answers = HashMap<IpAddr, DnsCacheEntry>;

#[derive(Default)]
struct State {
    /// Answers recorded since the writer last took a batch, by canonical IP.
    buffered: Answers,
    /// The batch the writer has in hand. A lookup reads it after `buffered`,
    /// whose answers are newer.
    writing: Arc<Answers>,
    /// The last write failed. A full buffer then waits for the interval
    /// instead of asking for a write on every answer.
    failing: bool,
    /// A write has been asked for ahead of the interval.
    due: bool,
    /// The writer saves what is buffered and exits.
    stop: bool,
}

struct Shared {
    state: Mutex<State>,
    /// Signalled when a write is due or the writer is to stop.
    wake: Condvar,
    store: Arc<dyn DomainStore>,
    stats: Arc<DomainLookupStats>,
    interval: Duration,
}

/// The answers not yet in the store, and the thread that saves them.
pub(super) struct DnsAnswerBuffer {
    shared: Arc<Shared>,
    writer: Mutex<Option<JoinHandle<()>>>,
}

impl DnsAnswerBuffer {
    /// Starts the writer, which saves the buffer every `interval`.
    ///
    /// The thread exists from here on, so nothing that records an answer
    /// ever has to start it or write in its place. Without it, which takes
    /// the host refusing a thread, answers are kept up to the hard cap and
    /// then dropped and counted.
    pub(super) fn start(
        store: Arc<dyn DomainStore>,
        stats: Arc<DomainLookupStats>,
        interval: Duration,
    ) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
            store,
            stats,
            interval,
        });
        let writer_shared = Arc::clone(&shared);
        let writer = std::thread::Builder::new()
            .name("antiwire-dns-cache".to_owned())
            .spawn(move || run(&writer_shared))
            .map_err(|error| warn!(%error, "failed to start the dns cache writer"))
            .ok();
        Self {
            shared,
            writer: Mutex::new(writer),
        }
    }

    /// Buffers `addresses` as answers for `domain` seen at `seen`, and
    /// returns the ones it kept. Never writes and never waits for a write.
    ///
    /// Past the hard cap, which counts the batch being written too, an
    /// address not already buffered is dropped and counted: a connection to
    /// it then has no address-only name to fall back on.
    pub(super) fn record(
        &self,
        domain: &str,
        addresses: impl IntoIterator<Item = IpAddr>,
        seen: OffsetDateTime,
    ) -> Vec<IpAddr> {
        let mut shed = 0;
        let mut kept = Vec::new();
        let wake = {
            let mut state = self.shared.state.lock();
            for ip in addresses {
                if state.buffered.len() + state.writing.len() >= FLOW_DNS_ANSWER_HARD_CAP
                    && !state.buffered.contains_key(&ip)
                {
                    shed += 1;
                    continue;
                }
                state.buffered.insert(
                    ip,
                    DnsCacheEntry {
                        id: ip.to_string(),
                        domain: domain.to_owned(),
                        last_seen: seen,
                    },
                );
                kept.push(ip);
            }
            // One wake per write, however many answers arrive meanwhile.
            let wake =
                !state.due && !state.failing && state.buffered.len() >= FLOW_DNS_ANSWER_WRITE_AT;
            state.due |= wake;
            wake
        };
        // Signalled with the lock released, so the writer does not wake into it.
        if wake {
            self.shared.wake.notify_one();
        }
        self.shared.note_shed(shed);
        kept
    }

    /// The domain last answered with `ip`, if that answer is not in the
    /// store yet or is being written to it now.
    pub(super) fn domain_of(&self, ip: &IpAddr) -> Option<String> {
        let state = self.shared.state.lock();
        state
            .buffered
            .get(ip)
            .or_else(|| state.writing.get(ip))
            .map(|entry| entry.domain.clone())
    }

    /// Tells the writer to save what is buffered and exit. Never waits for it.
    fn stop(&self) {
        self.shared.state.lock().stop = true;
        self.shared.wake.notify_one();
    }

    /// Stops the writer and waits a bounded time for its last write.
    pub(super) async fn shutdown(&self) {
        self.stop();
        let Some(writer) = self.writer.lock().take() else {
            return;
        };
        join_stopped(writer, "dns cache writer").await;
    }
}

/// Dropping the buffer stops its writer without waiting for it. The last
/// reference can be released on an async runtime thread, which must not park
/// behind a `SQLite` write. [`DnsAnswerBuffer::shutdown`] waits.
impl Drop for DnsAnswerBuffer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
impl DnsAnswerBuffer {
    /// Has the writer save what is buffered, failing store or not, and waits
    /// for that write.
    pub(super) fn flush(&self) {
        self.shared.state.lock().due = true;
        self.shared.wake.notify_one();
        self.settle();
    }

    /// Waits for the write that is due or under way, if there is one.
    pub(super) fn settle(&self) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            {
                let state = self.shared.state.lock();
                if !state.due && state.writing.is_empty() {
                    return;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the dns cache writer did not finish its write"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// How many answers are buffered and not being written.
    pub(super) fn buffered(&self) -> usize {
        self.shared.state.lock().buffered.len()
    }
}

/// The writer thread: a write when one is asked for or the interval ends,
/// and a last one when told to stop.
fn run(shared: &Shared) {
    loop {
        let (batch, last) = {
            let mut state = shared.state.lock();
            if !state.due && !state.stop {
                shared.wake.wait_for(&mut state, shared.interval);
            }
            state.due = false;
            let batch = Arc::new(std::mem::take(&mut state.buffered));
            state.writing = Arc::clone(&batch);
            (batch, state.stop)
        };
        if !batch.is_empty() {
            shared.write(&batch);
        }
        if last {
            return;
        }
    }
}

impl Shared {
    /// Saves `batch`, which lookups still read through [`State::writing`],
    /// and puts it back in the buffer when the store did not take it.
    fn write(&self, batch: &Answers) {
        let entries: Vec<DnsCacheEntry> = batch.values().cloned().collect();
        // A panic must not end the only writer. Whether its transaction
        // committed is unknown, so the batch is offered again like one the
        // store refused: saving the same answers twice changes nothing.
        let saved = match catch_unwind(AssertUnwindSafe(|| {
            self.store.upsert_dns_cache_batch(&entries)
        })) {
            Ok(Ok(())) => true,
            Ok(Err(error)) => {
                warn!(
                    error = %error,
                    entries = entries.len(),
                    "dns cache batch upsert failed"
                );
                false
            }
            Err(_) => {
                warn!(entries = entries.len(), "dns cache batch upsert panicked");
                false
            }
        };
        let mut shed = 0;
        {
            let mut state = self.state.lock();
            state.writing = Arc::default();
            state.failing = !saved;
            if !saved {
                for (ip, entry) in batch {
                    // An address answered again since the batch was taken
                    // keeps its newer answer.
                    if state.buffered.contains_key(ip) {
                        continue;
                    }
                    if state.buffered.len() >= FLOW_DNS_ANSWER_HARD_CAP {
                        shed += 1;
                        continue;
                    }
                    state.buffered.insert(*ip, entry.clone());
                }
            }
        }
        self.note_shed(shed);
    }

    fn note_shed(&self, count: u64) {
        if count == 0 {
            return;
        }
        let total = self.stats.record_dns_answers_shed(count);
        if (total - count).checked_ilog2() != total.checked_ilog2() {
            warn!(
                shed = total,
                "dns answer buffer is full; dropping answers until the store takes writes"
            );
        }
    }
}
