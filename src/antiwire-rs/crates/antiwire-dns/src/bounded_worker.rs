//! Work finished off the reply path on one thread with a bounded queue.
//!
//! Jobs run in order on a thread started on first use. A full queue hands the
//! job back, so a backlog is shed rather than waited out, and a job that
//! panics does not stop the ones after it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;

use parking_lot::Mutex;
use tracing::warn;

enum Command<T> {
    Run(T),
    /// Wakes a worker parked in `recv()` so it sees the stop flag. The queue
    /// stays open until the owner is dropped, so `shutdown` cannot close it.
    Stop,
    /// Test code, run on the worker in queue order.
    #[cfg(test)]
    Probe(Box<dyn FnOnce() + Send>),
}

/// One lazily started thread that hands each queued `T` to its handler.
pub(crate) struct BoundedWorker<T> {
    name: &'static str,
    capacity: usize,
    handler: Arc<dyn Fn(T) + Send + Sync>,
    /// Set on first use; `None` when the thread could not be started.
    tx: OnceLock<Option<SyncSender<Command<T>>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    stopped: Arc<AtomicBool>,
}

impl<T: Send + 'static> BoundedWorker<T> {
    pub(crate) fn new(
        name: &'static str,
        capacity: usize,
        handler: impl Fn(T) + Send + Sync + 'static,
    ) -> Self {
        Self {
            name,
            capacity,
            handler: Arc::new(handler),
            tx: OnceLock::new(),
            thread: Mutex::new(None),
            stopped: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Queues `job`, or hands it back when the queue is full or the worker
    /// cannot run.
    pub(crate) fn submit(&self, job: T) -> Result<(), T> {
        match self.queue(Command::Run(job)) {
            Ok(()) => Ok(()),
            Err(Command::Run(job)) => Err(job),
            Err(_) => unreachable!("only a job was queued"),
        }
    }

    /// Stops the worker, abandoning queued jobs, and joins it. Blocks for the
    /// job in progress; call it from a blocking thread.
    pub(crate) fn shutdown(&self) {
        self.stopped.store(true, Ordering::Release);
        let Some(thread) = self.thread.lock().take() else {
            return;
        };
        // A full queue means the worker is busy and sees the flag when it
        // takes its next job, so a refused wake-up needs nothing more.
        if let Some(Some(tx)) = self.tx.get()
            && let Err(TrySendError::Disconnected(_)) = tx.try_send(Command::Stop)
        {
            warn!(worker = self.name, "dns worker stopped before shutdown");
        }
        if let Err(error) = thread.join() {
            warn!(?error, worker = self.name, "dns worker panicked");
        }
    }

    fn queue(&self, command: Command<T>) -> Result<(), Command<T>> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(command);
        }
        let Some(tx) = self.tx.get_or_init(|| self.start()) else {
            return Err(command);
        };
        match tx.try_send(command) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(command) | TrySendError::Disconnected(command)) => Err(command),
        }
    }

    fn start(&self) -> Option<SyncSender<Command<T>>> {
        let (tx, rx) = mpsc::sync_channel(self.capacity);
        let handler = Arc::clone(&self.handler);
        let stopped = Arc::clone(&self.stopped);
        let name = self.name;
        match std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || run(&rx, handler.as_ref(), &stopped, name))
        {
            Ok(thread) => {
                *self.thread.lock() = Some(thread);
                Some(tx)
            }
            Err(error) => {
                warn!(%error, worker = name, "failed to start dns worker");
                None
            }
        }
    }
}

impl<T> Drop for BoundedWorker<T> {
    fn drop(&mut self) {
        // Closing the queue ends the thread after its current job. It is not
        // joined: the last holder may be a runtime thread that must not park.
        self.stopped.store(true, Ordering::Release);
        self.tx.take();
    }
}

fn run<T>(
    rx: &Receiver<Command<T>>,
    handler: &(dyn Fn(T) + Send + Sync),
    stopped: &AtomicBool,
    name: &str,
) {
    let mut panics: u64 = 0;
    while let Ok(command) = rx.recv() {
        // Checked after waking: `shutdown` abandons whatever is still queued.
        if stopped.load(Ordering::Acquire) {
            return;
        }
        // A job only records what it was given, so one that panics leaves
        // nothing half-done for the jobs after it.
        let outcome = match command {
            Command::Run(job) => std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handler(job);
            })),
            Command::Stop => return,
            #[cfg(test)]
            Command::Probe(probe) => std::panic::catch_unwind(std::panic::AssertUnwindSafe(probe)),
        };
        if outcome.is_err() {
            panics += 1;
            if panics.is_power_of_two() {
                warn!(
                    panics,
                    worker = name,
                    "dns worker job panicked; continuing with the next"
                );
            }
        }
    }
}

#[cfg(test)]
pub(crate) type Closure = Box<dyn FnOnce() + Send>;

#[cfg(test)]
impl BoundedWorker<Closure> {
    /// A worker that runs the closures it is given.
    pub(crate) fn for_closures(capacity: usize) -> Self {
        Self::new("antiwire-dns-test", capacity, |job: Closure| job())
    }
}

#[cfg(test)]
impl<T: Send + 'static> BoundedWorker<T> {
    /// The receiver signals that the gate has left the queue. Sending on or
    /// dropping the release handle lets the worker take the next job.
    pub(crate) fn queue_gate(&self) -> (Receiver<()>, mpsc::Sender<()>) {
        let (started_tx, started) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        assert!(
            self.queue(Command::Probe(Box::new(move || {
                let _ = started_tx.send(());
                let _ = gate.recv();
            })))
            .is_ok()
        );
        (started, release)
    }

    /// Fills the queue with jobs that do nothing.
    pub(crate) fn fill_queue(&self) {
        while self.queue(Command::Probe(Box::new(|| {}))).is_ok() {}
    }

    /// Waits until the worker has run everything queued so far.
    pub(crate) fn settle(&self) {
        let (done_tx, done) = mpsc::channel();
        loop {
            let done_tx = done_tx.clone();
            let probe = Command::Probe(Box::new(move || {
                let _ = done_tx.send(());
            }));
            // A full queue refuses the probe; the worker is draining it.
            if self.queue(probe).is_ok() {
                break;
            }
            std::thread::yield_now();
        }
        done.recv_timeout(std::time::Duration::from_secs(5))
            .expect("the worker drained its queue");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    #[test]
    fn jobs_run_in_order_on_one_thread() {
        let worker = BoundedWorker::for_closures(16);
        let order = Arc::new(Mutex::new(Vec::new()));
        for index in 0..10 {
            let order = Arc::clone(&order);
            let submitted = worker.submit(Box::new(move || {
                order.lock().push((index, std::thread::current().id()));
            }));
            assert!(submitted.is_ok());
        }
        worker.settle();
        worker.shutdown();
        let order = order.lock();
        let indices: Vec<i32> = order.iter().map(|(index, _)| *index).collect();
        assert_eq!(indices, (0..10).collect::<Vec<_>>());
        assert!(order.iter().all(|(_, thread)| *thread == order[0].1));
        assert_ne!(
            order.first().map(|(_, thread)| *thread),
            Some(std::thread::current().id())
        );
    }

    #[test]
    fn a_panicking_job_does_not_stop_the_jobs_after_it() {
        let worker = BoundedWorker::for_closures(16);
        let (done_tx, done) = mpsc::channel();
        assert!(
            worker
                .submit(Box::new(|| panic!("attribution bug")))
                .is_ok()
        );
        assert!(
            worker
                .submit(Box::new(move || done_tx.send(()).expect("done")))
                .is_ok()
        );
        done.recv_timeout(Duration::from_secs(5))
            .expect("the next job still runs");
        worker.shutdown();
    }

    #[test]
    fn a_full_queue_hands_the_job_back() {
        const CAPACITY: usize = 4;
        let worker = BoundedWorker::for_closures(CAPACITY);
        let (started, release) = worker.queue_gate();
        started
            .recv_timeout(Duration::from_secs(5))
            .expect("first job runs");
        let ran = Arc::new(AtomicUsize::new(0));
        let mut refused = 0;
        for _ in 0..=CAPACITY {
            let ran = Arc::clone(&ran);
            if worker
                .submit(Box::new(move || {
                    ran.fetch_add(1, Ordering::Relaxed);
                }))
                .is_err()
            {
                refused += 1;
            }
        }
        assert_eq!(refused, 1, "only the submit past capacity is refused");
        release.send(()).expect("release");
        worker.settle();
        assert_eq!(ran.load(Ordering::Relaxed), CAPACITY);
        worker.shutdown();
    }

    #[test]
    fn shutdown_abandons_queued_jobs_and_refuses_new_ones() {
        let worker = BoundedWorker::for_closures(16);
        let (started, release) = worker.queue_gate();
        started
            .recv_timeout(Duration::from_secs(5))
            .expect("first job runs");
        let ran = Arc::new(AtomicBool::new(false));
        let queued = Arc::clone(&ran);
        assert!(
            worker
                .submit(Box::new(move || queued.store(true, Ordering::Relaxed)))
                .is_ok()
        );
        let shutting_down = std::thread::spawn({
            let release = release.clone();
            move || {
                std::thread::sleep(Duration::from_millis(20));
                let _ = release.send(());
            }
        });
        worker.shutdown();
        shutting_down.join().expect("release thread");
        assert!(
            !ran.load(Ordering::Relaxed),
            "queued job ran after shutdown"
        );
        assert!(worker.submit(Box::new(|| {})).is_err());
    }

    #[test]
    fn shutdown_wakes_an_idle_worker_without_running_anything() {
        let ran = Arc::new(AtomicUsize::new(0));
        let worker = BoundedWorker::new("antiwire-dns-test", 4, {
            let ran = Arc::clone(&ran);
            move |(): ()| {
                ran.fetch_add(1, Ordering::Relaxed);
            }
        });
        // Started and parked in `recv()` with nothing queued.
        worker.settle();
        worker.shutdown();
        assert_eq!(ran.load(Ordering::Relaxed), 0, "the wake-up is not a job");
        // Idempotent, and the final drop has nothing left to join.
        worker.shutdown();
        drop(worker);
    }
}
