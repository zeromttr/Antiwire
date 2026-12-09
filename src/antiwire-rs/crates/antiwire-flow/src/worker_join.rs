//! Waiting for a writer thread that has been told to stop.

use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tracing::warn;

/// How long a writer thread is given to finish its last write.
pub(crate) const WORKER_JOIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Waits up to [`WORKER_JOIN_TIMEOUT`] for `worker`, which has been told to
/// stop, and logs under `name` one that is still writing or that panicked.
///
/// The handle is polled and joined only once the thread has exited: a
/// `spawn_blocking(join)` that outlives its timeout still holds up Tokio
/// runtime teardown.
pub(crate) async fn join_stopped(worker: JoinHandle<()>, name: &'static str) {
    let deadline = Instant::now() + WORKER_JOIN_TIMEOUT;
    while !worker.is_finished() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if !worker.is_finished() {
        warn!(
            worker = name,
            "worker did not stop in time; it may still be writing"
        );
    } else if worker.join().is_err() {
        warn!(worker = name, "worker panicked");
    }
}
