//! A thread for work that must not hold up the network traffic that gives rise to it.

use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread::JoinHandle;

use parking_lot::Mutex;
use tracing::warn;

/// A named thread, and a bounded queue of what it still has to do.
pub(crate) struct Worker<T> {
    name: &'static str,
    /// `None` once [`Self::shutdown`] has run.
    queue: Mutex<Option<SyncSender<T>>>,
    /// `None` when it could not be started, and once it has been waited for.
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl<T: Send + 'static> Worker<T> {
    /// Starts a thread that runs `work` on a queue of at most `capacity` items. The queue ends
    /// when the worker is shut down.
    pub(crate) fn spawn(
        name: &'static str,
        capacity: usize,
        work: impl FnOnce(Receiver<T>) + Send + 'static,
    ) -> Self {
        let (queue, items) = sync_channel(capacity);
        let thread = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || work(items))
            .inspect_err(|error| warn!(%error, worker = name, "could not start the worker"))
            .ok();
        Self {
            name,
            queue: Mutex::new(Some(queue)),
            thread: Mutex::new(thread),
        }
    }

    /// Queues `item`, and returns whether there was room for it.
    pub(crate) fn submit(&self, item: T) -> bool {
        self.queue
            .lock()
            .as_ref()
            .is_some_and(|queue| queue.try_send(item).is_ok())
    }

    /// Takes nothing more, and waits for the thread to end. It still gets everything that was
    /// queued, so work that is to stop early has to see to that itself.
    pub(crate) async fn shutdown(&self) {
        self.queue.lock().take();
        let Some(thread) = self.thread.lock().take() else {
            return;
        };
        match tokio::task::spawn_blocking(move || thread.join()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => warn!(worker = self.name, "the worker panicked"),
            Err(error) => warn!(%error, worker = self.name, "could not wait for the worker"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;

    use super::*;

    #[tokio::test]
    async fn a_full_queue_refuses_and_shutdown_waits_for_the_rest() {
        let (release, gate) = channel::<()>();
        let (done, finished) = channel();
        let worker = Worker::spawn("antiwire-test", 1, move |items: Receiver<u32>| {
            gate.recv().expect("released");
            for item in items {
                done.send(item).expect("a listener");
            }
        });
        assert!(worker.submit(1));
        assert!(!worker.submit(2), "there is room for one");

        release.send(()).expect("the worker waits");
        worker.shutdown().await;
        assert_eq!(finished.iter().collect::<Vec<_>>(), [1]);
        assert!(!worker.submit(3), "nothing is taken after shutdown");
        worker.shutdown().await;
    }
}
