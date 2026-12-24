//! Collecting the tasks the UDP and TCP servers start for queries and
//! connections, logging any that panicked.

use std::net::SocketAddr;

use tokio::task::{JoinError, JoinSet};
use tracing::warn;

/// Collects the tasks that have finished, without waiting for the others.
///
/// `kind` names them in the log, and `src` is their client when they all serve
/// the same one.
pub(crate) fn reap_tasks(tasks: &mut JoinSet<()>, kind: &str, src: Option<SocketAddr>) {
    while let Some(result) = tasks.try_join_next() {
        log_failure(result, kind, src);
    }
}

/// Waits for every task to finish. `kind` and `src` are as for [`reap_tasks`].
pub(crate) async fn join_tasks(tasks: &mut JoinSet<()>, kind: &str, src: Option<SocketAddr>) {
    while let Some(result) = tasks.join_next().await {
        log_failure(result, kind, src);
    }
}

fn log_failure(result: Result<(), JoinError>, kind: &str, src: Option<SocketAddr>) {
    if let Err(error) = result {
        let src = src.map(tracing::field::display);
        warn!(src, %error, "dns {kind} task failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reaping_leaves_running_tasks_and_joining_waits_for_them() {
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let mut tasks = JoinSet::new();
        tasks.spawn(async { panic!("a failed task stops neither") });
        tasks.spawn(async move {
            let _ = released.await;
        });
        while tasks.len() > 1 {
            tokio::task::yield_now().await;
            reap_tasks(&mut tasks, "test", None);
        }

        reap_tasks(&mut tasks, "test", None);
        assert_eq!(tasks.len(), 1);

        release.send(()).expect("task is waiting");
        join_tasks(&mut tasks, "test", None).await;
        assert!(tasks.is_empty());
    }
}
