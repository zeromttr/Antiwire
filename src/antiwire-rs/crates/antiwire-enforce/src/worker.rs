use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread::JoinHandle;
use std::time::Duration;

use antiwire_policy::UserRule;

use crate::filter::{DohBlock, FirewallFilter};
use crate::firew::FirewFilter;
use crate::{EnforceError, MANAGER_PREFIX, Result, packet_filter};

const COMMAND_QUEUE_CAPACITY: usize = 256;

/// How long dropping the worker waits for its thread to finish.
///
/// A native call that never returns would otherwise hold the dropping
/// thread, and with it process exit, forever. Past this the thread is left
/// to end with the process.
const WORKER_JOIN_TIMEOUT: Duration = if cfg!(test) {
    Duration::from_millis(200)
} else {
    Duration::from_secs(5)
};

enum Command {
    Start {
        keep_rules_offline: bool,
        reply: SyncSender<Result<()>>,
    },
    Stop {
        keep_rules: bool,
        reply: SyncSender<Result<()>>,
    },
    Close {
        keep_rules: bool,
        reply: SyncSender<Result<()>>,
    },
    SetRule(UserRule, SyncSender<Result<()>>),
    SetRules(Vec<UserRule>, SyncSender<Result<Vec<RejectedRule>>>),
    ClearRule(i32, SyncSender<Result<()>>),
    SetDohBlock(Option<DohBlock>, SyncSender<Result<()>>),
    RemoveAllManaged(SyncSender<Result<()>>),
    IsEnforcing(SyncSender<Result<bool>>),
    CheckRules(SyncSender<Result<usize>>),
    SupportsIpv6(SyncSender<Result<bool>>),
    SupportsApplicationRules(SyncSender<Result<bool>>),
    PersistenceRequiresRestart(SyncSender<Result<bool>>),
    TakeDrift(SyncSender<Result<Vec<String>>>),
    Shutdown,
}

struct Worker {
    tx: SyncSender<Command>,
    join: Option<JoinHandle<()>>,
    /// Disconnects when the worker thread returns.
    finished: std::sync::Mutex<Receiver<()>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Not a blocking send: a full queue behind a stuck command would hang
        // here. Disconnecting the queue below ends the worker's loop anyway,
        // once it drains.
        if let Err(TrySendError::Full(_)) = self.tx.try_send(Command::Shutdown) {
            tracing::warn!("firewall worker queue is full; it stops once the queue drains");
        }
        drop(std::mem::replace(&mut self.tx, mpsc::sync_channel(0).0));

        let Some(join) = self.join.take() else {
            return;
        };
        let finished = self
            .finished
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match finished.recv_timeout(WORKER_JOIN_TIMEOUT) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                if join.join().is_err() {
                    tracing::error!("firewall worker thread panicked");
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                tracing::error!(
                    timeout = ?WORKER_JOIN_TIMEOUT,
                    "firewall worker did not stop in time; leaving it to end with the process"
                );
            }
        }
    }
}

/// A rule the backend rejected during [`EnforcementClient::set_rules`].
#[derive(Debug)]
pub struct RejectedRule {
    pub id: i32,
    pub error: EnforceError,
}

/// Bounded command client for a single-owner native firewall worker.
#[derive(Clone)]
pub struct EnforcementClient {
    worker: Arc<Worker>,
}

impl EnforcementClient {
    /// Starts a worker backed by the platform firewall implementation.
    ///
    /// `data_dir` is the daemon's data directory. On macOS it holds the record of the pf
    /// reference the firewall needs, which [`crate::purge_ephemeral_rules`] releases for a
    /// daemon that died.
    ///
    /// # Errors
    ///
    /// Returns an error if the worker thread cannot be created.
    pub fn try_new(data_dir: &Path) -> Result<Self> {
        Self::spawn(FirewFilter::new(
            MANAGER_PREFIX,
            packet_filter::on_host(data_dir),
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    /// Starts a worker with a supplied filter, primarily for deterministic tests.
    ///
    /// # Errors
    ///
    /// Returns an error if the worker thread cannot be created.
    pub fn with_filter(filter: impl FirewallFilter + 'static) -> Result<Self> {
        Self::spawn(filter)
    }

    fn spawn(filter: impl FirewallFilter + 'static) -> Result<Self> {
        let (tx, rx) = mpsc::sync_channel(COMMAND_QUEUE_CAPACITY);
        let (finished_tx, finished) = mpsc::sync_channel(0);
        let join = std::thread::Builder::new()
            .name("antiwire-firewall".to_owned())
            .spawn(move || {
                // Dropped when the thread returns, however it returns.
                let _finished = finished_tx;
                run_worker(filter, &rx);
            })
            .map_err(|error| EnforceError::WorkerUnavailable(error.to_string()))?;
        Ok(Self {
            worker: Arc::new(Worker {
                tx,
                join: Some(join),
                finished: std::sync::Mutex::new(finished),
            }),
        })
    }

    /// Starts the native backend, with rules that go when this process dies
    /// where the backend can arrange that.
    pub fn start(&self) -> Result<()> {
        self.start_with_persistence(false)
    }

    /// Starts the native backend for a daemon whose "persist rules offline"
    /// setting is `keep_rules_offline`. See
    /// [`FirewallFilter::start_with_persistence`].
    pub fn start_with_persistence(&self, keep_rules_offline: bool) -> Result<()> {
        self.request(|reply| Command::Start {
            keep_rules_offline,
            reply,
        })
    }

    /// Stops the native backend and removes managed rules.
    pub fn stop(&self) -> Result<()> {
        self.request(|reply| Command::Stop {
            keep_rules: false,
            reply,
        })
    }

    /// Stops the native backend, leaving the managed rules that protect the
    /// host while the daemon is offline installed. For "persist rules
    /// offline": see [`FirewallFilter::stop_keeping_rules`].
    pub fn stop_keeping_rules(&self) -> Result<()> {
        self.request(|reply| Command::Stop {
            keep_rules: true,
            reply,
        })
    }

    /// Stops the native backend for the last time, as [`Self::stop`] or,
    /// with `keep_rules`, [`Self::stop_keeping_rules`] would.
    ///
    /// From then on the worker refuses every command that would start the
    /// backend or change its rules with [`EnforceError::Closed`], even when
    /// this stop failed and left the backend open. Shutdown runs this beside
    /// requests that may still be running, and none of them can install a
    /// rule after it. Commands queued before it run first.
    pub fn close(&self, keep_rules: bool) -> Result<()> {
        self.request(|reply| Command::Close { keep_rules, reply })
    }

    /// Makes `rule` what the firewall enforces for its id. See
    /// [`FirewallFilter::set_rule`].
    pub fn set_rule(&self, rule: UserRule) -> Result<()> {
        self.request(|reply| Command::SetRule(rule, reply))
    }

    /// Sets every rule in order, continuing past ones the backend rejects.
    ///
    /// One bad rule must not leave the others unenforced, so a rejection is
    /// collected rather than aborting the batch.
    ///
    /// # Errors
    ///
    /// Returns an error only when the worker itself is unavailable. Rejected
    /// rules are returned in the `Ok` value, in their supplied order.
    pub fn set_rules(&self, rules: Vec<UserRule>) -> Result<Vec<RejectedRule>> {
        if rules.is_empty() {
            return Ok(Vec::new());
        }
        self.request(|reply| Command::SetRules(rules, reply))
    }

    /// Stops enforcing the rule with `id`. See [`FirewallFilter::clear_rule`].
    pub fn clear_rule(&self, id: i32) -> Result<()> {
        self.request(|reply| Command::ClearRule(id, reply))
    }

    /// Makes `block` the `DoH` block, or takes it out. See
    /// [`FirewallFilter::set_doh_block`].
    pub fn set_doh_block(&self, block: Option<DohBlock>) -> Result<()> {
        self.request(|reply| Command::SetDohBlock(block, reply))
    }

    /// Removes every rule this manager owns, leaving the backend started.
    pub fn remove_all_managed(&self) -> Result<()> {
        self.request(Command::RemoveAllManaged)
    }

    /// Returns whether the backend is actively enforcing.
    pub fn is_enforcing(&self) -> Result<bool> {
        self.request(Command::IsEnforcing)
    }

    /// Repair missing or changed managed rules. Never writes after close.
    pub fn check_rules(&self) -> Result<usize> {
        self.request(Command::CheckRules)
    }

    pub fn supports_ipv6(&self) -> Result<bool> {
        self.request(Command::SupportsIpv6)
    }

    /// Whether a rule on an application can be enforced here. See
    /// [`FirewallFilter::supports_application_rules`].
    pub fn supports_application_rules(&self) -> Result<bool> {
        self.request(Command::SupportsApplicationRules)
    }

    pub fn persistence_requires_restart(&self) -> Result<bool> {
        self.request(Command::PersistenceRequiresRestart)
    }

    /// Drains managed rules that drifted out of recognition.
    ///
    /// Each call returns only newly observed drift, so a caller can poll this
    /// and report without repeating itself.
    pub fn take_drift(&self) -> Result<Vec<String>> {
        self.request(Command::TakeDrift)
    }

    fn request<T>(&self, make_command: impl FnOnce(SyncSender<Result<T>>) -> Command) -> Result<T> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.worker.tx.send(make_command(reply_tx)).map_err(|_| {
            EnforceError::WorkerUnavailable("firewall worker has stopped".to_owned())
        })?;
        // The reply is dropped unanswered only when the command panicked.
        reply_rx.recv().map_err(|_| {
            EnforceError::WorkerUnavailable("firewall command failed unexpectedly".to_owned())
        })?
    }
}

fn run_worker(mut filter: impl FirewallFilter, rx: &Receiver<Command>) {
    let mut closed = false;
    while let Ok(command) = rx.recv() {
        let Some(command) = refuse_once_closed(closed, command) else {
            continue;
        };
        if matches!(command, Command::Close { .. }) {
            // Before the stop runs, so a stop that fails or panics still
            // leaves the worker closed.
            closed = true;
        }
        // A panic fails the one command, whose caller sees its reply dropped,
        // and the worker keeps serving the rest instead of every later request
        // failing with no record of why.
        let handled = panic::catch_unwind(AssertUnwindSafe(|| handle(&mut filter, command)));
        match handled {
            Ok(true) => {}
            Ok(false) => return,
            Err(_) => tracing::error!("firewall command panicked; the worker continues"),
        }
    }
    // The queue disconnected without a `Shutdown`, which a full queue at drop
    // can cause. Stop as `Shutdown` would; after an earlier stop this does
    // nothing.
    if let Err(error) = filter.stop() {
        tracing::warn!(%error, "firewall stop on worker exit failed");
    }
}

/// Answers a command that would start the backend or change its rules with
/// [`EnforceError::Closed`] once the worker is closed, and returns every
/// other command to run. Stops and queries still run: they change nothing a
/// shutdown has to undo.
fn refuse_once_closed(closed: bool, command: Command) -> Option<Command> {
    if !closed {
        return Some(command);
    }
    match command {
        Command::Start { reply, .. }
        | Command::SetRule(_, reply)
        | Command::ClearRule(_, reply)
        | Command::SetDohBlock(_, reply) => {
            let _ = reply.send(Err(EnforceError::Closed));
            None
        }
        Command::CheckRules(reply) => {
            let _ = reply.send(Err(EnforceError::Closed));
            None
        }
        Command::SetRules(_, reply) => {
            let _ = reply.send(Err(EnforceError::Closed));
            None
        }
        command => Some(command),
    }
}

/// Runs one command, returning false once the worker should stop.
fn handle(filter: &mut impl FirewallFilter, command: Command) -> bool {
    match command {
        Command::Start {
            keep_rules_offline,
            reply,
        } => {
            let _ = reply.send(filter.start_with_persistence(keep_rules_offline));
        }
        Command::Stop { keep_rules, reply } | Command::Close { keep_rules, reply } => {
            let stopped = if keep_rules {
                filter.stop_keeping_rules()
            } else {
                filter.stop()
            };
            let _ = reply.send(stopped);
        }
        Command::SetRule(rule, reply) => {
            let _ = reply.send(filter.set_rule(&rule));
        }
        Command::SetRules(rules, reply) => {
            let rejected = rules
                .iter()
                .filter_map(|rule| {
                    let error = filter.set_rule(rule).err()?;
                    let id = rule.id();
                    Some(RejectedRule { id, error })
                })
                .collect();
            let _ = reply.send(Ok(rejected));
        }
        Command::ClearRule(id, reply) => {
            let _ = reply.send(filter.clear_rule(id));
        }
        Command::SetDohBlock(block, reply) => {
            let _ = reply.send(filter.set_doh_block(block.as_ref()));
        }
        Command::RemoveAllManaged(reply) => {
            let _ = reply.send(filter.remove_all_managed());
        }
        Command::CheckRules(reply) => {
            let _ = reply.send(filter.check_rules());
        }
        Command::SupportsIpv6(reply) => {
            let _ = reply.send(Ok(filter.supports_ipv6()));
        }
        Command::SupportsApplicationRules(reply) => {
            let _ = reply.send(Ok(filter.supports_application_rules()));
        }
        Command::PersistenceRequiresRestart(reply) => {
            let _ = reply.send(Ok(filter.persistence_requires_restart()));
        }
        Command::IsEnforcing(reply) => {
            let _ = reply.send(Ok(filter.is_enforcing()));
        }
        Command::TakeDrift(reply) => {
            let _ = reply.send(filter.take_drift());
        }
        Command::Shutdown => {
            let _ = filter.stop();
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::test_support::{FakeFirewall, blocked_ip};

    #[test]
    fn serializes_commands_through_owned_filter() {
        let client = EnforcementClient::with_filter(FakeFirewall::default()).expect("worker");

        client.start().expect("start");
        client.set_doh_block(None).expect("no block");

        assert!(client.is_enforcing().expect("state"));
        client.stop().expect("stop");
    }

    #[test]
    fn set_rules_continues_past_a_rejected_rule() {
        let firewall = FakeFirewall::default();
        firewall.fail(1, "set rule 2");
        let client = EnforcementClient::with_filter(firewall.clone()).expect("worker");
        client.start().expect("start");
        let rule = |id| UserRule::from(blocked_ip(id, "192.0.2.1/32"));

        let rejected = client
            .set_rules(vec![rule(1), rule(2), rule(3)])
            .expect("worker available");

        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].id, 2);
        assert_eq!(firewall.rules(), [rule(1), rule(3)]);
    }

    #[test]
    fn persistence_choices_reach_the_filter() {
        let firewall = FakeFirewall::default();
        let client = EnforcementClient::with_filter(firewall.clone()).expect("worker");

        client
            .start_with_persistence(true)
            .expect("start keeping rules");
        client.stop_keeping_rules().expect("stop keeping rules");
        assert_eq!(firewall.events(), ["start keeping rules", "keep"]);
    }

    #[test]
    fn a_closed_worker_starts_nothing_and_changes_nothing() {
        let client = EnforcementClient::with_filter(FakeFirewall::default()).expect("worker");
        client.start().expect("start");
        client.close(false).expect("close");

        let rule = UserRule::from(blocked_ip(1, "192.0.2.1/32"));
        for refused in [
            client.start(),
            client.set_rule(rule.clone()),
            client.clear_rule(1),
            client.set_doh_block(None),
            client.set_rules(vec![rule]).map(|_| ()),
        ] {
            assert!(matches!(refused, Err(EnforceError::Closed)));
        }
        assert!(
            !client.is_enforcing().expect("state"),
            "nothing restarted it"
        );
        client.stop().expect("a later stop still runs");
    }

    #[test]
    fn a_close_that_fails_still_closes_the_worker() {
        let client = EnforcementClient::with_filter(FakeFirewall::on_stop(|| {
            Err(EnforceError::InvalidOp("removal failed".to_owned()))
        }))
        .expect("worker");
        client.start().expect("start");

        assert!(client.close(false).is_err());
        assert!(matches!(client.check_rules(), Err(EnforceError::Closed)));
        assert!(
            client.is_enforcing().expect("state"),
            "the backend is still open"
        );
        assert!(matches!(client.clear_rule(1), Err(EnforceError::Closed)));
    }

    #[test]
    fn a_close_that_keeps_rules_stops_keeping_them() {
        let firewall = FakeFirewall::default();
        let client = EnforcementClient::with_filter(firewall.clone()).expect("worker");

        client.close(true).expect("close keeping rules");
        client.close(false).expect("close removing rules");
        assert_eq!(firewall.events(), ["keep", "stop"]);
    }

    #[test]
    fn dropping_the_client_does_not_wait_forever_for_a_stuck_worker() {
        let (release, release_rx) = mpsc::channel::<()>();
        let client = EnforcementClient::with_filter(FakeFirewall::on_stop(move || {
            let _ = release_rx.recv();
            Ok(())
        }))
        .expect("worker");

        let started = std::time::Instant::now();
        let dropping = std::thread::spawn(move || drop(client));
        while !dropping.is_finished() {
            assert!(
                started.elapsed() < WORKER_JOIN_TIMEOUT * 10,
                "drop must give up on a stuck worker"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            started.elapsed() >= WORKER_JOIN_TIMEOUT,
            "drop waited for the worker before giving up"
        );
        drop(release);
    }

    /// The regression this guards: one panicking command killed the worker
    /// thread, and every later request failed until the daemon restarted.
    #[test]
    fn a_panicking_command_fails_alone() {
        let firewall = FakeFirewall::on_stop(|| panic!("backend bug"));
        let client = EnforcementClient::with_filter(firewall).expect("worker");
        client.start().expect("start");

        assert!(matches!(
            client.stop(),
            Err(EnforceError::WorkerUnavailable(_))
        ));
        client
            .set_rule(blocked_ip(1, "192.0.2.1/32").into())
            .expect("the worker still serves commands");
    }
}
