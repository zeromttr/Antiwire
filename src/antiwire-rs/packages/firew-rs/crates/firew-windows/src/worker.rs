//! Synchronous request channel to a dedicated native worker thread.

use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};

use firew_core::{Error, ErrorKind, Rule, RuleKey};
use firew_sys::{HealthSnapshot, NativeRuleRef, RuleFilter};

fn worker_dead_error() -> Error {
    Error::new(ErrorKind::Internal, "native worker thread stopped")
}

/// Native state owned by a worker thread, driven one request at a time.
///
/// `INetFw` and WFP both keep their COM or Fwpm session on a dedicated thread.
/// They implement this, and [`WorkerClient`] carries each call across. The
/// state is built on its thread and never leaves it, so it need not be `Send`.
pub(crate) trait NativeWorker: 'static {
    fn add_rule(&mut self, rule: &Rule) -> Result<NativeRuleRef, Error>;
    fn update_rule(&mut self, id: &NativeRuleRef, rule: &Rule) -> Result<NativeRuleRef, Error>;
    fn remove_rule(&mut self, id: &NativeRuleRef) -> Result<(), Error>;
    fn get_rule(&mut self, id: &NativeRuleRef) -> Result<Rule, Error>;
    fn list_rules(&mut self, filter: &RuleFilter) -> Result<Vec<(NativeRuleRef, Rule)>, Error>;
    fn begin_transaction(&mut self) -> Result<(), Error>;
    fn commit_transaction(&mut self) -> Result<(), Error>;
    fn abort_transaction(&mut self) -> Result<(), Error>;
    fn health_probe(&mut self, expected_keys: &[RuleKey]) -> Result<HealthSnapshot, Error>;
    fn remove_all_managed(&mut self) -> Result<(), Error>;
    fn take_drift(&mut self) -> Vec<String>;
    fn incomplete_keys(&mut self) -> Result<Vec<RuleKey>, Error>;
}

type Reply<T> = Sender<Result<T, Error>>;

/// One [`NativeWorker`] call and the channel its result goes back on.
pub(crate) enum Request {
    AddRule(Rule, Reply<NativeRuleRef>),
    UpdateRule(NativeRuleRef, Rule, Reply<NativeRuleRef>),
    RemoveRule(NativeRuleRef, Reply<()>),
    GetRule(NativeRuleRef, Reply<Rule>),
    ListRules(RuleFilter, Reply<Vec<(NativeRuleRef, Rule)>>),
    BeginTransaction(Reply<()>),
    CommitTransaction(Reply<()>),
    AbortTransaction(Reply<()>),
    HealthProbe(Vec<RuleKey>, Reply<HealthSnapshot>),
    RemoveAllManaged(Reply<()>),
    TakeDrift(Reply<Vec<String>>),
    IncompleteKeys(Reply<Vec<RuleKey>>),
    Shutdown,
}

/// Answers requests until the client shuts down or goes away.
fn serve<W: NativeWorker>(rx: &Receiver<Request>, mut worker: W) {
    while let Ok(request) = rx.recv() {
        // A dropped receiver means the client gave up waiting; nothing to report.
        match request {
            Request::AddRule(rule, reply) => drop(reply.send(worker.add_rule(&rule))),
            Request::UpdateRule(id, rule, reply) => {
                drop(reply.send(worker.update_rule(&id, &rule)));
            }
            Request::RemoveRule(id, reply) => drop(reply.send(worker.remove_rule(&id))),
            Request::GetRule(id, reply) => drop(reply.send(worker.get_rule(&id))),
            Request::ListRules(filter, reply) => drop(reply.send(worker.list_rules(&filter))),
            Request::BeginTransaction(reply) => drop(reply.send(worker.begin_transaction())),
            Request::CommitTransaction(reply) => drop(reply.send(worker.commit_transaction())),
            Request::AbortTransaction(reply) => drop(reply.send(worker.abort_transaction())),
            Request::HealthProbe(keys, reply) => drop(reply.send(worker.health_probe(&keys))),
            Request::RemoveAllManaged(reply) => drop(reply.send(worker.remove_all_managed())),
            Request::TakeDrift(reply) => drop(reply.send(Ok(worker.take_drift()))),
            Request::IncompleteKeys(reply) => drop(reply.send(worker.incomplete_keys())),
            Request::Shutdown => break,
        }
    }
}

/// Calling side of a [`NativeWorker`] running on its own thread.
///
/// Dropping the client stops the worker and waits for its thread to exit.
pub(crate) struct WorkerClient {
    tx: Sender<Request>,
    join: Option<JoinHandle<()>>,
}

impl WorkerClient {
    /// Starts a thread named `thread_name` that builds its worker with `init`.
    ///
    /// Returns once `init` has finished, with its error if it failed.
    pub(crate) fn spawn<W: NativeWorker>(
        thread_name: &str,
        init: impl FnOnce() -> Result<W, Error> + Send + 'static,
    ) -> Result<Self, Error> {
        let (tx, rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();

        let join = thread::Builder::new()
            .name(thread_name.to_owned())
            .spawn(move || {
                let state = match init() {
                    Ok(state) => {
                        let _ = ready_tx.send(Ok(()));
                        state
                    }
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                serve(&rx, state);
            })
            .map_err(|e| Error::new(ErrorKind::Internal, format!("spawn {thread_name}: {e}")))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                tx,
                join: Some(join),
            }),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(worker_dead_error()),
        }
    }

    pub(crate) fn call<T>(&self, request: impl FnOnce(Reply<T>) -> Request) -> Result<T, Error> {
        let (reply, result) = mpsc::channel();
        self.tx
            .send(request(reply))
            .map_err(|_| worker_dead_error())?;
        result.recv().map_err(|_| worker_dead_error())?
    }
}

/// Expands, inside an `impl Backend` block, to every rule and transaction
/// method, each sent to the [`WorkerClient`] stored in `self.$field`.
///
/// `add_rule` and `update_rule` first run the backend's own `validate_rule`, so
/// a rule the backend cannot represent never crosses to the worker thread. The
/// backend still writes `open`, `name`, its capabilities, and `validate_rule`.
macro_rules! forward_to_worker {
    ($field:ident) => {
        fn add_rule(&mut self, rule: &Rule) -> Result<NativeRuleRef, Error> {
            self.validate_rule(rule)?;
            self.$field
                .call(|reply| $crate::worker::Request::AddRule(rule.clone(), reply))
        }

        fn update_rule(&mut self, id: &NativeRuleRef, rule: &Rule) -> Result<NativeRuleRef, Error> {
            self.validate_rule(rule)?;
            self.$field
                .call(|reply| $crate::worker::Request::UpdateRule(id.clone(), rule.clone(), reply))
        }

        fn remove_rule(&mut self, id: &NativeRuleRef) -> Result<(), Error> {
            self.$field
                .call(|reply| $crate::worker::Request::RemoveRule(id.clone(), reply))
        }

        fn get_rule(&self, id: &NativeRuleRef) -> Result<Rule, Error> {
            self.$field
                .call(|reply| $crate::worker::Request::GetRule(id.clone(), reply))
        }

        fn list_rules(&self, filter: &RuleFilter) -> Result<Vec<(NativeRuleRef, Rule)>, Error> {
            self.$field
                .call(|reply| $crate::worker::Request::ListRules(filter.clone(), reply))
        }

        fn begin_transaction(&mut self) -> Result<(), Error> {
            self.$field.call($crate::worker::Request::BeginTransaction)
        }

        fn commit_transaction(&mut self) -> Result<(), Error> {
            self.$field.call($crate::worker::Request::CommitTransaction)
        }

        fn abort_transaction(&mut self) -> Result<(), Error> {
            self.$field.call($crate::worker::Request::AbortTransaction)
        }

        fn health_probe(&self, expected_keys: &[RuleKey]) -> Result<HealthSnapshot, Error> {
            self.$field
                .call(|reply| $crate::worker::Request::HealthProbe(expected_keys.to_vec(), reply))
        }

        fn remove_all_managed(&mut self) -> Result<(), Error> {
            self.$field.call($crate::worker::Request::RemoveAllManaged)
        }

        fn take_drift(&mut self) -> Result<Vec<String>, Error> {
            self.$field.call($crate::worker::Request::TakeDrift)
        }

        fn incomplete_keys(&self) -> Result<Vec<RuleKey>, Error> {
            self.$field.call($crate::worker::Request::IncompleteKeys)
        }
    };
}
pub(crate) use forward_to_worker;

impl Drop for WorkerClient {
    fn drop(&mut self) {
        let _ = self.tx.send(Request::Shutdown);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}
