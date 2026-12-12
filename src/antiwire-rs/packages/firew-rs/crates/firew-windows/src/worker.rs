//! Synchronous request channel to a dedicated native worker thread.

use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};

use firew_core::{Error, ErrorKind};

fn worker_dead_error() -> Error {
    Error::new(ErrorKind::Internal, "native worker thread stopped")
}

// Only the operation and its owned arguments cross threads. The COM or WFP
// session stays on the thread that initialized it.
type Job<W> = Box<dyn FnOnce(&mut W) + Send>;

/// The worker W lives on its own thread and need not be Send.
///
/// Dropping the client stops the worker and waits for its thread to exit.
pub(crate) struct WorkerClient<W> {
    tx: Sender<Option<Job<W>>>,
    join: Option<JoinHandle<()>>,
}

impl<W: 'static> WorkerClient<W> {
    /// Starts a thread named `thread_name` that builds its worker with `init`.
    ///
    /// Returns once `init` has finished, with its error if it failed.
    pub(crate) fn spawn(
        thread_name: &str,
        init: impl FnOnce() -> Result<W, Error> + Send + 'static,
    ) -> Result<Self, Error> {
        let (tx, rx) = mpsc::channel::<Option<Job<W>>>();
        let (ready_tx, ready_rx) = mpsc::channel();

        let join = thread::Builder::new()
            .name(thread_name.to_owned())
            .spawn(move || {
                let mut state = match init() {
                    Ok(state) => {
                        let _ = ready_tx.send(Ok(()));
                        state
                    }
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                while let Ok(Some(job)) = rx.recv() {
                    job(&mut state);
                }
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

    pub(crate) fn call<T: Send + Sync + 'static>(
        &self,
        operation: impl FnOnce(&mut W) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        // Use one channel type for every method. The completion signal is
        // sent after the worker releases its reference to the typed result.
        let (done, ready) = mpsc::channel();
        let result = Arc::new(OnceLock::new());
        let reply = result.clone();
        let job = move |worker: &mut W| {
            let _ = reply.set(operation(worker));
            drop(reply);
            let _ = done.send(());
        };
        self.tx
            .send(Some(Box::new(job)))
            .map_err(|_| worker_dead_error())?;
        ready.recv().map_err(|_| worker_dead_error())?;
        Arc::into_inner(result)
            .and_then(OnceLock::into_inner)
            .ok_or_else(worker_dead_error)?
    }
}

/// Expands, inside an `impl Backend` block, to every rule and health
/// method, each sent to the [`WorkerClient`] stored in `self.$field`.
///
/// `add_rule` and `update_rule` first run the backend's own `validate_rule`, so
/// a rule the backend cannot represent never crosses to the worker thread. The
/// backend still writes `open`, `name`, its capabilities, and `validate_rule`.
macro_rules! forward_to_worker {
    ($field:ident) => {
        fn add_rule(&mut self, rule: &Rule) -> Result<NativeRuleRef, Error> {
            self.validate_rule(rule)?;
            let rule = rule.clone();
            self.$field.call(move |worker| worker.add_rule(&rule))
        }

        fn update_rule(&mut self, id: &NativeRuleRef, rule: &Rule) -> Result<NativeRuleRef, Error> {
            self.validate_rule(rule)?;
            let id = id.clone();
            let rule = rule.clone();
            self.$field
                .call(move |worker| worker.update_rule(&id, &rule))
        }

        fn remove_rule(&mut self, id: &NativeRuleRef) -> Result<(), Error> {
            let id = id.clone();
            self.$field.call(move |worker| worker.remove_rule(&id))
        }

        fn get_rule(&self, id: &NativeRuleRef) -> Result<Rule, Error> {
            let key = id.logical_key().clone();
            self.$field.call(move |worker| {
                worker.refresh_from_native()?;
                worker
                    .cache
                    .get(&key)
                    .cloned()
                    .ok_or_else(|| firew_sys::rule_not_found(&key))
            })
        }

        fn list_rules(&self, filter: &RuleFilter) -> Result<Vec<(NativeRuleRef, Rule)>, Error> {
            let filter = filter.clone();
            self.$field.call(move |worker| {
                worker.refresh_from_native()?;
                Ok(worker
                    .cache
                    .iter()
                    .filter(|(key, rule)| filter.matches(key, rule))
                    .map(|(key, rule)| (worker.native_ref_for(key), rule.clone()))
                    .collect())
            })
        }

        fn health_probe(&self, expected_keys: &[RuleKey]) -> Result<HealthSnapshot, Error> {
            let expected_keys = expected_keys.to_vec();
            self.$field.call(move |worker| {
                worker.refresh_from_native()?;
                Ok(HealthSnapshot::from_present(
                    worker.cache.keys(),
                    &expected_keys,
                ))
            })
        }

        fn remove_all_managed(&mut self) -> Result<(), Error> {
            self.$field.call(|worker| worker.remove_all_managed())
        }

        fn take_drift(&mut self) -> Result<Vec<String>, Error> {
            self.$field.call(|worker| Ok(worker.take_drift()))
        }

        fn incomplete_keys(&self) -> Result<Vec<RuleKey>, Error> {
            self.$field.call(|worker| worker.incomplete_keys())
        }
    };
}
pub(crate) use forward_to_worker;

impl<W> Drop for WorkerClient<W> {
    fn drop(&mut self) {
        let _ = self.tx.send(None);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::rc::Rc;

    #[test]
    fn non_send_state_stays_on_the_worker_across_calls() {
        let worker =
            WorkerClient::spawn("test-worker", || Ok(Rc::new(thread::current().id()))).unwrap();
        let id = worker.call(|state| Ok(**state)).unwrap();
        assert_ne!(id, thread::current().id());
        assert!(worker
            .call(|state| Ok(**state == thread::current().id()))
            .unwrap());
        let err = worker
            .call::<()>(|_| Err(Error::new(ErrorKind::InvalidRule, "rejected")))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidRule);
        assert_eq!(worker.call(|state| Ok(**state)).unwrap(), id);
    }

    #[test]
    fn worker_panic_disconnects_current_and_future_calls() {
        let worker = WorkerClient::spawn("test-panic", || Ok(())).unwrap();
        let err = worker
            .call::<()>(|()| panic!("worker failure"))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Internal);
        assert_eq!(
            worker.call(|()| Ok(())).unwrap_err().kind(),
            ErrorKind::Internal
        );
    }
}
