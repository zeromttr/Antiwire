//! Checking signatures without waiting for an operating system that does not answer.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::time::{Duration, Instant};

use antiwire_code_signing::{SignatureVerifier, SystemVerifier, UnknownReason, Verification};
use antiwire_tuning::SIGNATURE_CHECK_TIMEOUT;
use tokio_util::sync::CancellationToken;

/// Checks that never came back, after which no more are begun until one does. Each holds a
/// thread.
const MAX_ABANDONED: usize = 2;

/// How often a wait looks whether it is to end early.
const STOP_POLL: Duration = Duration::from_millis(200);

/// Makes each check on a thread of its own, and gives up on one that takes too long.
///
/// A check is a call into the operating system that cannot be interrupted, so the thread of
/// one that is given up on is left to end by itself.
pub(crate) struct BoundedVerifier {
    verifier: Arc<dyn SignatureVerifier>,
    timeout: Duration,
    stop: CancellationToken,
    abandoned: Arc<AtomicUsize>,
}

impl BoundedVerifier {
    /// Asks the operating system. A check that is waited for when `stop` is cancelled is given
    /// up on.
    pub(crate) fn new(stop: CancellationToken) -> Self {
        Self::with_verifier(Arc::new(SystemVerifier), SIGNATURE_CHECK_TIMEOUT, stop)
    }

    fn with_verifier(
        verifier: Arc<dyn SignatureVerifier>,
        timeout: Duration,
        stop: CancellationToken,
    ) -> Self {
        Self {
            verifier,
            timeout,
            stop,
            abandoned: Arc::default(),
        }
    }
}

impl SignatureVerifier for BoundedVerifier {
    fn verify(&self, path: &Path) -> Verification {
        if self.abandoned.load(Ordering::Relaxed) >= MAX_ABANDONED {
            return Verification::unknown(UnknownReason::TimedOut);
        }
        // Without room for a result nobody waits for, so that sending one says whether it was
        // received.
        let (done, result) = sync_channel(0);
        let spawned = std::thread::Builder::new()
            .name("antiwire-signature".to_owned())
            .spawn({
                let verifier = Arc::clone(&self.verifier);
                let abandoned = Arc::clone(&self.abandoned);
                let path = path.to_owned();
                move || {
                    if done.send(verifier.verify(&path)).is_err() {
                        abandoned.fetch_sub(1, Ordering::Relaxed);
                    }
                }
            });
        if let Err(error) = spawned {
            tracing::warn!(%error, "could not start checking a signature");
            return Verification::unknown(UnknownReason::CheckFailed);
        }
        let deadline = Instant::now() + self.timeout;
        loop {
            match result.recv_timeout(STOP_POLL.min(self.timeout)) {
                Ok(verification) => return verification,
                // The thread panicked.
                Err(RecvTimeoutError::Disconnected) => {
                    return Verification::unknown(UnknownReason::CheckFailed);
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            if Instant::now() >= deadline || self.stop.is_cancelled() {
                // Counted before `result` is dropped, which is how the thread learns of it.
                self.abandoned.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(path = %path.display(), "gave up on checking a signature");
                return Verification::unknown(UnknownReason::TimedOut);
            }
        }
    }

    fn is_current(&self, path: &Path, verification: &Verification) -> bool {
        self.verifier.is_current(path, verification)
    }

    fn sha256(&self, path: &Path, verification: &Verification) -> Option<String> {
        self.verifier.sha256(path, verification)
    }
}

#[cfg(test)]
mod tests {
    use antiwire_code_signing::Finding;
    use parking_lot::{Condvar, Mutex};

    use super::*;

    /// Answers only once it is released.
    #[derive(Default)]
    struct Stuck {
        released: Mutex<bool>,
        release: Condvar,
    }

    impl SignatureVerifier for Stuck {
        fn verify(&self, path: &Path) -> Verification {
            assert!(!path.ends_with("panics"), "scripted panic");
            let mut released = self.released.lock();
            while !*released {
                self.release.wait(&mut released);
            }
            let mut answer = Verification::unknown(UnknownReason::NotLocal);
            answer.finding = Finding::Unsigned;
            answer
        }

        fn is_current(&self, _path: &Path, _verification: &Verification) -> bool {
            true
        }

        fn sha256(&self, _path: &Path, _verification: &Verification) -> Option<String> {
            None
        }
    }

    fn bounded(stuck: &Arc<Stuck>, timeout: Duration, stop: CancellationToken) -> BoundedVerifier {
        BoundedVerifier::with_verifier(
            Arc::clone(stuck) as Arc<dyn SignatureVerifier>,
            timeout,
            stop,
        )
    }

    fn check(verifier: &BoundedVerifier) -> Finding {
        verifier.verify(Path::new("program")).finding
    }

    #[test]
    fn a_check_that_hangs_is_given_up_on_and_a_few_of_them_stop_further_ones() {
        let stuck = Arc::new(Stuck::default());
        let verifier = bounded(&stuck, Duration::from_millis(10), CancellationToken::new());
        for _ in 0..MAX_ABANDONED {
            assert_eq!(check(&verifier), Finding::Unknown(UnknownReason::TimedOut));
        }
        let started = verifier.abandoned.load(Ordering::Relaxed);
        assert_eq!(check(&verifier), Finding::Unknown(UnknownReason::TimedOut));
        assert_eq!(
            verifier.abandoned.load(Ordering::Relaxed),
            started,
            "no further one is begun"
        );

        *stuck.released.lock() = true;
        stuck.release.notify_all();
        while verifier.abandoned.load(Ordering::Relaxed) > 0 {
            std::thread::yield_now();
        }
        let verifier = BoundedVerifier {
            timeout: SIGNATURE_CHECK_TIMEOUT,
            ..verifier
        };
        assert_eq!(check(&verifier), Finding::Unsigned);
    }

    #[test]
    fn a_check_ends_when_told_to_stop() {
        let stop = CancellationToken::new();
        stop.cancel();
        let verifier = bounded(&Arc::default(), SIGNATURE_CHECK_TIMEOUT, stop);
        assert_eq!(check(&verifier), Finding::Unknown(UnknownReason::TimedOut));
    }

    #[test]
    fn a_check_that_panics_says_nothing() {
        let verifier = bounded(
            &Arc::default(),
            SIGNATURE_CHECK_TIMEOUT,
            CancellationToken::new(),
        );
        assert_eq!(
            verifier.verify(Path::new("panics")).finding,
            Finding::Unknown(UnknownReason::CheckFailed)
        );
        assert_eq!(verifier.abandoned.load(Ordering::Relaxed), 0);
    }
}
