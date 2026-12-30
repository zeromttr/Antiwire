//! Checking who signed a program, once for everything that asks.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::time::{Duration, Instant};

use antiwire_code_signing::{
    Finding, SignatureVerifier, SystemVerifier, UnknownReason, Verification,
};
use antiwire_policy::app_path_key;
use antiwire_tuning::{CHECKED_PROGRAM_TTL, CHECKED_PROGRAMS_CACHE_CAP, SIGNATURE_CHECK_TIMEOUT};
use moka::sync::Cache;
use tokio_util::sync::CancellationToken;

/// Checks that never came back, after which no more are begun until one does. Each holds a
/// thread.
const MAX_ABANDONED: usize = 2;

/// How often a wait looks whether it is to end early.
const STOP_POLL: Duration = Duration::from_millis(200);

/// Tells who signed a program.
///
/// A check reads the whole program, so what it found is kept for as long as the file stays as it
/// is, and whoever asks about a program that is being checked waits for that check. All services
/// share one of these, and so judge a program by the same check.
///
/// Each check is made on a thread of its own, and given up on when it takes too long. It is a
/// call into the operating system that cannot be interrupted, so that thread is left to end by
/// itself.
pub struct ProgramChecks {
    verifier: Arc<dyn SignatureVerifier>,
    timeout: Duration,
    shutdown: CancellationToken,
    abandoned: Arc<AtomicUsize>,
    /// What each program was last found to be, by its [`app_path_key`].
    found: Cache<String, Verification>,
}

impl ProgramChecks {
    /// Asks the operating system. A check that is being made when `shutdown` is cancelled is
    /// given up on.
    #[must_use]
    pub fn new(shutdown: CancellationToken) -> Self {
        Self::with_verifier(Arc::new(SystemVerifier), SIGNATURE_CHECK_TIMEOUT, shutdown)
    }

    fn with_verifier(
        verifier: Arc<dyn SignatureVerifier>,
        timeout: Duration,
        shutdown: CancellationToken,
    ) -> Self {
        Self {
            verifier,
            timeout,
            shutdown,
            abandoned: Arc::default(),
            found: Cache::builder()
                .max_capacity(CHECKED_PROGRAMS_CACHE_CAP)
                .time_to_live(CHECKED_PROGRAM_TTL)
                .build(),
        }
    }

    /// What the program at `path` is found to be. Can take seconds when it was not checked yet.
    pub(crate) fn check(&self, path: &str) -> Verification {
        self.known_or_checked(path, Some(&self.shutdown))
    }

    /// As [`Self::check`], and not cut short at shutdown: for what is not tried again after the
    /// next start.
    pub(crate) fn check_to_the_end(&self, path: &str) -> Verification {
        let check = self.known_or_checked(path, None);
        // This may have waited for a check that was cut short.
        if self.shutdown.is_cancelled()
            && check.finding == Finding::Unknown(UnknownReason::TimedOut)
        {
            return self.verify(path, None);
        }
        check
    }

    /// As [`Self::check`], whatever is known of the program. Something besides the file may have
    /// changed, such as the certificates this computer trusts.
    pub(crate) fn check_anew(&self, path: &str) -> Verification {
        let check = self.verify(path, Some(&self.shutdown));
        self.found.insert(app_path_key(path), check.clone());
        check
    }

    /// See [`SignatureVerifier::is_current`].
    pub(crate) fn is_current(&self, path: &str, check: &Verification) -> bool {
        self.verifier.is_current(Path::new(path), check)
    }

    /// See [`SignatureVerifier::sha256`].
    pub(crate) fn sha256(&self, path: &str, check: &Verification) -> Option<String> {
        self.verifier.sha256(Path::new(path), check)
    }

    fn known_or_checked(&self, path: &str, stop: Option<&CancellationToken>) -> Verification {
        self.found
            .entry(app_path_key(path))
            .or_insert_with_if(
                || self.verify(path, stop),
                |known| !is_settled(&known.finding) || !self.is_current(path, known),
            )
            .into_value()
    }

    fn verify(&self, path: &str, stop: Option<&CancellationToken>) -> Verification {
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
                    if done.send(verifier.verify(Path::new(&path))).is_err() {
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
            if Instant::now() >= deadline || stop.is_some_and(CancellationToken::is_cancelled) {
                // Counted before `result` is dropped, which is how the thread learns of it.
                self.abandoned.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(path, "gave up on checking a signature");
                return Verification::unknown(UnknownReason::TimedOut);
            }
        }
    }
}

/// Whether the next check of the same file would find the same. What kept it from being checked
/// may be gone by then, unless that is a package.
fn is_settled(finding: &Finding) -> bool {
    !matches!(finding, Finding::Unknown(reason) if *reason != UnknownReason::Packaged)
}

#[cfg(test)]
pub(crate) mod tests {
    use antiwire_code_signing::test_support::ScriptedSignatures;
    use parking_lot::{Condvar, Mutex};

    use super::*;

    /// Checks that `verifier` answers.
    pub(crate) fn checks_by(verifier: Arc<dyn SignatureVerifier>) -> Arc<ProgramChecks> {
        Arc::new(ProgramChecks::with_verifier(
            verifier,
            SIGNATURE_CHECK_TIMEOUT,
            CancellationToken::new(),
        ))
    }

    const PROGRAM: &str = r"C:\apps\App.exe";

    /// Answers only once it is released.
    #[derive(Default)]
    struct Stuck {
        released: Mutex<bool>,
        release: Condvar,
        asked: AtomicUsize,
    }

    impl Stuck {
        fn release(&self) {
            *self.released.lock() = true;
            self.release.notify_all();
        }

        fn wait_until_asked(&self, times: usize) {
            while self.asked.load(Ordering::Relaxed) < times {
                std::thread::yield_now();
            }
        }
    }

    impl SignatureVerifier for Stuck {
        fn verify(&self, path: &Path) -> Verification {
            assert!(!path.ends_with("panics"), "scripted panic");
            self.asked.fetch_add(1, Ordering::Relaxed);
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

    fn bounded(stuck: &Arc<Stuck>, timeout: Duration, stop: CancellationToken) -> ProgramChecks {
        ProgramChecks::with_verifier(
            Arc::clone(stuck) as Arc<dyn SignatureVerifier>,
            timeout,
            stop,
        )
    }

    const TIMED_OUT: Finding = Finding::Unknown(UnknownReason::TimedOut);

    #[test]
    fn a_check_that_hangs_is_given_up_on_and_a_few_of_them_stop_further_ones() {
        let stuck = Arc::new(Stuck::default());
        let checks = bounded(&stuck, Duration::from_millis(10), CancellationToken::new());
        for _ in 0..MAX_ABANDONED {
            assert_eq!(checks.check(PROGRAM).finding, TIMED_OUT);
        }
        let started = checks.abandoned.load(Ordering::Relaxed);
        assert_eq!(checks.check(PROGRAM).finding, TIMED_OUT);
        assert_eq!(
            checks.abandoned.load(Ordering::Relaxed),
            started,
            "no further one is begun"
        );

        stuck.release();
        while checks.abandoned.load(Ordering::Relaxed) > 0 {
            std::thread::yield_now();
        }
        let checks = ProgramChecks {
            timeout: SIGNATURE_CHECK_TIMEOUT,
            ..checks
        };
        assert_eq!(checks.check(PROGRAM).finding, Finding::Unsigned);
    }

    #[test]
    fn a_check_ends_at_shutdown_unless_it_is_made_to_the_end() {
        let stuck = Arc::new(Stuck::default());
        let stop = CancellationToken::new();
        let checks = bounded(&stuck, SIGNATURE_CHECK_TIMEOUT, stop.clone());
        std::thread::scope(|scope| {
            let cut_short = scope.spawn(|| checks.check(PROGRAM).finding);
            stuck.wait_until_asked(1);
            // Whether it waits for the one above or comes after it.
            let to_the_end = scope.spawn(|| checks.check_to_the_end(PROGRAM).finding);
            stop.cancel();
            assert_eq!(cut_short.join().expect("check"), TIMED_OUT);
            stuck.wait_until_asked(2);
            stuck.release();
            assert_eq!(to_the_end.join().expect("check"), Finding::Unsigned);
        });
    }

    #[test]
    fn a_check_that_panics_says_nothing() {
        let checks = bounded(
            &Arc::default(),
            SIGNATURE_CHECK_TIMEOUT,
            CancellationToken::new(),
        );
        assert_eq!(
            checks.check("panics").finding,
            Finding::Unknown(UnknownReason::CheckFailed)
        );
        assert_eq!(checks.abandoned.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn whoever_asks_while_a_program_is_checked_gets_that_check() {
        let stuck = Arc::new(Stuck::default());
        let checks = bounded(&stuck, SIGNATURE_CHECK_TIMEOUT, CancellationToken::new());
        std::thread::scope(|scope| {
            let asked = [(); 4].map(|()| scope.spawn(|| checks.check(PROGRAM).finding));
            stuck.wait_until_asked(1);
            stuck.release();
            for check in asked {
                assert_eq!(check.join().expect("check"), Finding::Unsigned);
            }
        });
        assert_eq!(stuck.asked.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_program_is_read_again_only_when_it_was_replaced_or_could_not_be_told() {
        let signatures = Arc::new(ScriptedSignatures::default());
        let checks = checks_by(Arc::clone(&signatures) as Arc<dyn SignatureVerifier>);
        let reads = |times| {
            for _ in 0..times {
                checks.check(PROGRAM);
            }
            signatures.take_checked().len()
        };
        signatures.put_signed(PROGRAM, "Contoso");
        assert_eq!(reads(2), 1);
        signatures.put_signed(PROGRAM, "Contoso");
        assert_eq!(reads(1), 1, "another file");
        signatures.put(PROGRAM, Finding::Unknown(UnknownReason::Packaged));
        assert_eq!(reads(2), 1, "a package's program stays one");
        signatures.put(PROGRAM, Finding::Unknown(UnknownReason::CheckFailed));
        assert_eq!(reads(2), 2);

        signatures.put(PROGRAM, Finding::Untrusted);
        assert_eq!(reads(1), 1);
        signatures.judge_anew(PROGRAM, Finding::Unsigned);
        assert_eq!(checks.check_anew(PROGRAM).finding, Finding::Unsigned);
        assert_eq!(checks.check(PROGRAM).finding, Finding::Unsigned);
        assert_eq!(reads(0), 1);
    }
}
