//! Where an application has run from, and whose signature its programs carried there.

use std::path::Path;
use std::sync::Arc;

use antiwire_code_signing::{
    Comparison, Finding, SignatureVerifier, Signer, Signers, UnknownReason, Verification,
};
use antiwire_store::{
    Application, ApplicationPathHistoryEntry, RecordedSignature, SignatureStatus, Store, StoreError,
};
use antiwire_tuning::{CHECKED_PROGRAM_TTL, CHECKED_PROGRAMS_CACHE_CAP, PROGRAM_REPORT_INTERVAL};
use moka::sync::Cache;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;

use crate::bounded_verifier::BoundedVerifier;

/// Keeps and reads the history of each application.
pub struct ApplicationHistoryService {
    store: Arc<Store>,
    signatures: Arc<dyn SignatureVerifier>,
    /// What each program was last found to be, by its path. A check reads the whole program,
    /// so a file that has not changed is not checked again for as long as this is kept.
    checked: Cache<String, Verification>,
    /// When the use of a program by an application was last recorded, for the programs in
    /// `checked`.
    recorded: Cache<(i32, String), OffsetDateTime>,
}

/// What is on record of one application. Every list has the latest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationHistory {
    pub application: Application,
    pub locations: Vec<ApplicationPathHistoryEntry>,
    pub signatures: Vec<SignaturePeriod>,
    /// Other programs of the same name. One that runs from an unrelated folder is an
    /// application of its own, whether it is a copy, a new installation, or an impostor.
    pub same_name: Vec<Application>,
}

/// A time during which an application's programs carried one signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignaturePeriod {
    /// The program it was first seen on.
    pub app_path: String,
    pub status: SignatureStatus,
    /// The signer's name, when the signature has one that this version can read.
    pub signer: Option<String>,
    pub first_seen: OffsetDateTime,
    pub last_seen: OffsetDateTime,
}

impl ApplicationHistoryService {
    /// A check that is being made when `shutdown` is cancelled is given up on.
    #[must_use]
    pub fn new(store: Arc<Store>, shutdown: CancellationToken) -> Self {
        Self::with_signatures(store, Arc::new(BoundedVerifier::new(shutdown)))
    }

    fn with_signatures(store: Arc<Store>, signatures: Arc<dyn SignatureVerifier>) -> Self {
        Self {
            store,
            signatures,
            checked: Cache::builder()
                .max_capacity(CHECKED_PROGRAMS_CACHE_CAP)
                .time_to_live(CHECKED_PROGRAM_TTL)
                .build(),
            recorded: Cache::new(CHECKED_PROGRAMS_CACHE_CAP),
        }
    }

    /// Records that the application `app_id` ran the program at `path` at `seen_at`, and the
    /// signature that program has now. A signature that cannot be told is not recorded.
    ///
    /// Reads the whole program unless it is the one last checked, so it can take seconds. A
    /// program that is started again and again is recorded once in a while.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn record_use(
        &self,
        app_id: i32,
        path: &str,
        seen_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let file = Path::new(path);
        let earlier = self
            .checked
            .get(path)
            .filter(|earlier| self.signatures.is_current(file, earlier));
        let recorded = (app_id, path.to_owned());
        if earlier.is_some()
            && let Some(at) = self.recorded.get(&recorded)
            && std::time::Duration::try_from(seen_at - at)
                .is_ok_and(|since| since < PROGRAM_REPORT_INTERVAL)
        {
            return Ok(());
        }
        self.store
            .record_application_location(app_id, path, seen_at)?;
        let verification = earlier.unwrap_or_else(|| self.check(path));
        if let Some((status, signers)) = conclusion(verification.finding) {
            let signature = RecordedSignature {
                status,
                signer_key: signers.as_ref().map(|signers| signers.first().to_key()),
            };
            self.store.record_application_signature(
                app_id,
                path,
                &signature,
                seen_at,
                |recorded| is_same(recorded, &signature, signers.as_ref()),
            )?;
        }
        self.recorded.insert(recorded, seen_at);
        Ok(())
    }

    /// What is on record of `app_id`, or `None` when there is no such application.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn of(&self, app_id: i32) -> Result<Option<ApplicationHistory>, StoreError> {
        let Some(application) = self.store.find_applications_by_ids(&[app_id])?.pop() else {
            return Ok(None);
        };
        let signatures = self
            .store
            .list_application_signatures(app_id)?
            .into_iter()
            .map(|period| SignaturePeriod {
                app_path: period.app_path,
                status: period.signature.status,
                signer: period
                    .signature
                    .signer_key
                    .and_then(|key| Signer::from_key(&key))
                    .map(|signer| signer.to_string()),
                first_seen: period.first_seen,
                last_seen: period.last_seen,
            })
            .collect();
        Ok(Some(ApplicationHistory {
            locations: self.store.list_application_path_history(app_id)?,
            signatures,
            same_name: self.store.list_same_named_programs(&application)?,
            application,
        }))
    }

    fn check(&self, path: &str) -> Verification {
        let check = self.signatures.verify(Path::new(path));
        // Any other reason may be gone by the next time.
        let settled = !matches!(
            check.finding,
            Finding::Unknown(reason) if reason != UnknownReason::Packaged
        );
        if settled {
            self.checked.insert(path.to_owned(), check.clone());
        } else {
            self.checked.invalidate(path);
        }
        check
    }
}

/// What `finding` says about the signature, and the signers it names. `None` when the check
/// said nothing.
fn conclusion(finding: Finding) -> Option<(SignatureStatus, Option<Signers>)> {
    Some(match finding {
        Finding::Verified(signers) => (SignatureStatus::Verified, Some(signers)),
        Finding::Expired(signer) => (SignatureStatus::Expired, Some(signer.into())),
        Finding::Unsigned => (SignatureStatus::Unsigned, None),
        Finding::AdHoc => (SignatureStatus::AdHoc, None),
        Finding::Invalid => (SignatureStatus::Invalid, None),
        Finding::Untrusted => (SignatureStatus::Untrusted, None),
        Finding::Distrusted => (SignatureStatus::Distrusted, None),
        Finding::Unknown(_) | Finding::Unsupported => return None,
    })
}

/// Whether `now`, by `signers`, is the signature on record. One that only may be by the same
/// signer is not.
fn is_same(
    recorded: &RecordedSignature,
    now: &RecordedSignature,
    signers: Option<&Signers>,
) -> bool {
    if recorded == now {
        return true;
    }
    let earlier = recorded.signer_key.as_deref().and_then(Signer::from_key);
    recorded.status == now.status
        && earlier
            .zip(signers)
            .is_some_and(|(earlier, now)| now.closest_to(&earlier).0 == Comparison::Same)
}

#[cfg(test)]
mod tests {
    use antiwire_code_signing::test_support::{ScriptedSignatures, doubtful_signer, signer};
    use antiwire_policy::AppIdentity;
    use time::Duration;
    use time::macros::datetime;

    use super::*;

    const START: OffsetDateTime = datetime!(2026-01-01 00:00:00 UTC);
    const V1: &str = r"C:\apps\app-1.0\app.exe";
    const V2: &str = r"C:\apps\app-1.1\app.exe";

    struct Harness {
        history: ApplicationHistoryService,
        signatures: Arc<ScriptedSignatures>,
        app_id: i32,
        // Last, so the store's files close before the directory is removed.
        _dir: tempfile::TempDir,
    }

    impl Harness {
        fn new() -> Self {
            let dir = antiwire_store::test_support::tempdir().expect("tempdir");
            let store = Arc::new(Store::open(dir.path().join("history.libsql")).expect("store"));
            let app_id = store
                .record_application_sighting(&AppIdentity::program(V1, "app.exe"), START)
                .expect("application")
                .app_id;
            let signatures = Arc::new(ScriptedSignatures::default());
            Self {
                history: ApplicationHistoryService::with_signatures(
                    store,
                    Arc::clone(&signatures) as Arc<dyn SignatureVerifier>,
                ),
                signatures,
                app_id,
                _dir: dir,
            }
        }

        fn run(&self, path: &str, hour: i64) {
            self.history
                .record_use(self.app_id, path, START + Duration::hours(hour))
                .expect("record");
        }

        fn read(&self) -> ApplicationHistory {
            self.history
                .of(self.app_id)
                .expect("read")
                .expect("the application")
        }

        /// The status and signer of each period, latest first.
        fn periods(&self) -> Vec<(SignatureStatus, Option<String>)> {
            self.read()
                .signatures
                .into_iter()
                .map(|period| (period.status, period.signer))
                .collect()
        }
    }

    fn verified(company: &str) -> (SignatureStatus, Option<String>) {
        (SignatureStatus::Verified, Some(company.to_owned()))
    }

    #[test]
    fn a_change_of_signer_is_recorded_and_a_new_version_is_not() {
        let app = Harness::new();
        app.signatures.put_signed(V1, "Contoso");
        app.signatures.put_signed(V2, "Contoso");
        app.run(V1, 0);
        app.run(V2, 1);
        assert_eq!(app.periods(), [verified("Contoso")]);

        app.signatures.put_signed(V2, "Fabrikam");
        app.run(V2, 2);
        app.signatures.put(V2, Finding::Unsigned);
        app.run(V2, 3);
        assert_eq!(
            app.periods(),
            [
                (SignatureStatus::Unsigned, None),
                verified("Fabrikam"),
                verified("Contoso")
            ]
        );
        let latest = &app.read().signatures[0];
        assert_eq!(latest.app_path, V2);
        assert_eq!(latest.first_seen, START + Duration::hours(3));
    }

    #[test]
    fn a_signer_that_may_be_another_counts_as_a_change() {
        let app = Harness::new();
        app.signatures
            .put(V1, Finding::Verified(signer("Contoso").into()));
        app.run(V1, 0);
        app.signatures
            .put(V1, Finding::Verified(doubtful_signer("Contoso").into()));
        app.run(V1, 1);
        app.run(V1, 2);
        assert_eq!(app.periods().len(), 2);
        app.signatures
            .put(V1, Finding::Expired(doubtful_signer("Contoso")));
        app.run(V1, 3);
        assert_eq!(app.periods()[0].0, SignatureStatus::Expired);
    }

    #[test]
    fn a_check_that_says_nothing_leaves_the_history_as_it_was() {
        let app = Harness::new();
        app.run(V1, 0);
        assert_eq!(app.periods(), [], "there is no file");
        app.signatures.put_signed(V1, "Contoso");
        app.run(V1, 1);
        for finding in [
            Finding::Unknown(UnknownReason::CheckFailed),
            Finding::Unknown(UnknownReason::Packaged),
            Finding::Unsupported,
        ] {
            app.signatures.put(V1, finding);
            app.run(V1, 2);
        }
        assert_eq!(app.periods(), [verified("Contoso")]);
        let locations = app.read().locations;
        assert_eq!(locations.len(), 1);
        assert_eq!(
            locations[0].last_seen,
            START + Duration::hours(2),
            "that it ran is known all the same"
        );
    }

    #[test]
    fn a_program_is_read_again_only_when_it_was_replaced_or_could_not_be_told() {
        let app = Harness::new();
        let reads = || app.signatures.take_checked().len();
        app.signatures.put_signed(V1, "Contoso");
        app.run(V1, 0);
        app.run(V1, 1);
        assert_eq!(reads(), 1);

        app.signatures.put_signed(V1, "Contoso");
        app.run(V1, 2);
        assert_eq!(reads(), 1, "another file");

        app.signatures
            .put(V1, Finding::Unknown(UnknownReason::Packaged));
        app.run(V1, 3);
        app.run(V1, 4);
        assert_eq!(reads(), 1, "a package's program stays one");

        app.signatures
            .put(V1, Finding::Unknown(UnknownReason::CheckFailed));
        app.run(V1, 5);
        app.run(V1, 6);
        assert_eq!(reads(), 2);
    }

    #[test]
    fn a_program_started_again_and_again_is_recorded_once_in_a_while() {
        let app = Harness::new();
        app.signatures.put_signed(V1, "Contoso");
        let last_seen = |seconds| {
            app.history
                .record_use(app.app_id, V1, START + Duration::seconds(seconds))
                .expect("record");
            (app.read().locations[0].last_seen - START).whole_seconds()
        };
        let interval = i64::try_from(PROGRAM_REPORT_INTERVAL.as_secs()).expect("short");
        assert_eq!(last_seen(10), 10);
        assert_eq!(last_seen(20), 10);
        assert_eq!(last_seen(10 + interval), 10 + interval);
        app.signatures.put_signed(V1, "Contoso");
        assert_eq!(last_seen(11 + interval), 11 + interval, "another file");
    }

    #[test]
    fn a_program_of_the_same_name_is_listed_and_kept_apart() {
        let app = Harness::new();
        app.signatures.put_signed(V1, "Contoso");
        app.run(V1, 0);
        let elsewhere = r"C:\Users\me\Downloads\app.exe";
        let other = app
            .history
            .store
            .record_application_sighting(&AppIdentity::program(elsewhere, "app.exe"), START)
            .expect("another")
            .app_id;

        let same_name = app.read().same_name;
        assert_eq!(same_name.len(), 1);
        assert_eq!(same_name[0].app_path, elsewhere);
        let other = app.history.of(other).expect("read").expect("the other");
        assert_eq!(other.signatures, []);
        assert_eq!(other.same_name[0].id, app.app_id);
        assert_eq!(app.history.of(i32::MAX).expect("read"), None);
    }
}
