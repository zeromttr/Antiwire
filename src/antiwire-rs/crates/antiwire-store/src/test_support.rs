use std::path::Path;
use std::sync::Once;
use std::time::Duration;

#[cfg(test)]
use crate::DomainLookup;
use crate::{DomainDecision, RemoteName};
use time::OffsetDateTime;

/// How the name of every directory [`tempdir`] makes starts.
const DIR_PREFIX: &str = "antiwire-test-";
/// No test run takes this long, so an older directory is not in use.
const ABANDONED_AFTER: Duration = Duration::from_secs(60 * 60);

/// [`tempfile::tempdir`] for a test of another crate that opens a store in it.
///
/// Windows does not delete an open file, so the directory outlives its test when
/// a background worker closes the store a moment later. The first call in a
/// process deletes those that earlier runs left.
///
/// # Errors
/// Returns an error when the directory cannot be created.
pub fn tempdir() -> std::io::Result<tempfile::TempDir> {
    static SWEPT: Once = Once::new();
    SWEPT.call_once(|| remove_abandoned(&std::env::temp_dir(), ABANDONED_AFTER));
    tempfile::Builder::new().prefix(DIR_PREFIX).tempdir()
}

fn remove_abandoned(root: &Path, age: Duration) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let is_old_dir = entry.metadata().is_ok_and(|metadata| {
            metadata.is_dir()
                && metadata
                    .modified()
                    .is_ok_and(|at| at.elapsed().is_ok_and(|elapsed| elapsed >= age))
        });
        if is_old_dir && entry.file_name().to_string_lossy().starts_with(DIR_PREFIX) {
            // Another run may be deleting it as well.
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// The name that reads as `label`: an inferred one when it says so.
pub fn remote_name(label: &str) -> RemoteName {
    match label.strip_suffix(" (inferred)") {
        Some(name) => RemoteName::inferred(name),
        None => RemoteName::confirmed(label),
    }
}

pub fn test_decision(domain: &str, score: f64) -> DomainDecision {
    let now = OffsetDateTime::now_utc();
    DomainDecision {
        domain: domain.to_owned(),
        model: "test".to_owned(),
        rating_advertising: 0.0,
        rating_tracking: 0.0,
        rating_telemetry: 0.0,
        rating_analytics: 0.0,
        rating_malicious: score,
        rating_fraud: 0.0,
        rating_cryptomining: 0.0,
        rating_tunnel: 0.0,
        verdict: "block".to_owned(),
        top_category: "malicious".to_owned(),
        top_score: score,
        rating_newly_registered: 0.0,
        rating_registry_hold: 0.0,
        rating_hidden_registrant: 0.0,
        rating_abusive_registrar: 0.0,
        scan_tier: "basic".to_owned(),
        first_seen: now,
        updated_at: now,
    }
}

#[cfg(test)]
pub(crate) fn test_lookup(domain: &str) -> DomainLookup {
    DomainLookup {
        domain: domain.to_owned(),
        source: "rdap".to_owned(),
        registrar: None,
        registrar_id: None,
        statuses: Vec::new(),
        nameservers: Vec::new(),
        registered_at: None,
        expires_at: None,
        registry_updated_at: None,
        registrant_name: None,
        registrant_organization: None,
        redacted: false,
        dnssec: None,
        fetched_at: OffsetDateTime::now_utc(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_old_test_directories_are_abandoned() {
        let root = tempdir().unwrap();
        let ours = root.path().join(format!("{DIR_PREFIX}old"));
        let other = root.path().join("another-program");
        for dir in [&ours, &other] {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(dir.join("db.sqlite"), "").unwrap();
        }
        remove_abandoned(root.path(), ABANDONED_AFTER);
        assert!(ours.exists(), "it may be in use");
        remove_abandoned(root.path(), Duration::ZERO);
        assert!(!ours.exists());
        assert!(other.exists());
    }
}
