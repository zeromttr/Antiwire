//! Reading the feeds, and what a check leaves behind.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use parking_lot::Mutex;
use semver::Version;

use super::{
    RecordingLauncher, manifest_for, offer, package_manifest, supported, temp_paths, tree_release,
};
use crate::channel::Channel;
use crate::package::PackageFormat;
use crate::service::check::{
    FeedOutcome, combine_feeds, empty_until_published, offered_package, offered_release,
    signed_pair,
};
use crate::service::{Release, UpdateService, UpdateSupport, no_helper};
use crate::state::InstallState;
use crate::status::UpdateState;
use crate::{UpdateError, UpdatePaths};

#[test]
fn the_newest_release_the_channel_accepts_wins() {
    let outcome = combine_feeds(
        Channel::Nightly,
        vec![
            (Channel::Stable, Ok(Some(tree_release("0.3.0")))),
            (Channel::Beta, Ok(Some(tree_release("0.3.0-beta.2")))),
            (
                Channel::Nightly,
                Ok(Some(tree_release("0.3.1-nightly.20261102.4"))),
            ),
        ],
    );
    let offered = outcome.offered.expect("a release");
    assert_eq!(offered.version().to_string(), "0.3.1-nightly.20261102.4");
    assert_eq!(outcome.error, None);

    // A beta user is offered the stable release once it is newer than the last beta.
    let outcome = combine_feeds(
        Channel::Beta,
        vec![
            (Channel::Stable, Ok(Some(tree_release("0.3.0")))),
            (Channel::Beta, Ok(Some(tree_release("0.3.0-beta.2")))),
        ],
    );
    let offered = outcome.offered.expect("a release");
    assert_eq!(offered.version().to_string(), "0.3.0");
}

#[test]
fn a_feed_never_offers_a_release_from_a_less_stable_channel() {
    // The beta feed is CI's, but a nightly slipped into it is still refused.
    let outcome = combine_feeds(
        Channel::Beta,
        vec![
            (Channel::Stable, Ok(None)),
            (
                Channel::Beta,
                Ok(Some(tree_release("0.4.0-nightly.20261102.1"))),
            ),
        ],
    );
    assert!(outcome.read);
    assert_eq!(outcome.offered, None);
}

#[test]
fn feed_failures_are_reported_only_when_they_matter() {
    let failed = || Err(UpdateError::Download("404".to_owned()));

    // A more stable feed failing alone is only logged.
    let outcome = combine_feeds(
        Channel::Beta,
        vec![(Channel::Stable, failed()), (Channel::Beta, Ok(None))],
    );
    assert!(outcome.read);
    assert_eq!(outcome.offered, None);
    assert_eq!(outcome.error, None);

    // The channel's own feed failing is shown, but the others still count.
    let outcome = combine_feeds(
        Channel::Nightly,
        vec![
            (Channel::Stable, Ok(Some(tree_release("0.3.0")))),
            (Channel::Beta, Ok(None)),
            (Channel::Nightly, failed()),
        ],
    );
    assert!(outcome.read && !outcome.own_feed_read && outcome.offered.is_some());
    assert!(
        outcome
            .error
            .is_some_and(|error| error.contains("nightly feed"))
    );

    // Every feed failing keeps the last result and says why.
    let outcome = combine_feeds(Channel::Stable, vec![(Channel::Stable, failed())]);
    assert!(!outcome.read);
    assert!(
        outcome
            .error
            .is_some_and(|error| error.contains("stable feed"))
    );
}

#[test]
fn a_feed_with_nothing_published_offers_nothing_without_an_error() {
    assert!(matches!(
        empty_until_published(Channel::Nightly, Err(UpdateError::NotPublished)),
        Ok(None)
    ));
    let stable = empty_until_published(Channel::Stable, Err(UpdateError::NotPublished));
    assert!(stable.is_err(), "a release without a manifest is broken");
    assert!(matches!(
        empty_until_published(
            Channel::Beta,
            Err(UpdateError::Download("connection reset".to_owned()))
        ),
        Err(UpdateError::Download(_))
    ));
    assert!(matches!(
        empty_until_published(Channel::Stable, Ok(Some(tree_release("0.3.0")))),
        Ok(Some(_))
    ));
}

/// A release uploads its files one by one.
#[test]
fn a_manifest_without_its_signature_is_not_an_empty_feed() {
    let missing = || Err(UpdateError::NotPublished);
    let unsigned = signed_pair(Ok("manifest"), missing());
    assert!(matches!(unsigned, Err(UpdateError::Download(_))));
    for signature in [missing(), Ok("signature")] {
        let empty = signed_pair(missing(), signature);
        assert!(matches!(empty, Err(UpdateError::NotPublished)));
    }
    assert!(signed_pair(Ok("manifest"), Ok("signature")).is_ok());
}

#[test]
fn offers_only_newer_releases_built_for_this_platform() {
    let manifest = manifest_for(&Version::new(0, 3, 0), b"a", b"b");
    let platform = manifest.files[0].platform.as_str();
    for (target, minor, expected) in [
        (platform, 2, true),
        (platform, 3, false),
        ("macos-x86_64-other", 2, false),
    ] {
        assert_eq!(
            offered_release(manifest.clone(), target, &Version::new(0, minor, 0)).is_some(),
            expected,
            "{target} 0.{minor}.0"
        );
    }
}

#[test]
fn offers_packages_in_the_installed_format() {
    let running = Version::new(0, 2, 0);
    let deb_only = package_manifest(Version::new(0, 3, 0), &[PackageFormat::Deb]);
    let offered =
        |format| offered_package(deb_only.clone(), "linux-x86_64", format, &running).is_some();
    assert!(offered(Some(PackageFormat::Deb)));
    assert!(!offered(Some(PackageFormat::Rpm)));
    // A tarball install is told about the release, in any format.
    assert!(offered(None));
    assert!(offered_package(deb_only.clone(), "linux-aarch64", None, &running).is_none());
    assert!(offered_package(deb_only, "linux-x86_64", None, &Version::new(0, 3, 0)).is_none());
}

/// A service whose last install failed with "the new daemon exited".
fn after_a_failed_install() -> (tempfile::TempDir, UpdatePaths, Arc<UpdateService>) {
    let (dir, paths) = temp_paths();
    InstallState {
        current: Some(Version::new(0, 2, 0)),
        last_error: Some("the new daemon exited".to_owned()),
        ..InstallState::default()
    }
    .store(&paths.install_state())
    .expect("store");
    let service = UpdateService::new(supported(&paths), Arc::new(RecordingLauncher::default()));
    assert_eq!(service.status().state, UpdateState::Failed);
    (dir, paths, service)
}

/// A beta user's own feed is down while the stable one answers. A failure is
/// kept until the channel's own feed says there is nothing to retry.
#[test]
fn an_unread_feed_does_not_withdraw_what_it_offered() {
    let (_dir, _paths, service) = after_a_failed_install();
    // What another channel offered says nothing about this one.
    offer(&service, "0.3.0");
    for (own_feed_read, offered, kept) in [
        (false, None, None),
        (true, Some("0.3.0-beta.2"), Some("0.3.0-beta.2")),
        (false, None, Some("0.3.0-beta.2")),
        (false, Some("0.2.9"), Some("0.3.0-beta.2")),
        (false, Some("0.3.0"), Some("0.3.0")),
        (true, None, None),
    ] {
        let outcome = FeedOutcome {
            read: true,
            own_feed_read,
            offered: offered.map(tree_release),
            error: None,
        };
        let dropped = service.record_check(Channel::Beta, outcome);
        assert_eq!(dropped.is_some(), own_feed_read && offered.is_none());
        assert_eq!(service.inner.lock().available, kept.map(tree_release));
    }
}

/// The release that failed was withdrawn, or the user moved to a channel
/// with nothing newer: there is nothing left to retry.
#[tokio::test]
async fn a_check_with_nothing_to_retry_drops_the_failure() {
    let (_dir, paths, service) = after_a_failed_install();

    service
        .keep_check(
            Channel::Stable,
            FeedOutcome {
                read: true,
                own_feed_read: true,
                offered: None,
                error: None,
            },
        )
        .await;

    assert_eq!(service.status().state, UpdateState::UpToDate);
    let state = InstallState::load(&paths.install_state()).expect("state");
    assert_eq!(
        state.last_error, None,
        "it does not come back at the next start"
    );
}

#[tokio::test]
async fn a_failure_stays_while_a_release_can_be_retried_or_the_feed_is_unread() {
    let (_dir, paths, service) = after_a_failed_install();

    service
        .keep_check(
            Channel::Stable,
            FeedOutcome {
                read: false,
                own_feed_read: false,
                offered: None,
                error: Some("offline".to_owned()),
            },
        )
        .await;
    assert_eq!(service.status().state, UpdateState::Failed);

    let release = manifest_for(&Version::new(0, 3, 0), b"daemon", b"client");
    service
        .keep_check(
            Channel::Stable,
            FeedOutcome {
                read: true,
                own_feed_read: true,
                offered: Some(Release::Tree(release)),
                error: None,
            },
        )
        .await;
    let status = service.status();
    assert_eq!(status.state, UpdateState::Failed);
    assert_eq!(status.detail, "the new daemon exited");
    let state = InstallState::load(&paths.install_state()).expect("state");
    assert!(state.last_error.is_some());
}

#[test]
fn switching_channel_hides_the_previous_result_until_the_next_check() {
    let (_dir, paths) = temp_paths();
    let chosen = Arc::new(Mutex::new(Channel::Stable));
    let source = Arc::clone(&chosen);
    let service = UpdateService::with_channel(
        supported(&paths),
        Arc::new(RecordingLauncher::default()),
        no_helper(),
        Arc::new(move || *source.lock()),
    );
    service.record_check(
        Channel::Stable,
        FeedOutcome {
            read: true,
            own_feed_read: false,
            offered: Some(tree_release("0.3.0")),
            error: Some("the stable feed could not be read: offline".to_owned()),
        },
    );
    let status = service.status();
    assert_eq!(status.state, UpdateState::Available);
    assert_eq!(status.channel, Channel::Stable);
    assert!(status.last_checked.is_some());
    assert_eq!(
        status.check_error,
        "the stable feed could not be read: offline"
    );

    *chosen.lock() = Channel::Beta;
    let status = service.status();
    assert_eq!(status.state, UpdateState::Unknown);
    assert_eq!(status.available, None);
    assert_eq!(status.channel, Channel::Beta);
    assert_eq!(
        status.last_checked, None,
        "the beta feeds were never checked"
    );
    assert_eq!(status.check_error, "");
    assert!(matches!(
        service.request_install("0.3.0"),
        Err(UpdateError::VersionMismatch { .. })
    ));
}

const HOUR: Duration = Duration::from_secs(60 * 60);

/// A service whose last check has just ended, with `error` when it failed.
fn just_checked(error: Option<&str>) -> Arc<UpdateService> {
    let service = UpdateService::new(
        supported(&temp_paths().1),
        Arc::new(RecordingLauncher::default()),
    );
    service.record_check(
        Channel::Stable,
        FeedOutcome {
            read: error.is_none(),
            own_feed_read: error.is_none(),
            offered: None,
            error: error.map(str::to_owned),
        },
    );
    service
}

#[test]
fn a_check_is_due_once_the_interval_has_passed_on_the_clock() {
    let service = just_checked(None);
    let due = |interval, passed| service.check_due(interval, SystemTime::now() + passed);
    assert!(!due(HOUR * 2, HOUR));
    assert!(due(HOUR * 2, HOUR * 2));

    // Ninety minutes in, a changed interval applies to the wait in progress.
    assert!(!due(HOUR * 24, HOUR * 3 / 2));
    assert!(due(HOUR, HOUR * 3 / 2));

    assert!(
        service.check_due(HOUR * 24, SystemTime::now() - HOUR),
        "a clock set back must not hold the next check up"
    );
}

#[test]
fn a_failed_check_is_retried_long_before_the_interval_ends() {
    let quarter = HOUR / 4;
    let failed = just_checked(Some("offline"));
    assert!(!failed.check_due(HOUR * 24, SystemTime::now() + quarter / 2));
    assert!(failed.check_due(HOUR * 24, SystemTime::now() + quarter));

    let succeeded = just_checked(None);
    assert!(!succeeded.check_due(HOUR * 24, SystemTime::now() + quarter));
}

#[tokio::test]
async fn a_manual_check_without_a_feed_returns_the_status() {
    let service = UpdateService::new(
        UpdateSupport::Unsupported {
            reason: "this build has no release signing key".to_owned(),
            trust: None,
        },
        Arc::new(RecordingLauncher::default()),
    );
    let status = service.check_now().await;
    assert_eq!(status.state, UpdateState::Unsupported);
    assert_eq!(status.last_checked, None);
    assert_eq!(status.check_error, "");
}
