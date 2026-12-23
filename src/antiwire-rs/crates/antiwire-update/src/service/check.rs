//! Reading the release feeds, and picking the release to offer.

use std::time::{Duration, SystemTime};

use antiwire_downloader::{DownloadConfig, DownloadError};
use futures_util::future::join_all;
use semver::Version;
use tracing::{info, warn};

use super::{Release, UpdateService, UpdateSupport, off_runtime, update_install_state};
use crate::UpdateError;
use crate::channel::Channel;
use crate::manifest::{self, Manifest, SignedManifest, verify_signed};
use crate::package::{PackageFormat, PackageManifest};
use crate::status::UpdateStatus;
use crate::trust::{MANIFEST_ASSET, PACKAGE_MANIFEST_ASSET, Trust};
use crate::version::product_version;

/// How often the checker asks whether the next check is due, so a shorter
/// interval the user picks, or time spent asleep, counts within this long.
const DUE_POLL: Duration = Duration::from_secs(60);

/// How soon a check that failed is tried again. Shorter than every interval the
/// user can pick: the computer may only have been offline for a moment.
const FAILED_CHECK_RETRY: Duration = Duration::from_secs(15 * 60);

/// A manual check this soon after the last one returns that result instead of
/// asking GitHub again.
const MANUAL_CHECK_COOLDOWN: Duration = Duration::from_secs(5);

/// Delay before the first check, so it does not compete with start-up.
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(2 * 60);

/// Largest manifest or signature the daemon will read.
const MANIFEST_MAX_BYTES: u64 = 64 * 1024;

/// Which manifest the checker reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManifestKind {
    Tree,
    /// `None` when the install's format is unknown: a newer release is then
    /// reported, but cannot be installed.
    Packages(Option<PackageFormat>),
}

/// What one check found across the feeds of a channel.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct FeedOutcome {
    /// At least one feed was read. When none was, the last result is kept.
    pub(super) read: bool,
    /// The channel's own feed was read, not only a more stable one.
    pub(super) own_feed_read: bool,
    /// The newest release the channel accepts, when a feed was read.
    pub(super) offered: Option<Release>,
    /// Shown to the user: every feed failed, or the channel's own feed did.
    /// A more stable feed failing alone is only logged.
    pub(super) error: Option<String>,
}

impl UpdateService {
    /// Checks the feeds now, as when the user clicks Check for updates, and
    /// returns the resulting status.
    ///
    /// A click soon after the last check on the same channel returns that
    /// result rather than asking GitHub again. A build with no release feed
    /// returns its status unchanged.
    pub async fn check_now(&self) -> UpdateStatus {
        if let Some(trust) = self.trust().cloned() {
            let _checking = self.check_lock.lock().await;
            let channel = (self.channel)();
            let recent = {
                let inner = self.inner.lock();
                inner.checked_channel == Some(channel)
                    && inner.last_checked.is_some_and(|at| {
                        at.elapsed()
                            .is_ok_and(|elapsed| elapsed < MANUAL_CHECK_COOLDOWN)
                    })
            };
            if !recent {
                self.check(&trust).await;
            }
        }
        self.status()
    }

    fn manifest_kind(&self) -> ManifestKind {
        match &self.support {
            UpdateSupport::Package { format, .. } => ManifestKind::Packages(Some(*format)),
            UpdateSupport::Unsupported { .. } if cfg!(target_os = "linux") => {
                ManifestKind::Packages(None)
            }
            UpdateSupport::Supported { .. } | UpdateSupport::Unsupported { .. } => {
                ManifestKind::Tree
            }
        }
    }

    /// Checks the feeds whenever [`Self::check_due`] says so, until dropped.
    /// Returns at once when no feed is known.
    pub(super) async fn run_checks(&self, interval: impl Fn() -> Duration) {
        let Some(trust) = self.trust().cloned() else {
            return;
        };
        tokio::time::sleep(FIRST_CHECK_DELAY).await;
        loop {
            if self.check_due(interval(), SystemTime::now()) {
                self.check_locked(&trust).await;
            }
            tokio::time::sleep(DUE_POLL).await;
        }
    }

    /// Whether `interval` has passed at `now` since the last check, whoever asked
    /// for it, or [`FAILED_CHECK_RETRY`] since one that failed.
    ///
    /// Goes by the system clock, because the monotonic one stops while a Linux or
    /// macOS computer sleeps. A clock set back to before the last check says
    /// nothing about how long ago that was, so a check is due.
    pub(super) fn check_due(&self, interval: Duration, now: SystemTime) -> bool {
        let inner = self.inner.lock();
        let wait = if inner.check_error.is_some() {
            FAILED_CHECK_RETRY
        } else {
            interval
        };
        !inner
            .last_checked
            .is_some_and(|at| now.duration_since(at).is_ok_and(|passed| passed < wait))
    }

    async fn check_locked(&self, trust: &Trust) {
        let _checking = self.check_lock.lock().await;
        self.check(trust).await;
    }

    /// Reads every feed the user's channel covers and keeps the newest release
    /// offered. The caller holds `check_lock`.
    async fn check(&self, trust: &Trust) {
        let channel = (self.channel)();
        let platform = manifest::current_platform();
        let running = product_version();
        let results = join_all(channel.feeds().map(|feed| {
            let (platform, running) = (&platform, &running);
            async move {
                let result = self.check_feed(trust, feed, platform, running).await;
                if let Err(error) = &result {
                    warn!(%feed, error = %error, "update feed could not be read");
                }
                (feed, result)
            }
        }))
        .await;
        self.keep_check(channel, combine_feeds(channel, results))
            .await;
    }

    /// Keeps what a check of `channel` found.
    ///
    /// A failed install is shown so that it can be retried. A check that finds
    /// nothing to retry, because the release was withdrawn or the user moved to
    /// a channel with nothing newer, drops the failure, from the install state
    /// too, so it does not come back at the next start.
    pub(super) async fn keep_check(&self, channel: Channel, outcome: FeedOutcome) {
        let Some(dropped) = self.record_check(channel, outcome) else {
            return;
        };
        let Some(paths) = self.paths() else {
            return;
        };
        let path = paths.install_state();
        let cleared = off_runtime(path.clone(), move || {
            update_install_state(&path, |state| {
                // A failure recorded since is a new one, and stays.
                if state.last_error.as_ref() == Some(&dropped) {
                    state.last_error = None;
                }
            })
        })
        .await;
        if let Err(error) = cleared {
            warn!(error = %error, "the install failure could not be cleared");
        }
    }

    /// Records the check in memory. Returns the failure it dropped, which the
    /// caller removes from the install state.
    ///
    /// Until the channel's own feed is read, what it offered before still stands.
    pub(super) fn record_check(&self, channel: Channel, outcome: FeedOutcome) -> Option<String> {
        let mut inner = self.inner.lock();
        inner.last_checked = Some(SystemTime::now());
        inner.check_error = outcome.error;
        inner.last_check_channel = Some(channel);
        if !outcome.read {
            return None;
        }
        let stands = inner.checked_channel == Some(channel) && !outcome.own_feed_read;
        let known = inner.available.take().filter(|_| stands);
        inner.checked_channel = Some(channel);
        inner.available = newer(known, outcome.offered);
        if inner.available.is_some()
            || !outcome.own_feed_read
            || inner.installing
            || self.swap_in_flight(&mut inner)
        {
            return None;
        }
        inner.last_error.take()
    }

    /// The release `feed` offers this daemon, if any.
    async fn check_feed(
        &self,
        trust: &Trust,
        feed: Channel,
        platform: &str,
        running: &Version,
    ) -> Result<Option<Release>, UpdateError> {
        let result = match self.manifest_kind() {
            ManifestKind::Tree => self
                .fetch_signed::<Manifest>(trust, &trust.feed_url(feed, MANIFEST_ASSET))
                .await
                .map(|manifest| offered_release(manifest, platform, running).map(Release::Tree)),
            ManifestKind::Packages(format) => self
                .fetch_signed::<PackageManifest>(
                    trust,
                    &trust.feed_url(feed, PACKAGE_MANIFEST_ASSET),
                )
                .await
                .map(|manifest| {
                    offered_package(manifest, platform, format, running).map(Release::Package)
                }),
        };
        empty_until_published(feed, result)
    }

    /// The manifest at `url`, fetched with its signature and checked against it.
    pub(super) async fn fetch_signed<T: SignedManifest>(
        &self,
        trust: &Trust,
        url: &str,
    ) -> Result<T, UpdateError> {
        let config = DownloadConfig {
            max_bytes: MANIFEST_MAX_BYTES,
            ..DownloadConfig::default()
        };
        let signature_url = Trust::signature_url(url);
        let (bytes, signature) = tokio::join!(
            self.download.fetch_bytes(url, &config),
            self.download.fetch_bytes(&signature_url, &config),
        );
        let (bytes, signature) = signed_pair(
            bytes.map_err(manifest_download_error),
            signature.map_err(manifest_download_error),
        )?;
        verify_signed(&bytes, &signature, &trust.public_key)
    }
}

/// The error a manifest download reports. A 404 is [`UpdateError::NotPublished`],
/// so a feed with nothing on it yet can be told from one that cannot be read.
fn manifest_download_error(error: DownloadError) -> UpdateError {
    match error {
        DownloadError::Http(http) if http.status().map(|status| status.as_u16()) == Some(404) => {
            UpdateError::NotPublished
        }
        other => UpdateError::Download(other.to_string()),
    }
}

/// A manifest and its signature. One without its signature is still being
/// uploaded: that must not read as an empty feed, which withdraws its release.
pub(super) fn signed_pair<T>(
    manifest: Result<T, UpdateError>,
    signature: Result<T, UpdateError>,
) -> Result<(T, T), UpdateError> {
    let manifest = manifest?;
    match signature {
        Err(UpdateError::NotPublished) => Err(UpdateError::Download(
            "the release manifest has no signature yet".to_owned(),
        )),
        signature => Ok((manifest, signature?)),
    }
}

/// A feed with nothing published yet offers no release; it is not a failed
/// check. Until the first beta or nightly is published, its `feed-*` release
/// holds no manifest, and a user who picked that channel should see "up to
/// date", not an error. A stable release without a manifest is a broken one.
pub(super) fn empty_until_published(
    feed: Channel,
    result: Result<Option<Release>, UpdateError>,
) -> Result<Option<Release>, UpdateError> {
    match result {
        Err(UpdateError::NotPublished) if feed != Channel::Stable => {
            info!(%feed, "nothing is published on this update feed yet");
            Ok(None)
        }
        other => other,
    }
}

fn newer(a: Option<Release>, b: Option<Release>) -> Option<Release> {
    let releases = [a, b].into_iter().flatten();
    releases.max_by(|a, b| a.version().cmp(b.version()))
}

pub(super) fn combine_feeds(
    channel: Channel,
    results: Vec<(Channel, Result<Option<Release>, UpdateError>)>,
) -> FeedOutcome {
    let mut newest: Option<Release> = None;
    let mut read_any = false;
    let mut own_feed_read = false;
    let mut own_feed_error = None;
    let mut errors = Vec::new();
    for (feed, result) in results {
        match result {
            Ok(release) => {
                read_any = true;
                own_feed_read |= feed == channel;
                let accepted = release.filter(|release| channel.accepts(release.version()));
                newest = newer(newest, accepted);
            }
            Err(error) => {
                let message = format!("the {feed} feed could not be read: {error}");
                if feed == channel {
                    own_feed_error = Some(message.clone());
                }
                errors.push(message);
            }
        }
    }
    let error = if read_any {
        own_feed_error
    } else {
        (!errors.is_empty()).then(|| errors.join("; "))
    };
    FeedOutcome {
        read: read_any,
        own_feed_read,
        offered: newest,
        error,
    }
}

/// The release to offer: newer than `running` and built for `platform`. A
/// release without a build for this machine (an Intel Mac when only arm64 was
/// published, say) is not offered, rather than failing after the user clicks.
pub(super) fn offered_release(
    manifest: Manifest,
    platform: &str,
    running: &Version,
) -> Option<Manifest> {
    if manifest.files_for(platform).is_err() {
        info!(version = %manifest.version, %platform, "release has no build for this platform");
        return None;
    }
    (manifest.version > *running).then_some(manifest)
}

/// The Linux release to offer: newer than `running`, with a package for
/// `platform` in `format`, or in any format when the install's is unknown.
pub(super) fn offered_package(
    manifest: PackageManifest,
    platform: &str,
    format: Option<PackageFormat>,
    running: &Version,
) -> Option<PackageManifest> {
    let built = match format {
        Some(format) => manifest.package_for(platform, format).is_ok(),
        None => manifest.has_platform(platform),
    };
    if !built {
        info!(version = %manifest.version, %platform, "release has no package for this platform");
        return None;
    }
    (manifest.version > *running).then_some(manifest)
}
