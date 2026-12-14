//! Where blocklist downloads come from.

#[cfg(test)]
use std::sync::Arc;

use antiwire_downloader::{
    DownloadClient, DownloadConfig, HostsDownloadItem, HostsDownloadOutcome,
};

/// Downloads blocklists into their cache files.
pub(super) enum HostsFetcher {
    /// Over HTTP from each list's mirrors, a few lists at a time.
    Http(DownloadClient),
    #[cfg(test)]
    Fake(Arc<super::tests::FakeFetcher>),
}

impl HostsFetcher {
    /// Panics if the TLS backend cannot be initialized.
    pub(super) fn http() -> Self {
        Self::Http(DownloadClient::new())
    }

    /// Downloads every item, returning one outcome per item. An outcome of
    /// `Ok(false)` means the cache was already current.
    pub(super) async fn fetch(&self, items: &[HostsDownloadItem]) -> Vec<HostsDownloadOutcome> {
        match self {
            Self::Http(client) => {
                client
                    .download_hosts_batch(
                        items,
                        &DownloadConfig::default(),
                        antiwire_tuning::HOSTS_MAX_PARALLEL_DOWNLOADS,
                    )
                    .await
            }
            #[cfg(test)]
            Self::Fake(fetcher) => fetcher.fetch(items),
        }
    }
}
