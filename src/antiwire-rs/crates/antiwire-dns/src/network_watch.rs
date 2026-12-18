//! Rebuilds DNS network state across network transitions and suspend/resume.
//!
//! Cached answers do not survive a change of network. On split-horizon
//! corporate DNS the same name resolves to different addresses inside and
//! outside the perimeter, and behind a captive portal every name briefly
//! resolves to the portal. Serving those from cache after the transition is
//! actively wrong, so the cache and upstream transport pools are retired
//! together when a transition is detected.

use std::net::IpAddr;
use std::sync::Arc;

use antiwire_tuning::{DNS_NETWORK_WATCH_INTERVAL, DNS_SUSPEND_GAP_THRESHOLD};
use futures_util::future::BoxFuture;
use ipnet::Ipv6Net;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use antiwire_policy::PolicyEngine;

use crate::query_engine::QueryEngine;

/// Reason a flush was triggered, for logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
enum FlushReason {
    NetworkChanged,
    ResumedFromSuspend,
}

impl FlushReason {
    fn as_str(self) -> &'static str {
        self.into()
    }
}

/// What a sample of the host's networks found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkEvent {
    /// The networks changed, or the host resumed from sleep. DNS state has
    /// been rebuilt for it.
    Transition,
    /// The networks are as they were, or could not be sampled.
    Unchanged,
}

/// Work to run after every sample: after DNS state is rebuilt for a
/// transition, such as extending the OS redirect to an adapter the transition
/// brought, and between transitions, so work a transition left unfinished can
/// be retried without waiting for the next one. It runs on the watcher's task,
/// so [`NetworkWatcher::stop`] also waits for it.
pub(crate) type TransitionHook = Arc<dyn Fn(NetworkEvent) -> BoxFuture<'static, ()> + Send + Sync>;

/// Background task that flushes `cache` when the host's networks change.
pub(crate) struct NetworkWatcher {
    cancel: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl NetworkWatcher {
    /// Starts sampling adapter state and rebuilding DNS state on every
    /// transition, then running `on_transition`.
    pub(crate) fn start<P>(stub: Arc<QueryEngine<P>>, on_transition: Option<TransitionHook>) -> Self
    where
        P: PolicyEngine + Send + Sync + 'static,
    {
        Self::start_with(stub, on_transition, network_fingerprint)
    }

    fn start_with<P>(
        stub: Arc<QueryEngine<P>>,
        on_transition: Option<TransitionHook>,
        sample: fn() -> Vec<String>,
    ) -> Self
    where
        P: PolicyEngine + Send + Sync + 'static,
    {
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();

        let task = tokio::spawn(async move {
            // No fingerprint until one is actually taken. Defaulting a failed
            // first sample to the empty fingerprint would make the first good
            // tick look like a transition and retire the freshly built pool.
            let mut fingerprint = sample_off_runtime(sample).await;

            loop {
                // Measure only the sleep. A slow sample, pool rebuild or redirect
                // hook must not look like a suspend and trigger another rebuild.
                let sleep_started = Instant::now();
                tokio::select! {
                    () = task_cancel.cancelled() => break,
                    () = tokio::time::sleep(DNS_NETWORK_WATCH_INTERVAL) => {}
                }

                let elapsed = sleep_started.elapsed();
                let resumed =
                    elapsed.saturating_sub(DNS_NETWORK_WATCH_INTERVAL) >= DNS_SUSPEND_GAP_THRESHOLD;

                // A sample that could not be taken is not a transition: keep the
                // last fingerprint so the next tick compares against real state
                // rather than reading the gap as a network change.
                let changed = match sample_off_runtime(sample).await {
                    Some(current) => {
                        // Only compare against a real previous sample. After a
                        // failed sample the stored fingerprint is stale but
                        // valid, and after a failed first sample there is none.
                        let changed = fingerprint_transition(fingerprint.as_deref(), &current);
                        fingerprint = Some(current);
                        changed
                    }
                    None => false,
                };

                let reason = if resumed {
                    Some(FlushReason::ResumedFromSuspend)
                } else if changed {
                    Some(FlushReason::NetworkChanged)
                } else {
                    None
                };

                if let Some(reason) = reason {
                    info!(
                        reason = reason.as_str(),
                        gap_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
                        "rebuilding dns state after network transition"
                    );
                    if let Err(error) = stub.reset_after_network_change().await {
                        warn!(%error, "failed to rebuild dns upstream after network transition");
                    }
                    if let Some(hook) = &on_transition {
                        hook(NetworkEvent::Transition).await;
                    }
                } else if let Some(hook) = &on_transition {
                    hook(NetworkEvent::Unchanged).await;
                }
            }
        });

        Self {
            cancel,
            task: Some(task),
        }
    }

    /// A transition that finishes after stop is requested, for lifecycle tests.
    #[cfg(test)]
    pub(crate) fn with_pending_transition(
        transition: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Self {
        let cancel = CancellationToken::new();
        let cancelled = cancel.clone();
        let task = tokio::spawn(async move {
            cancelled.cancelled().await;
            transition.await;
        });
        Self {
            cancel,
            task: Some(task),
        }
    }

    /// Stops the watcher and joins any adapter extension already in progress.
    /// Retain the handle across cancellation so a later stop can join it, or
    /// `Drop` can abort the task rather than detach it during shutdown.
    pub(crate) async fn stop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.as_mut()
            && let Err(error) = task.await
        {
            warn!(%error, "dns network watcher task failed");
        }
        self.task = None;
    }
}

impl Drop for NetworkWatcher {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Takes a fingerprint without stalling a runtime worker.
///
/// The sample is a synchronous sweep of every adapter the host has — measured at
/// 5–11 ms on a two-interface machine, and it grows with adapter count, which VPN,
/// container, and hypervisor stacks all push up. That is orders of magnitude past
/// what belongs between two polls, and it repeats every
/// [`DNS_NETWORK_WATCH_INTERVAL`], so it runs on a blocking thread instead.
///
/// `None` means the sample could not be taken at all — the runtime is shutting
/// down, or the sweep panicked.
async fn sample_off_runtime<F>(sample: F) -> Option<Vec<String>>
where
    F: FnOnce() -> Vec<String> + Send + 'static,
{
    match tokio::task::spawn_blocking(sample).await {
        Ok(fingerprint) => Some(fingerprint),
        Err(error) => {
            warn!(%error, "network fingerprint sample failed");
            None
        }
    }
}

/// True when `current` differs from a previously recorded fingerprint.
///
/// A missing previous fingerprint is never a transition: it means no successful
/// sample has been taken yet, so the caller should adopt `current` silently
/// rather than tear down state it just built.
fn fingerprint_transition(previous: Option<&[String]>, current: &[String]) -> bool {
    previous.is_some_and(|previous| previous != current)
}

/// Prefix length of an IPv6 unicast subnet (RFC 4291 §2.5.1).
const IPV6_SUBNET_PREFIX: u8 = 64;

/// Fingerprint of the host's routable networks, as [`fingerprint_of`] builds
/// it from every adapter `sysinfo` lists.
///
/// `sysinfo::Networks` has no up/down status of its own, so "has a routable
/// address" stands in for it — a link that drops carries none, and a link that
/// comes back up on a different network gets a different one, either of which
/// changes the fingerprint. `sysinfo` also exposes no per-adapter DNS server
/// list, so unlike an approach built on a Windows-specific adapter API there is
/// no need to filter those out to avoid the interceptor's own loopback redirect
/// looking like a network change.
fn network_fingerprint() -> Vec<String> {
    let networks = sysinfo::Networks::new_with_refreshed_list();
    fingerprint_of(networks.iter().map(|(name, data)| {
        (
            name.as_str(),
            data.ip_networks().iter().map(|network| network.addr),
        )
    }))
}

/// Each adapter that is on at least one network, paired with the sorted
/// networks it is on (see [`network_identity`]); adapters on none are left out.
fn fingerprint_of<'a, A>(adapters: impl IntoIterator<Item = (&'a str, A)>) -> Vec<String>
where
    A: IntoIterator<Item = IpAddr>,
{
    let mut entries: Vec<String> = adapters
        .into_iter()
        .filter_map(|(name, addresses)| {
            let mut identities: Vec<String> =
                addresses.into_iter().filter_map(network_identity).collect();
            if identities.is_empty() {
                return None;
            }
            identities.sort_unstable();
            identities.dedup();
            Some(format!("{name}|{}", identities.join(",")))
        })
        .collect();

    entries.sort_unstable();
    entries
}

/// What `addr` says about which network the host is on, or `None` when it
/// says nothing.
///
/// Loopback, link-local (`169.254.0.0/16`, `fe80::/10`), unspecified and
/// multicast addresses are the same on every network. Link-local ones are also
/// what virtual adapters (container `veth` pairs, WSL, Hyper-V) and a
/// disconnected adapter's autoconfiguration come and go with, so counting them
/// flushed the cache on every container start without the host changing
/// network. Every routable address is kept: public, RFC 1918, CGNAT and IPv6
/// unique local, so joining another LAN or a VPN still changes the fingerprint.
///
/// An IPv4 address counts whole. An IPv6 address counts by its /64, the subnet
/// size of unicast addresses (RFC 4291 §2.5.1): RFC 8981 temporary addresses
/// rotate within it on a schedule of their own, and the autoconfigured and the
/// DHCP-assigned address of one link share it, while another network, or a
/// VPN, brings another prefix. The /64 is fixed rather than read from the
/// adapter, which can report a DHCP-assigned IPv6 address as a /128.
fn network_identity(addr: IpAddr) -> Option<String> {
    match addr {
        IpAddr::V4(v4) => (!(v4.is_loopback()
            || v4.is_link_local()
            || v4.is_unspecified()
            || v4.is_multicast()
            || v4.is_broadcast()))
        .then(|| v4.to_string()),
        IpAddr::V6(v6) => {
            if v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_unspecified()
                || v6.is_multicast()
            {
                return None;
            }
            Some(
                Ipv6Net::new(v6, IPV6_SUBNET_PREFIX)
                    .map_or_else(|_| v6.to_string(), |subnet| subnet.trunc().to_string()),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::AllowAll;

    use crate::settings::DnsConfig;

    #[test]
    fn fingerprint_is_stable_across_calls() {
        assert_eq!(network_fingerprint(), network_fingerprint());
    }

    #[test]
    fn first_successful_sample_is_not_a_transition() {
        let sample = vec!["eth0|10.0.0.1".to_owned()];
        assert!(!fingerprint_transition(None, &sample));
        assert!(!fingerprint_transition(Some(&sample), &sample));
        assert!(fingerprint_transition(
            Some(&sample),
            &["eth0|10.0.0.2".to_owned()]
        ));
    }

    /// Builds a fingerprint from `(adapter, [address])` pairs.
    fn fingerprint(adapters: &[(&str, &[&str])]) -> Vec<String> {
        fingerprint_of(adapters.iter().map(|(name, addresses)| {
            (
                *name,
                addresses
                    .iter()
                    .map(|address| address.parse::<IpAddr>().expect("address")),
            )
        }))
    }

    const WIFI: (&str, &[&str]) = (
        "Wi-Fi",
        &[
            "192.168.1.23",
            "2001:db8:1::23",
            "2001:db8:1::a1b2",
            "fe80::1",
        ],
    );
    const WSL: (&str, &[&str]) = ("vEthernet (WSL)", &["172.28.16.1", "fe80::5"]);

    #[test]
    fn only_routable_addresses_identify_a_network() {
        for noise in [
            "127.0.0.1",
            "169.254.12.5",
            "0.0.0.0",
            "224.0.0.251",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "::",
            "ff02::fb",
        ] {
            let addr = noise.parse().expect("address");
            assert_eq!(network_identity(addr), None, "{noise} names no network");
        }
        for (routable, identity) in [
            ("192.168.1.23", "192.168.1.23"),
            ("10.0.0.5", "10.0.0.5"),
            ("172.28.16.1", "172.28.16.1"),
            ("100.64.0.7", "100.64.0.7"),
            ("203.0.113.9", "203.0.113.9"),
            ("2001:db8:1::a1b2", "2001:db8:1::/64"),
            ("fd7a:115c:a1e0::7", "fd7a:115c:a1e0::/64"),
        ] {
            let addr = routable.parse().expect("address");
            assert_eq!(network_identity(addr).as_deref(), Some(identity));
        }
    }

    /// The regression this guards: every address but loopback counted, so a
    /// container's `veth`, a disconnected adapter's APIPA address or an IPv6
    /// privacy address rotating each looked like a change of network and
    /// flushed the cache.
    #[test]
    fn churn_on_no_network_is_not_a_transition() {
        let baseline = fingerprint(&[WIFI, WSL]);
        let noise: [&[(&str, &[&str])]; 5] = [
            &[WIFI, WSL, ("veth1", &["fe80::aa"])],
            &[WIFI, WSL, ("Ethernet 2", &["169.254.12.5", "fe80::77"])],
            &[
                (
                    "Wi-Fi",
                    &[
                        "192.168.1.23",
                        "2001:db8:1::23",
                        "2001:db8:1::a1b2",
                        "fe80::2",
                    ],
                ),
                WSL,
            ],
            &[
                (
                    "Wi-Fi",
                    &[
                        "192.168.1.23",
                        "2001:db8:1::23",
                        "2001:db8:1::c3d4",
                        "fe80::1",
                    ],
                ),
                WSL,
            ],
            &[WIFI, WSL, ("lo", &["127.0.0.1", "::1"])],
        ];
        for sample in noise {
            assert!(
                !fingerprint_transition(Some(&baseline), &fingerprint(sample)),
                "{sample:?} is the same network"
            );
        }
    }

    #[test]
    fn a_routable_change_is_a_transition() {
        let baseline = fingerprint(&[WIFI, WSL]);
        let changes: [&[(&str, &[&str])]; 6] = [
            &[
                (
                    "Wi-Fi",
                    &["10.0.0.5", "2001:db8:1::23", "2001:db8:1::a1b2", "fe80::1"],
                ),
                WSL,
            ],
            &[
                (
                    "Wi-Fi",
                    &[
                        "192.168.1.23",
                        "2001:db8:9::23",
                        "2001:db8:9::a1b2",
                        "fe80::1",
                    ],
                ),
                WSL,
            ],
            &[WIFI, WSL, ("tailscale0", &["100.64.0.7"])],
            &[WIFI, WSL, ("utun4", &["fd7a:115c:a1e0::7", "fe80::9"])],
            &[WIFI, WSL, ("CorpVPN", &["203.0.113.9"])],
            // The link dropped to its link-local address alone.
            &[("Wi-Fi", &["fe80::1"]), WSL],
        ];
        for sample in changes {
            assert!(
                fingerprint_transition(Some(&baseline), &fingerprint(sample)),
                "{sample:?} is another network"
            );
        }
    }

    /// Pinned to a single-threaded runtime, where "another thread" and "not the
    /// runtime" are the same statement: an inline sample would report the test's
    /// own thread and stall every other task on it for the sweep's full duration.
    #[tokio::test(flavor = "current_thread")]
    async fn the_sample_never_runs_on_the_runtime_thread() {
        let runtime_thread = std::thread::current().id();

        let sampled_on = Arc::new(std::sync::Mutex::new(None));
        let recorder = Arc::clone(&sampled_on);
        let sample = sample_off_runtime(move || {
            *recorder.lock().expect("lock") = Some(std::thread::current().id());
            Vec::new()
        })
        .await;

        assert_eq!(sample, Some(Vec::new()));
        let sampled_on = sampled_on.lock().expect("lock").expect("sampler ran");
        assert_ne!(sampled_on, runtime_thread);
    }

    #[tokio::test]
    async fn watcher_stops_cleanly() {
        let stub = Arc::new(QueryEngine::new(AllowAll, DnsConfig::default()));
        let mut watcher = NetworkWatcher::start(Arc::clone(&stub), None);
        watcher.stop().await;
        assert_eq!(stub.response_cache().current_generation(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_transition_hook_does_not_trigger_another_resume() {
        let stub = Arc::new(QueryEngine::new(AllowAll, DnsConfig::default()));
        let (events, mut observed) = tokio::sync::mpsc::unbounded_channel();
        let hook: TransitionHook = Arc::new(move |event| {
            events.send(event).expect("watcher event");
            Box::pin(async move {
                if event == NetworkEvent::Transition {
                    tokio::time::sleep(DNS_SUSPEND_GAP_THRESHOLD).await;
                }
            })
        });
        let mut watcher = NetworkWatcher::start_with(Arc::clone(&stub), Some(hook), Vec::new);

        // Delay one wake by the threshold, then let the hook consume the
        // same amount of time before the next ordinary sleep.
        assert_eq!(observed.recv().await, Some(NetworkEvent::Unchanged));
        tokio::time::advance(DNS_NETWORK_WATCH_INTERVAL + DNS_SUSPEND_GAP_THRESHOLD).await;
        assert_eq!(observed.recv().await, Some(NetworkEvent::Transition));
        assert_eq!(observed.recv().await, Some(NetworkEvent::Unchanged));
        watcher.stop().await;
        assert_eq!(stub.response_cache().current_generation(), 1);
    }

    #[tokio::test]
    async fn a_cancelled_stop_keeps_the_watcher_owned_until_drop() {
        struct OnDrop(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                // A disconnected receiver only means the test already failed.
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }

        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (dropped_tx, dropped) = tokio::sync::oneshot::channel();
        let mut watcher = NetworkWatcher::with_pending_transition(async move {
            let _on_drop = OnDrop(Some(dropped_tx));
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        });

        // Poll stop once, then cancel it while the transition is still pending.
        tokio::select! {
            biased;
            () = watcher.stop() => panic!("the transition is still pending"),
            () = std::future::ready(()) => {}
        }
        started.await.expect("transition started");
        let retained = watcher.task.is_some();
        drop(watcher);
        let aborted = tokio::time::timeout(std::time::Duration::from_secs(5), dropped).await;

        assert!(retained, "a cancelled stop must retain the join handle");
        aborted
            .expect("Drop must abort the watcher")
            .expect("drop notification");
    }
}
