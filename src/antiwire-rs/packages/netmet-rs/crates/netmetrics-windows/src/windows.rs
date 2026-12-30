//! Collector lifecycle, retries, and polling for the Windows ETW backend.

use crate::owner_module::{self, CookiePoller};
use crate::retry::RetrySchedule;
use crate::session_names::{SessionOwnerId, next_session_name};
use dns_trace::DNS_CLIENT;
use fallback::{IP_HELPER_SOURCE, IpHelperFallback};
use kernel_trace::{SessionOwners, start_session};
use netmetrics_core::{DegradeReason, Protocol, SocketCount, Timestamp};
use netmetrics_sys::{
    Backend, BackendConfig, BackendError, BackendErrorKind, BackendEvent, EventSink, FallbackExit,
    NATIVE_RETRY_INTERVAL, SnapshotFallback, StopFlag,
};
use network::ETW_CLOCK_LAG;
use orphan_sweep::{start_sweeping_orphans, sweep_orphaned_sessions};
use process_trace::PROCESS;
use session::{ManifestProvider, RunningTrace};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tcpip_trace::{TcpipOwners, TcpipSource};

mod dns_trace;
mod fallback;
mod flush;
mod kernel_trace;
mod launch_trace;
mod marker;
mod network;
mod orphan_sweep;
mod process_trace;
mod session;
mod session_clock;
mod tcpip_trace;
#[cfg(test)]
mod tests;

pub use flush::{dns_event_flush_stats, request_dns_event_flush};
pub use network::etw_clock_lag;

/// How often the running session is asked what it has lost.
const LOSS_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Kernel TCP/IP, process, and optional DNS-Client ETW collector.
#[derive(Debug, Default)]
pub struct WindowsBackend;

impl Backend for WindowsBackend {
    fn name(&self) -> &'static str {
        "windows-etw"
    }

    fn run(
        &mut self,
        config: &BackendConfig,
        sink: EventSink,
        stop: StopFlag,
    ) -> Result<(), BackendError> {
        // ETW session names are global, so this run's session is named after this process and
        // this run: no other collector, here or in another process, has the same name. The
        // name is taken once, so a retry below uses the name its last attempt used.
        let Some(owner) = SessionOwnerId::current() else {
            return Err(BackendError::new(
                BackendErrorKind::Unavailable,
                "windows-etw-session",
                "this process's creation time cannot be read, so its ETW session cannot be named",
            ));
        };
        let name = next_session_name(owner);
        let owners = SessionOwners::new();
        let poll_interval = Duration::from_millis(config.poll_interval_ms.max(250));
        let Some((mut session, ip_helper)) =
            start_or_poll_ip_helper(&sink, &stop, poll_interval, |report| {
                self.start_etw(&name, &sink, &owners, config.ignore_loopback, report)
            })?
        else {
            return Ok(());
        };

        // Read before the rundown is asked for: a start the queue had no room for then is a
        // loss that asks for another rundown, as one later is.
        let mut dropped = sink.lifecycle_dropped();
        let mut rundown = process_trace::Rundown::new();
        let mut process = ProviderSlot::start(&PROCESS_EVENTS, &session, &sink, Instant::now());
        let mut tcpip =
            TcpipSource::for_this_system(owners.tcpip.clone(), &session, &sink, Instant::now());
        let mut dns = config
            .dns_hints
            .then(|| ProviderSlot::start(&DNS_EVENTS, &session, &sink, Instant::now()));

        // The poller takes over the connections the fallback announced, and closes the ones
        // that ended while neither it nor ETW was watching.
        let mut cookie_poller = CookiePoller::new(
            Arc::clone(&owners.tcp),
            Arc::clone(&owners.udp),
            poll_interval,
            ip_helper.into_announced(),
        );
        let tcpip_owners = &owners.tcpip.feed.owners;
        let mut polls = OwnerPolls::new(Instant::now(), poll_interval);
        let mut reported_cookie_error = false;
        let mut next_loss_poll = Instant::now() + LOSS_POLL_INTERVAL;
        while !stop.is_stop_requested() {
            if let Some(result) = session.processing_result() {
                let detail = match result {
                    Ok(()) => "kernel ETW processing exited unexpectedly".to_owned(),
                    Err(detail) => format!("kernel ETW processing failed: {detail}"),
                };
                return Err(BackendError::new(
                    BackendErrorKind::SessionLost,
                    "windows-kernel-etw",
                    detail,
                ));
            }
            process.poll(&session, &sink, Instant::now());
            if let Some(tcpip) = tcpip.as_mut() {
                tcpip.poll(&session, &sink, Instant::now());
            }
            if let Some(dns) = dns.as_mut() {
                dns.poll(&session, &sink, Instant::now());
            }
            let current = sink.lifecycle_dropped();
            let mut lost = current != dropped;
            dropped = current;
            if Instant::now() >= next_loss_poll {
                if session.report_losses(&sink) {
                    tcpip_owners.reset_endpoints();
                    lost = true;
                }
                next_loss_poll = Instant::now() + LOSS_POLL_INTERVAL;
            }
            if process.enabled && rundown.due(lost, Instant::now()) {
                process_trace::request_rundown(session.name(), &sink);
            }
            let now = Instant::now();
            if let Some((tcp, udp)) = polls.due(
                now,
                tcpip_owners,
                lost,
                reported_cookie_error,
                &cookie_poller,
            ) {
                match cookie_poller.poll(&sink, Timestamp::now(), tcp, udp) {
                    Ok(()) => reported_cookie_error = false,
                    Err(detail) if !reported_cookie_error => {
                        reported_cookie_error = true;
                        sink.emit(BackendEvent::Degraded(DegradeReason::SourceUnavailable {
                            source: "windows-owner-module".to_owned(),
                            detail,
                        }));
                    }
                    Err(_) => {}
                }
            }
            let deadline = polls.next.min(next_loss_poll);
            stop.wait_deadline(deadline);
        }

        drop(tcpip);
        session
            .stop()
            .map_err(|error| error.into_backend_error("kernel ETW"))
    }
}

/// Check for activity at the configured cadence. Only verified, quiet
/// protocols can skip a poll.
struct OwnerPolls {
    interval: Duration,
    quiet: Duration,
    next: Instant,
    tcp_by: Instant,
    udp_by: Instant,
    verified: bool,
}

impl OwnerPolls {
    fn new(now: Instant, interval: Duration) -> Self {
        Self {
            interval,
            quiet: interval.max(owner_module::TCP_COUNT_TTL),
            next: now,
            tcp_by: now,
            udp_by: now,
            verified: false,
        }
    }

    /// Which tables, TCP's and UDP's, to read at `now`, or `None` until the next check. A
    /// table not to be read has had no activity since the last check, and so is current.
    fn due(
        &mut self,
        now: Instant,
        owners: &TcpipOwners,
        lost: bool,
        retry: bool,
        poller: &CookiePoller,
    ) -> Option<(bool, bool)> {
        let verified = owners.verified();
        let reset = lost || verified != self.verified;
        if !reset && now < self.next {
            return None;
        }
        self.verified = verified;
        let both = reset || !verified || retry;
        let check = |protocol, by: &mut Instant, pending| {
            // Clear before reading, so a concurrent event remains pending.
            let active = owners.take_activity(protocol);
            let due = both || active || pending || now >= *by;
            if due {
                *by = now + self.quiet;
            }
            due
        };
        let tcp = check(Protocol::Tcp, &mut self.tcp_by, poller.pending_tcp());
        let udp = check(Protocol::Udp, &mut self.udp_by, poller.pending_udp());
        self.next = (now + self.interval).min(self.tcp_by).min(self.udp_by);
        Some((tcp, udp))
    }
}

/// Where the providers of a session are enabled and disabled: the running session, or a
/// test's stand-in for one.
trait Providers {
    /// Enables `provider`. A failure is reported as `label`'s.
    fn enable(&self, label: &str, provider: &ManifestProvider) -> Result<(), BackendError>;
    fn disable(&self, provider: &ManifestProvider);
}

impl Providers for RunningTrace {
    /// When no more sessions can enable the provider, it stops the sessions dead collectors
    /// left behind and tries once more.
    fn enable(&self, label: &str, provider: &ManifestProvider) -> Result<(), BackendError> {
        start_sweeping_orphans(label, || session::enable(self.name(), provider))
    }

    fn disable(&self, provider: &ManifestProvider) {
        session::disable(self.name(), provider);
    }
}

/// A provider whose events the session goes on without when ETW refuses it, and how that is
/// reported.
struct ProviderKind {
    provider: &'static ManifestProvider,
    /// What its events are called in the detail of a report.
    label: &'static str,
    /// The backend a refusal is reported under (see [`BackendError::degrade_reason`]).
    backend: &'static str,
    /// Whether every refused retry is reported, or only the first refusal.
    report_refused_retries: bool,
}

const PROCESS_EVENTS: ProviderKind = ProviderKind {
    provider: &PROCESS,
    label: "process image ETW",
    backend: "windows-process-image",
    report_refused_retries: false,
};

const DNS_EVENTS: ProviderKind = ProviderKind {
    provider: &DNS_CLIENT,
    label: "DNS-Client ETW",
    backend: "windows-etw",
    report_refused_retries: true,
};

/// A provider of the session, enabled at once or, when ETW refused, on a retry schedule: a
/// second after, then twice as long after each refusal, up to five seconds. The session goes
/// on counting bytes meanwhile.
struct ProviderSlot {
    kind: &'static ProviderKind,
    enabled: bool,
    retry: RetrySchedule,
}

impl ProviderSlot {
    /// Enables the provider with `providers` at `now`, and reports a refusal.
    fn start(
        kind: &'static ProviderKind,
        providers: &impl Providers,
        sink: &EventSink,
        now: Instant,
    ) -> Self {
        let mut slot = Self {
            kind,
            enabled: false,
            retry: RetrySchedule::new(Duration::from_secs(1), Duration::from_secs(5)),
        };
        slot.enable(providers, sink, now, true);
        slot
    }

    /// Enables the provider with `providers` when a retry is due at `now`.
    fn poll(&mut self, providers: &impl Providers, sink: &EventSink, now: Instant) {
        if self.retry.due(now) {
            self.enable(providers, sink, now, self.kind.report_refused_retries);
        }
    }

    fn enable(&mut self, providers: &impl Providers, sink: &EventSink, now: Instant, report: bool) {
        match providers.enable(self.kind.label, self.kind.provider) {
            Ok(()) => self.enabled = true,
            Err(error) => {
                if report {
                    sink.emit(BackendEvent::Degraded(
                        error.degrade_reason(self.kind.backend),
                    ));
                }
                self.retry.failed(now);
            }
        }
    }
}

/// Calls `start` until it yields a native source, and polls IP Helper between attempts.
/// Returns the source with the fallback's state, or `None` when stop was requested first.
///
/// A start can fail for reasons that pass: no session slot is free, or a transient ETW
/// error. Snapshot polling covers the gap and gives ETW another chance every
/// `NATIVE_RETRY_INTERVAL`, so one bad start does not cost byte accounting for the life of
/// the daemon. `start` is told whether to report its failure: only the first one is news.
///
/// # Errors
///
/// Returns the error of an IP Helper poll that failed.
fn start_or_poll_ip_helper<T>(
    sink: &EventSink,
    stop: &StopFlag,
    poll_interval: Duration,
    mut start: impl FnMut(bool) -> Option<T>,
) -> Result<Option<(T, IpHelperFallback)>, BackendError> {
    let mut fallback = SnapshotFallback::new(IP_HELPER_SOURCE);
    let mut ip_helper = IpHelperFallback::default();
    loop {
        if let Some(native) = start(!fallback.is_active()) {
            fallback.native_started(sink, stop);
            return Ok(Some((native, ip_helper)));
        }
        match fallback.run(sink, stop, poll_interval, NATIVE_RETRY_INTERVAL, || {
            ip_helper.poll(sink)
        })? {
            FallbackExit::Stopped => return Ok(None),
            FallbackExit::RetryNative => {}
        }
    }
}

impl WindowsBackend {
    /// Starts the ETW session named `name`, whose callbacks share `owners`, then stops the
    /// sessions dead collectors left behind.
    ///
    /// The session starts first. Only its start shows that this process may control
    /// ETW sessions on this system, so nothing is swept before it, except when it fails for
    /// want of a session slot: then the sweep runs, and the start is tried once more if the
    /// sweep stopped anything. After any other failure, an unelevated collector's among
    /// them, nothing is swept.
    ///
    /// Returns `None` when ETW is unavailable; the failure is reported only when `report`.
    /// The session drops the events of flows that stay on this host when `ignore_loopback`.
    fn start_etw(
        &self,
        name: &str,
        sink: &EventSink,
        owners: &SessionOwners,
        ignore_loopback: bool,
        report: bool,
    ) -> Option<RunningTrace> {
        // What a session before this one fell behind by says nothing of this one.
        ETW_CLOCK_LAG.reset();
        let start = || start_session(name, sink, owners, ignore_loopback);
        match start_sweeping_orphans("kernel ETW", start) {
            Ok(session) => {
                // Before the providers are enabled, so that the places orphans take among each
                // one's eight sessions are free.
                sweep_orphaned_sessions();
                Some(session)
            }
            Err(error) => {
                if report {
                    sink.emit(BackendEvent::Degraded(error.degrade_reason(self.name())));
                }
                None
            }
        }
    }
}

/// Returns the number of established TCP connections, IPv4 and IPv6.
///
/// Prefers a fresh owner-module poll sample so a running collector does not
/// issue another table syscall. Stale samples (older than five seconds) and a
/// missing cache fall through to the `OWNER_PID` walker. Walker failure keeps the
/// last-known count and marks it stale; never sampled and walker failure is
/// unavailable, not a valid zero.
///
/// A row counts when its state is established (`TcpState::is_established`) and it
/// names an owning process and both ports. Listeners, handshakes and connections this
/// end has sent its FIN on are skipped.
#[must_use]
pub fn active_socket_count() -> SocketCount {
    owner_module::active_tcp_socket_count()
}

/// The owners in every protocol's owner-module tables, or only in `only`'s, and the
/// protocols whose tables could not be read.
#[must_use]
pub fn socket_owner_scan(only: Option<Protocol>) -> netmetrics_sys::SocketScan {
    owner_module::socket_owner_scan(only)
}
