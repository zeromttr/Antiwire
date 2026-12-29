//! Collector lifecycle, retries, and polling for the Windows ETW backend.

use crate::owner_module::{self, CookiePoller, TcpOwnerSnapshot, UdpOwnerSnapshot};
use crate::retry::RetrySchedule;
use crate::session_names::{SessionNames, SessionOwnerId};
use arc_swap::ArcSwap;
use dns_trace::start_dns_trace;
use fallback::{IP_HELPER_SOURCE, IpHelperFallback};
use ferrisetw::trace::KernelTrace;
use flush::FlushedTrace;
use kernel_trace::{KernelTraceOwners, start_kernel_trace};
use netmetrics_core::{DegradeReason, Protocol, SocketCount, Timestamp};
use netmetrics_sys::{
    Backend, BackendConfig, BackendError, BackendErrorKind, BackendEvent, EventSink, FallbackExit,
    NATIVE_RETRY_INTERVAL, SnapshotFallback, StopFlag,
};
use network::ETW_CLOCK_LAG;
use orphan_sweep::{start_sweeping_orphans, sweep_orphaned_sessions};
use session::RunningTrace;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tcpip_trace::{OwnerFeed, TcpipOwners, TcpipSource};

mod dns_trace;
mod fallback;
mod flush;
mod kernel_trace;
mod marker;
mod network;
mod orphan_sweep;
mod process_trace;
mod session;
mod session_clock;
mod tcpip_trace;
#[cfg(test)]
mod tests;

pub use flush::{
    dns_event_flush_stats, request_dns_event_flush, request_process_event_flush,
    request_tcpip_event_flush,
};
pub use network::etw_clock_lag;

/// How often each running ETW session is asked what it has lost.
const LOSS_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// How long a new flow is held for its process's start. The kernel and process sessions
/// are delivered apart, each on its own timer, so a flow can arrive before the start of
/// the process that opened it; the process session is flushed on request meanwhile.
const OWNER_HOLD: Duration = Duration::from_millis(300);

/// Kernel TCP/IP, process, and optional DNS-Client ETW collector.
#[derive(Debug, Default)]
pub struct WindowsBackend;

impl Backend for WindowsBackend {
    fn name(&self) -> &'static str {
        "windows-etw"
    }

    fn owner_hold(&self) -> Option<Duration> {
        Some(OWNER_HOLD)
    }

    #[allow(clippy::too_many_lines)]
    fn run(
        &mut self,
        config: &BackendConfig,
        sink: EventSink,
        stop: StopFlag,
    ) -> Result<(), BackendError> {
        // ETW session names are global, so this run's sessions are named after this process
        // and this run: no other collector, here or in another process, has the same names.
        // The names are taken once, so a retry below uses the name its last attempt used.
        let Some(owner) = SessionOwnerId::current() else {
            return Err(BackendError::new(
                BackendErrorKind::Unavailable,
                "windows-etw-session",
                "this process's creation time cannot be read, so its ETW sessions cannot be named",
            ));
        };
        let names = SessionNames::for_run(owner);
        let poll_interval = Duration::from_millis(config.poll_interval_ms.max(250));
        let Some((etw, ip_helper)) =
            start_or_poll_ip_helper(&sink, &stop, poll_interval, |report| {
                self.start_etw(&names, &sink, config.ignore_loopback, report)
            })?
        else {
            return Ok(());
        };
        let EtwStart {
            mut kernel_trace,
            tcp_owners,
            udp_owners,
            flow_owners,
            tcpip_owners,
        } = etw;

        let tcpip_feed = OwnerFeed::new(Arc::clone(&tcpip_owners), flow_owners);

        // Read before the process session starts, whose first events are a rundown of every
        // running process: a start the queue had no room for then is a loss that asks for
        // another rundown, as one later is.
        let mut dropped = sink.lifecycle_dropped();
        let mut resync = process_trace::Resync::new(dropped);
        let start_process = || process_trace::start(names.process(), &sink);
        let mut process_trace =
            SideTrace::start(&PROCESS_IMAGE, &sink, Instant::now(), start_process);
        let mut tcpip =
            TcpipSource::for_this_system(names.tcpip(), &sink, Instant::now(), tcpip_feed);

        let start_dns = || start_dns_trace(names.dns(), &sink);
        let mut dns_trace = config
            .dns_hints
            .then(|| SideTrace::start(&DNS_CLIENT, &sink, Instant::now(), start_dns));

        // The poller takes over the connections the fallback announced, and closes the ones
        // that ended while neither it nor ETW was watching.
        let mut cookie_poller = CookiePoller::new(
            tcp_owners,
            udp_owners,
            poll_interval,
            ip_helper.into_announced(),
        );
        let mut polls = OwnerPolls::new(Instant::now(), poll_interval);
        let mut reported_cookie_error = false;
        let mut next_loss_poll = Instant::now() + LOSS_POLL_INTERVAL;
        while !stop.is_stop_requested() {
            process_trace.poll(&sink, Instant::now(), start_process);
            if let Some(tcpip) = tcpip.as_mut() {
                tcpip.poll(names.tcpip(), &sink, Instant::now());
            }
            if let Some(result) = kernel_trace.processing_result() {
                let detail = match result {
                    Ok(()) => "kernel ETW processing exited unexpectedly".to_owned(),
                    Err(detail) => format!("kernel ETW processing failed: {detail}"),
                };
                let _ = kernel_trace.stop();
                return Err(BackendError::new(
                    BackendErrorKind::SessionLost,
                    "windows-kernel-etw",
                    detail,
                ));
            }
            if let Some(trace) = dns_trace.as_mut() {
                trace.poll(&sink, Instant::now(), start_dns);
            }
            let current = sink.lifecycle_dropped();
            let mut lost = current != dropped;
            dropped = current;
            if Instant::now() >= next_loss_poll {
                lost |= kernel_trace.report_losses(&sink);
                let process_lost = process_trace.report_losses(&sink);
                if let Some(trace) = dns_trace.as_mut() {
                    trace.report_losses(&sink);
                }
                if let Some(tcpip) = tcpip.as_mut() {
                    lost |= tcpip.report_losses(&sink);
                }
                // A trace that is down is asked for its rundown when it starts again.
                if resync.due(sink.lifecycle_dropped(), process_lost, Instant::now())
                    && process_trace.is_running()
                {
                    process_trace::request_rundown(names.process(), &sink);
                }
                next_loss_poll = Instant::now() + LOSS_POLL_INTERVAL;
            }
            let now = Instant::now();
            if let Some((tcp, udp)) = polls.due(
                now,
                &tcpip_owners,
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
        drop(dns_trace);
        drop(process_trace);
        kernel_trace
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

/// How a trace that runs beside the kernel one is reported.
struct SideTraceKind {
    /// What the trace is called in the detail of a report.
    label: &'static str,
    /// The source an early end is reported under.
    source: &'static str,
    /// The backend a failed start is reported under (see [`BackendError::degrade_reason`]).
    backend: &'static str,
    /// Whether every failed restart is reported, or only the first failure.
    report_failed_restarts: bool,
}

const PROCESS_IMAGE: SideTraceKind = SideTraceKind {
    label: "process image ETW",
    source: "windows-process-image",
    backend: "windows-process-image",
    report_failed_restarts: false,
};

const DNS_CLIENT: SideTraceKind = SideTraceKind {
    label: "DNS-Client ETW",
    source: "windows-dns-client",
    backend: "windows-etw",
    report_failed_restarts: true,
};

/// When a side trace that failed or ended is started again: a second after, then twice as
/// long after each failed start, up to five seconds.
fn side_trace_retry() -> RetrySchedule {
    RetrySchedule::new(Duration::from_secs(1), Duration::from_secs(5))
}

/// What the collector does with a trace it runs beside the kernel one.
trait SideSession {
    fn processing_result(&self) -> Option<Result<(), String>>;
    /// Reports what the session lost since the last report, and returns whether it lost any.
    fn report_losses(&mut self, sink: &EventSink) -> bool;
}

impl SideSession for FlushedTrace {
    fn processing_result(&self) -> Option<Result<(), String>> {
        self.trace.processing_result()
    }

    fn report_losses(&mut self, sink: &EventSink) -> bool {
        self.trace.report_losses(sink)
    }
}

/// A trace the collector runs beside the kernel one. The kernel trace goes on counting bytes
/// while it is down, and it is started again on a retry schedule when it fails or ends.
/// Dropping the slot stops the trace.
struct SideTrace<T> {
    kind: &'static SideTraceKind,
    trace: Option<T>,
    retry: RetrySchedule,
}

impl<T: SideSession> SideTrace<T> {
    /// Starts the trace with `start` at `now`, and reports a failure.
    fn start(
        kind: &'static SideTraceKind,
        sink: &EventSink,
        now: Instant,
        start: impl FnOnce() -> Result<T, BackendError>,
    ) -> Self {
        let mut slot = Self {
            kind,
            trace: None,
            retry: side_trace_retry(),
        };
        slot.attempt(sink, now, start, true);
        slot
    }

    /// Stops a trace whose processing ended and reports it, and starts the trace again with
    /// `start` when a retry is due at `now`.
    fn poll(
        &mut self,
        sink: &EventSink,
        now: Instant,
        start: impl FnOnce() -> Result<T, BackendError>,
    ) {
        if let Some(result) = self.trace.as_ref().and_then(T::processing_result) {
            let label = self.kind.label;
            let detail = match result {
                Ok(()) => format!("{label} processing exited unexpectedly"),
                Err(detail) => format!("{label} processing failed: {detail}"),
            };
            self.trace = None;
            sink.emit(BackendEvent::Degraded(DegradeReason::SourceUnavailable {
                source: self.kind.source.to_owned(),
                detail,
            }));
            self.retry.failed(now);
        }
        if self.trace.is_none() && self.retry.due(now) {
            self.attempt(sink, now, start, self.kind.report_failed_restarts);
        }
    }

    fn attempt(
        &mut self,
        sink: &EventSink,
        now: Instant,
        start: impl FnOnce() -> Result<T, BackendError>,
        report: bool,
    ) {
        match start() {
            Ok(trace) => {
                self.trace = Some(trace);
                self.retry = side_trace_retry();
            }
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

    /// Whether the trace runs: it started, and its end has not been seen.
    fn is_running(&self) -> bool {
        self.trace.is_some()
    }

    /// Reports what the running trace lost, and returns whether it lost any.
    fn report_losses(&mut self, sink: &EventSink) -> bool {
        self.trace
            .as_mut()
            .is_some_and(|trace| trace.report_losses(sink))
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

/// A started kernel ETW session and the owner state its callbacks share.
struct EtwStart {
    kernel_trace: RunningTrace<KernelTrace>,
    tcp_owners: Arc<ArcSwap<TcpOwnerSnapshot>>,
    udp_owners: Arc<ArcSwap<UdpOwnerSnapshot>>,
    flow_owners: Arc<Mutex<crate::flow_owner::FlowOwnerCache>>,
    /// What the TCPIP source tells the kernel session (see [`OwnerFeed`]).
    tcpip_owners: Arc<TcpipOwners>,
}

impl WindowsBackend {
    /// Starts kernel ETW, then stops the sessions dead collectors left behind.
    ///
    /// The kernel session starts first. Only its start shows that this process may control
    /// ETW sessions on this system, so nothing is swept before it, except when it fails for
    /// want of a session slot: then the sweep runs, and the start is tried once more if the
    /// sweep stopped anything. After any other failure, an unelevated collector's among
    /// them, nothing is swept.
    ///
    /// Returns `None` when ETW is unavailable; the failure is reported only when `report`.
    /// The kernel session drops the events of flows that stay on this host when
    /// `ignore_loopback`.
    fn start_etw(
        &self,
        names: &SessionNames,
        sink: &EventSink,
        ignore_loopback: bool,
        report: bool,
    ) -> Option<EtwStart> {
        let degraded = |reason: DegradeReason| {
            if report {
                sink.emit(BackendEvent::Degraded(reason));
            }
        };
        let tcp_owners = Arc::new(ArcSwap::from_pointee(TcpOwnerSnapshot::default()));
        let udp_owners = Arc::new(ArcSwap::from_pointee(UdpOwnerSnapshot::default()));
        let flow_owners = Arc::new(Mutex::new(crate::flow_owner::FlowOwnerCache::default()));
        let tcpip_owners = Arc::new(TcpipOwners::default());
        // What a session before this one fell behind by says nothing of this one.
        ETW_CLOCK_LAG.reset();
        let owners = KernelTraceOwners {
            tcp: &tcp_owners,
            udp: &udp_owners,
            flows: &flow_owners,
            tcpip: &tcpip_owners,
        };
        let start = || start_kernel_trace(names.kernel(), sink, &owners, ignore_loopback);
        let kernel_trace = match start_sweeping_orphans("kernel ETW", start) {
            Ok(trace) => trace,
            Err(error) => {
                degraded(error.degrade_reason(self.name()));
                return None;
            }
        };
        // Before the process and DNS sessions start, so the slots orphans hold are free for
        // them.
        sweep_orphaned_sessions();
        Some(EtwStart {
            kernel_trace,
            tcp_owners,
            udp_owners,
            flow_owners,
            tcpip_owners,
        })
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
