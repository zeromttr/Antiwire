//! Running as a Windows service: the SCM dispatcher and the status the SCM
//! is told. The `windows_service` crate is reached as `::windows_service`.

use anyhow::{Context, Result};

use crate::daemon::shutdown_signal::service_stop_requested;
use antiwire_platform::crash;

use crate::Cli;
use crate::daemon::{DaemonHost, block_on_bounded, run_daemon};
use ::windows_service::service::{
    ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};

/// Command line, and the data directory it resolves to, captured before the
/// SCM dispatcher takes over.
///
/// `service_main` runs on a thread the SCM owns, and a clap parse failure exits the
/// process outright — which inside `service_main` means exiting without ever having
/// reported a status. Parsing in `crate::run` keeps that failure on the ordinary path.
pub(crate) static SERVICE_CLI: std::sync::OnceLock<(Cli, std::path::PathBuf)> =
    std::sync::OnceLock::new();

pub(crate) fn run_windows_service_mode() -> Result<()> {
    ::windows_service::define_windows_service!(ffi_service_main, service_main);
    ::windows_service::service_dispatcher::start("AntiwireDaemon", ffi_service_main)
        .context("service dispatcher")
}

fn service_main(_arguments: Vec<std::ffi::OsString>) {
    if let Err(e) = run_windows_service() {
        tracing::error!(error = %e, "service failed");
        crash::record_fatal_error(format_args!("service failed: {e:#}"));
    }
}

/// Start budget reported to the SCM. Startup captures adapter DNS, applies the
/// redirect, and installs every persisted firewall rule, none of which is instant.
const SERVICE_START_WAIT_HINT: std::time::Duration = std::time::Duration::from_secs(60);

/// Stop budget reported to the SCM, covering the runtime's teardown: the
/// reverts and the drain together within `SHUTDOWN_DRAIN_TIMEOUT`, then up to
/// `PROCESS_EXIT_BLOCKING_TIMEOUT` for blocking work still running.
///
/// Only honoured for a `Stop`. Once the machine is going down the SCM stops
/// consulting wait hints and applies the system-wide `WaitToKillServiceTimeout`
/// (5s by default) to every service at once, which this teardown cannot fit in.
/// That is what `SERVICE_ACCEPT_PRESHUTDOWN` is for: preshutdown is delivered
/// first, sequentially, while the network stack and the firewall service are
/// still up, and carries its own per-service timeout (`PreshutdownTimeout`,
/// 180s by default) instead of the shared one.
const SERVICE_STOP_WAIT_HINT: std::time::Duration = std::time::Duration::from_secs(30);

/// The controls the service accepts in `state`: a stop, whether from `sc
/// stop` or a machine going down, from the moment it starts until it is
/// stopping.
///
/// Including while it starts. The start redirects DNS early on, and a
/// machine shut down then would otherwise skip the service's preshutdown and
/// kill it with DNS still redirected. A stop that arrives while starting
/// lets the start finish and then stops at once; see `run_daemon`.
fn controls_accepted(state: ServiceState) -> ServiceControlAccept {
    match state {
        ServiceState::StartPending | ServiceState::Running => {
            ServiceControlAccept::STOP
                | ServiceControlAccept::PRESHUTDOWN
                | ServiceControlAccept::SHUTDOWN
        }
        _ => ServiceControlAccept::empty(),
    }
}

/// Tells the SCM the service's state. A stop is reported from the control
/// handler as it arrives, and `Running` is never reported after it.
///
/// `sink` hands a status to the SCM; tests record it instead.
struct StatusReporter<S> {
    sink: S,
    /// The state last reported. Every report is made under this lock, so a
    /// `Running` that races a stop is told to the SCM either before its
    /// `StopPending` or not at all. The handler that takes it waits at most
    /// for one `SetServiceStatus` on another thread, which never waits for
    /// the handler, so it cannot deadlock the way the
    /// [`HandlerEx` remarks](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nc-winsvc-lphandler_function_ex)
    /// warn a lock can.
    last: std::sync::Mutex<ServiceState>,
}

impl<S: Fn(ServiceStatus)> StatusReporter<S> {
    fn new(sink: S) -> Self {
        Self {
            sink,
            last: std::sync::Mutex::new(ServiceState::Stopped),
        }
    }

    fn lock_last(&self) -> std::sync::MutexGuard<'_, ServiceState> {
        self.last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn send(
        &self,
        last: &mut ServiceState,
        state: ServiceState,
        exit_code: ServiceExitCode,
        wait_hint: std::time::Duration,
    ) {
        // A pending state must carry a non-zero checkpoint, and a settled one must not.
        let checkpoint = u32::from(matches!(
            state,
            ServiceState::StartPending | ServiceState::StopPending
        ));
        (self.sink)(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: controls_accepted(state),
            exit_code,
            checkpoint,
            wait_hint,
            process_id: None,
        });
        *last = state;
    }

    fn start_pending(&self) {
        let mut last = self.lock_last();
        self.send(
            &mut last,
            ServiceState::StartPending,
            ServiceExitCode::Win32(0),
            SERVICE_START_WAIT_HINT,
        );
    }

    /// Reports `Running`, unless a stop has already been reported.
    fn running(&self) {
        let mut last = self.lock_last();
        if *last == ServiceState::StartPending {
            self.send(
                &mut last,
                ServiceState::Running,
                ServiceExitCode::Win32(0),
                std::time::Duration::ZERO,
            );
        }
    }

    /// Reports `StopPending` the first time a stop arrives. A stop during the
    /// start lets the start finish first (see `run_daemon`), so it is given
    /// both budgets.
    fn stop_requested(&self) {
        let mut last = self.lock_last();
        let wait_hint = match *last {
            ServiceState::StartPending => SERVICE_START_WAIT_HINT + SERVICE_STOP_WAIT_HINT,
            ServiceState::Running => SERVICE_STOP_WAIT_HINT,
            _ => return,
        };
        self.send(
            &mut last,
            ServiceState::StopPending,
            ServiceExitCode::Win32(0),
            wait_hint,
        );
    }

    fn stopped(&self, exit_code: ServiceExitCode) {
        let mut last = self.lock_last();
        self.send(
            &mut last,
            ServiceState::Stopped,
            exit_code,
            std::time::Duration::ZERO,
        );
    }
}

fn run_windows_service() -> Result<()> {
    use ::windows_service::service::ServiceControl;
    use ::windows_service::service_control_handler::{
        self, ServiceControlHandlerResult, ServiceStatusHandle,
    };
    use std::sync::{Arc, OnceLock};

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // Set as soon as the handler is registered, which is before any status
    // is reported and so before the SCM sends a control.
    let status_handle: Arc<OnceLock<ServiceStatusHandle>> = Arc::new(OnceLock::new());
    let sink_handle = Arc::clone(&status_handle);
    let reporter = Arc::new(StatusReporter::new(move |status: ServiceStatus| {
        let state = status.current_state;
        let Some(handle) = sink_handle.get() else {
            tracing::error!(
                ?state,
                "service status reported before the handler was registered"
            );
            return;
        };
        if let Err(error) = handle.set_service_status(status) {
            tracing::error!(error = %error, ?state, "failed to report service status");
        }
    }));

    let handler_reporter = Arc::clone(&reporter);
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            // All three mean the same thing to this daemon: revert the host and go.
            // Preshutdown is the one that makes the machine-off case survivable —
            // see `SERVICE_STOP_WAIT_HINT` for why Shutdown alone is not enough.
            ServiceControl::Stop | ServiceControl::Preshutdown | ServiceControl::Shutdown => {
                // Reported here, as the stop arrives, rather than when the
                // daemon next looks: a start still in progress, which a stop
                // lets finish, would otherwise leave the SCM waiting with no
                // sign the stop was taken. Teardown drains the DNS restore,
                // the download schedulers and the final flow flush, and the
                // SCM must know that is underway or it times the stop out.
                handler_reporter.stop_requested();
                let _ = shutdown_tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            // Interrogate must be acknowledged; the SCM re-reads status on its own.
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let handle = service_control_handler::register("AntiwireDaemon", event_handler)
        .map_err(|e| anyhow::anyhow!("register handler: {e}"))?;
    let _ = status_handle.set(handle);

    reporter.start_pending();

    let result = (|| -> Result<()> {
        let (cli, data_dir) = SERVICE_CLI
            .get()
            .cloned()
            .context("service command line was not captured before dispatch")?;

        // Bounded, so a stuck native call cannot hold the service in
        // StopPending, and a panic still reaches the `Stopped` report below;
        // see `block_on_bounded`.
        block_on_bounded(run_daemon(
            cli,
            data_dir,
            service_stop_requested(shutdown_rx),
            || reporter.running(),
            DaemonHost::Service,
        ))?
    })();

    // Reported unconditionally, including on a failed start. Without it the SCM waits
    // out its timeout and surfaces error 1053, and `sc stop` hangs — the unclean exit
    // that leaves adapter DNS pointed at the loopback stub.
    let exit_code = match &result {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(error) => {
            tracing::error!(error = %error, "antiwire-daemon exited with an error");
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    reporter.stopped(exit_code);

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const STOPS: ServiceControlAccept = ServiceControlAccept::STOP
        .union(ServiceControlAccept::PRESHUTDOWN)
        .union(ServiceControlAccept::SHUTDOWN);

    /// The regression this guards: a starting service accepted no control,
    /// so a machine shut down mid-start skipped preshutdown and killed it
    /// with DNS still redirected.
    #[test]
    fn a_starting_service_accepts_a_stop() {
        assert_eq!(controls_accepted(ServiceState::StartPending), STOPS);
        assert_eq!(controls_accepted(ServiceState::Running), STOPS);
    }

    #[test]
    fn a_stopping_service_accepts_nothing_more() {
        assert!(controls_accepted(ServiceState::StopPending).is_empty());
        assert!(controls_accepted(ServiceState::Stopped).is_empty());
    }

    /// The statuses a test reporter has sent, in order.
    type Sent = std::sync::Arc<std::sync::Mutex<Vec<ServiceStatus>>>;

    fn recording() -> (StatusReporter<impl Fn(ServiceStatus)>, Sent) {
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = std::sync::Arc::clone(&sent);
        let reporter = StatusReporter::new(move |status| {
            sink.lock().expect("recorded statuses").push(status);
        });
        (reporter, sent)
    }

    fn states(sent: &std::sync::Mutex<Vec<ServiceStatus>>) -> Vec<ServiceState> {
        sent.lock()
            .expect("recorded statuses")
            .iter()
            .map(|status| status.current_state)
            .collect()
    }

    /// The regression this guards: a stop while the gRPC server bound was
    /// seen only after the daemon reported `Running`, so the SCM was told
    /// the service ran after it had been told to stop.
    #[test]
    fn a_stop_during_the_start_is_reported_at_once_and_running_never_after() {
        let (reporter, sent) = recording();
        reporter.start_pending();
        reporter.stop_requested();
        reporter.running();
        reporter.stopped(ServiceExitCode::Win32(0));

        assert_eq!(
            states(&sent),
            [
                ServiceState::StartPending,
                ServiceState::StopPending,
                ServiceState::Stopped
            ]
        );
        let stop = sent.lock().expect("recorded statuses")[1].clone();
        assert_eq!(
            stop.wait_hint,
            SERVICE_START_WAIT_HINT + SERVICE_STOP_WAIT_HINT,
            "the start it lets finish is budgeted too"
        );
        assert_eq!(stop.checkpoint, 1);
    }

    #[test]
    fn a_stop_after_the_start_is_reported_once() {
        let (reporter, sent) = recording();
        reporter.start_pending();
        reporter.running();
        reporter.stop_requested();
        reporter.stop_requested();

        assert_eq!(
            states(&sent),
            [
                ServiceState::StartPending,
                ServiceState::Running,
                ServiceState::StopPending
            ]
        );
        assert_eq!(
            sent.lock().expect("recorded statuses")[2].wait_hint,
            SERVICE_STOP_WAIT_HINT
        );
    }
}
