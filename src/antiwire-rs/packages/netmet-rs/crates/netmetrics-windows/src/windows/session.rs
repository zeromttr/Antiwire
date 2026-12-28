//! ETW session control and listing, and processing worker lifetime.

use super::session_clock::SessionClock;
use ferrisetw::native::{EvntraceNativeError, TraceHandle};
use ferrisetw::trace::{
    LoggingMode, RealTimeTraceTrait, TraceBuilder, TraceError, TraceProperties, TraceTrait,
};
use netmetrics_core::DegradeReason;
use netmetrics_sys::{BackendError, BackendErrorKind, BackendEvent, EventSink, TotalDelta};
use std::mem::offset_of;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread::JoinHandle;
use std::time::Duration;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_NO_SYSTEM_RESOURCES,
    ERROR_PRIVILEGE_NOT_HELD, ERROR_SUCCESS, ERROR_TIMEOUT, WIN32_ERROR,
};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, ControlTraceW, EVENT_CONTROL_CODE_CAPTURE_STATE, EVENT_TRACE_CONTROL,
    EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES, EnableTraceEx2,
    QueryAllTracesW,
};
use windows::core::{GUID, PCWSTR};

pub(super) struct ProcessingWorker {
    receiver: Receiver<Result<(), String>>,
    handle: JoinHandle<()>,
}

impl ProcessingWorker {
    pub(super) fn spawn<T: TraceTrait>(
        trace_handle: TraceHandle,
        name: &str,
    ) -> Result<Self, String> {
        Self::spawn_job(name, move || {
            T::process_from_handle(trace_handle).map_err(|error| format!("{error:?}"))
        })
    }

    pub(super) fn spawn_job(
        name: &str,
        job: impl FnOnce() -> Result<(), String> + Send + 'static,
    ) -> Result<Self, String> {
        let (sender, receiver) = mpsc::channel();
        let handle = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let _ = sender.send(job());
            })
            .map_err(|error| format!("spawning ETW processing worker failed: {error}"))?;
        Ok(Self { receiver, handle })
    }

    pub(super) fn poll(&self) -> Option<Result<(), String>> {
        match self.receiver.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                Some(Err("ETW processing worker disconnected".to_owned()))
            }
        }
    }

    pub(super) fn join(self) -> Result<(), String> {
        self.handle
            .join()
            .map_err(|_| "ETW processing worker panicked".to_owned())
    }
}

/// What an ETW session has failed to deliver since it started: two of the statistics
/// `ControlTrace` writes into `EVENT_TRACE_PROPERTIES` for `EVENT_TRACE_CONTROL_QUERY`
/// (<https://learn.microsoft.com/windows/win32/api/evntrace/ns-evntrace-event_trace_properties>).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct SessionLosses {
    /// `EventsLost`: "the number of events that were not recorded".
    pub(super) events: u32,
    /// `RealTimeBuffersLost`: "the number of buffers that could not be delivered in
    /// real-time to the consumer".
    pub(super) buffers: u32,
}

/// What the session named `name` has lost since it started, or `None` when ETW cannot say,
/// as when no session has that name.
pub(super) fn session_losses(name: &str) -> Option<SessionLosses> {
    control_session_with(name, EVENT_TRACE_CONTROL_QUERY, |properties| {
        SessionLosses {
            events: properties.EventsLost,
            buffers: properties.RealTimeBuffersLost,
        }
    })
    .ok()
}

/// Turns a session's running loss totals into what it lost since the last look.
#[derive(Debug, Default)]
pub(super) struct LossWatch {
    events: TotalDelta<u32>,
    buffers: TotalDelta<u32>,
}

impl LossWatch {
    /// What was lost since the last call: each event not recorded, and one for each buffer
    /// not delivered. ETW does not say how many events a lost buffer held, so this is the
    /// least the session can have lost.
    pub(super) fn since_last(&mut self, losses: SessionLosses) -> u64 {
        self.events
            .since_last(losses.events)
            .saturating_add(self.buffers.since_last(losses.buffers))
    }
}

pub(super) struct RunningTrace<T: TraceTrait> {
    trace: Option<T>,
    worker: Option<ProcessingWorker>,
    /// The session's name, which its statistics are queried by.
    name: String,
    losses: LossWatch,
}

impl<T: TraceTrait> RunningTrace<T> {
    pub(super) fn new(trace: T, worker: ProcessingWorker, name: &str) -> Self {
        Self {
            trace: Some(trace),
            worker: Some(worker),
            name: name.to_owned(),
            losses: LossWatch::default(),
        }
    }

    /// Reports the events the session lost since the last report, and returns whether it
    /// lost any. Whatever they carried is gone: bytes are counted nowhere, and a disconnect
    /// leaves its flow open.
    pub(super) fn report_losses(&mut self, sink: &EventSink) -> bool {
        let Some(losses) = session_losses(&self.name) else {
            return false;
        };
        let dropped = self.losses.since_last(losses);
        if dropped > 0 {
            sink.emit(BackendEvent::Degraded(DegradeReason::BufferOverflow {
                dropped,
            }));
        }
        dropped > 0
    }

    pub(super) fn processing_result(&self) -> Option<Result<(), String>> {
        self.worker.as_ref().and_then(ProcessingWorker::poll)
    }

    pub(super) fn stop(mut self) -> Result<(), EtwError> {
        let stop_result = self
            .trace
            .take()
            .expect("running trace")
            .stop()
            .map_err(EtwError::Native);
        let join_result = self
            .worker
            .take()
            .expect("processing worker")
            .join()
            .map_err(EtwError::Worker);
        stop_result.and(join_result)
    }
}

impl<T: TraceTrait> Drop for RunningTrace<T> {
    fn drop(&mut self) {
        // Optional side channels also need cleanup on a kernel worker error.
        if let Some(trace) = self.trace.take() {
            let _ = trace.stop();
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Why a session did not start or stop: ETW refused, or its processing thread failed.
#[derive(Debug)]
pub(super) enum EtwError {
    Native(TraceError),
    Worker(String),
}

impl EtwError {
    pub(super) fn detail(&self) -> String {
        match self {
            Self::Native(error) => format!("{error:?}"),
            Self::Worker(detail) => detail.clone(),
        }
    }

    /// `PermissionDenied` when ETW refused the caller, read from the error code, and
    /// `SessionLost` for anything else.
    ///
    /// `StartTraceW`, `EnableTraceEx2` and `OpenTraceW` each return `ERROR_ACCESS_DENIED` to a
    /// caller that is not an administrator, a member of the Performance Log Users group, or
    /// a service running as `LocalSystem`, `LocalService` or `NetworkService`
    /// (<https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-starttracew>,
    /// <https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-enabletraceex2>,
    /// <https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-opentracew>).
    /// `ERROR_PRIVILEGE_NOT_HELD`, "a required privilege is not held by the client"
    /// (<https://learn.microsoft.com/windows/win32/debug/system-error-codes--1300-1699->),
    /// is a refusal too. `ferrisetw` 1.2.0 reports the first two calls' failures as an I/O
    /// error holding the `HRESULT` and `OpenTraceW`'s as one holding the Win32 code
    /// (`start_trace`, `enable_provider` and `open_trace` in its `src/native/evntrace.rs`),
    /// so both forms are read. The text of the error is not.
    pub(super) fn kind(&self) -> BackendErrorKind {
        let Self::Native(TraceError::EtwNativeError(EvntraceNativeError::IoError(error))) = self
        else {
            return BackendErrorKind::SessionLost;
        };
        let refused = |code: WIN32_ERROR| {
            error
                .raw_os_error()
                .is_some_and(|raw| raw == code.to_hresult().0 || u32::try_from(raw) == Ok(code.0))
        };
        if refused(ERROR_ACCESS_DENIED) || refused(ERROR_PRIVILEGE_NOT_HELD) {
            BackendErrorKind::PermissionDenied
        } else {
            BackendErrorKind::SessionLost
        }
    }

    /// This failure as the collector reports it, under `source`.
    pub(super) fn into_backend_error(self, source: &str) -> BackendError {
        BackendError::new(self.kind(), source, self.detail())
    }

    /// Whether ETW refused the start for want of a session slot. `StartTraceW` returns
    /// `ERROR_NO_SYSTEM_RESOURCES` when "the maximum number of system loggers (8) has been
    /// reached" or "the maximum number of logging sessions on the system has been
    /// reached", and `EnableTraceEx2` when the start "exceeded the number of trace
    /// sessions that can enable the provider"
    /// (<https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-starttracew>,
    /// <https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-enabletraceex2>).
    ///
    /// `ferrisetw` 1.2.0 reports both as an I/O error holding the `HRESULT`, not the Win32
    /// code (`start_trace` and `enable_provider` in its `src/native/evntrace.rs`).
    pub(super) fn is_out_of_session_slots(&self) -> bool {
        matches!(
            self,
            Self::Native(TraceError::EtwNativeError(EvntraceNativeError::IoError(error)))
                if error.raw_os_error() == Some(ERROR_NO_SYSTEM_RESOURCES.to_hresult().0)
        )
    }
}

/// Starts the session `build` describes, named `name` and given `buffer_mb` of buffers, and
/// a thread named `thread` that processes its events. `build` is given the clock the session
/// will stamp its events by, which its callbacks read their times from.
///
/// A start that fails once ETW knew the name stops the session by that name (see
/// [`failed_start_may_own_session`]), and a thread that does not start stops the session.
pub(super) fn start_trace<T: RealTimeTraceTrait>(
    build: impl FnOnce(&Arc<SessionClock>) -> TraceBuilder<T>,
    name: &str,
    buffer_mb: u32,
    thread: &str,
) -> Result<RunningTrace<T>, EtwError> {
    let clock = Arc::new(SessionClock::starting());
    let (trace, handle) = build(&clock)
        .named(name.to_owned())
        .set_trace_properties(etw_trace_properties(buffer_mb))
        .start()
        .map_err(|error| {
            if failed_start_may_own_session(&error) {
                let _ = stop_session(name);
            }
            EtwError::Native(error)
        })?;
    // The events are decoded on the thread below, so none has been yet.
    clock.started();
    match ProcessingWorker::spawn::<T>(handle, thread) {
        Ok(worker) => Ok(RunningTrace::new(trace, worker, name)),
        Err(detail) => {
            let _ = trace.stop();
            Err(EtwError::Worker(detail))
        }
    }
}

/// Whether a start that failed with `error` may have left a session running under the
/// name it was given, which the caller then stops by that name.
///
/// `ferrisetw` 1.2.0 does not stop a session it started when enabling a provider or
/// opening the trace then fails. A name is this run's alone (see
/// [`crate::session_names`]), so a session that already has it is this run's own too,
/// left by a stop that failed, and stopping it lets the next attempt start. Only a name
/// ETW was never given leaves nothing behind.
pub(super) fn failed_start_may_own_session(error: &TraceError) -> bool {
    !matches!(error, TraceError::InvalidTraceName)
}

/// Buffer memory the kernel network session asks for, in megabytes.
pub(super) const KERNEL_TRACE_BUFFER_MB: u32 = 32;
/// Buffer memory the process, DNS and TCPIP sessions ask for: each carries far fewer events
/// than the kernel network session, which logs every send and receive.
pub(super) const SIDE_TRACE_BUFFER_MB: u32 = KERNEL_TRACE_BUFFER_MB / 4;

/// All sessions use a shared buffer. Process starts and both kinds of markers must
/// reach the consumer in logging order across processors. With a buffer
/// for each CPU, a session delivers each buffer as it fills or is flushed, so the start of
/// a process logged on one CPU can come after a later event logged on another, and the
/// `ProcessEventsReached` the collector's hold waits for would claim a start it has not
/// delivered yet. Microsoft says the mode "can eliminate" events appearing out of order
/// across processors: in one buffer they go out in the order their space was taken. The
/// timestamps are not re-sorted, so two events logged at once on two CPUs can swap by
/// less than a microsecond, which cannot matter here: a start is logged by the creating
/// thread before the child runs, and no child is created, initialised and opens a socket
/// within a millisecond of it, so no flow of the child can fall in between.
/// `EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING` asks for that buffer in a real-time session
/// on Windows 7 and later, older than any Windows this crate supports; see
/// <https://learn.microsoft.com/windows/win32/etw/logging-mode-constants>. It is also
/// ferrisetw's default. It is spelled
/// out so the hold does not rest on a default. The same page advises against it above
/// about 1,000 events a second, which the kernel network session can pass on a busy host.
/// On build 26300 and 24 logical processors, four processes that sent and received 700,000
/// datagrams a second in all, over loopback, as many as they could, lost no event, and the
/// collector was at most two seconds behind when they stopped (`tests/attribution.rs` of
/// `netmetrics`, with `NETMETRICS_ATTRIBUTION_LOAD=4000000`). Monitor event and buffer loss under load. A TCPIP marker cannot confirm
/// ownership when delivery has gaps.
pub(super) fn etw_trace_properties(total_buffer_mb: u32) -> TraceProperties {
    const BUFFER_KB: u32 = 64;
    let min_buffer = total_buffer_mb
        .saturating_mul(1024)
        .div_ceil(BUFFER_KB)
        .clamp(2, 1024);
    TraceProperties {
        buffer_size: BUFFER_KB,
        min_buffer,
        max_buffer: min_buffer.saturating_mul(2).min(1024),
        flush_timer: Duration::from_secs(1),
        log_file_mode: LoggingMode::EVENT_TRACE_REAL_TIME_MODE
            | LoggingMode::EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING,
    }
}

/// Reports, the first time only, that `source`'s session gave a record it could not decode:
/// the record `detail` describes.
pub(super) fn report_decode_error_once(
    sink: &EventSink,
    reported: &mut bool,
    source: &str,
    detail: impl FnOnce() -> String,
) {
    if !std::mem::replace(reported, true) {
        sink.emit(BackendEvent::Degraded(DegradeReason::DecodeError {
            source: source.to_owned(),
            detail: detail(),
        }));
    }
}

/// Characters, terminator included, ETW may write for a session name and for a log file
/// name: "You can use the maximum session name (1024 characters) and maximum log file name
/// (1024 characters) lengths to calculate the buffer size and offsets if not known"
/// (<https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-controltracew>).
const NAME_CHARS: usize = 1024;

/// The buffer `ControlTraceW` and `QueryAllTracesW` fill in: `EVENT_TRACE_PROPERTIES`
/// (<https://learn.microsoft.com/windows/win32/api/evntrace/ns-evntrace-event_trace_properties>),
/// then the session name, then the log file name. "The session name must come before the
/// log file name in memory", and each offset counts bytes "from the start of the
/// structure's allocated memory".
#[repr(C)]
struct TraceQuery {
    properties: EVENT_TRACE_PROPERTIES,
    logger_name: [u16; NAME_CHARS],
    log_file_name: [u16; NAME_CHARS],
}

// ETW is handed a pointer to the properties and writes the names behind them, so the
// properties are first, nothing pads the three fields apart, and the structure is no more
// aligned than its header, whatever the target's pointer width.
const _: () = {
    assert!(align_of::<TraceQuery>() == align_of::<EVENT_TRACE_PROPERTIES>());
    assert!(offset_of!(TraceQuery, properties) == 0);
    assert!(offset_of!(TraceQuery, logger_name) == size_of::<EVENT_TRACE_PROPERTIES>());
    assert!(
        offset_of!(TraceQuery, log_file_name)
            == size_of::<EVENT_TRACE_PROPERTIES>() + size_of::<[u16; NAME_CHARS]>()
    );
    assert!(
        size_of::<TraceQuery>()
            == size_of::<EVENT_TRACE_PROPERTIES>() + 2 * size_of::<[u16; NAME_CHARS]>()
    );
};

/// `bytes` as the `ULONG` ETW takes. It is called only to build constants, so a value that
/// does not fit fails the build.
const fn ulong(bytes: usize) -> u32 {
    assert!(bytes <= u32::MAX as usize);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the assertion above bounds the value"
    )]
    let narrowed = bytes as u32;
    narrowed
}

impl TraceQuery {
    const BYTES: u32 = ulong(size_of::<Self>());
    const LOGGER_NAME_OFFSET: u32 = ulong(offset_of!(Self, logger_name));
    const LOG_FILE_NAME_OFFSET: u32 = ulong(offset_of!(Self, log_file_name));

    /// A zeroed query with the three members set that both calls ask for:
    /// `Wnode.BufferSize`, `LoggerNameOffset` and `LogFileNameOffset`.
    fn new() -> Self {
        let mut query = Self {
            properties: EVENT_TRACE_PROPERTIES::default(),
            logger_name: [0; NAME_CHARS],
            log_file_name: [0; NAME_CHARS],
        };
        query.properties.Wnode.BufferSize = Self::BYTES;
        query.properties.LoggerNameOffset = Self::LOGGER_NAME_OFFSET;
        query.properties.LogFileNameOffset = Self::LOG_FILE_NAME_OFFSET;
        query
    }

    /// The pointer ETW takes. It is made from the whole query, not from the `properties`
    /// field, so it may be used to write the names that follow the properties.
    fn as_properties(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        std::ptr::from_mut(self).cast()
    }

    /// The session name ETW wrote, read at the offset ETW reports. `None` when that offset
    /// is outside the name buffer or odd, or when the name has no terminator or is not
    /// UTF-16: a name that cannot be read is not guessed at.
    fn logger_name(&self) -> Option<String> {
        let offset = self
            .properties
            .LoggerNameOffset
            .checked_sub(Self::LOGGER_NAME_OFFSET)?;
        let offset = usize::try_from(offset).ok()?;
        if offset % size_of::<u16>() != 0 {
            return None;
        }
        let units = self.logger_name.get(offset / size_of::<u16>()..)?;
        let end = units.iter().position(|unit| *unit == 0)?;
        String::from_utf16(&units[..end]).ok()
    }
}

/// How many sessions the first `QueryAllTracesW` call makes room for: 32, the lowest
/// `EtwMaxLoggers` a host can be set to
/// (<https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-starttracew>). On
/// such a host a larger count fails with `ERROR_INVALID_PARAMETER`.
const FIRST_SESSION_CAPACITY: usize = 32;
/// The highest `EtwMaxLoggers`: "Permissible values are 32 through 256".
const MAX_SESSION_CAPACITY: usize = 256;
/// Calls made before giving up. Sessions start between calls, so a count can be stale by
/// the time it is used.
const SESSION_LIST_ATTEMPTS: usize = 4;

/// The names of the running ETW sessions this caller may query.
///
/// `QueryAllTracesW`
/// (<https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-queryalltracesw>)
/// needs no privilege, and returns only what the caller may see. The page names who "can
/// view all tracing sessions": an elevated administrator, a member of the Performance Log
/// Users group, and a service running as one of the built-in service accounts. A session
/// whose name cannot be read is left out.
///
/// # Errors
///
/// Returns the Win32 status when the call fails, and `ERROR_MORE_DATA` when the host runs
/// more sessions than [`MAX_SESSION_CAPACITY`] or keeps starting them between calls.
#[expect(unsafe_code, reason = "calls QueryAllTracesW")]
pub(super) fn list_sessions() -> Result<Vec<String>, u32> {
    let mut capacity = FIRST_SESSION_CAPACITY;
    for _ in 0..SESSION_LIST_ATTEMPTS {
        let mut entries: Vec<TraceQuery> = std::iter::repeat_with(TraceQuery::new)
            .take(capacity)
            .collect();
        let mut pointers: Vec<*mut EVENT_TRACE_PROPERTIES> =
            entries.iter_mut().map(TraceQuery::as_properties).collect();
        let mut running = 0_u32;
        // SAFETY: `pointers` holds one pointer to each query in `entries`, each made from
        // the whole query, so ETW may write the properties and both names of every entry
        // it is given; `Wnode.BufferSize` tells it each entry's size, and the two offsets
        // where the names go. The page asks for those three members and zero elsewhere,
        // which is what `TraceQuery::new` builds. `entries` outlives the call and nothing
        // else refers to it meanwhile. The binding passes `pointers.len()` as the count,
        // which is between 32 and 256. `running` is a live `u32`.
        let status = unsafe { QueryAllTracesW(&mut pointers, &raw mut running) };
        // "Actual number of event tracing sessions started on the computer", which can be
        // more than the entries ETW filled in.
        let running = usize::try_from(running).unwrap_or(usize::MAX);
        if status == ERROR_SUCCESS {
            return Ok(entries
                .iter()
                .take(running.min(capacity))
                .filter_map(TraceQuery::logger_name)
                .collect());
        }
        if status != ERROR_MORE_DATA || running <= capacity || capacity == MAX_SESSION_CAPACITY {
            return Err(status.0);
        }
        capacity = running.min(MAX_SESSION_CAPACITY);
    }
    Err(ERROR_MORE_DATA.0)
}

/// Stops the ETW session named `name` and returns the Win32 status:
/// `ERROR_WMI_INSTANCE_NOT_FOUND` when no session has that name.
pub(super) fn stop_session(name: &str) -> u32 {
    control_session(name, EVENT_TRACE_CONTROL_STOP)
}

/// Sends `control` to the ETW session named `name` and returns the Win32 status.
pub(super) fn control_session(name: &str, control: EVENT_TRACE_CONTROL) -> u32 {
    control_session_with(name, control, |_| ())
        .err()
        .unwrap_or(0)
}

/// How long [`capture_state`] waits for the provider to have logged its state, in
/// milliseconds: far longer than Kernel-Process takes to name a few hundred processes, and
/// short enough not to hold up the backend's loop for long.
const CAPTURE_WAIT_MS: u32 = 1_000;

/// Asks `provider`, enabled in the session named `name`, to log its state now, at `level`
/// and for `keyword`: `EVENT_CONTROL_CODE_CAPTURE_STATE`, which "requests that the
/// provider log its state information"
/// (<https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-enabletraceex2>),
/// such as Kernel-Process's rundown of the running processes, and waits up to
/// [`CAPTURE_WAIT_MS`] until it has: with a timeout, the same page says, the call waits "for the
/// configuration to complete, including waiting for all provider callbacks to complete", and
/// with none it returns at once. So what is written into the session after this returns
/// follows that state. A provider that takes longer still logs it. The session's handle,
/// which ferrisetw keeps private, comes from a query: `Wnode.HistoricalContext` holds it "on
/// output" (<https://learn.microsoft.com/windows/win32/etw/wnode-header>).
///
/// # Errors
///
/// Returns the Win32 status of the query or of the request when either fails.
#[expect(
    unsafe_code,
    reason = "reads the query's union and calls EnableTraceEx2"
)]
pub(super) fn capture_state(
    name: &str,
    provider: &GUID,
    level: u8,
    keyword: u64,
) -> Result<(), u32> {
    let session = control_session_with(name, EVENT_TRACE_CONTROL_QUERY, |properties| {
        // SAFETY: `HistoricalContext` is a `u64` in a union with two `u32`s, so any bits
        // ETW left there read as a valid value.
        unsafe { properties.Wnode.Anonymous1.HistoricalContext }
    })?;
    // SAFETY: `provider` is a live GUID borrowed for the call, and no enable parameters are
    // passed, so ETW reads nothing else of this process. A handle that names no session
    // is refused with an error status; one another session took over since the query,
    // which only this run's stopping its own session allows, gets a rundown it ignores.
    let status = unsafe {
        EnableTraceEx2(
            CONTROLTRACE_HANDLE { Value: session },
            provider,
            EVENT_CONTROL_CODE_CAPTURE_STATE.0,
            level,
            keyword,
            0,
            CAPTURE_WAIT_MS,
            None,
        )
    };
    if status == ERROR_SUCCESS || status == ERROR_TIMEOUT {
        Ok(())
    } else {
        Err(status.0)
    }
}

/// Sends `control` to the ETW session named `name`, and gives `read` the properties and
/// statistics ETW wrote back.
///
/// `ControlTrace`
/// (<https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-controltracew>)
/// takes the session by name when the handle is zero. For a stop, a query or a flush it
/// asks for `Wnode.BufferSize`, `Wnode.Guid` and the two name offsets of a zeroed
/// `EVENT_TRACE_PROPERTIES`, and fills in the rest. The GUID is left zero here, since the
/// session is named: the page does not say that is allowed, and ETW accepts it.
///
/// # Errors
///
/// Returns the Win32 status when the call fails, and `ERROR_INVALID_PARAMETER` without
/// calling ETW when `name` contains a NUL, which would name another session: the one
/// spelled by the characters before it. `read` is not called then.
#[expect(unsafe_code, reason = "calls ControlTraceW")]
fn control_session_with<T>(
    name: &str,
    control: EVENT_TRACE_CONTROL,
    read: impl FnOnce(&EVENT_TRACE_PROPERTIES) -> T,
) -> Result<T, u32> {
    if name.contains('\0') {
        return Err(ERROR_INVALID_PARAMETER.0);
    }
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut query = TraceQuery::new();
    // SAFETY: `wide` is a NUL-terminated UTF-16 string with no NUL inside it, and it
    // outlives the call. The pointer is made from the whole of `query`, which is live,
    // aligned for `EVENT_TRACE_PROPERTIES` and borrowed by nothing else; its
    // `Wnode.BufferSize` is its own size and its two offsets lie inside it, each with room
    // for the 1,024 characters the page gives as the longest name, so ETW writes nothing
    // outside it.
    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(wide.as_ptr()),
            query.as_properties(),
            control,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(status.0);
    }
    Ok(read(&query.properties))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_names::{SessionNames, SessionOwnerId};

    /// A query as ETW leaves it for a session named `name`.
    fn answered(name: &str) -> TraceQuery {
        let mut query = TraceQuery::new();
        for (unit, written) in query.logger_name.iter_mut().zip(name.encode_utf16()) {
            *unit = written;
        }
        query
    }

    #[test]
    fn a_query_asks_for_its_own_size_and_both_names() {
        let query = TraceQuery::new();
        assert_eq!(
            usize::try_from(query.properties.Wnode.BufferSize).expect("a size"),
            size_of::<TraceQuery>()
        );
        assert_eq!(
            usize::try_from(query.properties.LoggerNameOffset).expect("an offset"),
            size_of::<EVENT_TRACE_PROPERTIES>()
        );
        assert_eq!(
            usize::try_from(query.properties.LogFileNameOffset).expect("an offset"),
            size_of::<EVENT_TRACE_PROPERTIES>() + NAME_CHARS * size_of::<u16>()
        );
        assert_eq!(query.logger_name(), Some(String::new()));
    }

    #[test]
    fn a_session_name_is_read_at_the_offset_etw_reports() {
        let mut query = answered("netmetrics-4242-01dc6f3a9b2c4d5e-7-kernel");
        assert_eq!(
            query.logger_name().as_deref(),
            Some("netmetrics-4242-01dc6f3a9b2c4d5e-7-kernel")
        );
        // Four bytes further on is two characters further on.
        query.properties.LoggerNameOffset += 4;
        assert_eq!(
            query.logger_name().as_deref(),
            Some("tmetrics-4242-01dc6f3a9b2c4d5e-7-kernel")
        );
    }

    #[test]
    fn a_session_name_that_cannot_be_read_is_not_guessed_at() {
        let named = || answered("netmetrics-4242-01dc6f3a9b2c4d5e-7-kernel");

        let mut odd = named();
        odd.properties.LoggerNameOffset += 1;
        assert_eq!(odd.logger_name(), None, "an offset between two characters");

        let mut before = named();
        before.properties.LoggerNameOffset -= 2;
        assert_eq!(
            before.logger_name(),
            None,
            "an offset inside the properties"
        );

        let mut zero = named();
        zero.properties.LoggerNameOffset = 0;
        assert_eq!(zero.logger_name(), None);

        let mut log_file = named();
        log_file.properties.LoggerNameOffset = TraceQuery::LOG_FILE_NAME_OFFSET;
        assert_eq!(log_file.logger_name(), None, "an offset past the name");

        let mut beyond = named();
        beyond.properties.LoggerNameOffset = u32::MAX;
        assert_eq!(beyond.logger_name(), None, "an offset past the buffer");

        let mut unterminated = named();
        unterminated.logger_name = [u16::from(b'a'); NAME_CHARS];
        assert_eq!(unterminated.logger_name(), None, "no terminator");

        let mut not_utf16 = named();
        not_utf16.logger_name[0] = 0xd800;
        assert_eq!(not_utf16.logger_name(), None, "an unpaired surrogate");

        let mut longest = named();
        longest.logger_name = [u16::from(b'a'); NAME_CHARS];
        longest.logger_name[NAME_CHARS - 1] = 0;
        assert_eq!(
            longest.logger_name().map(|name| name.len()),
            Some(NAME_CHARS - 1),
            "the longest name ETW allows, with its terminator"
        );
    }

    /// Unelevated, `QueryAllTracesW` succeeds and lists what this user may query, which
    /// can be nothing. Its page documents no failure for a caller without privileges.
    #[test]
    fn sessions_are_listed_without_elevation() {
        let sessions = list_sessions().expect("QueryAllTracesW succeeds for any caller");
        assert!(sessions.len() <= MAX_SESSION_CAPACITY);
        let own = SessionOwnerId::current().expect("this process");
        let unstarted = SessionNames::new(own, u32::MAX);
        for name in &sessions {
            assert!(!name.is_empty(), "a listed session has a name");
            assert!(name.encode_utf16().count() < NAME_CHARS);
            assert_ne!(name, unstarted.kernel(), "nothing started this name");
        }
        println!("{} sessions listed: {sessions:?}", sessions.len());
    }

    #[test]
    fn a_name_with_a_nul_in_it_is_refused_before_etw_sees_it() {
        for name in ["netmetrics\0-other", "\0", "NT Kernel Logger\0"] {
            assert_eq!(
                control_session(name, EVENT_TRACE_CONTROL_QUERY),
                ERROR_INVALID_PARAMETER.0,
                "{name:?}"
            );
            assert_eq!(stop_session(name), ERROR_INVALID_PARAMETER.0, "{name:?}");
            assert_eq!(session_losses(name), None, "{name:?}");
        }
    }

    /// Asking a session that is not running for a provider's state is refused, as stopping
    /// one is, and so is a name with a NUL in it.
    #[test]
    fn capturing_the_state_of_a_session_that_is_not_running_is_refused() {
        use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_WMI_INSTANCE_NOT_FOUND};

        use super::super::process_trace::{PROCESS_GUID, PROCESS_KEYWORD, PROCESS_LEVEL};

        let own = SessionOwnerId::current().expect("this process");
        let unstarted = SessionNames::new(own, u32::MAX);
        let ask = |name| capture_state(name, &PROCESS_GUID, PROCESS_LEVEL, PROCESS_KEYWORD);
        let refused = ask(unstarted.process()).expect_err("no session to ask");
        assert!(
            [ERROR_WMI_INSTANCE_NOT_FOUND.0, ERROR_ACCESS_DENIED.0].contains(&refused),
            "{refused}"
        );
        assert_eq!(ask("a\0b"), Err(ERROR_INVALID_PARAMETER.0));
    }

    #[test]
    fn stopping_a_session_that_is_not_running_is_refused_for_one_of_two_documented_reasons() {
        use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_WMI_INSTANCE_NOT_FOUND};

        let own = SessionOwnerId::current().expect("this process");
        let unstarted = SessionNames::new(own, u32::MAX);
        let status = stop_session(unstarted.process());
        // The `ControlTraceW` page documents both for this call: "The given session is not
        // running", and access denied for a caller who may not control sessions, as an
        // unelevated one may not. It does not say which is checked first. Success, and
        // the errors that mean the query itself was built wrongly
        // (`ERROR_INVALID_PARAMETER`, `ERROR_BAD_LENGTH`), fail this test.
        assert!(
            [ERROR_WMI_INSTANCE_NOT_FOUND.0, ERROR_ACCESS_DENIED.0].contains(&status),
            "stopping a session that is not running returned {status}"
        );
    }
}
