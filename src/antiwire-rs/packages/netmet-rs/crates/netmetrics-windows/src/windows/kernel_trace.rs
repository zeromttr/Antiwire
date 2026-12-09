//! Kernel provider setup and process/network callback wiring.

use super::network::{
    ConnIdCache, OwnerSources, ProcessAnnouncements, decode_network_event, emit_decoded,
};
use super::session::{
    Buffers, EtwError, KERNEL_TRACE_BUFFER_MB, RunningTrace, report_decode_error_once, start_trace,
};
use super::tcpip_trace::TcpipOwners;
use crate::filetime::{event_unix_ms, filetime_field, filetime_to_unix_ms};
use crate::owner_module::{TcpOwnerSnapshot, UdpOwnerSnapshot};
use crate::process_image::{file_name, resolve_process_image};
use arc_swap::ArcSwap;
use ferrisetw::parser::Parser;
use ferrisetw::provider::{Provider, kernel_providers};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::KernelTrace;
use ferrisetw::{EventRecord, GUID};
use netmetrics_core::{ProcessIdentity, ProcessInfo, Protocol};
use netmetrics_sys::{BackendEvent, EventSink};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const UDP_IP_GUID: &str = "bf3a50c5-a9c9-4988-a005-2df0b7c80f80";

/// State the kernel trace's callbacks share with the rest of the backend.
pub(super) struct KernelTraceState<'a> {
    pub(super) tcp_owners: &'a Arc<ArcSwap<TcpOwnerSnapshot>>,
    pub(super) udp_owners: &'a Arc<ArcSwap<UdpOwnerSnapshot>>,
    pub(super) flow_owners: &'a Arc<Mutex<crate::flow_owner::FlowOwnerCache>>,
    /// Set while the process-image trace reports stops (see [`kernel_process_callback`]).
    pub(super) image_stops: &'a Arc<AtomicBool>,
    /// What the TCPIP source tells the kernel session.
    pub(super) tcpip_owners: &'a Arc<TcpipOwners>,
}

/// Builds the kernel providers and starts the trace.
///
/// Separated from `run` so a retry can construct a fresh set of providers: the builder
/// consumes them, so the first attempt cannot be replayed.
pub(super) fn start_kernel_trace(
    logger_name: &str,
    sink: &EventSink,
    state: &KernelTraceState<'_>,
) -> Result<RunningTrace<KernelTrace>, EtwError> {
    let KernelTraceState {
        tcp_owners,
        udp_owners,
        flow_owners,
        image_stops,
        tcpip_owners,
    } = *state;
    start_trace(
        KernelTrace::new()
            .enable(
                Provider::kernel(&kernel_providers::TCP_IP_PROVIDER)
                    .add_callback(network_callback(
                        Protocol::Tcp,
                        Some(Arc::clone(tcp_owners)),
                        None,
                        flow_owners,
                        tcpip_owners,
                        sink,
                        "windows-kernel-tcpip",
                    ))
                    .build(),
            )
            .enable(
                Provider::kernel(&kernel_providers::KernelProvider::new(
                    GUID::from(UDP_IP_GUID),
                    kernel_providers::TCP_IP_PROVIDER.flags,
                ))
                .add_callback(network_callback(
                    Protocol::Udp,
                    None,
                    Some(Arc::clone(udp_owners)),
                    flow_owners,
                    tcpip_owners,
                    sink,
                    "windows-kernel-udpip",
                ))
                .build(),
            )
            .enable(
                Provider::kernel(&kernel_providers::PROCESS_PROVIDER)
                    .add_callback(kernel_process_callback(sink, image_stops))
                    .build(),
            ),
        logger_name,
        KERNEL_TRACE_BUFFER_MB,
        Buffers::Shared,
        "netmetrics-etw-kernel",
    )
}

/// Decodes `protocol`'s kernel network events into `sink`, owners taken from the table of
/// that protocol.
fn network_callback(
    protocol: Protocol,
    tcp_owners: Option<Arc<ArcSwap<TcpOwnerSnapshot>>>,
    udp_owners: Option<Arc<ArcSwap<UdpOwnerSnapshot>>>,
    flow_owners: &Arc<Mutex<crate::flow_owner::FlowOwnerCache>>,
    tcpip_owners: &Arc<TcpipOwners>,
    sink: &EventSink,
    source: &'static str,
) -> impl FnMut(&EventRecord, &SchemaLocator) + Send + Sync + 'static {
    let owners = OwnerSources {
        tcp: tcp_owners,
        udp: udp_owners,
        flows: Arc::clone(flow_owners),
        tcpip: Arc::clone(tcpip_owners),
    };
    let sink = sink.clone();
    let mut connids = ConnIdCache::default();
    let mut announced = ProcessAnnouncements::default();
    let mut reported = false;
    move |record: &EventRecord, locator: &SchemaLocator| match decode_network_event(
        record,
        locator,
        protocol,
        &owners,
        &mut connids,
    ) {
        Ok(Some(decoded)) => emit_decoded(&sink, decoded, &mut announced),
        Ok(None) => {}
        Err(()) => report_decode_error_once(&sink, &mut reported, source, || {
            format!("event {} version {}", record.event_id(), record.version())
        }),
    }
}

/// Decodes kernel process events. While `image_stops` is set it drops their
/// stops: the process-image trace reports each one with the stopped process's
/// creation time, which tells a stop for an earlier process with a reused PID
/// from one for the current process. These events carry none, so they stand in
/// only while that trace is down.
fn kernel_process_callback(
    sink: &EventSink,
    image_stops: &Arc<AtomicBool>,
) -> impl FnMut(&EventRecord, &SchemaLocator) + Send + Sync + 'static {
    let sink = sink.clone();
    let mut reported = false;
    let image_stops = Arc::clone(image_stops);
    move |record: &EventRecord, locator: &SchemaLocator| match decode_process_event(record, locator)
    {
        Ok(Some(BackendEvent::ProcessStopped { .. })) if image_stops.load(Ordering::Acquire) => {}
        Ok(Some(event)) => {
            sink.emit(event);
        }
        Ok(None) => {}
        Err(()) => report_decode_error_once(&sink, &mut reported, "windows-kernel-process", || {
            format!("event {} version {}", record.event_id(), record.version())
        }),
    }
}

fn decode_process_event(
    record: &EventRecord,
    locator: &SchemaLocator,
) -> Result<Option<BackendEvent>, ()> {
    if !matches!(record.opcode(), 1..=4) {
        return Ok(None);
    }
    let schema = locator.event_schema(record).map_err(|_| ())?;
    let parser = Parser::create(record, &schema);
    let pid = parser
        .try_parse::<u32>("ProcessId")
        .or_else(|_| parser.try_parse::<u32>("PID"))
        .unwrap_or_else(|_| record.process_id());
    let stopped = matches!(record.opcode(), 2 | 4);
    let executable = parser
        .try_parse::<String>("ImageFileName")
        .or_else(|_| parser.try_parse::<String>("ImageName"))
        .unwrap_or_default();
    let created = filetime_field(&parser, "CreateTime");
    let mut identity = ProcessIdentity {
        name: file_name(&executable).to_owned(),
        executable,
        start_ts: created.and_then(filetime_to_unix_ms).unwrap_or(0),
        replaced: false,
        start_key: 0,
    };
    if stopped {
        return Ok(Some(BackendEvent::ProcessStopped {
            pid,
            // The event's own time, in the clock flow events use, not when it was decoded: a
            // stop decoded late must not cover the flows of a process that took the PID since.
            timestamp: event_unix_ms(record),
            identity: identity.is_usable().then_some(identity),
        }));
    }
    if let Some(image) = resolve_process_image(pid, created) {
        file_name(&image.path).clone_into(&mut identity.name);
        identity.executable = image.path;
        identity.start_ts = image.start_unix_ms;
    }
    Ok(Some(BackendEvent::ProcessStarted(ProcessInfo {
        pid,
        identity,
    })))
}
