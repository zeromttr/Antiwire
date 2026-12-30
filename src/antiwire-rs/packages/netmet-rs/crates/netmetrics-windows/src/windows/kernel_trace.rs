//! The collector's session: one system logger that records the kernel's network and process
//! events and, beside them, those of the providers that say whose they are.
//!
//! One session puts all of them in the order they were logged (see `etw_trace_properties`). A
//! process's start is delivered before the connections it makes, a socket's bind before its
//! datagrams, and its close after the last it sent, so whoever reads a flow's events has already read what
//! names its owner. A session "with `EVENT_TRACE_SYSTEM_LOGGER_MODE` ... will receive events
//! from `SystemTraceProvider`"
//! (<https://learn.microsoft.com/windows/win32/etw/logging-mode-constants>). That it can have
//! providers with a manifest enabled too is not said in so many words, so each is enabled on
//! its own once the session runs, and reported when ETW refuses it.

use super::flush::SessionFlusher;
use super::network::{OwnerSources, SeenOwners, decode_network_event};
use super::session::{EtwError, RunningTrace, report_decode_error_once, start_trace};
use super::session_clock::SessionClock;
use super::tcpip_trace::{self, Readers, progress};
use super::{dns_trace, launch_trace, process_trace};
use crate::device_path::DevicePaths;
use crate::owner_module::{TcpOwnerSnapshot, UdpOwnerSnapshot};
use arc_swap::ArcSwap;
use ferrisetw::provider::{Provider, kernel_providers};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::KernelTrace;
use ferrisetw::{EventRecord, GUID};
use netmetrics_core::Protocol;
use netmetrics_sys::EventSink;
use std::sync::Arc;

const UDP_IP_GUID: &str = "bf3a50c5-a9c9-4988-a005-2df0b7c80f80";

/// The owners the session's callbacks share with the rest of the backend.
#[derive(Clone)]
pub(super) struct SessionOwners {
    pub(super) tcp: Arc<ArcSwap<TcpOwnerSnapshot>>,
    pub(super) udp: Arc<ArcSwap<UdpOwnerSnapshot>>,
    /// What TCPIP's events are shown to, and tell the network events.
    pub(super) tcpip: Readers,
}

impl SessionOwners {
    pub(super) fn new() -> Self {
        Self {
            tcp: Arc::default(),
            udp: Arc::default(),
            tcpip: Readers::new(std::process::id()),
        }
    }
}

/// Starts the session named `name`, which drops the events of flows that stay on this host when
/// `ignore_loopback`, and the thread that flushes it on request. It records the kernel's
/// network events, and how processes were started. The other providers have their callbacks
/// here, and record nothing until they are enabled.
///
/// The builder consumes the callbacks, so a retry makes a fresh set.
pub(super) fn start_session(
    name: &str,
    sink: &EventSink,
    owners: &SessionOwners,
    ignore_loopback: bool,
) -> Result<RunningTrace, EtwError> {
    // Read before the session starts, so the rundown of running processes finds the volumes
    // mounted now.
    let paths = DevicePaths::start();
    let (markers, mut progress) = progress::channel(Arc::clone(&owners.tcpip.feed.owners));
    let trace = start_trace(
        |clock| {
            KernelTrace::new()
                .enable(
                    Provider::kernel(&kernel_providers::TCP_IP_PROVIDER)
                        .add_callback(network_callback(
                            Protocol::Tcp,
                            owners,
                            clock,
                            sink,
                            "windows-kernel-tcpip",
                            ignore_loopback,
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
                        owners,
                        clock,
                        sink,
                        "windows-kernel-udpip",
                        ignore_loopback,
                    ))
                    .build(),
                )
                .enable(launch_trace::provider(sink, clock))
                .enable(process_trace::provider(sink, clock, paths))
                .enable(tcpip_trace::provider(sink, clock, &owners.tcpip))
                .enable(markers.provider())
                .enable(dns_trace::provider(sink, clock))
        },
        name,
        "netmetrics-etw",
    )?;
    let flusher = SessionFlusher::start(name, move |session| progress.flush(session));
    Ok(trace.flushed_by(flusher))
}

/// Decodes `protocol`'s kernel network events into `sink`, timed by `clock`, owners taken
/// from the table of that protocol, leaving out the flows that stay on this host when
/// `ignore_loopback`.
fn network_callback(
    protocol: Protocol,
    owners: &SessionOwners,
    clock: &Arc<SessionClock>,
    sink: &EventSink,
    source: &'static str,
    ignore_loopback: bool,
) -> impl FnMut(&EventRecord, &SchemaLocator) + Send + Sync + 'static {
    let owners = OwnerSources {
        tcp: (protocol == Protocol::Tcp).then(|| Arc::clone(&owners.tcp)),
        udp: (protocol == Protocol::Udp).then(|| Arc::clone(&owners.udp)),
        flows: Arc::clone(&owners.tcpip.feed.flow_owners),
        tcpip: Arc::clone(&owners.tcpip.feed.owners),
    };
    let clock = Arc::clone(clock);
    let sink = sink.clone();
    let mut seen = SeenOwners::default();
    let mut reported = false;
    move |record: &EventRecord, locator: &SchemaLocator| match decode_network_event(
        record,
        locator,
        protocol,
        &clock,
        &owners,
        &mut seen,
        ignore_loopback,
    ) {
        Ok(Some(event)) => {
            sink.emit(event);
        }
        Ok(None) => {}
        Err(()) => report_decode_error_once(&sink, &mut reported, source, || {
            format!("event {} version {}", record.event_id(), record.version())
        }),
    }
}
