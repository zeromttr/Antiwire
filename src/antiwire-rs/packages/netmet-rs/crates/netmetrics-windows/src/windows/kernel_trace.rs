//! Kernel provider setup and network callback wiring.

use super::network::{OwnerSources, SeenOwners, decode_network_event};
use super::session::{
    EtwError, KERNEL_TRACE_BUFFER_MB, RunningTrace, report_decode_error_once, start_trace,
};
use super::session_clock::SessionClock;
use super::tcpip_trace::TcpipOwners;
use crate::owner_module::{TcpOwnerSnapshot, UdpOwnerSnapshot};
use arc_swap::ArcSwap;
use ferrisetw::provider::{Provider, kernel_providers};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::KernelTrace;
use ferrisetw::{EventRecord, GUID};
use netmetrics_core::Protocol;
use netmetrics_sys::EventSink;
use std::sync::{Arc, Mutex};

const UDP_IP_GUID: &str = "bf3a50c5-a9c9-4988-a005-2df0b7c80f80";

/// The owners the kernel trace's callbacks share with the rest of the backend.
pub(super) struct KernelTraceOwners<'a> {
    pub(super) tcp: &'a Arc<ArcSwap<TcpOwnerSnapshot>>,
    pub(super) udp: &'a Arc<ArcSwap<UdpOwnerSnapshot>>,
    pub(super) flows: &'a Arc<Mutex<crate::flow_owner::FlowOwnerCache>>,
    /// What the TCPIP source tells the kernel session.
    pub(super) tcpip: &'a Arc<TcpipOwners>,
}

/// Builds the kernel providers and starts the trace, which drops the events of flows that
/// stay on this host when `ignore_loopback`.
///
/// Separated from `run` so a retry can construct a fresh set of providers: the builder
/// consumes them, so the first attempt cannot be replayed.
pub(super) fn start_kernel_trace(
    logger_name: &str,
    sink: &EventSink,
    owners: &KernelTraceOwners<'_>,
    ignore_loopback: bool,
) -> Result<RunningTrace<KernelTrace>, EtwError> {
    start_trace(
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
        },
        logger_name,
        KERNEL_TRACE_BUFFER_MB,
        "netmetrics-etw-kernel",
    )
}

/// Decodes `protocol`'s kernel network events into `sink`, timed by `clock`, owners taken
/// from the table of that protocol, leaving out the flows that stay on this host when
/// `ignore_loopback`.
fn network_callback(
    protocol: Protocol,
    owners: &KernelTraceOwners<'_>,
    clock: &Arc<SessionClock>,
    sink: &EventSink,
    source: &'static str,
    ignore_loopback: bool,
) -> impl FnMut(&EventRecord, &SchemaLocator) + Send + Sync + 'static {
    let owners = OwnerSources {
        tcp: (protocol == Protocol::Tcp).then(|| Arc::clone(owners.tcp)),
        udp: (protocol == Protocol::Udp).then(|| Arc::clone(owners.udp)),
        flows: Arc::clone(owners.flows),
        tcpip: Arc::clone(owners.tcpip),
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
