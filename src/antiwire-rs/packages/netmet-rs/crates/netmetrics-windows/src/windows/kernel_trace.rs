//! Kernel provider setup and network callback wiring.

use super::network::{
    ConnIdCache, OwnerSources, ProcessAnnouncements, decode_network_event, emit_decoded,
};
use super::session::{
    Buffers, EtwError, KERNEL_TRACE_BUFFER_MB, RunningTrace, report_decode_error_once, start_trace,
};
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

/// Builds the kernel providers and starts the trace.
///
/// Separated from `run` so a retry can construct a fresh set of providers: the builder
/// consumes them, so the first attempt cannot be replayed.
pub(super) fn start_kernel_trace(
    logger_name: &str,
    sink: &EventSink,
    owners: &KernelTraceOwners<'_>,
) -> Result<RunningTrace<KernelTrace>, EtwError> {
    let KernelTraceOwners {
        tcp: tcp_owners,
        udp: udp_owners,
        flows: flow_owners,
        tcpip: tcpip_owners,
    } = *owners;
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
