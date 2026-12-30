//! eBPF ring processing, process lifecycle updates, and procfs reconciliation.

use super::StartFailure;
use super::procfs::ProcfsListing;
use aya::maps::{Array, Map, MapData, RingBuf};
use aya::{Ebpf, EbpfLoader};
use netmetrics_core::{ATTRIBUTION, AttributionCounters, DegradeReason, Timestamp};
use netmetrics_sys::endpoint_owner::{ClockSample, EndpointOwnerSource};
use netmetrics_sys::{
    BackendError, BackendErrorKind, BackendEvent, EventSink, StopFlag, TotalDelta, WireFlowKind,
    WireFlowRecord, WireRecord,
};
use std::error::Error;
use std::io;
use std::iter;
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;
use std::time::{Duration, Instant};

mod probes;
mod processes;
mod reported_owners;
use probes::{CapabilityMatrix, attach_probes, loader_error};
use processes::Processes;
use reported_owners::ReportedOwners;

const RING_DRAIN_BUDGET: usize = 1_024;
/// Longest wait for ring data before the stop flag is checked again.
const MAX_RING_WAIT: Duration = Duration::from_millis(250);

/// The object's programs attached to the kernel, the maps the reader drains, and the endpoint
/// owners it publishes.
///
/// Dropping it releases all of them: Aya unloads each program and detaches its links when the
/// program is dropped, and closes each map's descriptor with the map. The object pins
/// nothing, so nothing outlives it.
pub(super) struct Probes {
    owners: Option<EndpointOwnerSource>,
    programs: Ebpf,
    ring: RingBuf<MapData>,
    diagnostics: Array<MapData, u64>,
    /// The programs' count of records the ring had no room for.
    lost_records: Array<MapData, u64>,
    capabilities: CapabilityMatrix,
}

/// Loads `object` and attaches its programs.
///
/// A failed start releases whatever it had taken, as dropping [`Probes`] does.
pub(super) fn start(object: &Path, sink: &EventSink) -> Result<Probes, StartFailure> {
    use std::os::unix::fs::MetadataExt as _;

    // The programs take a task's PID from the kernel, which numbers it in the initial PID
    // namespace. Inside another one, as in a container or WSL, `/proc` lists the same task
    // under a different number (`pid_namespaces(7)`), so every PID in a record would name the
    // wrong process or none. Given this process's namespace as `bpf_get_ns_current_pid_tgid()`
    // names one, the device and inode of its `/proc/<pid>/ns/pid` file (bpf-helpers(7)), the
    // programs report the PID it uses instead. In the initial namespace, where the two numbers
    // agree, and when the file cannot be read, they keep the kernel's PIDs.
    let namespace = std::fs::metadata("/proc/self/ns/pid")
        .ok()
        .filter(|metadata| metadata.ino() != INITIAL_PID_NAMESPACE_INODE)
        .map(|metadata| (metadata.dev(), metadata.ino()));
    let mut loader = EbpfLoader::new();
    if let Some((device, inode)) = &namespace {
        loader
            .override_global("LOADER_PIDNS_DEV", device, true)
            .override_global("LOADER_PIDNS_INO", inode, true);
    }
    let mut programs = loader.load_file(object).map_err(|error| StartFailure {
        passes: passes(&error),
        error: BackendError::new(
            BackendErrorKind::Unavailable,
            "aya-loader",
            error.to_string(),
        ),
    })?;
    // From here on the start fails only when no byte-accounting group loads and attaches, or
    // the object lacks a map: the object does not fit this kernel, and will not until one of
    // them changes. A cause that passes fails only the programs it hits, so it fails the
    // start only by hitting every byte-accounting group at once, which is taken to repeat.
    let repeats = |error| StartFailure {
        error,
        passes: false,
    };
    let capabilities = attach_probes(&mut programs, sink);
    if !capabilities.has_byte_accounting() {
        return Err(repeats(loader_error(
            "no viable eBPF byte-accounting capability group".to_owned(),
        )));
    }
    // Owner records come from the connect, accept and send entry probes. Without the send
    // probes, byte records alone would let a lookup return the previous owner of a reused
    // port, so publish nothing and leave lookups `Unavailable`.
    let owners_supported = capabilities.tcp_send && capabilities.udp_send;
    if !owners_supported {
        sink.emit(BackendEvent::Degraded(DegradeReason::SourceUnavailable {
            source: "linux-ebpf-endpoint-owner".to_owned(),
            detail: "TCP and UDP send probes are both required".to_owned(),
        }));
    }
    let events = programs
        .take_map("EVENTS")
        .ok_or_else(|| loader_error("BPF object does not contain an EVENTS ring buffer".to_owned()))
        .map_err(repeats)?;
    // Lookups ask the ring itself whether the reader has taken every record. Without a
    // descriptor of their own for it, they go by how long the reader has waited.
    let lookups_ring = match &events {
        Map::RingBuf(data) => data.fd().as_fd().try_clone_to_owned().ok(),
        _ => None,
    };
    let ring = RingBuf::try_from(events)
        .map_err(|error| {
            BackendError::new(
                BackendErrorKind::Unavailable,
                "aya-ringbuf",
                error.to_string(),
            )
        })
        .map_err(repeats)?;
    let diagnostics = take_counters(&mut programs, "SEND_DIAGNOSTICS").map_err(repeats)?;
    let lost_records = take_counters(&mut programs, "LOST_RECORDS").map_err(repeats)?;
    Ok(Probes {
        owners: owners_supported.then(|| {
            lookups_ring.map_or_else(EndpointOwnerSource::default, EndpointOwnerSource::reading)
        }),
        programs,
        ring,
        diagnostics,
        lost_records,
        capabilities,
    })
}

/// Inode of the initial PID namespace, `PROC_PID_INIT_INO` in the kernel's
/// `include/linux/proc_ns.h`. It is fixed, unlike that of every namespace created later.
const INITIAL_PID_NAMESPACE_INODE: u64 = 0xEFFF_FFFC;

/// Whether a load that failed with `error` could succeed with the same object: `bpf(2)` says
/// `ENOMEM` is a lack of memory, and `EAGAIN`, from `BPF_PROG_LOAD`, a verification a pending
/// signal interrupted, which the caller should try again. Every other cause it documents, from
/// a missing privilege (`EPERM`) to a rejected program (`EACCES`, `EINVAL`, `E2BIG`), repeats.
/// Aya keeps the system call's error as the source of its own.
fn passes(error: &(dyn Error + 'static)) -> bool {
    iter::successors(Some(error), |&error| error.source()).any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error)
            .is_some_and(|code| code == libc::ENOMEM || code == libc::EAGAIN)
    })
}

/// Reads `probes`' ring until stop is requested.
///
/// Nothing else ends it. `RingBuf::next` reads shared memory and only says whether a record
/// is waiting, a failed `poll` only ends a wait early, an undecodable record is reported and
/// skipped, and a reconciliation that fails is reported and tried again.
///
/// It starts by reconciling `listing`, which holds what the procfs fallback last listed when
/// it ran: a connection the fallback announced is not announced again, one that has gone is
/// closed, and the rest close as any connection does on eBPF. The processes the fallback
/// reported are kept current from then on, and swept at once: one that exited before the
/// probes were attached has no exit record to come.
///
/// The process table is swept again whenever the ring lost records or the queue had no
/// room for a lifecycle event, either of which may have been an exit or a stop.
pub(super) fn read(
    probes: Probes,
    listing: &mut ProcfsListing,
    interval: Duration,
    sink: &EventSink,
    stop: &StopFlag,
) {
    let Probes {
        owners,
        programs,
        mut ring,
        diagnostics,
        lost_records,
        capabilities,
    } = probes;
    let mut lost = TotalDelta::default();
    let mut processes = Processes::adopting(
        listing.take_processes(),
        !capabilities.needs_process_sweep(),
    );
    processes.sweep(sink);
    let mut next_process_sweep = Instant::now();
    let mut lifecycle_lost = sink.lifecycle_dropped();
    let mut reported_owners = ReportedOwners::default();
    let mut reported_decode_error = false;
    let mut reported_send_context_loss = false;
    let mut next_diagnostic_poll = Instant::now();
    report_reconciliation(sink, listing.reconcile(sink));
    let mut next_reconciliation = Instant::now() + interval;

    'reading: while !stop.is_stop_requested() {
        if let Some(owners) = &owners {
            owners.processing();
        }
        let mut clock = BatchClock::read();
        let mut received = 0;
        while received < RING_DRAIN_BUDGET {
            if stop.is_stop_requested() {
                break 'reading;
            }
            let Some(item) = ring.next() else {
                break;
            };
            received += 1;
            let record = match WireRecord::decode(&item) {
                Ok(WireRecord::Flow(record)) => record,
                Ok(WireRecord::Process(record)) => {
                    processes.observe(&record, clock.read_at, sink);
                    continue;
                }
                Err(error) => {
                    if !reported_decode_error {
                        reported_decode_error = true;
                        sink.emit(BackendEvent::Degraded(DegradeReason::DecodeError {
                            source: "aya-ringbuf".to_owned(),
                            detail: error.to_string(),
                        }));
                    }
                    continue;
                }
            };
            let clock = clock.covering(record.timestamp);
            report_process(&record, capabilities, clock.read_at, sink, &mut processes);
            if let Some(owners) = &owners {
                record_owner(owners, &record, clock);
            }
            if let Some(event) = record.backend_event(clock.read_at) {
                reported_owners.emit(event, sink);
            }
        }
        if capabilities.needs_process_sweep() && Instant::now() >= next_process_sweep {
            processes.sweep(sink);
            next_process_sweep = Instant::now() + Duration::from_secs(1);
        }
        if capabilities.needs_reconciliation() && Instant::now() >= next_reconciliation {
            report_reconciliation(sink, listing.reconcile(sink));
            next_reconciliation = Instant::now() + interval;
        }
        if Instant::now() >= next_diagnostic_poll {
            if !reported_send_context_loss {
                reported_send_context_loss = report_send_context_loss(&diagnostics, sink);
            }
            let ring_lost = report_lost_records(&lost_records, &mut lost, sink);
            let queue_lost = sink.lifecycle_dropped();
            if ring_lost || queue_lost != lifecycle_lost {
                processes.sweep(sink);
            }
            lifecycle_lost = queue_lost;
            next_diagnostic_poll = Instant::now() + Duration::from_secs(1);
        }
        if received == 0 {
            if let Some(owners) = &owners {
                owners.drained();
            }
            let mut deadline = next_diagnostic_poll;
            if capabilities.needs_process_sweep() {
                deadline = deadline.min(next_process_sweep);
            }
            if capabilities.needs_reconciliation() {
                deadline = deadline.min(next_reconciliation);
            }
            // The programs submit without `BPF_RB_NO_WAKEUP`, so the kernel signals the
            // map fd once the consumer has drained everything, which is when this runs.
            netmetrics_sys::wait_readable([ring.as_raw_fd()], deadline, MAX_RING_WAIT);
        }
    }
    // Stops the kernel writing records nobody reads any more, before the maps close.
    drop(programs);
}

/// Reports the send probes' lost contexts, if there are any. Returns whether it did.
fn report_send_context_loss(diagnostics: &Array<MapData, u64>, sink: &EventSink) -> bool {
    let store_failures = diagnostics.get(&0, 0).unwrap_or(0);
    let missing_returns = diagnostics.get(&1, 0).unwrap_or(0);
    if store_failures == 0 && missing_returns == 0 {
        return false;
    }
    sink.emit(BackendEvent::Degraded(DegradeReason::SourceUnavailable {
        source: "linux-ebpf-send-context".to_owned(),
        detail: format!(
            "send context losses: {store_failures} stores failed, {missing_returns} returns unmatched"
        ),
    }));
    true
}

/// Reports the records the kernel programs could not put in the ring since the last report.
/// Returns whether there were any.
///
/// The ring is full when this reader has not emptied it in time, and a record with no room
/// is gone: its bytes are counted nowhere, a close it carried leaves its flow open, and an
/// exit it carried leaves its process running. The kernel keeps no count of these, so the
/// programs count them in `LOST_RECORDS`.
fn report_lost_records(
    lost_records: &Array<MapData, u64>,
    lost: &mut TotalDelta<u64>,
    sink: &EventSink,
) -> bool {
    // A count that cannot be read is no count: reading zero would look like a wrap.
    let Ok(total) = lost_records.get(&0, 0) else {
        return false;
    };
    let dropped = lost.since_last(total);
    if dropped > 0 {
        sink.emit(BackendEvent::Degraded(DegradeReason::BufferOverflow {
            dropped,
        }));
    }
    dropped > 0
}

/// Reports a flow record's process, before the record's owner reaches the history or its
/// event the collector. The DNS sniffer emits a query as soon as the history names who sent
/// it, and the collector names the asker by the process it knows then.
///
/// A process is read from `/proc` the first time it is seen. After that the kernel's exec
/// and exit records keep it current; a kernel that sends no exit records has every open
/// read it again instead, so a reused PID is noticed.
fn report_process(
    record: &WireFlowRecord,
    capabilities: CapabilityMatrix,
    timestamp: Timestamp,
    sink: &EventSink,
    processes: &mut Processes,
) {
    let reread = record.kind == WireFlowKind::Open && capabilities.needs_process_sweep();
    if record.pid != 0 && (reread || !processes.knows(record.pid)) {
        processes.refresh(record.pid, timestamp, sink);
    }
}

/// Feeds a ring record's owner to the history.
///
/// Owner records are timed before they take their ring position, so they
/// arrive in time order and prove progress. Byte records are timed when the
/// call returns, out of order, so they only add history. A close ends the
/// owner's claim to its endpoint, so a later owner of the port is never
/// answered with the one that closed it. I/O probes run in
/// the owning task; state tracepoints can run in softirq context, whose
/// current PID is not the socket owner, so they are not used.
fn record_owner(owners: &EndpointOwnerSource, record: &WireFlowRecord, clock: &BatchClock) {
    let feed = match record.kind {
        WireFlowKind::Owner => EndpointOwnerSource::record,
        WireFlowKind::Sent | WireFlowKind::Received => EndpointOwnerSource::observe,
        WireFlowKind::Close => EndpointOwnerSource::closed,
        WireFlowKind::Open | WireFlowKind::Finishing => return,
    };
    let event_at = clock
        .monotonic
        .and_then(|monotonic| monotonic.event_time(Duration::from_nanos(record.timestamp)));
    // A record whose time cannot be placed on the lookup clock is dropped, and counted.
    let Some(event_at) = event_at else {
        AttributionCounters::count(&ATTRIBUTION.clock_drops);
        return;
    };
    feed(owners, record.key, record.pid, record.cookie(), event_at);
}

/// The clocks the reader times records by, read once for a batch of ring records and
/// again for a record stamped after that reading.
///
/// The ring is live: while the reader works through a batch, the programs add records
/// stamped after the batch began. Timed by the batch's reading, such a record's owner
/// would be from the future and dropped.
struct BatchClock {
    /// The kernel's clock beside the lookup clock, `None` when it cannot be read.
    monotonic: Option<ClockSample>,
    /// When the clocks were read, the time of the events the records become.
    read_at: Timestamp,
}

impl BatchClock {
    fn read() -> Self {
        Self {
            monotonic: ClockSample::monotonic(),
            read_at: Timestamp::now(),
        }
    }

    /// The clocks, read no earlier than `kernel_ns`, a record's `bpf_ktime_get_ns` time.
    fn covering(&mut self, kernel_ns: u64) -> &Self {
        if !self
            .monotonic
            .is_some_and(|sample| sample.covers(kernel_ns))
        {
            *self = Self::read();
        }
        self
    }
}

/// The array of counters `name` from the loaded object: `SEND_DIAGNOSTICS` or
/// `LOST_RECORDS`.
fn take_counters(bpf: &mut Ebpf, name: &str) -> Result<Array<MapData, u64>, BackendError> {
    let map = bpf
        .take_map(name)
        .ok_or_else(|| loader_error(format!("BPF object does not contain {name}")))?;
    Array::try_from(map).map_err(|error| loader_error(error.to_string()))
}

fn report_reconciliation(sink: &EventSink, result: Result<(), BackendError>) {
    if let Err(error) = result {
        sink.emit(BackendEvent::Degraded(DegradeReason::SourceUnavailable {
            source: "linux-ebpf-reconciliation".to_owned(),
            detail: error.to_string(),
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::{self, Display, Formatter};

    /// An error that keeps the system call's error as its source, as Aya's do.
    #[derive(Debug)]
    struct Wrapped(io::Error);

    impl Display for Wrapped {
        fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
            formatter.write_str("the bpf system call failed")
        }
    }

    impl Error for Wrapped {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(&self.0)
        }
    }

    fn failed_with(code: i32) -> Wrapped {
        Wrapped(io::Error::from_raw_os_error(code))
    }

    #[test]
    fn a_lack_of_memory_or_an_interrupted_verification_passes() {
        assert!(passes(&failed_with(libc::ENOMEM)));
        assert!(passes(&failed_with(libc::EAGAIN)));
        assert!(passes(&io::Error::from_raw_os_error(libc::ENOMEM)));
    }

    #[test]
    fn a_missing_privilege_or_a_rejected_program_repeats() {
        for code in [
            libc::EPERM,
            libc::EACCES,
            libc::EINVAL,
            libc::E2BIG,
            libc::ENOENT,
        ] {
            assert!(!passes(&failed_with(code)), "errno {code}");
        }
        assert!(!passes(&io::Error::other("not a system call error")));
    }

    /// The ring is live: while the reader works through a batch, the programs add records
    /// stamped after the reader last read its clocks. Such a record is still timed, so its
    /// owner reaches the history.
    #[test]
    fn a_record_stamped_after_the_clocks_were_read_is_timed() {
        let mut clock = BatchClock::read();
        let now = |clock: &BatchClock| clock.monotonic.expect("CLOCK_MONOTONIC");
        let batch_began = now(&clock);
        std::thread::sleep(Duration::from_millis(2));
        let stamped = netmetrics_sys::endpoint_owner::monotonic_now().expect("CLOCK_MONOTONIC");
        let stamped = u64::try_from(stamped.as_nanos()).expect("nanoseconds");
        assert!(!batch_began.covers(stamped));

        let event_at = now(clock.covering(stamped))
            .event_time(Duration::from_nanos(stamped))
            .expect("the record is timed");
        assert!(event_at <= Instant::now());
        let read_again = now(&clock);
        assert_ne!(read_again, batch_began);
        assert_eq!(
            now(clock.covering(stamped)),
            read_again,
            "a record stamped before the reading reads no clock"
        );
    }
}
