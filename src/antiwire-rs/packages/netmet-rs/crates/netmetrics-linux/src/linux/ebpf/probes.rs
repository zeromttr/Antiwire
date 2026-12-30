//! eBPF capability groups and transactional attachment of kernel probes.

use aya::programs::{BtfTracePoint, FEntry, KProbe, Program, ProgramError, TracePoint};
use aya::{Btf, Ebpf};
use netmetrics_core::DegradeReason;
use netmetrics_sys::{BackendError, BackendErrorKind, BackendEvent, EventSink};
use std::fmt::Display;

/// Which capability groups attached.
// Each field is an independent probe result, not a state machine in disguise.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct CapabilityMatrix {
    lifecycle: bool,
    pub(super) tcp_send: bool,
    tcp_receive: bool,
    pub(super) udp_send: bool,
    udp_receive: bool,
    /// Whether the kernel reports each process exit as it happens.
    process_exit: bool,
}

impl CapabilityMatrix {
    pub(super) fn has_byte_accounting(self) -> bool {
        self.tcp_send || self.tcp_receive || self.udp_send || self.udp_receive
    }

    pub(super) fn needs_reconciliation(self) -> bool {
        !self.lifecycle
    }

    /// Whether exits have to be found by looking for the processes that are gone.
    pub(super) fn needs_process_sweep(self) -> bool {
        !self.process_exit
    }
}

/// The kernel functions a capability group could not attach to, each with why. A group that
/// attached to none is an error instead.
type Unattached = Vec<String>;

/// Attaches every probe group, reporting each one's outcome to `sink`.
pub(super) fn attach_probes(bpf: &mut Ebpf, sink: &EventSink) -> CapabilityMatrix {
    // Read once for every program that needs it.
    let btf = Btf::from_sys_fs().map_err(|error| format!("kernel BTF: {error}"));
    // Before the lifecycle tracepoint: probes on one tracepoint run in the order they were
    // attached, and the open record reads the cookie this one makes the kernel assign.
    attach_cookie_assignment(bpf, sink, btf.as_ref());
    let lifecycle = report_capability(
        sink,
        "tcp-lifecycle",
        attach_tracepoint(bpf, "inet_sock_set_state", "sock", "inet_sock_set_state"),
    );
    let tcp_send = report_capability(
        sink,
        "tcp-send",
        attach_kprobe_pair(
            bpf,
            "trace_tcp_sendmsg",
            "complete_tcp_sendmsg",
            &["tcp_sendmsg"],
        ),
    );
    let tcp_receive = report_capability(
        sink,
        "tcp-receive",
        attach_single_kprobe(bpf, "trace_tcp_cleanup_rbuf", &["tcp_cleanup_rbuf"]),
    );
    let udp_send = report_capability(
        sink,
        "udp-send",
        attach_kprobe_pair(
            bpf,
            "trace_udp_sendmsg",
            "complete_udp_sendmsg",
            &["udp_sendmsg", "udpv6_sendmsg"],
        ),
    );
    let udp_receive = report_capability(
        sink,
        "udp-receive",
        attach_kprobe_pair(
            bpf,
            "track_udp_recvmsg",
            "trace_udp_recvmsg",
            &["udp_recvmsg", "udpv6_recvmsg"],
        ),
    );
    // Tells a read that only peeked from one that took its datagram, and names the sender
    // of a datagram an unconnected socket took. Without it the receive probes still count,
    // count a peeked datagram at each read, and name that sender only where the kernel has
    // given the reader its address before `udp_recvmsg` returns, which Linux 6.8 does not.
    report_capability(
        sink,
        "udp-receive-peek",
        attach_single_kprobe(bpf, "trace_skb_consume_udp", &["skb_consume_udp"]),
    );
    report_capability(
        sink,
        "udp-lifecycle",
        attach_single_kprobe(
            bpf,
            "trace_udp_destroy_sock",
            &["udp_destroy_sock", "udpv6_destroy_sock"],
        ),
    );
    // Who owns a TCP connection before it carries data: the process that connects, and
    // the one accept hands the connection to.
    report_capability(
        sink,
        "tcp-connect-owner",
        attach_single_kprobe(bpf, "trace_tcp_connect", &["tcp_connect"]),
    );
    report_capability(
        sink,
        "tcp-accept-owner",
        attach_single_kprobe(bpf, "trace_inet_csk_accept", &["inet_csk_accept"]),
    );
    report_capability(sink, "process-exec", attach_exec(bpf, btf.as_ref()));
    let fork = btf.as_ref().map_err(|error| loader_error(error.clone()));
    let fork = fork.and_then(|btf| {
        attach_btf_tracepoint(bpf, "trace_process_fork", "sched_process_fork", btf)
    });
    report_capability(sink, "process-fork", fork.map(|()| Unattached::new()));
    let process_exit = report_capability(
        sink,
        "process-exit",
        attach_tracepoint(bpf, "trace_process_exit", "sched", "sched_process_exit"),
    );
    CapabilityMatrix {
        lifecycle,
        tcp_send,
        tcp_receive,
        udp_send,
        udp_receive,
        process_exit,
    }
}

/// Attaches the programs that make the kernel assign socket cookies. Each needs kernel
/// BTF and a kernel that lets a tracing program ask for a cookie; without one, sockets
/// are reported with whatever cookie something else gave them, often none.
fn attach_cookie_assignment(bpf: &mut Ebpf, sink: &EventSink, btf: Result<&Btf, &String>) {
    let btf = match btf {
        Ok(btf) => btf,
        Err(error) => {
            report_capability(sink, "socket-cookie", Err(loader_error(error.clone())));
            return;
        }
    };
    report_capability(
        sink,
        "tcp-cookie",
        attach_btf_tracepoint(bpf, "assign_tcp_cookie", "inet_sock_set_state", btf)
            .map(|()| Unattached::new()),
    );
    // Each `(program, kernel function)` pair attaches at the function's entry. A program is
    // bound to its function when it is loaded, so each function has a program of its own.
    let udp_entries = [
        ("assign_udp_cookie", "udp_sendmsg"),
        ("assign_udp6_cookie", "udpv6_sendmsg"),
    ];
    report_capability(
        sink,
        "udp-cookie",
        attach_each(udp_entries.iter().map(|(program_name, function)| {
            let attached = program::<FEntry>(bpf, program_name).and_then(|program| {
                program
                    .load(function, btf)
                    .and_then(|()| program.attach().map(drop))
                    .map_err(|error| loader_error(error.to_string()))
            });
            (*function, attached)
        })),
    );
}

/// Attaches the exec record's program: the BTF one, whose records carry the path exec was
/// given, or where that cannot load, the plain tracepoint, whose records do not.
fn attach_exec(bpf: &mut Ebpf, btf: Result<&Btf, &String>) -> Result<Unattached, BackendError> {
    let with_path = btf.map_err(Clone::clone).and_then(|btf| {
        attach_btf_tracepoint(bpf, "trace_process_exec_btf", "sched_process_exec", btf)
            .map_err(|error| error.to_string())
    });
    match with_path {
        Ok(()) => Ok(Unattached::new()),
        Err(error) => attach_tracepoint(bpf, "trace_process_exec", "sched", "sched_process_exec")
            .map(|_| {
                vec![format!(
                    "tp_btf/sched_process_exec, so no exec path: {error}"
                )]
            }),
    }
}

/// Attaches the program called `name` in `bpf` to `tracepoint`, whose arguments `btf`
/// describes.
fn attach_btf_tracepoint(
    bpf: &mut Ebpf,
    name: &str,
    tracepoint: &str,
    btf: &Btf,
) -> Result<(), BackendError> {
    let program: &mut BtfTracePoint = program(bpf, name)?;
    program
        .load(tracepoint, btf)
        .and_then(|()| program.attach())
        .map(drop)
        .map_err(|error| loader_error(error.to_string()))
}

/// Reports a capability group that attached to only some of its kernel functions, or to
/// none, to `sink`. Returns whether it attached at all.
fn report_capability(
    sink: &EventSink,
    capability: &str,
    result: Result<Unattached, BackendError>,
) -> bool {
    let (attached, detail) = match result {
        Ok(unattached) if unattached.is_empty() => return true,
        Ok(unattached) => (
            true,
            format!(
                "partial capability; unavailable symbols: {}",
                unattached.join("; ")
            ),
        ),
        Err(error) => (false, error.to_string()),
    };
    sink.emit(BackendEvent::Degraded(DegradeReason::SourceUnavailable {
        source: format!("linux-ebpf-{capability}"),
        detail,
    }));
    attached
}

/// The kernel functions that failed among `attempts`, each a function and what attaching
/// to it gave, or an error when none attached.
fn attach_each<'f, E: Display>(
    attempts: impl IntoIterator<Item = (&'f str, Result<(), E>)>,
) -> Result<Unattached, BackendError> {
    let mut attached = false;
    let mut unattached = Vec::new();
    for (function, result) in attempts {
        match result {
            Ok(()) => attached = true,
            Err(error) => unattached.push(format!("{function}: {error}")),
        }
    }
    if attached {
        Ok(unattached)
    } else {
        Err(loader_error(unattached.join("; ")))
    }
}

/// The program called `name` in `bpf`, as the kind of program `P` it must be.
fn program<'a, P>(bpf: &'a mut Ebpf, name: &str) -> Result<&'a mut P, BackendError>
where
    &'a mut P: TryFrom<&'a mut Program, Error = ProgramError>,
{
    bpf.program_mut(name)
        .ok_or_else(|| loader_error(format!("BPF object does not contain program {name}")))?
        .try_into()
        .map_err(|error: ProgramError| loader_error(error.to_string()))
}

fn load_kprobe<'a>(bpf: &'a mut Ebpf, program_name: &str) -> Result<&'a mut KProbe, BackendError> {
    let program: &mut KProbe = program(bpf, program_name)?;
    program
        .load()
        .map_err(|error| loader_error(error.to_string()))?;
    Ok(program)
}

fn attach_single_kprobe(
    bpf: &mut Ebpf,
    program_name: &str,
    functions: &[&str],
) -> Result<Unattached, BackendError> {
    let program = load_kprobe(bpf, program_name)?;
    attach_each(
        functions
            .iter()
            .map(|function| (*function, program.attach(function, 0).map(drop))),
    )
}

fn attach_kprobe_pair(
    bpf: &mut Ebpf,
    entry_name: &str,
    return_name: &str,
    functions: &[&str],
) -> Result<Unattached, BackendError> {
    load_kprobe(bpf, entry_name)?;
    load_kprobe(bpf, return_name)?;
    attach_each(functions.iter().map(|function| {
        (
            *function,
            attach_pair_symbol(bpf, entry_name, return_name, function),
        )
    }))
}

fn attach_pair_symbol(
    bpf: &mut Ebpf,
    entry_name: &str,
    return_name: &str,
    function: &str,
) -> Result<(), BackendError> {
    let entry_link = program::<KProbe>(bpf, entry_name)?
        .attach(function, 0)
        .map_err(|error| loader_error(error.to_string()))?;
    match program::<KProbe>(bpf, return_name)?.attach(function, 0) {
        Ok(_) => Ok(()),
        Err(error) => {
            if let Ok(program) = program::<KProbe>(bpf, entry_name) {
                let _ = program.detach(entry_link);
            }
            Err(loader_error(error.to_string()))
        }
    }
}

fn attach_tracepoint(
    bpf: &mut Ebpf,
    program_name: &str,
    category: &str,
    event: &str,
) -> Result<Unattached, BackendError> {
    let program: &mut TracePoint = program(bpf, program_name)?;
    program
        .load()
        .and_then(|()| program.attach(category, event))
        .map(|_| Unattached::new())
        .map_err(|error| loader_error(error.to_string()))
}

pub(super) fn loader_error(detail: String) -> BackendError {
    BackendError::new(BackendErrorKind::Unavailable, "aya-loader", detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_missing_byte_group_keeps_other_groups_viable() {
        let matrix = CapabilityMatrix {
            tcp_send: true,
            tcp_receive: true,
            udp_send: false,
            udp_receive: true,
            lifecycle: true,
            process_exit: true,
        };
        assert!(matrix.has_byte_accounting());
        assert!(!matrix.needs_reconciliation());
    }

    #[test]
    fn missing_lifecycle_requires_reconciliation() {
        let matrix = CapabilityMatrix {
            tcp_send: true,
            lifecycle: false,
            ..CapabilityMatrix::default()
        };
        assert!(matrix.has_byte_accounting());
        assert!(matrix.needs_reconciliation());
    }

    #[test]
    fn a_kernel_that_reports_no_exits_needs_a_process_sweep() {
        assert!(CapabilityMatrix::default().needs_process_sweep());
        let matrix = CapabilityMatrix {
            process_exit: true,
            ..CapabilityMatrix::default()
        };
        assert!(!matrix.needs_process_sweep());
    }

    #[test]
    fn no_byte_group_is_not_a_viable_ebpf_backend() {
        assert!(!CapabilityMatrix::default().has_byte_accounting());
    }
}
