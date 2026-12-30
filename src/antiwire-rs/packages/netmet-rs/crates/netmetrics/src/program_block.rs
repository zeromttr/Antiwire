//! Blocks the IP traffic of programs on Linux, each named by the path of its executable.
//!
//! nftables and iptables match addresses, ports, users and cgroups, but no program. This does
//! it with eBPF programs attached to the cgroup v2 root, which judge each socket by the program
//! that opened it: a connection of a blocked program is refused with `EPERM`, and the packets
//! of a socket it already has are dropped. Traffic over loopback is never blocked.
//!
//! It needs root, Linux 5.11 with BTF, cgroup v2, and the installed `program_block.bpf.o`.
//! [`ProgramBlocker::start`] fails on a host without them, and the host's traffic is then as it
//! was.
//!
//! What it cannot tell apart is what the kernel sees as one program: every script an
//! interpreter runs is the interpreter. Packet sockets (`packet(7)`), which carry no traffic of
//! the IP stack, are not covered.

pub use netmetrics_linux::{
    BlockedTraffic, ProgramBlocker, clear_program_blocks as clear_leftover,
};
