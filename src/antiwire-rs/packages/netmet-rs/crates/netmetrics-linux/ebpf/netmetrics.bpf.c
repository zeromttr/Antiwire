// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// CO-RE source for the userspace loader in this crate. Generate vmlinux.h for
// the build runner; the resulting object remains portable through BTF CO-RE.

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define NETMETRICS_MAGIC 0x31544d4e
// The loader accepts this version only (netmetrics_sys, wire.rs): a change to a
// record's layout changes the version and the decoder together.
#define NETMETRICS_VERSION 6
#define FLOW_OPEN 1
#define FLOW_CLOSE 2
#define FLOW_SENT 3
#define FLOW_RECEIVED 4
#define FLOW_OWNER 5
#define PROCESS_EXEC 6
#define PROCESS_EXIT 7
#define FLOW_FINISHING 8
#define PROTO_TCP 6
#define PROTO_UDP 17
#define FAMILY_V4 4
#define FAMILY_V6 6
#define AF_INET_VALUE 2
#define AF_INET6_VALUE 10
#define TCP_ESTABLISHED_VALUE 1
#define TCP_CLOSE_VALUE 7
#define TCP_CLOSE_WAIT_VALUE 8
// include/linux/sched.h: the task is a kernel thread.
#define PF_KTHREAD_VALUE 0x00200000
// include/linux/sched.h: the task was forked and has run no program of its own since.
#define PF_FORKNOEXEC_VALUE 0x00000040
// wire_flow_record.flags: the running process is outside the loader's PID namespace, so
// the record names it with PID zero.
#define FLAG_OUTSIDE_NAMESPACE 1
// How long a socket's unchanged owner goes unrepeated. Well inside the
// userspace history retention, so a live owner never ages out.
#define OWNER_REFRESH_NS (10ULL * 1000 * 1000 * 1000)

struct wire_flow_record {
    __u32 magic;
    __u8 version;
    __u8 kind;
    __u8 protocol;
    __u8 family;
    __u32 pid;
    __u64 timestamp;
    __u64 byte_count;
    __be16 local_port;
    __be16 remote_port;
    __u8 local_addr[16];
    __u8 remote_addr[16];
    // Socket cookie, or zero when the kernel has not assigned one (see socket_cookie).
    __u64 cookie;
    // FLAG_OUTSIDE_NAMESPACE, or zero.
    __u8 flags;
    __u8 reserved[3];
} __attribute__((packed));

// A process ending, in the same ring as the flow records and with the same first six bytes.
// A process changing its program sends one with more after it, wire_exec_record. Both are
// decoded by netmetrics_sys::WireProcessRecord.
struct wire_process_record {
    __u32 magic;
    __u8 version;
    __u8 kind;
    __u8 reserved[2];
    __u32 pid;
    __u64 timestamp;
    // When the process started, in nanoseconds since boot: the value /proc/<pid>/stat
    // reports as starttime, before its conversion to clock ticks.
    __u64 start_boottime;
    // The thread group leader's comm, as /proc/<pid>/comm shows it.
    char comm[16];
} __attribute__((packed));

struct wire_exec_record {
    struct wire_process_record process;
    // The program the process now runs, as the kernel identifies its file: the inode
    // number of the mount namespace the process runs in, the file system's device (the
    // kernel's s_dev, not stat(2)'s st_dev) and the file's inode.
    __u64 mnt_ns;
    __u64 dev;
    __u64 ino;
    // The process whose program led to this one (see CREATORS): its PID and start time. The
    // PID is zero when there is none, or when the loader numbers processes another way.
    __u32 creator_pid;
    // How many bytes of `args` hold the arguments: zero when it has no room for all of them.
    __u32 args_len;
    __u64 creator_start_boottime;
    // The path exec was given for the program it ran (bprm->interp: the interpreter of a
    // script), NUL-terminated and cut to fit, or empty when the kernel did not give it.
    char interp[256];
    // The arguments the program was given, each NUL-terminated, as /proc/<pid>/cmdline shows
    // them. The bytes after `args_len` are not written.
    char args[1024];
} __attribute__((packed));

// The loader's PID namespace, as stat(2) reports /proc/self/ns/pid: its device and inode.
// The loader sets both only when it does not run in the initial PID namespace, as inside a
// container or WSL. There the kernel's own PID for a task is not the number the loader's
// /proc lists it under, so records carry the PID as that namespace numbers it.
volatile const __u64 LOADER_PIDNS_DEV = 0;
volatile const __u64 LOADER_PIDNS_INO = 0;

// The running process's PID as the loader sees it in /proc, or zero for a process outside
// the loader's PID namespace, which /proc there does not list at all; `flags` then takes
// FLAG_OUTSIDE_NAMESPACE.
static __always_inline __u32 current_pid(__u8 *flags)
{
    if (LOADER_PIDNS_INO) {
        struct bpf_pidns_info ns = {};
        if (bpf_get_ns_current_pid_tgid(LOADER_PIDNS_DEV, LOADER_PIDNS_INO, &ns, sizeof(ns))) {
            *flags |= FLAG_OUTSIDE_NAMESPACE;
            return 0;
        }
        return ns.tgid;
    }
    return bpf_get_current_pid_tgid() >> 32;
}

// The running task as the owner of a socket it uses: its PID, or zero for a kernel thread.
// A kernel thread uses sockets for the kernel (NFS, SMB, iSCSI, NVMe/TCP, a workqueue
// reading for kTLS or sockmap), and is never a process that owns one. It is checked first:
// whatever namespace it is in, it is no process outside the loader's.
static __always_inline __u32 task_owner_pid(__u8 *flags)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (BPF_CORE_READ(task, flags) & PF_KTHREAD_VALUE)
        return 0;
    return current_pid(flags);
}

// The other end of a datagram, as a sockaddr or the datagram's own headers name it: the IP
// version of its address (4 or 6), or zero when nothing named it, and its port and address
// as they carry them. An IPv4 address takes the first four bytes.
struct peer {
    __u8 version;
    __be16 port;
    __u8 addr[16];
};

struct recv_args {
    struct sock *sk;
    struct msghdr *msg;
    // Set by trace_skb_consume_udp when the read left its datagram queued.
    __u64 peeked;
    // The datagram's sender, which trace_skb_consume_udp reads from its headers when the
    // read takes it from an unconnected socket.
    struct peer sender;
};

// How far a UDP send has got, kept in the context its thread stored at entry. A datagram
// an AF_INET6 socket sends to an IPv4 destination passes through both send functions:
// udpv6_sendmsg() calls udp_sendmsg() for it, on the same thread and socket
// (do_udp_sendmsg and the pending AF_INET case in net/ipv6/udp.c). The probes on the two
// functions share one program pair and one context per thread, so the context says which
// of the two calls an entry or a return belongs to.
//
// A missed return probe leaves its context behind, in any of the three states, and the
// next entry on the thread replaces it. The one exception is a context left in
// SEND_ENTERED for the AF_INET6 socket that sends next, which that send's first entry
// takes for an outer call. If the send makes one call, its bytes are counted under the
// destination the old context holds; if it makes two, the second entry replaces the
// context and the outer return is counted as unmatched. The send after that is counted
// as any other.
enum send_nesting {
    // One call has entered.
    SEND_ENTERED = 0,
    // udp_sendmsg() has entered inside udpv6_sendmsg(), and neither has returned.
    SEND_NESTED = 1,
    // The first of the two calls to return has emitted the bytes.
    SEND_COUNTED = 2,
};

// A UDP send's context, by thread, from its entry probe to its return probe.
struct send_args {
    struct sock *sk;
    // An enum send_nesting.
    __u8 nesting;
    // The destination the caller gave in msg_name, if any.
    struct peer remote;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} EVENTS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct recv_args);
} UDP_RECV_ARGS SEC(".maps");

// The socket each thread's tcp_sendmsg() was called with, for its return probe: a TCP
// record names its remote end from the socket, so the socket is the whole context.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, __u64);
} TCP_SEND_ARGS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct send_args);
} UDP_SEND_ARGS SEC(".maps");

// Last owner record per socket: it throttles repeats, and names the owner where the
// running task cannot (see recorded_owner). Keyed by the socket's kernel address, not its
// cookie, because a socket can have no cookie (see socket_cookie). A freed socket's address
// can be reused by a new one, so the entry is removed when its socket closes, and one the
// map kept anyway counts only while the local endpoint still matches. The map has room for
// a busy server's sockets: one evicted while its socket lives leaves that socket's state
// records without an owner, and lets its repeated owner records through the throttle.
struct owner_seen {
    __u32 pid;
    // The record's flags: why `pid` is zero.
    __u8 flags;
    __be16 local_port;
    __u8 local_addr[16];
    __u64 emitted_at;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct owner_seen);
} SEND_OWNERS SEC(".maps");

enum send_diagnostic {
    SEND_ENTRY_STORE_FAILED = 0,
    SEND_RETURN_CONTEXT_MISSING = 1,
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} SEND_DIAGNOSTICS SEC(".maps");

static __always_inline void count_send_diagnostic(enum send_diagnostic diagnostic)
{
    __u32 key = diagnostic;
    __u64 *value = bpf_map_lookup_elem(&SEND_DIAGNOSTICS, &key);
    if (value)
        __sync_fetch_and_add(value, 1);
}

// A process that others came from: its PID in the initial PID namespace and its start time.
struct creator {
    __u64 start_boottime;
    __u32 pid;
    __u32 reserved;
};

// The process whose program led to each process, by PID: the one that forked it, or where that
// one ran no program of its own, the one that led to that. A process between the two is often
// gone at once: a shell forks one for a command in brackets, and a desktop forks one that
// forks the app and exits. By the time the app runs, the kernel has given it another parent.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, struct creator);
} CREATORS SEC(".maps");

// How many records EVENTS had no room for. bpf_ringbuf_reserve() returns NULL and
// bpf_ringbuf_output() an error when the reader has not emptied the ring in time, and the
// kernel keeps no count of either (__bpf_ringbuf_reserve() in kernel/bpf/ringbuf.c), so
// this is the only one. Userspace reports what it gains.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} LOST_RECORDS SEC(".maps");

static __always_inline void count_lost_record(void)
{
    __u32 key = 0;
    __u64 *value = bpf_map_lookup_elem(&LOST_RECORDS, &key);
    if (value)
        __sync_fetch_and_add(value, 1);
}

// The sequence number each TCP socket's reader had reached when its received bytes were
// last counted: tcp_sock.copied_seq, which the kernel advances by what a read takes off
// the receive queue and leaves alone for MSG_PEEK (tcp_recvmsg_locked() in
// net/ipv4/tcp.c). Keyed by the socket's kernel address, like SEND_OWNERS, and removed
// when its socket closes.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, __u32);
} TCP_READ_SEQ SEC(".maps");

static __always_inline __u32 tcp_copied_seq(struct sock *sk)
{
    struct tcp_sock *tcp = (struct tcp_sock *)sk;
    return BPF_CORE_READ(tcp, copied_seq);
}

static __always_inline int read_ptr(void *dst, __u32 len, const void *src)
{
    if (!src)
        return -1;
    if (bpf_probe_read_kernel(dst, len, src) == 0)
        return 0;
    return bpf_probe_read_user(dst, len, src);
}

static __always_inline int remote_unspecified(const struct wire_flow_record *record)
{
    if (record->remote_port != 0)
        return 0;
    #pragma unroll
    for (int i = 0; i < 16; i++) {
        if (record->remote_addr[i] != 0)
            return 0;
    }
    return 1;
}

// The end a sockaddr_in or sockaddr_in6 in msg_name names (ip(7), ipv6(7)). Leaves `peer`
// unchanged when there is none or it cannot be read.
//
// A send's msg_name is the destination its caller gave. A receive's is the sender the
// kernel copies to the reader, and only a kernel that sets msg_namelen before udp_recvmsg()
// returns lets the return probe read it: Linux 6.8 sets it in inet_recvmsg() afterwards
// (net/ipv4/af_inet.c), and the system calls zero it before (net/socket.c), so there the
// probe always sees zero. A read that asks for no address, as recv(2) does, has no msg_name
// at all. So for a receive this only stands in for the sender the datagram itself names
// (see trace_skb_consume_udp), when that probe is not attached.
static __always_inline void read_msg_name(struct peer *peer, struct msghdr *msg)
{
    if (!msg)
        return;
    void *name = NULL;
    BPF_CORE_READ_INTO(&name, msg, msg_name);
    int namelen = BPF_CORE_READ(msg, msg_namelen);
    if (!name || namelen < 8)
        return;
    unsigned char buf[28] = {};
    __u32 copy = namelen > 28 ? 28 : namelen;
    if (read_ptr(buf, copy, name) != 0)
        return;
    __u16 family = 0;
    __builtin_memcpy(&family, buf, sizeof(family));
    if (family == AF_INET_VALUE && copy >= 16) {
        peer->version = 4;
        __builtin_memcpy(peer->addr, buf + 4, 4);
        __builtin_memcpy(&peer->port, buf + 2, 2);
    } else if (family == AF_INET6_VALUE && copy >= 28) {
        peer->version = 6;
        __builtin_memcpy(peer->addr, buf + 8, 16);
        __builtin_memcpy(&peer->port, buf + 2, 2);
    }
}

// Names the remote end of an unconnected socket's datagram: `peer`, in the record's own
// family, which its local address has. An IPv6 socket names an IPv4 end by its IPv4-mapped
// address, as the kernel does (ipv6_addr_set_v4mapped() in udpv6_recvmsg(),
// net/ipv6/udp.c); an IPv4 socket has no IPv6 end. A connected socket's record already
// names its remote end.
static __always_inline void overlay_peer(
    struct wire_flow_record *record,
    const struct peer *peer
) {
    if (!remote_unspecified(record))
        return;
    if (peer->version == 4) {
        if (record->family == FAMILY_V6) {
            // The rest of the address is already zero.
            record->remote_addr[10] = 0xff;
            record->remote_addr[11] = 0xff;
            __builtin_memcpy(record->remote_addr + 12, peer->addr, 4);
        } else {
            __builtin_memcpy(record->remote_addr, peer->addr, 4);
        }
        record->remote_port = peer->port;
    } else if (peer->version == 6 && record->family == FAMILY_V6) {
        __builtin_memcpy(record->remote_addr, peer->addr, 16);
        record->remote_port = peer->port;
    }
}

// The value bpf_get_socket_cookie() returns, read from the field it reads. kprobe and
// tracepoint programs may not call that helper: bpf-helpers(7) offers it only to socket,
// cgroup and BTF tracing programs. The kernel assigns a cookie when something first asks
// for one (sock_gen_cookie()), so this is zero until then, and userspace takes zero to
// mean "no cookie". The assign_*_cookie programs below ask, where the kernel lets them.
static __always_inline __u64 socket_cookie(struct sock *sk)
{
    return (__u64)BPF_CORE_READ(sk, __sk_common.skc_cookie.counter);
}

// The socket's local port in network byte order, read from where it outlives the socket's
// place in the port table. skc_num is the bound port, and tcp_set_state() gives a port the
// kernel chose back before it reports TCP_CLOSE: inet_put_port() ends in
// __inet_put_port(), which sets inet_num, the same field, to zero. A close record read
// from skc_num alone names port 0 and ends no flow. inet_sport keeps the port, which is why
// the kernel's own inet_sock_set_state tracepoint reports that field
// (include/trace/events/sock.h).
static __always_inline __be16 socket_local_port(struct sock *sk)
{
    __u16 bound = BPF_CORE_READ(sk, __sk_common.skc_num);
    if (bound)
        return bpf_htons(bound);
    struct inet_sock *inet = (struct inet_sock *)sk;
    return BPF_CORE_READ(inet, inet_sport);
}

static __always_inline int fill_from_sock(
    struct wire_flow_record *record,
    struct sock *sk,
    __u8 protocol
) {
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    record->protocol = protocol;
    record->pid = task_owner_pid(&record->flags);
    record->timestamp = bpf_ktime_get_ns();
    // Never reused for the lifetime of the boot, so a changed cookie on an unchanged
    // tuple is proof of a new socket.
    record->cookie = socket_cookie(sk);
    record->local_port = socket_local_port(sk);
    record->remote_port = BPF_CORE_READ(sk, __sk_common.skc_dport);

    if (family == AF_INET_VALUE) {
        __be32 local = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        __be32 remote = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        record->family = FAMILY_V4;
        __builtin_memcpy(record->local_addr, &local, sizeof(local));
        __builtin_memcpy(record->remote_addr, &remote, sizeof(remote));
        return 0;
    }
    if (family == AF_INET6_VALUE) {
        struct in6_addr local;
        struct in6_addr remote;
        record->family = FAMILY_V6;
        BPF_CORE_READ_INTO(&local, sk, __sk_common.skc_v6_rcv_saddr);
        BPF_CORE_READ_INTO(&remote, sk, __sk_common.skc_v6_daddr);
        __builtin_memcpy(record->local_addr, &local, sizeof(local));
        __builtin_memcpy(record->remote_addr, &remote, sizeof(remote));
        return 0;
    }
    return -1;
}

static __always_inline int same_local_address(
    const struct owner_seen *seen,
    const struct wire_flow_record *record
) {
    if (seen->local_port != record->local_port)
        return 0;
    #pragma unroll
    for (int i = 0; i < 16; i++) {
        if (seen->local_addr[i] != record->local_addr[i])
            return 0;
    }
    return 1;
}

// Whether connect, accept or a send recorded an owner for `sk` in SEND_OWNERS, and if so
// sets `pid` and `flags` to it: the process last seen using `sk` from one of its own system
// calls. That owner is 0 for a socket only the kernel uses (NFS, SMB, iSCSI, NVMe/TCP),
// which is still an owner recorded: the task running when such a socket is processed is not
// its owner. It is 0 with FLAG_OUTSIDE_NAMESPACE for a process outside the loader's PID
// namespace.
static __always_inline int recorded_owner(
    struct sock *sk,
    const struct wire_flow_record *record,
    __u32 *pid,
    __u8 *flags
) {
    __u64 socket = (__u64)sk;
    struct owner_seen *seen = bpf_map_lookup_elem(&SEND_OWNERS, &socket);
    if (!seen || !same_local_address(seen, record))
        return 0;
    *pid = seen->pid;
    *flags = seen->flags;
    return 1;
}

// The first bytes of every record in EVENTS (see wire_flow_record, wire_process_record).
struct record_header {
    __u32 magic;
    __u8 version;
    __u8 kind;
} __attribute__((packed));

// Reserves a `size`-byte record of `kind` in EVENTS, the first `zeroed` bytes zeroed but for
// its header, or counts it lost and returns NULL when the ring has no room.
static __always_inline void *reserve_record(__u64 size, __u64 zeroed, __u8 kind)
{
    struct record_header *header = bpf_ringbuf_reserve(&EVENTS, size, 0);
    if (!header) {
        count_lost_record();
        return NULL;
    }
    __builtin_memset(header, 0, zeroed);
    header->magic = NETMETRICS_MAGIC;
    header->version = NETMETRICS_VERSION;
    header->kind = kind;
    return header;
}

// Whom a record names as its socket's owner.
enum owner_from {
    // The owner an earlier system call on the socket recorded, if any: the running task is
    // not evidence of the owner.
    OWNER_RECORDED,
    // The running task: the record comes from the owner's own system call.
    OWNER_TASK,
    // The recorded owner, or the running task when none was recorded: the probe runs in
    // the owner's system call, or on its behalf where the running task is another.
    OWNER_RECORDED_OR_TASK,
};

// `peer` is the other end of the datagram whose bytes the record counts, which names an
// unconnected UDP socket's remote end, and NULL for every other record.
static __always_inline int emit_socket(
    struct sock *sk,
    const struct peer *peer,
    __u8 protocol,
    __u8 kind,
    __u64 byte_count,
    enum owner_from owner
) {
    struct wire_flow_record *record = reserve_record(sizeof(*record), sizeof(*record), kind);
    if (!record)
        return 0;
    record->byte_count = byte_count;
    if (fill_from_sock(record, sk, protocol) != 0) {
        bpf_ringbuf_discard(record, 0);
        return 0;
    }
    if (owner != OWNER_TASK) {
        __u32 recorded = 0;
        __u8 recorded_flags = 0;
        if (recorded_owner(sk, record, &recorded, &recorded_flags) || owner == OWNER_RECORDED) {
            record->pid = recorded;
            record->flags = recorded_flags;
        }
    }
    if (peer)
        overlay_peer(record, peer);
    bpf_ringbuf_submit(record, 0);
    return 0;
}

// Names the process using a socket from its own system call: at connect, when accept
// returns the socket, and at sendmsg entry. The receiver can read a packet before sendmsg
// returns, so the byte record comes too late to prove who owned the endpoint when it
// arrived. The time is read before the record takes its ring position, so a record timed
// after a query's arrival is always consumed after every owner record emitted before it.
static __always_inline void emit_owner(struct sock *sk, __u8 protocol)
{
    __u64 started_at = bpf_ktime_get_ns();
    struct wire_flow_record record = {};
    record.magic = NETMETRICS_MAGIC;
    record.version = NETMETRICS_VERSION;
    record.kind = FLOW_OWNER;
    if (fill_from_sock(&record, sk, protocol) != 0)
        return;
    record.timestamp = started_at;
    __u64 socket = (__u64)sk;
    struct owner_seen *seen = bpf_map_lookup_elem(&SEND_OWNERS, &socket);
    if (seen && same_local_address(seen, &record)) {
        if (seen->pid == record.pid && seen->flags == record.flags
            && started_at - seen->emitted_at < OWNER_REFRESH_NS)
            return;
        // A kernel thread sending on a process's socket (kTLS, sockmap) is no new owner,
        // and would leave the socket's later records with none, or without the reason a
        // process outside the loader's PID namespace has none.
        if (record.pid == 0 && (seen->pid != 0 || (seen->flags && !record.flags)))
            return;
    }
    // The owner is not remembered either, so the next call on the socket emits it again.
    if (bpf_ringbuf_output(&EVENTS, &record, sizeof(record), 0) != 0) {
        count_lost_record();
        return;
    }
    struct owner_seen next = {
        .pid = record.pid,
        .flags = record.flags,
        .local_port = record.local_port,
        .emitted_at = started_at,
    };
    __builtin_memcpy(next.local_addr, record.local_addr, sizeof(next.local_addr));
    bpf_map_update_elem(&SEND_OWNERS, &socket, &next, BPF_ANY);
}

// Whether a connection in `state` is established: ESTABLISHED or CLOSE_WAIT, the two
// states netmetrics_core::TcpState::is_established names, and the two the kernel counts
// in TCP_MIB_CURRESTAB (tcp_set_state() in net/ipv4/tcp.c).
static __always_inline int tcp_state_established(int state)
{
    return state == TCP_ESTABLISHED_VALUE || state == TCP_CLOSE_WAIT_VALUE;
}

// Every change of a TCP socket's state passes through this tracepoint: tcp_set_state()
// ends in inet_sk_state_store(), which fires it, as does inet_sk_set_state()
// (net/ipv4/af_inet.c). A flow follows the same three steps as the kernel's own count of
// established connections:
//
// - It opens when the socket becomes established: from SYN_SENT or SYN_RECV to
//   ESTABLISHED, or from SYN_RECV straight to CLOSE_WAIT when the peer's FIN arrives with
//   the end of a TCP Fast Open handshake.
// - It is finishing when the socket leaves both states without closing: tcp_close_state()
//   moves ESTABLISHED to FIN_WAIT1 and CLOSE_WAIT to LAST_ACK when this end sends its FIN,
//   for shutdown(SHUT_WR) and for close() alike. The socket still exists, and after a
//   shutdown it still receives.
// - It closes when the socket reaches TCP_CLOSE, from any state.
SEC("tracepoint/sock/inet_sock_set_state")
int inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx) {
    if (ctx->protocol != PROTO_TCP)
        return 0;
    int was_established = tcp_state_established(ctx->oldstate);
    int is_established = tcp_state_established(ctx->newstate);
    __u8 kind;
    if (is_established && !was_established)
        kind = FLOW_OPEN;
    else if (ctx->newstate == TCP_CLOSE_VALUE)
        kind = FLOW_CLOSE;
    else if (was_established && !is_established)
        kind = FLOW_FINISHING;
    else
        return 0;

    // The addresses, ports and cookie come from the socket, as in every other record, so
    // they match the byte records' keys. Reading them from the context instead would need
    // a computed offset into it, which the verifier rejects ("dereference of modified ctx
    // ptr"). TCP changes state wherever the kernel processes the socket, often in softirq
    // on the receive path, so the current task is not evidence of the owner. The record
    // names the process that connected, which trace_tcp_connect recorded. A connection
    // that is accepted has no owner yet when it is established, and its record carries
    // PID 0 until trace_inet_csk_accept, a byte probe or procfs reconciliation names one.
    struct sock *sk = (struct sock *)ctx->skaddr;
    __u64 socket = (__u64)sk;
    emit_socket(sk, NULL, PROTO_TCP, kind, 0, OWNER_RECORDED);
    if (kind == FLOW_OPEN) {
        // Nothing has been read from a connection that has just been established, so
        // its reads are counted from here (see trace_tcp_cleanup_rbuf).
        __u32 read_to = tcp_copied_seq(sk);
        bpf_map_update_elem(&TCP_READ_SEQ, &socket, &read_to, BPF_ANY);
    }
    if (kind == FLOW_CLOSE) {
        bpf_map_delete_elem(&SEND_OWNERS, &socket);
        bpf_map_delete_elem(&TCP_READ_SEQ, &socket);
    }
    return 0;
}

// tcp_v4_connect() and tcp_v6_connect() call tcp_connect() from the connect system call,
// after they have chosen the local address and port, to send the SYN.
SEC("kprobe/tcp_connect")
int BPF_KPROBE(trace_tcp_connect, struct sock *sk) {
    emit_owner(sk, PROTO_TCP);
    return 0;
}

// inet_csk_accept() returns the established socket to the accept system call.
SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(trace_inet_csk_accept, struct sock *sk) {
    if (sk)
        emit_owner(sk, PROTO_TCP);
    return 0;
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(
    trace_tcp_sendmsg,
    struct sock *sk,
    struct msghdr *msg,
    size_t size
) {
    __u64 id = bpf_get_current_pid_tgid();
    emit_owner(sk, PROTO_TCP);
    __u64 socket = (__u64)sk;
    if (bpf_map_update_elem(&TCP_SEND_ARGS, &id, &socket, BPF_ANY) != 0)
        count_send_diagnostic(SEND_ENTRY_STORE_FAILED);
    return 0;
}

SEC("kretprobe/tcp_sendmsg")
// tcp_sendmsg() returns int: the byte count, or a negative errno. Read as a long, the
// errno keeps its low 32 bits where the upper half of the register is clear, and a
// failed send of -ECONNRESET would count as 4,294,967,192 bytes sent.
int BPF_KRETPROBE(complete_tcp_sendmsg, int sent) {
    __u64 id = bpf_get_current_pid_tgid();
    __u64 *stored = bpf_map_lookup_elem(&TCP_SEND_ARGS, &id);
    if (!stored) {
        count_send_diagnostic(SEND_RETURN_CONTEXT_MISSING);
        return 0;
    }
    struct sock *sk = (struct sock *)*stored;
    bpf_map_delete_elem(&TCP_SEND_ARGS, &id);
    if (sent <= 0)
        return 0;
    return emit_socket(sk, NULL, PROTO_TCP, FLOW_SENT, sent, OWNER_TASK);
}

// Every path that takes bytes off a TCP receive queue ends in tcp_cleanup_rbuf(sk, copied):
// recvmsg, splice and the other tcp_read_sock() readers, and zero-copy receive
// (net/ipv4/tcp.c). `copied` alone is not what the call consumed:
//
// - recvmsg passes what it copied when the read was MSG_PEEK too, and the bytes are then
//   still queued, to be read and passed again.
// - A read that waits for more data, as MSG_WAITALL and SO_RCVLOWAT make it, calls this
//   before each wait with its running total, and again at the end with the whole total.
// - Zero-copy receive passes the bytes its fallback copy already passed in a call of its
//   own.
// - Setting TCP_QUICKACK calls it with 1 to send a pending ACK, having read nothing.
//
// What the socket's reader advanced by since the last call is what was consumed: every
// one of those paths moves copied_seq before it calls this, and a peek does not move it.
// The count is the smaller of the two, because copied_seq also steps over a FIN and over
// urgent data that `copied` leaves out. The caller holds the socket's lock, so calls for
// one socket do not interleave.
//
// A socket first seen here has no position yet: it was established before the programs
// were attached, or it left the map. Its first call is counted by `copied`, as every call
// once was.
//
// The reader is not always the owner. tcp_read_sock() readers driven from sk_data_ready
// (sockmap, kTLS, strparser) run in softirq, where the running task is whichever one was
// interrupted, or in a kernel thread. So the record names the owner connect, accept or a
// send recorded first, and the running task only when none was.
SEC("kprobe/tcp_cleanup_rbuf")
int BPF_KPROBE(trace_tcp_cleanup_rbuf, struct sock *sk, int copied) {
    __u64 socket = (__u64)sk;
    __u32 read_to = tcp_copied_seq(sk);
    __s64 consumed = copied;
    __u32 *counted_to = bpf_map_lookup_elem(&TCP_READ_SEQ, &socket);
    if (counted_to) {
        // Sequence numbers wrap, and so does their difference.
        __u32 advanced = read_to - *counted_to;
        if (advanced < consumed)
            consumed = advanced;
        *counted_to = read_to;
    } else {
        bpf_map_update_elem(&TCP_READ_SEQ, &socket, &read_to, BPF_ANY);
    }
    if (consumed <= 0)
        return 0;
    return emit_socket(sk, NULL, PROTO_TCP, FLOW_RECEIVED, consumed, OWNER_RECORDED_OR_TASK);
}

SEC("kprobe/udp_sendmsg")
int BPF_KPROBE(
    trace_udp_sendmsg,
    struct sock *sk,
    struct msghdr *msg,
    size_t length
) {
    __u64 id = bpf_get_current_pid_tgid();
    emit_owner(sk, PROTO_UDP);
    struct send_args *entered = bpf_map_lookup_elem(&UDP_SEND_ARGS, &id);
    if (entered && entered->sk == sk && entered->nesting == SEND_ENTERED &&
        BPF_CORE_READ(sk, __sk_common.skc_family) == AF_INET6_VALUE) {
        // udp_sendmsg() inside udpv6_sendmsg(). The context keeps the destination the
        // outer call was given; this call is given the same one as a sockaddr_in.
        entered->nesting = SEND_NESTED;
        return 0;
    }
    struct send_args args = {.sk = sk};
    read_msg_name(&args.remote, msg);
    if (bpf_map_update_elem(&UDP_SEND_ARGS, &id, &args, BPF_ANY) != 0)
        count_send_diagnostic(SEND_ENTRY_STORE_FAILED);
    return 0;
}

SEC("kretprobe/udp_sendmsg")
// udp_sendmsg() returns int as well: see complete_tcp_sendmsg. udpv6_sendmsg() returns
// what the udp_sendmsg() it called returned, so the first of the two returns counts the
// send and the second only removes the context. Counting at the first also counts a send
// whose other return probe was missed.
int BPF_KRETPROBE(complete_udp_sendmsg, int sent) {
    __u64 id = bpf_get_current_pid_tgid();
    struct send_args *stored = bpf_map_lookup_elem(&UDP_SEND_ARGS, &id);
    if (!stored) {
        count_send_diagnostic(SEND_RETURN_CONTEXT_MISSING);
        return 0;
    }
    if (stored->nesting == SEND_COUNTED) {
        bpf_map_delete_elem(&UDP_SEND_ARGS, &id);
        return 0;
    }
    struct send_args args = *stored;
    if (stored->nesting == SEND_NESTED)
        stored->nesting = SEND_COUNTED;
    else
        bpf_map_delete_elem(&UDP_SEND_ARGS, &id);
    if (sent <= 0)
        return 0;
    return emit_socket(args.sk, &args.remote, PROTO_UDP, FLOW_SENT, sent, OWNER_TASK);
}

SEC("kprobe/udp_recvmsg")
int BPF_KPROBE(track_udp_recvmsg, struct sock *sk, struct msghdr *msg) {
    __u64 id = bpf_get_current_pid_tgid();
    struct recv_args args = {.sk = sk, .msg = msg};
    bpf_map_update_elem(&UDP_RECV_ARGS, &id, &args, BPF_ANY);
    return 0;
}

SEC("kretprobe/udp_recvmsg")
int BPF_KRETPROBE(trace_udp_recvmsg, int copied) {
    __u64 id = bpf_get_current_pid_tgid();
    struct recv_args *args = bpf_map_lookup_elem(&UDP_RECV_ARGS, &id);
    if (!args)
        return 0;
    struct recv_args received = *args;
    bpf_map_delete_elem(&UDP_RECV_ARGS, &id);
    if (copied <= 0 || received.peeked)
        return 0;
    // An unconnected socket's sender, where trace_skb_consume_udp did not read it from the
    // datagram, is the one msg_name names, if any. The socket is read through a plain
    // pointer: BPF_CORE_READ on received.sk would relocate recv_args, which the kernel's
    // BTF does not have, and the loader would reject the program.
    struct sock *sk = received.sk;
    if (!received.sender.version && BPF_CORE_READ(sk, __sk_common.skc_dport) == 0)
        read_msg_name(&received.sender, received.msg);
    return emit_socket(sk, &received.sender, PROTO_UDP, FLOW_RECEIVED, copied, OWNER_TASK);
}

// Reads the sender of the datagram `skb` from its IP and UDP headers into `sender`: the same
// fields udp_recvmsg() and udpv6_recvmsg() copy to msg_name, ip_hdr(skb)->saddr or
// ipv6_hdr(skb)->saddr and udp_hdr(skb)->source (net/ipv4/udp.c, net/ipv6/udp.c). An IPv6
// socket can receive IPv4, so the version comes from the IP header, not from the socket.
// Leaves `sender` unchanged when a header cannot be read.
static __always_inline void read_sender(struct peer *sender, struct sk_buff *skb)
{
    unsigned char *head = BPF_CORE_READ(skb, head);
    __u16 network = BPF_CORE_READ(skb, network_header);
    __u16 transport = BPF_CORE_READ(skb, transport_header);
    // An offset the kernel never set is all ones (skb_transport_header_was_set() in
    // include/linux/skbuff.h).
    if (!head || network == (__u16)~0U || transport == (__u16)~0U)
        return;
    __u8 version_ihl = 0;
    if (bpf_probe_read_kernel(&version_ihl, sizeof(version_ihl), head + network) != 0)
        return;
    __be16 port = 0;
    struct udphdr *udp = (struct udphdr *)(head + transport);
    if (bpf_core_read(&port, sizeof(port), &udp->source) != 0)
        return;
    __u8 version = version_ihl >> 4;
    __u8 addr[16] = {};
    if (version == 4) {
        struct iphdr *ip = (struct iphdr *)(head + network);
        if (bpf_core_read(addr, 4, &ip->saddr) != 0)
            return;
    } else if (version == 6) {
        struct ipv6hdr *ip = (struct ipv6hdr *)(head + network);
        if (bpf_core_read(addr, sizeof(addr), &ip->saddr) != 0)
            return;
    } else {
        return;
    }
    __builtin_memcpy(sender->addr, addr, sizeof(addr));
    sender->port = port;
    sender->version = version;
}

// udp_recvmsg() and udpv6_recvmsg() end in skb_consume_udp(sk, skb, peeking ? -err : err)
// (net/ipv4/udp.c, net/ipv6/udp.c), in the task that is reading, once they have copied the
// datagram out. The length is negative when the read was MSG_PEEK: the datagram is then
// still queued, and the read that takes it is the one to count. Otherwise the read took the
// datagram, and for an unconnected socket its sender is read here, from the datagram itself,
// since the return probe can rely on nothing else (see read_msg_name). Without this probe
// a peeked datagram is counted at each read, and an unconnected socket's sender is named
// only where msg_name can be read.
SEC("kprobe/skb_consume_udp")
int BPF_KPROBE(trace_skb_consume_udp, struct sock *sk, struct sk_buff *skb, int len) {
    __u64 id = bpf_get_current_pid_tgid();
    struct recv_args *args = bpf_map_lookup_elem(&UDP_RECV_ARGS, &id);
    if (!args || args->sk != sk)
        return 0;
    if (len < 0) {
        args->peeked = 1;
        return 0;
    }
    // A connected socket's record already names its remote end (see overlay_peer).
    if (BPF_CORE_READ(sk, __sk_common.skc_dport) == 0)
        read_sender(&args->sender, skb);
    return 0;
}

// The socket can be destroyed after its last reference is dropped, in softirq or by
// another task, so the close names the owner recorded for it, as a TCP close does. That
// owner and the cookie say whose claim to the endpoint the close ends.
SEC("kprobe/udp_destroy_sock")
int BPF_KPROBE(trace_udp_destroy_sock, struct sock *sk) {
    __u64 socket = (__u64)sk;
    emit_socket(sk, NULL, PROTO_UDP, FLOW_CLOSE, 0, OWNER_RECORDED);
    bpf_map_delete_elem(&SEND_OWNERS, &socket);
    return 0;
}

// The three programs below make the kernel assign a socket's cookie, so that the records
// above read it instead of zero. They are BTF tracing programs, which may call
// bpf_get_socket_cookie() since Linux 5.12; each is optional, and a socket whose cookie
// nothing assigned is reported without one.
//
// Every TCP socket changes state before it carries data: to SYN_SENT in connect, or to
// ESTABLISHED when a listener's child completes its handshake.
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(assign_tcp_cookie, struct sock *sk) {
    bpf_get_socket_cookie(sk);
    return 0;
}

// UDP has no state to change, so its cookie is assigned at the first send. fentry needs a
// BPF trampoline, which not every architecture has.
SEC("fentry/udp_sendmsg")
int BPF_PROG(assign_udp_cookie, struct sock *sk) {
    bpf_get_socket_cookie(sk);
    return 0;
}

SEC("fentry/udpv6_sendmsg")
int BPF_PROG(assign_udp6_cookie, struct sock *sk) {
    bpf_get_socket_cookie(sk);
    return 0;
}

// Says who the running process is: its PID, start time and name are enough to tell it from an
// earlier process with the same PID.
static __always_inline void describe_process(
    struct wire_process_record *record,
    struct task_struct *task
) {
    // A process outside the loader's PID namespace is reported with PID zero, which names
    // no process the loader tracks. Only flow records carry why.
    __u8 outside = 0;
    record->pid = current_pid(&outside);
    record->timestamp = bpf_ktime_get_ns();
    // /proc/<pid> describes the thread group leader, whichever thread is running.
    record->start_boottime = BPF_CORE_READ(task, group_leader, start_boottime);
    BPF_CORE_READ_STR_INTO(&record->comm, task, group_leader, comm);
}

// The process `task` is a thread of, as one that others came from.
static __always_inline struct creator as_creator(struct task_struct *task)
{
    struct creator creator = {
        .start_boottime = BPF_CORE_READ(task, group_leader, start_boottime),
        .pid = BPF_CORE_READ(task, tgid),
    };
    return creator;
}

// Fires in the forking task before the new one first runs, for a thread as for a process.
SEC("tp_btf/sched_process_fork")
int BPF_PROG(trace_process_fork, struct task_struct *parent, struct task_struct *child)
{
    __u32 pid = BPF_CORE_READ(child, tgid);
    if (LOADER_PIDNS_INO || BPF_CORE_READ(child, pid) != pid)
        return 0;
    struct creator creator = as_creator(parent);
    if (BPF_CORE_READ(parent, group_leader, flags) & PF_FORKNOEXEC_VALUE) {
        struct creator *before = bpf_map_lookup_elem(&CREATORS, &creator.pid);
        if (before)
            creator = *before;
    }
    bpf_map_update_elem(&CREATORS, &pid, &creator, BPF_ANY);
    return 0;
}

// Reports that the running process changed its program: to which file and, given `bprm`, by
// which path, with what arguments, and what led to it.
static __always_inline int emit_exec(struct task_struct *task, struct linux_binprm *bprm)
{
    struct wire_exec_record *record = reserve_record(
        sizeof(*record), offsetof(struct wire_exec_record, args), PROCESS_EXEC);
    if (!record)
        return 0;
    describe_process(&record->process, task);
    // exec has installed the new program as the mm's exe_file by now, the file
    // /proc/<pid>/exe links to.
    struct mm_struct *mm = BPF_CORE_READ(task, mm);
    struct inode *inode = BPF_CORE_READ(mm, exe_file, f_inode);
    if (inode) {
        record->dev = BPF_CORE_READ(inode, i_sb, s_dev);
        record->ino = BPF_CORE_READ(inode, i_ino);
    }
    record->mnt_ns = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
    if (bprm)
        bpf_probe_read_kernel_str(
            &record->interp, sizeof(record->interp), BPF_CORE_READ(bprm, interp));
    // The kernel's PID of another task is the loader's only in the initial PID namespace.
    if (!LOADER_PIDNS_INO) {
        __u32 pid = record->process.pid;
        struct creator *forked_by = bpf_map_lookup_elem(&CREATORS, &pid);
        struct creator creator =
            forked_by ? *forked_by : as_creator(BPF_CORE_READ(task, real_parent));
        record->creator_pid = creator.pid;
        record->creator_start_boottime = creator.start_boottime;
    }
    // exec has just written the arguments to the new program's stack, and says where
    // (create_elf_tables() in fs/binfmt_elf.c).
    unsigned long args = BPF_CORE_READ(mm, arg_start);
    unsigned long args_len = BPF_CORE_READ(mm, arg_end) - args;
    if (args_len <= sizeof(record->args) &&
        bpf_probe_read_user(&record->args, args_len, (void *)args) == 0)
        record->args_len = args_len;
    bpf_ringbuf_submit(record, 0);
    return 0;
}

// Fires once exec has replaced the program, with the new comm already set. Needs kernel
// BTF, which hands it the exec's linux_binprm; the loader attaches trace_process_exec
// instead where it cannot.
SEC("tp_btf/sched_process_exec")
int BPF_PROG(trace_process_exec_btf, struct task_struct *task, pid_t old_pid,
             struct linux_binprm *bprm) {
    return emit_exec(task, bprm);
}

// The same, without the path exec was given.
SEC("tracepoint/sched/sched_process_exec")
int trace_process_exec(void *ctx) {
    return emit_exec((struct task_struct *)bpf_get_current_task(), NULL);
}

// Fires for every exiting thread. do_exit() has by then taken the thread out of
// signal->live, so the count is zero only when the last thread of the process is exiting:
// the test do_exit() itself makes for group_dead.
SEC("tracepoint/sched/sched_process_exit")
int trace_process_exit(void *ctx) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (BPF_CORE_READ(task, signal, live.counter) != 0)
        return 0;
    struct wire_process_record *record =
        reserve_record(sizeof(*record), sizeof(*record), PROCESS_EXIT);
    if (!record)
        return 0;
    describe_process(record, task);
    bpf_ringbuf_submit(record, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
