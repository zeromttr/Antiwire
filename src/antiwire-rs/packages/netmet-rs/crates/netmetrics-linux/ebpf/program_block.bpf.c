// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// Blocks the IP traffic of programs, each named by the path of its executable. README.md in
// this directory is the contract with the loader.
//
// The loader puts a hash of each blocked path in BLOCKED. A program here finds the path of the
// process that uses a socket, hashes it the same way, and keeps the result with the socket, so
// a packet is judged by the socket it belongs to and not by whatever task happens to run.

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define AF_INET_VALUE 2
#define AF_INET6_VALUE 10
#define TCP_CLOSE_VALUE 7
#define TCP_LISTEN_VALUE 10
// include/linux/netdevice.h: every network namespace numbers its loopback device 1.
#define LOOPBACK_IFINDEX_VALUE 1
// include/net/sock.h: the program chose the port its socket is bound to.
#define SOCK_BINDPORT_LOCK_VALUE 8

// Which end opened the traffic of a socket, and which traffic of a program is blocked. The
// loader writes these values into BLOCKED.
#define OUTBOUND 1
#define INBOUND 2
// A connection older than these programs. Nothing says who opened it, so it is dropped only
// when both kinds are blocked.
#define EITHER (OUTBOUND | INBOUND)

// NAME_MAX of include/uapi/linux/limits.h, and the terminating NUL.
#define NAME_SIZE 256
#define NAME_WORDS (NAME_SIZE / 8)
// The most names and mounts between a file and the root. The loader refuses a path with more
// than MAX_NAMES names (program_path.rs), which leaves room for the mounts it crosses.
#define MAX_STEPS 80

#define HASH_START 0xcbf29ce484222325ULL
#define HASH_FACTOR 0x9e3779b97f4a7c15ULL

// What of each program is blocked, by the hash of its path: OUTBOUND, INBOUND or both.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, __u32);
} BLOCKED SEC(".maps");

struct owner {
    // The hash of the program's path, or zero while no process is known to use the socket.
    __u64 program;
    // OUTBOUND, INBOUND or EITHER, or zero while that is not known.
    __u32 opened;
    // Whether the program chose the port of the socket, as a server does. The kernel chooses a
    // client's when it connects or first sends.
    __u32 chose_port;
};

// The program each socket belongs to. A connection that is accepted gets a copy of its
// listener's entry (BPF_F_CLONE), which the packet programs have by then marked INBOUND.
struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_CLONE);
    __type(key, int);
    __type(value, struct owner);
} OWNERS SEC(".maps");

// Adds one name of a path to its hash. Every name takes the same number of words, its unused
// end zero, so two different paths never feed the hash the same words.
static __always_inline __u64 hash_name(__u64 hash, const __u64 *words)
{
    #pragma clang loop unroll(full)
    for (int i = 0; i < NAME_WORDS; i++) {
        hash = (hash ^ words[i]) * HASH_FACTOR;
        hash ^= hash >> 32;
    }
    return hash;
}

// The hash of the path of the program `task` runs, or zero for a kernel thread and for a file
// that has no path.
//
// Walks from the file to the root of its mount namespace, as __prepend_path() in fs/d_path.c
// does for /proc/<pid>/exe, which is where the loader's caller has the path from. bpf_d_path()
// would do it, but the kernel does not offer it to these program types.
static __always_inline __u64 program_of(struct task_struct *task)
{
    struct file *file = BPF_CORE_READ(task, mm, exe_file);
    if (!file)
        return 0;
    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    struct vfsmount *vfsmnt = BPF_CORE_READ(file, f_path.mnt);
    struct mount *mount = container_of(vfsmnt, struct mount, mnt);
    __u64 hash = HASH_START;

    for (int i = 0; i < MAX_STEPS; i++) {
        struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
        if (dentry == BPF_CORE_READ(mount, mnt.mnt_root)) {
            struct mount *above = BPF_CORE_READ(mount, mnt_parent);
            if (above == mount)
                return hash ? hash : 1;
            dentry = BPF_CORE_READ(mount, mnt_mountpoint);
            mount = above;
            continue;
        }
        // Not below the root of its mount, as a file that was never in a directory is not.
        if (dentry == parent)
            return 0;
        __u64 words[NAME_WORDS] = {};
        const unsigned char *name = BPF_CORE_READ(dentry, d_name.name);
        if (bpf_probe_read_kernel_str(words, sizeof(words), name) < 0)
            return 0;
        hash = hash_name(hash, words);
        dentry = parent;
    }
    return 0;
}

static __always_inline __u64 running_program(void)
{
    return program_of((struct task_struct *)bpf_get_current_task());
}

// The first process opens sockets for services it starts later (systemd.socket(5)). Such a
// socket stays without an owner until adopt_sockets finds the service holding it.
static __always_inline bool opened_for_another(void)
{
    return bpf_get_current_pid_tgid() >> 32 == 1;
}

// Whether `program` is blocked for traffic that `opened` describes.
static __always_inline bool is_blocked(__u64 program, __u32 opened)
{
    __u32 *blocked = program ? bpf_map_lookup_elem(&BLOCKED, &program) : NULL;
    return blocked && (*blocked & opened) == opened;
}

// A new socket belongs to the program that opens it.
SEC("cgroup/sock_create")
int own_new_socket(struct bpf_sock *ctx)
{
    if (opened_for_another())
        return 1;
    struct owner *owner = bpf_sk_storage_get(&OWNERS, ctx, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (owner)
        owner->program = running_program();
    return 1;
}

// The kernel opens the TCP sockets under an MPTCP one itself, for which own_new_socket does not
// run. The one a server listens on is bound in the server's name.
static __always_inline int own_bound_socket(struct bpf_sock_addr *ctx)
{
    struct bpf_sock *sk = ctx->sk;
    if (!sk)
        return 1;
    struct owner *owner = bpf_sk_storage_get(&OWNERS, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (!owner)
        return 1;
    if (ctx->user_port)
        owner->chose_port = 1;
    if (!owner->program && !opened_for_another())
        owner->program = running_program();
    return 1;
}

SEC("cgroup/bind4")
int own_bound_socket4(struct bpf_sock_addr *ctx)
{
    return own_bound_socket(ctx);
}

SEC("cgroup/bind6")
int own_bound_socket6(struct bpf_sock_addr *ctx)
{
    return own_bound_socket(ctx);
}

// Refuses a connection, or a datagram to an address its sender names, with EPERM.
//
// A socket can have been handed to another program than the one that opened it, so both count.
//
// A server that answers a datagram sends as a client does. So a datagram socket whose port was
// chosen is left to allow_packet, which knows it by the first packet it has.
static __always_inline int allow_send(struct bpf_sock_addr *ctx, bool connects, bool loopback)
{
    struct bpf_sock *sk = ctx->sk;
    if (!sk)
        return 1;
    struct owner *owner = bpf_sk_storage_get(&OWNERS, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (!owner)
        return 1;
    __u64 program = running_program();
    if (!owner->program)
        owner->program = program;
    if (!owner->opened && (connects || !owner->chose_port))
        owner->opened = OUTBOUND;
    if (loopback || !owner->opened)
        return 1;
    return !is_blocked(program, owner->opened) && !is_blocked(owner->program, owner->opened);
}

// 127.0.0.0/8, and 0.0.0.0, which also reaches this host.
static __always_inline bool is_loopback4(__be32 address)
{
    return address == 0 || (bpf_ntohl(address) >> 24) == 127;
}

// ::1 and ::, and the IPv4 ones as an IPv6 socket names them (::ffff:127.0.0.1).
static __always_inline bool is_loopback6(struct bpf_sock_addr *ctx)
{
    if (ctx->user_ip6[0] != 0 || ctx->user_ip6[1] != 0)
        return false;
    if (ctx->user_ip6[2] == 0)
        return ctx->user_ip6[3] == 0 || ctx->user_ip6[3] == bpf_htonl(1);
    return ctx->user_ip6[2] == bpf_htonl(0xffff) && is_loopback4(ctx->user_ip6[3]);
}

SEC("cgroup/connect4")
int allow_connect4(struct bpf_sock_addr *ctx)
{
    return allow_send(ctx, true, is_loopback4(ctx->user_ip4));
}

SEC("cgroup/connect6")
int allow_connect6(struct bpf_sock_addr *ctx)
{
    return allow_send(ctx, true, is_loopback6(ctx));
}

SEC("cgroup/sendmsg4")
int allow_sendmsg4(struct bpf_sock_addr *ctx)
{
    return allow_send(ctx, false, is_loopback4(ctx->user_ip4));
}

SEC("cgroup/sendmsg6")
int allow_sendmsg6(struct bpf_sock_addr *ctx)
{
    return allow_send(ctx, false, is_loopback6(ctx));
}

// Drops a packet of a blocked program's socket, whenever the socket was opened.
static __always_inline int allow_packet(struct __sk_buff *skb, __u32 direction)
{
    if (skb->ifindex == LOOPBACK_IFINDEX_VALUE)
        return 1;
    struct bpf_sock *sk = skb->sk;
    if (!sk)
        return 1;
    sk = bpf_sk_fullsock(sk);
    if (!sk)
        return 1;
    struct owner *owner = bpf_sk_storage_get(&OWNERS, sk, 0, 0);
    if (!owner)
        return 1;
    // A TCP socket that connected is marked by then, so any other listens or was accepted. A
    // datagram socket that is not marked is one allow_send left to this.
    if (!owner->opened)
        owner->opened = sk->protocol == IPPROTO_TCP ? INBOUND : direction;
    return !is_blocked(owner->program, owner->opened);
}

SEC("cgroup_skb/egress")
int allow_egress(struct __sk_buff *skb)
{
    return allow_packet(skb, OUTBOUND);
}

SEC("cgroup_skb/ingress")
int allow_ingress(struct __sk_buff *skb)
{
    return allow_packet(skb, INBOUND);
}

// Gives each open socket without an owner to a process that holds it: those older than these
// programs, and those the first process opened for a service. The loader reads this iterator to
// run it once over every open file (Documentation/bpf/bpf_iterators.rst).
SEC("iter/task_file")
int adopt_sockets(struct bpf_iter__task_file *ctx)
{
    struct task_struct *task = ctx->task;
    struct file *file = ctx->file;
    if (!task || !file || task->tgid == 1)
        return 0;
    struct socket *socket = bpf_sock_from_file(file);
    if (!socket)
        return 0;
    struct sock *sk = socket->sk;
    if (!sk)
        return 0;
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET_VALUE && family != AF_INET6_VALUE)
        return 0;
    struct owner *owner = bpf_sk_storage_get(&OWNERS, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (!owner || owner->program)
        return 0;
    owner->program = program_of(task);
    owner->chose_port =
        !!(BPF_CORE_READ_BITFIELD_PROBED(sk, sk_userlocks) & SOCK_BINDPORT_LOCK_VALUE);
    if (owner->opened)
        return 0;
    __u16 protocol = BPF_CORE_READ(sk, sk_protocol);
    if (protocol == IPPROTO_TCP) {
        __u8 state = BPF_CORE_READ(sk, __sk_common.skc_state);
        if (state == TCP_LISTEN_VALUE)
            owner->opened = INBOUND;
        else if (state != TCP_CLOSE_VALUE)
            owner->opened = EITHER;
    } else if (protocol == IPPROTO_UDP && BPF_CORE_READ(sk, __sk_common.skc_num) &&
               !owner->chose_port) {
        owner->opened = OUTBOUND;
    }
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
