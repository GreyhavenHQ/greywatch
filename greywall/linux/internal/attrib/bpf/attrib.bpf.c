// SPDX-License-Identifier: (BSD-2-Clause OR GPL-2.0-only)
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

struct key4 { __u8 saddr[4]; __u8 daddr[4]; __u16 sport; __u16 dport; };
struct key6 { __u8 saddr[16]; __u8 daddr[16]; __u16 sport; __u16 dport; };
struct val { __u32 pid; __u32 pad; __u64 ktime; __u64 cookie; __u64 epoch; };

#define LRU_MAP(name, key_t) \
struct { \
    __uint(type, BPF_MAP_TYPE_LRU_HASH); \
    __uint(max_entries, 65536); \
    __type(key, key_t); \
    __type(value, struct val); \
} name SEC(".maps")

LRU_MAP(owners, __u64);
LRU_MAP(flows4, struct key4);
LRU_MAP(flows6, struct key6);
// UDP sockets by cookie. User space finds the socket of a diverted flow with
// sock_diag, which also reports this cookie. Separate from owners, so UDP
// sockets cannot evict the TCP connects that wait for sock_ops.
LRU_MAP(udp_owners, __u64);

// Non-evicting generations: a full map refuses new attribution instead of
// forgetting an exec transition. Entries are retired on leader exit.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u64);
} exec_epochs SEC(".maps");

SEC("tracepoint/sched/sched_process_exec")
int greywatch_exec(void *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u64 epoch = bpf_ktime_get_boot_ns();
    bpf_map_update_elem(&exec_epochs, &pid, &epoch, BPF_EXIST);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int greywatch_exit(void *ctx) {
    __u64 id = bpf_get_current_pid_tgid();
    __u32 pid = id >> 32;
    if ((__u32)id == pid)
        bpf_map_delete_elem(&exec_epochs, &pid);
    return 0;
}


// sock_ops cannot call get_current_pid_tgid on our baseline kernel. The
// connect hooks associate the process with the socket before port allocation.
static __always_inline int remember(struct bpf_sock_addr *ctx) {
    if (ctx->protocol != IPPROTO_TCP)
        return 1;
    __u64 cookie = bpf_get_socket_cookie(ctx);
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u64 initial = bpf_ktime_get_boot_ns();
    bpf_map_update_elem(&exec_epochs, &pid, &initial, BPF_NOEXIST);
    __u64 *epoch = bpf_map_lookup_elem(&exec_epochs, &pid);
    if (!epoch)
        return 1;
    struct val v = {
        .pid = bpf_get_current_pid_tgid() >> 32,
        .ktime = bpf_ktime_get_boot_ns(),
        .cookie = cookie,
        .epoch = *epoch,
    };
    bpf_map_update_elem(&owners, &cookie, &v, BPF_ANY);
    return 1; // observe only: never deny or redirect
}

// UDP has no sock_ops, and a connect hook runs before the source port is
// allocated: the owner is recorded by socket cookie only. connect covers
// connected sockets (Chromium's QUIC), sendmsg the ones that never connect
// (the kernel runs the sendmsg hooks only for those). sendmsg runs for each
// datagram, so an owner that is already recorded is not written again.
static __always_inline int remember_udp(struct bpf_sock_addr *ctx) {
    __u64 cookie = bpf_get_socket_cookie(ctx);
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct val *old = bpf_map_lookup_elem(&udp_owners, &cookie);
    __u64 *epoch = bpf_map_lookup_elem(&exec_epochs, &pid);
    if (old && epoch && old->pid == pid && old->epoch == *epoch)
        return 1;
    __u64 now = bpf_ktime_get_boot_ns();
    if (!epoch) {
        bpf_map_update_elem(&exec_epochs, &pid, &now, BPF_NOEXIST);
        epoch = bpf_map_lookup_elem(&exec_epochs, &pid);
        if (!epoch)
            return 1;
    }
    struct val v = {
        .pid = pid,
        .ktime = now,
        .cookie = cookie,
        .epoch = *epoch,
    };
    bpf_map_update_elem(&udp_owners, &cookie, &v, BPF_ANY);
    return 1; // observe only: never deny or redirect
}

SEC("cgroup/connect4") int greywatch_connect4(struct bpf_sock_addr *ctx) {
    if (ctx->protocol == IPPROTO_UDP)
        return remember_udp(ctx);
    return remember(ctx);
}
SEC("cgroup/connect6") int greywatch_connect6(struct bpf_sock_addr *ctx) {
    if (ctx->protocol == IPPROTO_UDP)
        return remember_udp(ctx);
    return remember(ctx);
}
SEC("cgroup/sendmsg4") int greywatch_sendmsg4(struct bpf_sock_addr *ctx) {
    return remember_udp(ctx);
}
SEC("cgroup/sendmsg6") int greywatch_sendmsg6(struct bpf_sock_addr *ctx) {
    return remember_udp(ctx);
}

SEC("sockops") int greywatch_sockops(struct bpf_sock_ops *ctx) {
    if (ctx->family != AF_INET && ctx->family != AF_INET6)
        return 0;
    int connecting = ctx->op == BPF_SOCK_OPS_TCP_CONNECT_CB;
    int closing = ctx->op == BPF_SOCK_OPS_STATE_CB &&
        (ctx->args[1] == BPF_TCP_CLOSE || ctx->args[1] == BPF_TCP_CLOSE_WAIT ||
         ctx->args[1] == BPF_TCP_TIME_WAIT);
    if (!connecting && !closing)
        return 0;
    __u64 cookie = bpf_get_socket_cookie(ctx);
    struct val *owner = bpf_map_lookup_elem(&owners, &cookie);
    if (connecting && !owner)
        return 0;
    if (ctx->family == AF_INET) {
        struct key4 k = {};
        __builtin_memcpy(k.saddr, &ctx->local_ip4, 4);
        __builtin_memcpy(k.daddr, &ctx->remote_ip4, 4);
        k.sport = *(volatile __u32 *)&ctx->local_port;
        k.dport = bpf_ntohl(*(volatile __u32 *)&ctx->remote_port);
        if (connecting) {
            bpf_map_update_elem(&flows4, &k, owner, BPF_ANY);
        } else {
            struct val *v = bpf_map_lookup_elem(&flows4, &k);
            if (v && v->cookie == cookie)
                bpf_map_delete_elem(&flows4, &k);
        }
    } else {
        struct key6 k = {};
        // The byte-array key has alignment 2. Read each context word first
        // so clang cannot lower memcpy to forbidden half-word ctx loads.
#pragma unroll
        for (int i = 0; i < 4; i++) {
            __u32 s = *(volatile __u32 *)&ctx->local_ip6[i];
            __u32 d = *(volatile __u32 *)&ctx->remote_ip6[i];
            __builtin_memcpy(&k.saddr[i * 4], &s, 4);
            __builtin_memcpy(&k.daddr[i * 4], &d, 4);
        }
        k.sport = *(volatile __u32 *)&ctx->local_port;
        k.dport = bpf_ntohl(*(volatile __u32 *)&ctx->remote_port);
        if (connecting) {
            bpf_map_update_elem(&flows6, &k, owner, BPF_ANY);
        } else {
            struct val *v = bpf_map_lookup_elem(&flows6, &k);
            if (v && v->cookie == cookie)
                bpf_map_delete_elem(&flows6, &k);
        }
    }
    bpf_map_delete_elem(&owners, &cookie);
    if (connecting)
        bpf_sock_ops_cb_flags_set(ctx, ctx->bpf_sock_ops_cb_flags | BPF_SOCK_OPS_STATE_CB_FLAG);
    return 0;
}
char LICENSE[] SEC("license") = "Dual BSD/GPL";
