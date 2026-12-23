// SPDX-License-Identifier: (BSD-2-Clause OR GPL-2.0-only)
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

// Only fields used by CO-RE; offsets are relocated against kernel BTF.
struct kuid_t { unsigned int val; } __attribute__((preserve_access_index));
struct cred { struct kuid_t euid; } __attribute__((preserve_access_index));
struct atomic_t { int counter; } __attribute__((preserve_access_index));
struct signal_struct { struct atomic_t live; } __attribute__((preserve_access_index));
struct task_struct {
    int pid, tgid;
    unsigned long long start_boottime;
    const struct cred *cred;
    struct task_struct *group_leader;
    struct signal_struct *signal;
} __attribute__((preserve_access_index));
struct event { __u32 type, pid, ppid, uid; __u64 start, parent_start, at; };
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");
// Overflow is reconciled by the reader with a /proc sweep and seed.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} lost SEC(".maps");

static __always_inline int emit(__u32 type, struct task_struct *task, struct task_struct *parent) {
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __u32 key = 0;
        __u64 *count = bpf_map_lookup_elem(&lost, &key);
        if (count)
            __sync_fetch_and_add(count, 1);
        return 0;
    }
    e->type = type;
    e->pid = BPF_CORE_READ(task, tgid);
    e->ppid = parent ? BPF_CORE_READ(parent, tgid) : 0;
    e->uid = BPF_CORE_READ(task, cred, euid.val);
    e->start = BPF_CORE_READ(task, group_leader, start_boottime) / 10000000;
    e->parent_start = parent ? BPF_CORE_READ(parent, group_leader, start_boottime) / 10000000 : 0;
    e->at = bpf_ktime_get_boot_ns();
    bpf_ringbuf_submit(e, 0);
    return 0;
}
SEC("tracepoint/sched/sched_process_exec") int greywatch_exec(void *ctx) {
    struct task_struct *task = (void *)bpf_get_current_task();
    return emit(1, task, 0);
}
SEC("tracepoint/sched/sched_process_exit") int greywatch_exit(void *ctx) {
    struct task_struct *task = (void *)bpf_get_current_task();
    // signal->live is decremented before sched_process_exit. Emit once, for
    // group death, even when the final exiting thread is not the leader.
    if (BPF_CORE_READ(task, signal, live.counter) != 0)
        return 0;
    return emit(2, task, 0);
}
SEC("raw_tracepoint/sched_process_fork") int greywatch_fork(struct bpf_raw_tracepoint_args *ctx) {
    struct task_struct *parent = (void *)ctx->args[0];
    struct task_struct *child = (void *)ctx->args[1];
    if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid))
        return 0;
    return emit(3, child, parent);
}
char LICENSE[] SEC("license") = "Dual BSD/GPL";
struct event *unused_event __attribute__((unused));
