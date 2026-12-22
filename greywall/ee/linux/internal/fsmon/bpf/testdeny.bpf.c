// SPDX-License-Identifier: (BSD-2-Clause OR GPL-2.0-only)
// Tests only (built into *_test files): a BPF LSM file_open hook that
// refuses the opens of the inodes in deny, as BPF LSM enforcement, AppArmor
// or SELinux can. The sensitive-read program must not report these opens.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define EPERM 1

struct inode { unsigned long i_ino; } __attribute__((preserve_access_index));
struct file { struct inode *f_inode; } __attribute__((preserve_access_index));

// inode number → 1: opens refused.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16);
    __type(key, __u64);
    __type(value, __u8);
} deny SEC(".maps");

SEC("lsm/file_open")
int BPF_PROG(greywatch_test_deny, struct file *file, int ret) {
    if (ret)
        return ret;
    __u64 ino = BPF_CORE_READ(file, f_inode, i_ino);
    if (bpf_map_lookup_elem(&deny, &ino))
        return -EPERM;
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
