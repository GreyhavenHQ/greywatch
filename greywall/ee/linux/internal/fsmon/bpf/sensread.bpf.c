// SPDX-License-Identifier: (BSD-2-Clause OR GPL-2.0-only)
// Sensitive reads. fanotify cannot
// select paths in the kernel and its FAN_OPEN does not say read or write, so
// reads under the sensitive paths are taken here: when security_file_open
// returns 0 (the LSMs, BPF LSM enforcement among them, let the open go on),
// a read of a regular file by a uid the daemon watches is checked against
// the selected folders and files by inode, walking up the file's parents.
// Only a match is reported, with the names from the selected entry down to
// the file; userspace builds the path and checks it (an inode number can
// repeat on another filesystem). An open refused by an LSM is not a read.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define FMODE_READ 0x1
#define FMODE_EXEC 0x20
#define S_IFMT 00170000
#define S_IFREG 0100000
// Parents walked up from the file (a deeper file is not checked) and names
// reported below the selected entry (a deeper match is counted, not sent).
#define MAX_UP 32
#define MAX_BELOW 8
#define NAME_LEN 256

// Only fields used by CO-RE; offsets are relocated against kernel BTF.
struct kuid_t { unsigned int val; } __attribute__((preserve_access_index));
struct cred { struct kuid_t euid; } __attribute__((preserve_access_index));
struct qstr { unsigned int hash, len; const unsigned char *name; } __attribute__((preserve_access_index));
struct inode { unsigned long i_ino; unsigned short i_mode; } __attribute__((preserve_access_index));
struct dentry { struct qstr d_name; struct inode *d_inode; struct dentry *d_parent; } __attribute__((preserve_access_index));
struct vfsmount;
struct path { struct vfsmount *mnt; struct dentry *dentry; } __attribute__((preserve_access_index));
struct file { struct path f_path; struct inode *f_inode; unsigned int f_mode; } __attribute__((preserve_access_index));
struct mm_struct { struct file *exe_file; } __attribute__((preserve_access_index));
struct task_struct {
    unsigned long long start_boottime;
    const struct cred *cred;
    struct task_struct *group_leader;
    struct mm_struct *mm;
} __attribute__((preserve_access_index));

// type: SENS_EVENT, after procmon's event types (1 exec, 2 exit, 3 fork):
// userspace puts this program's ring in place of procmon's, so a process's
// exec is read before its reads (the read is then the new image's).
// below: names[0] is the file's name, names[below-1] the name just under
// the selected entry (0: the file is the entry). exe_ino: the reading
// process's image, so userspace reports the read once it knows that image
// (fanotify's exec event may come after this one).
#define SENS_EVENT 4
struct sens_event {
    __u32 type, pid, uid, watch;
    __u64 start, ino, exe_ino;
    __u32 below, mode;
    char names[MAX_BELOW][NAME_LEN];
};

// uid → 1: users whose layer the daemon applies.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u8);
} uids SEC(".maps");
// inode number → entry id (userspace keeps the paths).
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, __u32);
} watch SEC(".maps");
// [0]: the daemon's tgid (its own opens are not reported).
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} self SEC(".maps");
// As procmon's events map (same size), which replaces it when that source runs.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");
// kprobe fallback: thread (pid_tgid) → the file its security_file_open
// got, read by the kretprobe with the result. LRU: an entry whose return
// was missed (kretprobe maxactive) is dropped in time, not kept.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u64);
} opening SEC(".maps");
// [0]: events lost (ring full), [1]: matches deeper than MAX_BELOW.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} counts SEC(".maps");

static __always_inline void count(__u32 key) {
    __u64 *c = bpf_map_lookup_elem(&counts, &key);
    if (c)
        __sync_fetch_and_add(c, 1);
}

// wanted: a read (not an exec) of a regular file by a watched uid, not
// by the daemon. The cheap checks, before the walk.
static __always_inline int wanted(struct file *file) {
    if (!file)
        return 0;
    unsigned int mode = BPF_CORE_READ(file, f_mode);
    if (!(mode & FMODE_READ) || (mode & FMODE_EXEC))
        return 0;
    struct task_struct *task = (void *)bpf_get_current_task();
    __u32 uid = BPF_CORE_READ(task, cred, euid.val);
    if (!bpf_map_lookup_elem(&uids, &uid))
        return 0;
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    __u32 zero = 0;
    __u32 *me = bpf_map_lookup_elem(&self, &zero);
    if (me && *me == tgid)
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    return (BPF_CORE_READ(inode, i_mode) & S_IFMT) == S_IFREG;
}

// handle: a wanted open that the LSMs let go on.
static __always_inline int handle(struct file *file) {
    if (!wanted(file))
        return 0;
    unsigned int mode = BPF_CORE_READ(file, f_mode);
    struct task_struct *task = (void *)bpf_get_current_task();
    __u32 uid = BPF_CORE_READ(task, cred, euid.val);
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    struct inode *inode = BPF_CORE_READ(file, f_inode);

    struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
    struct dentry *below[MAX_BELOW] = {};
    __u32 *hit = 0;
    __u32 level = 0;
#pragma unroll
    for (int i = 0; i < MAX_UP; i++) {
        __u64 ino = BPF_CORE_READ(d, d_inode, i_ino);
        hit = bpf_map_lookup_elem(&watch, &ino);
        if (hit) {
            level = i;
            break;
        }
        if (i < MAX_BELOW)
            below[i] = d;
        struct dentry *parent = BPF_CORE_READ(d, d_parent);
        if (!parent || parent == d)
            return 0;
        d = parent;
    }
    if (!hit)
        return 0;
    if (level > MAX_BELOW) {
        count(1);
        return 0;
    }
    struct sens_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        count(0);
        return 0;
    }
    e->type = SENS_EVENT;
    e->pid = tgid;
    e->uid = uid;
    e->start = BPF_CORE_READ(task, group_leader, start_boottime) / 10000000;
    e->ino = BPF_CORE_READ(inode, i_ino);
    e->exe_ino = BPF_CORE_READ(task, mm, exe_file, f_inode, i_ino);
    e->watch = *hit;
    e->below = level;
    e->mode = mode;
#pragma unroll
    for (int j = 0; j < MAX_BELOW; j++) {
        e->names[j][0] = 0;
        if (j < level && below[j]) {
            const unsigned char *name = BPF_CORE_READ(below[j], d_name.name);
            if (bpf_probe_read_kernel_str(e->names[j], NAME_LEN, name) < 0)
                e->names[j][0] = 0;
        }
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// fexit where the kernel has BPF trampolines (x86_64 5.5+, arm64 6.0+):
// after the LSM hooks, with their result. kprobe and kretprobe otherwise.
// Userspace loads one of the two.
SEC("fexit/security_file_open")
int BPF_PROG(greywatch_sens_fexit, struct file *file, int ret) {
    if (ret)
        return 0;
    return handle(file);
}

// The first argument and the return value registers, relocated against
// the kernel's pt_regs (no vmlinux.h here; bpf2go builds one object per
// architecture).
#if defined(__TARGET_ARCH_x86)
struct pt_regs { unsigned long di, ax; } __attribute__((preserve_access_index));
#define FIRST_ARG(r) ((r)->di)
#define RET(r) ((r)->ax)
#elif defined(__TARGET_ARCH_arm64)
struct pt_regs { unsigned long regs[31]; } __attribute__((preserve_access_index));
#define FIRST_ARG(r) ((r)->regs[0])
#define RET(r) ((r)->regs[0])
#else
#error "sensread: unsupported architecture"
#endif

// Entry: keep the file of a wanted open for the return (the argument
// register is gone by then).
SEC("kprobe/security_file_open")
int greywatch_sens_kprobe(struct pt_regs *ctx) {
    struct file *file = (struct file *)FIRST_ARG(ctx);
    if (!wanted(file))
        return 0;
    __u64 id = bpf_get_current_pid_tgid();
    __u64 f = (__u64)file;
    bpf_map_update_elem(&opening, &id, &f, BPF_ANY);
    return 0;
}

// Return: report the kept open if the LSMs let it go on.
SEC("kretprobe/security_file_open")
int greywatch_sens_kretprobe(struct pt_regs *ctx) {
    __u64 id = bpf_get_current_pid_tgid();
    __u64 *f = bpf_map_lookup_elem(&opening, &id);
    if (!f)
        return 0;
    struct file *file = (struct file *)*f;
    bpf_map_delete_elem(&opening, &id);
    if ((int)RET(ctx))
        return 0;
    return handle(file);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
struct sens_event *unused_sens_event __attribute__((unused));
