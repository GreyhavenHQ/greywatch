// SPDX-License-Identifier: (BSD-2-Clause OR GPL-2.0-only)
// The local file rules in the
// kernel, as the macOS AUTH clients enforce them. A BPF LSM program on its
// own: no exec gate. For a file operation (an
// open for read or write, a create, a delete, a rename, a link, a truncate,
// a chmod or chown) by a user with a local layer:
//   1. a cheap prefilter: the file's name (exact, prefix, suffix) or a
//      folder above it (by inode) is one a deny rule needs;
//   2. the path (bpf_path_d_path) through the automata of the reader's
//      profile chain and of the all-programs chain; each automaton gives
//      the set of rules that match, whose decision list is walked with the
//      reader's exceptions (its executable's path through the exception
//      automaton, and the bits the daemon set for exceptions by package);
//   3. a Block deny refuses (-EPERM); a Block or Watch deny is reported.
// The daemon (localfs_linux.go) compiles the rules (localfs_compile.go)
// and writes each process's profile into its task storage.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

typedef unsigned short umode_t;
struct kuid_t { unsigned int val; } __attribute__((preserve_access_index));
struct cred { struct kuid_t euid; } __attribute__((preserve_access_index));
struct qstr { unsigned int hash, len; const unsigned char *name; } __attribute__((preserve_access_index));
struct inode { unsigned long i_ino; unsigned short i_mode; } __attribute__((preserve_access_index));
struct dentry { struct qstr d_name; struct inode *d_inode; struct dentry *d_parent; } __attribute__((preserve_access_index));
struct vfsmount;
struct path { struct vfsmount *mnt; struct dentry *dentry; } __attribute__((preserve_access_index));
struct file { struct path f_path; struct inode *f_inode; unsigned int f_mode; } __attribute__((preserve_access_index));
struct fs_struct { struct path root; } __attribute__((preserve_access_index));
struct ns_common { unsigned int inum; } __attribute__((preserve_access_index));
struct mnt_namespace { struct ns_common ns; } __attribute__((preserve_access_index));
struct nsproxy { struct mnt_namespace *mnt_ns; } __attribute__((preserve_access_index));
struct mm_struct { struct file *exe_file; } __attribute__((preserve_access_index));
struct linux_binprm;
struct task_struct {
    int tgid;
    unsigned long long start_boottime;
    struct task_struct *group_leader;
    const struct cred *cred;
    struct mm_struct *mm;
    struct fs_struct *fs;
    struct nsproxy *nsproxy;
} __attribute__((preserve_access_index));

extern struct task_struct *bpf_task_from_pid(__s32 pid) __ksym;
extern void bpf_task_release(struct task_struct *task) __ksym;
extern int bpf_path_d_path(struct path *path, char *buf, unsigned long size) __ksym;
extern struct file *bpf_get_task_exe_file(struct task_struct *task) __ksym;
extern void bpf_put_file(struct file *file) __ksym;

#define PATH_MAX 4096
#define EPERM 1
#define FMODE_READ 0x1
#define FMODE_WRITE 0x2
#define FMODE_EXEC 0x20
#define S_IFMT 00170000
#define S_IFREG 0100000
#define S_IFDIR 0040000
#define CLONE_THREAD 0x00010000
#define MAX_UP 32
#define NAME_HEAD 64
#define NAME_MAX 255
#define ITEMS 4
#define AFFIX_LEN 16
#define AFFIXES 8
#define GROUPS 4
#define DECISIONS 8
#define EVENT_WINDOW_NS 1000000000ULL

enum { READ, WRITE, CREATE, DELETE, RENAME, SETATTR };
// The operation a record reports (localfs_linux.go localOps).
enum { OP_OPEN, OP_TRUNCATE, OP_CREATE, OP_MKDIR, OP_SYMLINK, OP_UNLINK, OP_RENAME, OP_LINK, OP_SETATTR };
enum { VERDICT_NONE, VERDICT_ALLOW, VERDICT_WATCH, VERDICT_BLOCK, VERDICT_UNRESOLVED };

struct dfa_row { __u32 next[256]; __u32 result; };
struct chain { __u32 n, automata[GROUPS]; };
struct affix { __u32 classes, len; char s[AFFIX_LEN]; };
// One user's policy. classes: the classes a deny rule covers; always:
// classes whose rules need every path; exe: the exception automaton (0:
// none); slow: exception bits the daemon sets (by package or hash).
struct user {
    struct chain all;
    __u32 exe, slow, classes, always, nprefix, nsuffix;
    struct affix prefix[AFFIXES], suffix[AFFIXES];
};
struct profile_key { __u32 uid, profile; };
struct anchor_key { __u32 uid, padding; __u64 ino; };
// classes: rules need the subtree; block: a Block rule names this path
// exactly (refused when the path cannot be resolved).
struct anchor { __u32 classes, block; };
struct name_key { __u32 uid, len, hash, padding; };
struct decision_key { __u32 automaton, set; };
struct entry { __u16 rule; __u8 except, verdict; };
struct decision { __u32 n; struct entry e[DECISIONS]; };
// A process's profile (set by the daemon from its process tree; inherited
// at fork) and its exception bits by package (valid until the next exec).
struct proc { __u32 uid, profile, slow, slow_ok; };
struct config { __u32 self, mnt_ns; };
// The chain parts of one decision: each group's decision list key (0: no
// rule matched), found by the path; walked once the reader's exception
// bits are known.
struct pending { struct decision_key key[GROUPS]; };
// path: the object; target: a rename's or link's new name; keys: per
// request item, the profile's and the all-programs chain's lists.
struct scratch {
    char path[PATH_MAX], target[PATH_MAX], exe[PATH_MAX];
    struct pending keys[ITEMS][2];
};
// verdict: VERDICT_WATCH, VERDICT_BLOCK or VERDICT_UNRESOLVED (refused,
// its path could not be resolved). chain: 0 the profile's, 1 all programs.
// exe_ino: the reader's image, so userspace names it once its process
// tree has that image (fanotify's exec event may come later).
struct local_event {
    __u32 type, pid, uid, profile;
    __u64 start, exe_ino;
    __u32 cls, op, access, verdict, chain, rule, is_dir, padding;
    char path[PATH_MAX], target[PATH_MAX];
};
struct recent_key { __u32 tgid, kind; __u64 start, hash; };

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u32);
    __type(value, struct dfa_row);
} automaton_template SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __array(values, typeof(automaton_template));
} automata SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct user);
} users SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, struct profile_key);
    __type(value, struct chain);
} profiles SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct anchor_key);
    __type(value, struct anchor);
} anchors SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct name_key);
    __type(value, __u32);
} names SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct decision_key);
    __type(value, struct decision);
} decisions SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct proc);
} procs SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct config);
} settings SEC(".maps");
// Sleepable hooks can be preempted: per-thread buffers, not per-CPU ones
// (as fsenforce's).
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u64);
    __type(value, struct scratch);
} buffers SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, struct scratch);
} empty_buffer SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct recent_key);
    __type(value, __u64);
} recent SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} events SEC(".maps");
// [0] records lost (ring full), [1] no buffer, [2] unresolved, [3]
// refused, [4] watched, [5] deeper than MAX_UP (checked in full).
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u64);
} counts SEC(".maps");

static __always_inline void count(__u32 key) {
    __u64 *c = bpf_map_lookup_elem(&counts, &key);
    if (c)
        __sync_fetch_and_add(c, 1);
}

// --- automata (the walk of fsenforce.bpf.c) ---------------------------------

struct match_context {
    void *map;
    struct dfa_row *alphabet;
    char *path;
    __u32 pos, st, count, result;
};
static long transition(__u32 index, void *data) {
    struct match_context *ctx = data;
    __u32 i = ctx->pos;
    if (i >= PATH_MAX) { ctx->result = 0; return 1; }
    if (!ctx->st) { ctx->result = 0; return 1; }
    __u32 rune = (__u8)ctx->path[i];
    if (!rune) {
        struct dfa_row *row = bpf_map_lookup_elem(ctx->map, &ctx->st);
        ctx->result = row ? row->result : 0;
        return 1;
    }
    i++;
    if (rune >= 0x80) {
        __u32 n = rune < 0xe0 ? 1 : rune < 0xf0 ? 2 : 3;
        __u32 value = rune & (n == 1 ? 0x1f : n == 2 ? 0x0f : 0x07);
        __u32 min = n == 1 ? 0x80 : n == 2 ? 0x800 : 0x10000;
        int valid = rune >= 0xc2 && rune <= 0xf4;
        for (__u32 j = 0; j < 3; j++) {
            if (j >= n) break;
            __u32 off = i + j;
            if (off >= PATH_MAX) { valid = 0; break; }
            asm volatile("" : "+r"(off));
            off &= PATH_MAX - 1;
            __u32 b = (__u8)ctx->path[off];
            if ((b & 0xc0) != 0x80) valid = 0;
            value = (value << 6) | (b & 0x3f);
        }
        if (value < min || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) valid = 0;
        if (valid) { rune = value; i += n; }
        else rune = 0xfffd;
    }
    __u32 lo = 0, hi = ctx->count;
    for (int j = 0; j < 9; j++) {
        if (lo + 1 >= hi) break;
        __u32 mid = (lo + hi) / 2;
        if (mid >= 256) { ctx->result = 0; return 1; }
        if (ctx->alphabet->next[mid] <= rune) lo = mid;
        else hi = mid;
    }
    struct dfa_row *row = bpf_map_lookup_elem(ctx->map, &ctx->st);
    if (!row || lo >= 256) { ctx->result = 0; return 1; }
    ctx->st = row->next[lo];
    ctx->pos = i;
    return 0;
}

// match_path runs automaton id on a scratch path (which: 0 the object, 1
// the executable, 2 the target) from lane's start: the result of the state the path ends in (a set
// index, or exception bits), 0 for none. Global functions (not inlined)
// are verified once each, not once per caller state.
__noinline int match_path(__u32 id, struct scratch *s, __u32 which, __u32 lane) {
    if (!s || lane >= 7) return 0;
    void *map = bpf_map_lookup_elem(&automata, &id);
    if (!map) return 0;
    __u32 zero = 0, one = 1;
    struct dfa_row *header = bpf_map_lookup_elem(map, &zero);
    struct dfa_row *alphabet = bpf_map_lookup_elem(map, &one);
    if (!header || !alphabet) return 0;
    __u32 count = header->next[7];
    if (count == 0 || count > 256) return 0;
    __u32 l = lane;
    asm volatile("" : "+r"(l));
    l &= 7;
    struct match_context ctx = {
        .map = map, .alphabet = alphabet, .path = which == 1 ? s->exe : which == 2 ? s->target : s->path,
        .st = header->next[l], .count = count, .result = 0,
    };
    bpf_loop(PATH_MAX, transition, &ctx, 0);
    return ctx.result;
}

// --- decisions --------------------------------------------------------------

// find_lists fills p for chain c; it returns 1 when a list has an entry
// with an exception (the reader's executable is then needed).
__noinline int find_lists(struct chain *c, struct scratch *s, __u32 which, __u32 cls, struct pending *p) {
    if (!p) return 0;
    for (int g = 0; g < GROUPS; g++) {
        p->key[g].automaton = 0;
        p->key[g].set = 0;
    }
    if (!c || !s) return 0;
    int excepts = 0;
    __u32 n = c->n;
    for (int g = 0; g < GROUPS; g++) {
        if (g >= n) break;
        __u32 id = c->automata[g];
        __u32 set = match_path(id, s, which, cls);
        if (!set) continue;
        struct decision_key key = {id, set};
        struct decision *d = bpf_map_lookup_elem(&decisions, &key);
        if (!d) continue;
        p->key[g] = key;
        for (int k = 0; k < DECISIONS; k++)
            if (k < d->n && d->e[k].except) excepts = 1;
    }
    return excepts;
}

// decide_chain joins the groups in rule order (localfs_compile.go
// evalLocalDecision and combineLocal): the first entry the reader is not
// excepted from decides; after a Watch deny, the first such Block deny.
// The result: verdict << 32 | rule.
__noinline __u64 decide_chain(struct pending *p, __u32 bits) {
    if (!p) return 0;
    __s32 first = -1, block = -1;
    __u32 fv = VERDICT_NONE;
    for (int g = 0; g < GROUPS; g++) {
        if (!p->key[g].automaton) continue;
        struct decision_key key = p->key[g];
        struct decision *d = bpf_map_lookup_elem(&decisions, &key);
        if (!d) continue;
        __s32 gfirst = -1, gblock = -1;
        __u32 gv = VERDICT_NONE;
        for (int k = 0; k < DECISIONS; k++) {
            if (k >= d->n) break;
            struct entry e = d->e[k];
            if (e.except && e.except <= 32 && (bits & (1U << ((e.except - 1) & 31)))) continue;
            if (gfirst < 0) { gfirst = e.rule; gv = e.verdict; }
            if (e.verdict == VERDICT_BLOCK) { gblock = e.rule; break; }
        }
        if (gfirst >= 0 && (first < 0 || gfirst < first)) { first = gfirst; fv = gv; }
        if (gblock >= 0 && (block < 0 || gblock < block)) block = gblock;
    }
    if (first < 0) return 0;
    if (fv == VERDICT_WATCH && block >= 0) return (__u64)VERDICT_BLOCK << 32 | (__u32)block;
    return (__u64)fv << 32 | (__u32)first;
}

struct outcome { __u32 verdict, rule; };

// --- prefilter --------------------------------------------------------------

static __always_inline __u32 fnv(char *s, __u32 len) {
    __u32 h = 2166136261U;
    for (int i = 0; i < NAME_HEAD; i++) {
        if (i >= len) break;
        h ^= (__u8)s[i];
        h *= 16777619U;
    }
    return h;
}

static __always_inline int affix_hit(struct affix *a, __u32 n, __u32 bit, char *s, __u32 len) {
    if (n > AFFIXES) n = AFFIXES;
    for (int k = 0; k < AFFIXES; k++) {
        if (k >= n) break;
        struct affix *x = &a[k];
        if (!(x->classes & bit) || x->len == 0 || x->len > AFFIX_LEN || x->len > len) continue;
        int same = 1;
        for (int j = 0; j < AFFIX_LEN; j++) {
            if (j >= x->len) break;
            if (x->s[j] != s[j]) { same = 0; break; }
        }
        if (same) return 1;
    }
    return 0;
}

// prefilter reports whether a deny rule of class bit may decide on the
// file at dentry; *exact is set when a Block rule names a folder above it.
__noinline int prefilter(struct user *u, __u32 uid, __u64 dentry, __u32 bit, __u32 *exact) {
    if (!u || !exact) return 1;
    struct dentry *d = (struct dentry *)dentry;
    *exact = 0;
    if (u->always & bit) return 1;
    // The name: its head (hash, prefixes) and its tail (suffixes).
    char head[NAME_HEAD], tail[AFFIX_LEN];
    __u32 len = BPF_CORE_READ(d, d_name.len);
    const unsigned char *name = BPF_CORE_READ(d, d_name.name);
    __u32 n = len;
    if (n > NAME_HEAD) n = NAME_HEAD;
    if (n && bpf_probe_read_kernel(head, n, name) == 0) {
        struct name_key key = {uid, len, fnv(head, n), 0};
        __u32 *c = bpf_map_lookup_elem(&names, &key);
        if (c && (*c & bit)) return 1;
        if (affix_hit(u->prefix, u->nprefix, bit, head, len)) return 1;
        if (len >= AFFIX_LEN) {
            if (bpf_probe_read_kernel(tail, AFFIX_LEN, name + len - AFFIX_LEN) != 0) return 1;
        } else {
            for (int j = 0; j < AFFIX_LEN; j++) tail[j] = j < len ? head[j] : 0;
        }
        // Suffixes compare against the last len bytes: shift for short names.
        for (int k = 0; k < AFFIXES; k++) {
            if (k >= u->nsuffix) break;
            struct affix *x = &u->suffix[k];
            if (!(x->classes & bit) || x->len == 0 || x->len > AFFIX_LEN || x->len > len) continue;
            __u32 off = (len >= AFFIX_LEN ? AFFIX_LEN : len) - x->len;
            int same = 1;
            for (int j = 0; j < AFFIX_LEN; j++) {
                if (j >= x->len) break;
                __u32 at = (off + j) & (AFFIX_LEN - 1);
                if (x->s[j] != tail[at]) { same = 0; break; }
            }
            if (same) return 1;
        }
    }
    for (int i = 0; i < MAX_UP; i++) {
        struct anchor_key key = {uid, 0, BPF_CORE_READ(d, d_inode, i_ino)};
        struct anchor *a = bpf_map_lookup_elem(&anchors, &key);
        if (a && (a->classes & bit)) {
            *exact = a->block & bit;
            return 1;
        }
        struct dentry *parent = BPF_CORE_READ(d, d_parent);
        if (!parent || parent == d) return 0;
        d = parent;
    }
    count(5);
    return 1;
}

// host_scope: the reader sees the host's file system (its mount namespace
// and root are init's), so the path it is given is the rules' path.
static __always_inline int host_scope(struct task_struct *task, struct config *c) {
    if (BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum) != c->mnt_ns) return 0;
    struct task_struct *init = bpf_task_from_pid(1);
    if (!init) return 0;
    int same = BPF_CORE_READ(task, fs, root.dentry) == BPF_CORE_READ(init, fs, root.dentry) &&
        BPF_CORE_READ(task, fs, root.mnt) == BPF_CORE_READ(init, fs, root.mnt);
    bpf_task_release(init);
    return same;
}

struct hash_context { __u64 h; struct scratch *s; };
static long hash_byte(__u32 i, void *data) {
    struct hash_context *ctx = data;
    if (!ctx->s) return 1;
    __u8 b = ctx->s->path[i & (PATH_MAX - 1)];
    if (!b) return 1;
    ctx->h = (ctx->h ^ b) * 1099511628211ULL;
    return 0;
}

struct report_args {
    __u32 tgid, uid, profile, cls, op, access, verdict, chain, rule, is_dir;
    __u64 start, exe_ino;
};

// report sends the record of a decision (once per process, path and
// outcome in EVENT_WINDOW_NS).
__noinline int report(struct report_args *a, struct scratch *s) {
    if (!a || !s) return 0;
    struct hash_context h = {14695981039346656037ULL, s};
    bpf_loop(PATH_MAX, hash_byte, &h, 0);
    struct recent_key key = {a->tgid, a->cls | a->op << 4 | a->access << 8 | a->verdict << 16, a->start, h.h};
    __u64 now = bpf_ktime_get_boot_ns();
    __u64 *last = bpf_map_lookup_elem(&recent, &key);
    if (last && now - *last < EVENT_WINDOW_NS) return 0;
    struct local_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) { count(0); return 0; }
    bpf_map_update_elem(&recent, &key, &now, BPF_ANY);
    e->type = 1;
    e->pid = a->tgid;
    e->uid = a->uid;
    e->profile = a->profile;
    e->start = a->start / 10000000;
    e->exe_ino = a->exe_ino;
    e->cls = a->cls;
    e->op = a->op;
    e->access = a->access;
    e->verdict = a->verdict;
    e->chain = a->chain;
    e->rule = a->rule;
    e->is_dir = a->is_dir;
    e->padding = 0;
    bpf_probe_read_kernel_str(e->path, PATH_MAX, s->path);
    bpf_probe_read_kernel_str(e->target, PATH_MAX, s->target);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// One request: up to ITEMS (path, class) pairs, decided together (an
// O_RDWR open is read and write; a rename is its source and its target).
struct item { __u32 which, cls; };
struct request { __u32 n, uid, profile, padding; struct item it[ITEMS]; };

// collect finds every item's decision lists; 1 when one has an exception.
__noinline int collect(struct request *r, struct scratch *s, struct user *u) {
    if (!r || !s || !u) return 0;
    struct profile_key pk = {r->uid, r->profile};
    struct chain *pc = r->profile ? bpf_map_lookup_elem(&profiles, &pk) : 0;
    int excepts = 0;
    for (int i = 0; i < ITEMS; i++) {
        if (i >= r->n) {
            find_lists(0, s, 0, 0, &s->keys[i][0]);
            find_lists(0, s, 0, 0, &s->keys[i][1]);
            continue;
        }
        __u32 which = r->it[i].which, cls = r->it[i].cls;
        excepts |= find_lists(pc, s, which, cls, &s->keys[i][0]);
        excepts |= find_lists(&u->all, s, which, cls, &s->keys[i][1]);
    }
    return excepts;
}

// resolve walks the lists with the reader's exception bits: the strongest
// outcome of every item and chain (block, then watch; the first item and
// the profile's chain on a tie). The result: verdict << 32 | chain << 31 |
// item << 16 | rule.
__noinline __u64 resolve(struct request *r, struct scratch *s, __u32 bits) {
    if (!r || !s) return 0;
    __u64 best = 0;
    for (int i = 0; i < ITEMS; i++) {
        if (i >= r->n) break;
        for (int c = 0; c < 2; c++) {
            __u64 o = decide_chain(&s->keys[i][c], bits);
            if ((o >> 32) > (best >> 32))
                best = (o & 0xffffffff00000000ULL) | (__u64)c << 31 | (__u64)(i & 3) << 16 | (o & 0xffff);
        }
    }
    return best;
}

// addr is a kernel pointer as a number: a trusted pointer (a hook's
// argument) cannot be passed to a global function as one.
static __always_inline __u64 addr(void *p) {
    __u64 v = 0;
    bpf_probe_read_kernel(&v, sizeof(v), &p);
    return v;
}

// The path of entry under dir (entry NULL: dir itself) in buf; < 0 when it
// cannot be built.
static __always_inline long put_path(struct path *dir, struct dentry *entry, char *buf) {
    long n = bpf_path_d_path(dir, buf, PATH_MAX);
    if (n <= 0) return -1;
    if (!entry) return n;
    __u32 off = n - 1;
    if (off > PATH_MAX - NAME_MAX - 3) return -1;
    // Masks the verifier can see (the compiler drops them after the check).
    asm volatile("" : "+r"(off));
    off &= PATH_MAX - 1;
    if (!(off == 1 && buf[0] == '/')) {
        buf[off] = '/';
        off++;
    }
    asm volatile("" : "+r"(off));
    off &= PATH_MAX - 1;
    const unsigned char *name = BPF_CORE_READ(entry, d_name.name);
    return bpf_probe_read_kernel_str(buf + off, NAME_MAX + 1, name);
}

// check decides one operation: obj (and target, a rename's or link's new
// name) for the classes in mask (READ and WRITE for an open; one else).
// dir_entry: obj is the name entry under the folder obj (a create, a
// delete); same for tgt. Returns -EPERM for a Block.
static __always_inline int check(__u32 mask, __u32 op, __u32 access,
                                 struct path *obj, struct dentry *obj_entry,
                                 struct path *tgt, struct dentry *tgt_entry, int is_dir) {
    struct task_struct *task = bpf_get_current_task_btf();
    if (!BPF_CORE_READ(task, mm)) return 0;
    __u32 uid = BPF_CORE_READ(task, cred, euid.val);
    struct user *u = bpf_map_lookup_elem(&users, &uid);
    if (!u) return 0;
    mask &= u->classes;
    if (!mask) return 0;
    __u32 zero = 0;
    struct config *c = bpf_map_lookup_elem(&settings, &zero);
    __u32 tgid = BPF_CORE_READ(task, tgid);
    if (!c || tgid == c->self) return 0;
    __u32 exact = 0, more = 0;
    __u64 d1 = obj_entry ? addr(obj_entry) : (__u64)BPF_CORE_READ(obj, dentry);
    int hit = prefilter(u, uid, d1, mask, &exact);
    if (tgt) {
        __u64 d2 = tgt_entry ? addr(tgt_entry) : (__u64)BPF_CORE_READ(tgt, dentry);
        if (prefilter(u, uid, d2, mask, &more)) hit = 1;
        exact |= more;
    }
    if (!hit) return 0;

    // The process's profile, from its thread group leader.
    __u32 profile = 0, slow = 0;
    struct task_struct *leader = bpf_task_from_pid(tgid);
    if (leader) {
        struct proc *ps = bpf_task_storage_get(&procs, leader, 0, 0);
        if (ps && ps->uid == uid) {
            profile = ps->profile;
            if (ps->slow_ok) slow = ps->slow;
        }
        bpf_task_release(leader);
    }

    __u64 key = bpf_get_current_pid_tgid();
    struct scratch *empty = bpf_map_lookup_elem(&empty_buffer, &zero);
    if (!empty || bpf_map_update_elem(&buffers, &key, empty, BPF_NOEXIST)) { count(1); return 0; }
    struct scratch *s = bpf_map_lookup_elem(&buffers, &key);
    if (!s) { bpf_map_delete_elem(&buffers, &key); count(1); return 0; }
    int ret = 0;
    struct report_args ra = {
        .tgid = tgid, .uid = uid, .profile = profile, .op = op, .access = access, .is_dir = is_dir,
        .start = BPF_CORE_READ(task, group_leader, start_boottime),
        .exe_ino = BPF_CORE_READ(task, mm, exe_file, f_inode, i_ino),
    };
    ra.cls = mask & (1U << READ) ? READ : mask & (1U << WRITE) ? WRITE : mask & (1U << CREATE) ? CREATE :
        mask & (1U << DELETE) ? DELETE : mask & (1U << RENAME) ? RENAME : SETATTR;
    long resolved = put_path(obj, obj_entry, s->path);
    if (resolved < 0) s->path[0] = 0;
    s->target[0] = 0;
    if (tgt && put_path(tgt, tgt_entry, s->target) < 0) {
        s->target[0] = 0;
        resolved = -1;
    }
    if (resolved < 0 || !host_scope(task, c)) {
        // Not the rules' path (another mount namespace or root, or too
        // long): refused only under a folder a Block rule names.
        count(2);
        if (exact) {
            ra.verdict = VERDICT_UNRESOLVED;
            ra.chain = 1;
            report(&ra, s);
            ret = -EPERM;
        }
        goto out;
    }
    struct request rq = {.uid = uid, .profile = profile};
    for (int k = 0; k < 6; k++) {
        if (!(mask & (1U << k))) continue;
        if (rq.n < ITEMS) { rq.it[rq.n & 3].which = 0; rq.it[rq.n & 3].cls = k; rq.n++; }
        if (tgt && rq.n < ITEMS) { rq.it[rq.n & 3].which = 2; rq.it[rq.n & 3].cls = k; rq.n++; }
    }
    __u32 bits = slow & u->slow;
    __u32 exe_automaton = u->exe;
    if (collect(&rq, s, u) && exe_automaton) {
        struct file *exe = bpf_get_task_exe_file(task);
        if (exe) {
            if (bpf_path_d_path(&exe->f_path, s->exe, PATH_MAX) >= 0)
                bits |= match_path(exe_automaton, s, 1, 0);
            bpf_put_file(exe);
        }
    }
    __u64 o = resolve(&rq, s, bits);
    ra.verdict = o >> 32;
    ra.chain = (o >> 31) & 1;
    ra.rule = o & 0xffff;
    ra.cls = rq.it[(o >> 16) & 3].cls;
    if (ra.verdict == VERDICT_BLOCK) {
        count(3);
        report(&ra, s);
        ret = -EPERM;
    } else if (ra.verdict == VERDICT_WATCH) {
        count(4);
        report(&ra, s);
    }
out:
    bpf_map_delete_elem(&buffers, &key);
    return ret;
}

// --- hooks ------------------------------------------------------------------
// A refusal before this program's (another LSM's) stands, with its own
// record.

SEC("lsm.s/file_open")
int BPF_PROG(local_open, struct file *file, int ret) {
    if (ret) return ret;
    unsigned int mode = BPF_CORE_READ(file, f_mode);
    if (mode & FMODE_EXEC) return 0;
    __u32 type = BPF_CORE_READ(file, f_inode, i_mode) & S_IFMT;
    if (type != S_IFREG && type != S_IFDIR) return 0;
    __u32 mask = (mode & FMODE_READ ? 1U << READ : 0) | (mode & FMODE_WRITE ? 1U << WRITE : 0);
    if (!mask) return 0;
    __u32 access = (mode & FMODE_READ ? 1 : 0) | (mode & FMODE_WRITE ? 2 : 0);
    return check(mask, OP_OPEN, access, &file->f_path, 0, 0, 0, type == S_IFDIR);
}
SEC("lsm.s/path_truncate")
int BPF_PROG(local_truncate, struct path *path, int ret) {
    return ret ? ret : check(1U << WRITE, OP_TRUNCATE, 0, path, 0, 0, 0, 0);
}
SEC("lsm/file_truncate")
int BPF_PROG(local_file_truncate, struct file *file, int ret) {
    return ret ? ret : check(1U << WRITE, OP_TRUNCATE, 0, &file->f_path, 0, 0, 0, 0);
}
SEC("lsm/path_mknod")
int BPF_PROG(local_mknod, struct path *dir, struct dentry *dentry, umode_t mode, unsigned int dev, int ret) {
    return ret ? ret : check(1U << CREATE, OP_CREATE, 0, dir, dentry, 0, 0, 0);
}
SEC("lsm.s/path_mkdir")
int BPF_PROG(local_mkdir, struct path *dir, struct dentry *dentry, umode_t mode, int ret) {
    return ret ? ret : check(1U << CREATE, OP_MKDIR, 0, dir, dentry, 0, 0, 1);
}
SEC("lsm.s/path_symlink")
int BPF_PROG(local_symlink, struct path *dir, struct dentry *dentry, const char *old_name, int ret) {
    return ret ? ret : check(1U << CREATE, OP_SYMLINK, 0, dir, dentry, 0, 0, 0);
}
SEC("lsm.s/path_unlink")
int BPF_PROG(local_unlink, struct path *dir, struct dentry *dentry, int ret) {
    return ret ? ret : check(1U << DELETE, OP_UNLINK, 0, dir, dentry, 0, 0, 0);
}
SEC("lsm.s/path_rmdir")
int BPF_PROG(local_rmdir, struct path *dir, struct dentry *dentry, int ret) {
    return ret ? ret : check(1U << DELETE, OP_UNLINK, 0, dir, dentry, 0, 0, 1);
}
SEC("lsm.s/path_rename")
int BPF_PROG(local_rename, struct path *old_dir, struct dentry *old_dentry, struct path *new_dir, struct dentry *new_dentry, unsigned int flags, int ret) {
    return ret ? ret : check(1U << RENAME, OP_RENAME, 0, old_dir, old_dentry, new_dir, new_dentry, 0);
}
// A hard link: its new name is a create; its source counts as a read (the
// new name gives the same data), but the kernel has no path for the
// source (a dentry without its mount): it is refused under a folder a
// Block read rule names (its inode), as an unresolved read.
SEC("lsm.s/path_link")
int BPF_PROG(local_link, struct dentry *old_dentry, struct path *new_dir, struct dentry *new_dentry, int ret) {
    if (ret) return ret;
    struct task_struct *task = bpf_get_current_task_btf();
    __u32 uid = BPF_CORE_READ(task, cred, euid.val);
    struct user *u = bpf_map_lookup_elem(&users, &uid);
    if (u && (u->classes & (1U << READ))) {
        __u32 zero = 0, exact = 0;
        struct config *c = bpf_map_lookup_elem(&settings, &zero);
        if (c && BPF_CORE_READ(task, tgid) != c->self &&
            prefilter(u, uid, addr(old_dentry), 1U << READ, &exact) && exact) {
            count(2);
            return -EPERM;
        }
    }
    return check(1U << CREATE, OP_LINK, 0, new_dir, new_dentry, 0, 0, 0);
}
SEC("lsm.s/path_chmod")
int BPF_PROG(local_chmod, struct path *path, umode_t mode, int ret) {
    return ret ? ret : check(1U << SETATTR, OP_SETATTR, 0, path, 0, 0, 0, 0);
}
SEC("lsm.s/path_chown")
int BPF_PROG(local_chown, struct path *path, unsigned int user, unsigned int group, int ret) {
    return ret ? ret : check(1U << SETATTR, OP_SETATTR, 0, path, 0, 0, 0, 0);
}

// A new task (process or thread) takes its creator's profile; the daemon
// moves it when it execs an image another profile owns.
SEC("lsm/task_alloc")
int BPF_PROG(local_task_alloc, struct task_struct *task, unsigned long clone_flags, int ret) {
    if (ret) return ret;
    // The creator's process leader holds the profile the daemon wrote.
    struct task_struct *leader = bpf_task_from_pid(BPF_CORE_READ(bpf_get_current_task_btf(), tgid));
    if (!leader) return 0;
    struct proc *ps = bpf_task_storage_get(&procs, leader, 0, 0);
    if (ps) {
        struct proc copy = *ps;
        struct proc *cs = bpf_task_storage_get(&procs, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
        if (cs) *cs = copy;
    }
    bpf_task_release(leader);
    return 0;
}

// A new image: the exception bits the daemon set belong to the old one.
SEC("lsm/bprm_committed_creds")
int BPF_PROG(local_exec, struct linux_binprm *bprm) {
    struct proc *ps = bpf_task_storage_get(&procs, bpf_get_current_task_btf(), 0, 0);
    if (ps) ps->slow_ok = 0;
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
struct local_event *unused_local_event __attribute__((unused));
struct user *unused_user __attribute__((unused));
struct decision *unused_decision __attribute__((unused));
struct proc *unused_proc __attribute__((unused));
struct dfa_row unused_dfa_row __attribute__((unused));
