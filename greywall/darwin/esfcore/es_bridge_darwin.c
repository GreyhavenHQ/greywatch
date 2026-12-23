// Endpoint Security ↔ Go bridge. Creates the PRIMARY es_new_client, subscribes
// to filesystem + process-lifecycle NOTIFY events, mutes system noise, and
// hands each event to the Go core (esfcore_darwin.go) via the cgo-exported
// esfOn* callbacks.
//
// A SECOND es_client (g_auth_client) is created on demand for AUTH events —
// enforcement — with process muting INVERTED (es_invert_muting, ...
// ES_MUTE_INVERSION_TYPE_PROCESS): under inversion, es_mute_process SELECTS a
// process to receive events instead of suppressing it, so only the pids Go's
// tree is tracking ever generate an AUTH message. That is what makes
// enforcement zero-cost machine-wide: an untracked process's open never
// round-trips into this extension at all, and — just as importantly — never
// gets a cross-process cached ALLOW that could suppress AUTH for a *tracked*
// process touching the same file (es_respond_*_result is always called with
// cache=false for exactly this reason: rules are path- AND identity-specific,
// so a shared kernel cache keyed on the file alone would be a correctness
// bug). See esf_set_enforce, the pid→audit_token mirror below it, and
// handle_auth.
//
// NOTE: this must be built + iterated on-device — it links the EndpointSecurity
// framework and depends on the running kernel's ES version. The event field
// accessors below follow the public <EndpointSecurity/EndpointSecurity.h> API.
#include "es_bridge_darwin.h"
#include "procident_darwin.h" // Process identity
#include "_cgo_export.h"

#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>
#include <sys/stat.h>
#include <sys/fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <mach/mach.h>

static es_client_t *g_client = NULL;
// g_mu guards g_client AND g_auth_client (+ the AUTH mirror below) so a stop
// racing a start (the app can call gwfs_stop while esf_start is still building
// the client, or a layer push can race enforcement toggling) can't delete a
// half-built client or leak one.
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

// g_auth_client is the second, AUTH-subscribed client — NULL when no local
// layer needs fs enforcement (see esf_set_enforce). Guarded by g_mu.
static es_client_t *g_auth_client = NULL;

static void handle_auth(es_client_t *c, const es_message_t *m);

// AUTH events enforced. WRITE has no AUTH form worth using here — write denial
// is enforced at open-for-write time (AUTH_OPEN flags); CLOSE needs no AUTH.
// AUTH_EXEC is not an fs op at all — it exists purely to select an
// already-tracked pid's POST-exec audit token onto this client before the new
// image's first instruction runs (see handle_auth's AUTH_EXEC case); it is
// always allowed.
static const es_event_type_t kAuthEvents[] = {
    ES_EVENT_TYPE_AUTH_EXEC,
    ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_AUTH_CREATE, ES_EVENT_TYPE_AUTH_UNLINK,
    ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_TRUNCATE, ES_EVENT_TYPE_AUTH_LINK,
    ES_EVENT_TYPE_AUTH_CLONE, ES_EVENT_TYPE_AUTH_COPYFILE, ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
    ES_EVENT_TYPE_AUTH_SETMODE, ES_EVENT_TYPE_AUTH_SETOWNER,
    ES_EVENT_TYPE_AUTH_SETATTRLIST, ES_EVENT_TYPE_AUTH_SETEXTATTR,
    // Chflags and ACL changes are setattr too.
    ES_EVENT_TYPE_AUTH_SETFLAGS, ES_EVENT_TYPE_AUTH_SETACL,
};

// g_auth_select_failures counts every selection operation that silently
// failed to take effect: an es_mute_process/es_unmute_process call returning
// non-success, or a mirror-full drop (see AUTH_MIRROR_MAX below). Each of
// these degrades toward fail-open (a pid that should be selected isn't
// receiving AUTH, or a stale one isn't deselected) rather than the dangerous
// direction, but "all accesses are enforced" silently becoming "most
// accesses are enforced" must still be observable — see gwfs_stats
// (esfcore_darwin.go), peer of g_truncated/esf_truncated_count.
static _Atomic uint64_t g_auth_select_failures = 0;

// --- AUTH selection mirror --------------------------------------------------
//
// The tracked-pid set lives in Go (`tree`), but selecting a process on the
// AUTH client needs its audit_token_t, which Go doesn't have. This is a small
// C-side pid -> audit_token mirror of exactly the pids Go's onExec/onFork/
// onFsEvent track, kept in sync from the same EXEC/FORK/EXIT transitions
// plus lazy adoption on the NOTIFY fs path (see auth_select, called from
// handle() and handle_fs below, and from esf_seed_auth for already-running
// processes). Bounded: an insert past AUTH_MIRROR_MAX is dropped (counted in
// g_auth_select_failures) — but that does NOT mean the pid fails open.
// auth_select's tracked branch calls es_mute_process unconditionally,
// whether or not auth_mirror_upsert's insert succeeded, so
// an unmirrored pid is still SELECTED and still receives AUTH events; only
// the mirror bookkeeping for it is missing. The cost lands on deselection
// instead: with no mirror entry to recover this pid's selected token from,
// auth_deselect_locked falls back to whatever token its caller passes in —
// in practice the EXIT event's own token, which correctly unmutes it as long
// as the pid never re-exec'd (and so never changed its selected token)
// while it sat unmirrored.
//
// AUTH_MIRROR_MAX == Go's maxTree (esfcore_darwin.go, 4096) for the paths
// that grow both structures identically — onFork's child insert, onExec's
// ppid-inherit branch, and onFsEvent's lazy-adoption insert — not as an
// absolute cross-structure invariant: a top-level MATCHED exec inserts into
// Go's tree unconditionally (see esfcore_darwin.go's onExec), so the Go
// tree can exceed 4096 while this mirror hard-caps at exactly that count
// regardless. The mirror can thus be exhausted independently of Go's tree
// size — g_auth_select_failures (esf_auth_select_failures/gwfs_stats) is
// what actually shows that, not Go's tree_overflow stat. Keep the two
// constants equal anyway, since it's the growth paths this bound exists to
// cap in the first place.
#define AUTH_MIRROR_MAX 4096
//
// Each entry carries a COMMITTED token (the selection matching the image the
// process is actually running) and optionally a PENDING one (the post-exec
// token of an exec that has been decided but not yet committed — see
// handle_auth's AUTH_EXEC case). Both are selected on the client at once: the
// pending token so the new image's first instruction is already covered, the
// committed one so a failed or denied exec leaves the surviving image covered
// too. Whichever turns out not to exist simply never generates a message.
static struct {
    pid_t pid;
    audit_token_t token;
    audit_token_t pending;
    int used;
    int has_pending;
} g_auth_mirror[AUTH_MIRROR_MAX];

// Caller holds g_mu.
static int auth_mirror_find(pid_t pid) {
    for (int i = 0; i < AUTH_MIRROR_MAX; i++) {
        if (g_auth_mirror[i].used && g_auth_mirror[i].pid == pid) return i;
    }
    return -1;
}

// Caller holds g_mu.
static void auth_mirror_upsert(pid_t pid, const audit_token_t *token) {
    int idx = auth_mirror_find(pid);
    if (idx >= 0) {
        // pid is already mirrored. A re-exec keeps the same pid but gets a
        // FRESH audit_token, so if the stored token differs, the OLD one must
        // be deselected first: the kernel's mute set is keyed by token, not
        // pid, so leaving it selected would accumulate a dead selection in
        // g_auth_client for the rest of the client's lifetime.
        audit_token_t old = g_auth_mirror[idx].token;
        if (g_auth_client != NULL && memcmp(&old, token, sizeof(old)) != 0) {
            if (es_unmute_process(g_auth_client, &old) != ES_RETURN_SUCCESS) g_auth_select_failures++;
        }
        // Same cleanup for a prospective token this commit supersedes. When
        // the pending exec is the one committing, `token` IS that token and
        // must stay selected; otherwise it belongs to an exec that never
        // happened (a failed or denied one leaves no NOTIFY_EXEC behind), and
        // this is where that dead selection is reclaimed.
        if (g_auth_mirror[idx].has_pending) {
            audit_token_t pend = g_auth_mirror[idx].pending;
            if (g_auth_client != NULL && memcmp(&pend, token, sizeof(pend)) != 0) {
                if (es_unmute_process(g_auth_client, &pend) != ES_RETURN_SUCCESS) g_auth_select_failures++;
            }
            g_auth_mirror[idx].has_pending = 0;
        }
    } else {
        for (int i = 0; i < AUTH_MIRROR_MAX; i++) {
            if (!g_auth_mirror[i].used) { idx = i; break; }
        }
        if (idx < 0) { g_auth_select_failures++; return; } // mirror full: see AUTH_MIRROR_MAX comment above
        g_auth_mirror[idx].has_pending = 0;
    }
    g_auth_mirror[idx].pid = pid;
    g_auth_mirror[idx].token = *token;
    g_auth_mirror[idx].used = 1;
}

// Caller holds g_mu. Records token as pid's PROSPECTIVE post-exec selection,
// ADDITIVELY: the committed token is left selected, because the exec this
// token belongs to can still fail or be denied by another ES client, and the
// surviving process keeps running under the committed one. A pid with no
// mirror entry at all gets one whose committed token is this same token —
// there is no pre-exec selection to preserve in that case, and the entry is
// what lets EXIT reclaim the selection if the exec never lands.
static void auth_mirror_set_pending(pid_t pid, const audit_token_t *token) {
    int idx = auth_mirror_find(pid);
    if (idx < 0) {
        for (int i = 0; i < AUTH_MIRROR_MAX; i++) {
            if (!g_auth_mirror[i].used) { idx = i; break; }
        }
        if (idx < 0) { g_auth_select_failures++; return; }
        g_auth_mirror[idx].pid = pid;
        g_auth_mirror[idx].token = *token;
        g_auth_mirror[idx].used = 1;
        g_auth_mirror[idx].has_pending = 0;
        return;
    }
    if (memcmp(&g_auth_mirror[idx].token, token, sizeof(*token)) == 0) return; // already the committed one
    // Replacing an earlier pending token (a second held exec before the first
    // committed): unmute the one being dropped, or it leaks for the client's
    // lifetime.
    if (g_auth_mirror[idx].has_pending &&
        memcmp(&g_auth_mirror[idx].pending, token, sizeof(*token)) != 0 &&
        g_auth_client != NULL &&
        es_unmute_process(g_auth_client, &g_auth_mirror[idx].pending) != ES_RETURN_SUCCESS) {
        g_auth_select_failures++;
    }
    g_auth_mirror[idx].pending = *token;
    g_auth_mirror[idx].has_pending = 1;
}

// Caller holds g_mu. Removes pid's mirror entry if present, writing the
// removed entry's token to *out and returning 1; returns 0 (leaving *out
// untouched) if pid wasn't mirrored.
static int auth_mirror_remove(pid_t pid, audit_token_t *out) {
    int idx = auth_mirror_find(pid);
    if (idx < 0) return 0;
    if (out != NULL) *out = g_auth_mirror[idx].token;
    // A prospective selection that never committed is unmuted here rather than
    // left in the client's mute set — this is the only reclamation point for a
    // pid whose held exec failed and which then exited without ever execing
    // again.
    if (g_auth_mirror[idx].has_pending && g_auth_client != NULL &&
        es_unmute_process(g_auth_client, &g_auth_mirror[idx].pending) != ES_RETURN_SUCCESS) {
        g_auth_select_failures++;
    }
    g_auth_mirror[idx].has_pending = 0;
    g_auth_mirror[idx].used = 0;
    return 1;
}

// Caller holds g_mu. Deselects pid from the AUTH client (if running):
// unmutes whichever token the mirror actually has recorded for it — NOT
// necessarily `fallback` — because that's the token the kernel's selection
// was made under. Since descendants inherit tracking across a non-matching
// exec (see esfOnExec), a non-matching exec no longer untracks an
// already-tracked pid — the tracked->untracked transitions left are EXIT
// (the process is gone) and onFork's from-untracked-parent self-heal (a
// recycled pid whose earlier incarnation exited without a captured EXIT):
// the latter is invoked with the NEW fork's audit token as `fallback`, but
// the kernel's earlier selection (if any) was made under the OLD,
// since-exited incarnation's token, which is exactly what the mirror still
// has recorded; unmuting the wrong one leaves the real selection stuck in
// the client's mute set for its whole lifetime — the same leak
// auth_mirror_upsert's replacement case guards against. `fallback` may be
// NULL; it's only dereferenced when pid WAS mirrored (so it's never actually
// used in the NULL case) or when the caller explicitly wants a best-effort
// unmute of an unmirrored pid (the live EXEC/FORK/EXIT path passes the
// event's own token; that's a harmless no-op when nothing was selected).
static void auth_deselect_locked(pid_t pid, const audit_token_t *fallback) {
    audit_token_t stored;
    const audit_token_t *toUnmute;
    if (auth_mirror_remove(pid, &stored)) {
        toUnmute = &stored;
    } else if (fallback != NULL) {
        toUnmute = fallback;
    } else {
        return; // nothing mirrored and no fallback: nothing to deselect
    }
    if (g_auth_client != NULL && es_unmute_process(g_auth_client, toUnmute) != ES_RETURN_SUCCESS) {
        g_auth_select_failures++;
    }
}

// auth_select adds/removes pid from the tracked mirror and, if the AUTH
// client is currently running, mirrors the change onto it. Muting is
// inverted on that client, so es_mute_process SELECTS pid to receive AUTH
// events and es_unmute_process deselects it — the opposite of their usual
// meaning.
static void auth_select(pid_t pid, const audit_token_t *token, int tracked) {
    pthread_mutex_lock(&g_mu);
    if (tracked) {
        auth_mirror_upsert(pid, token);
        if (g_auth_client != NULL && es_mute_process(g_auth_client, token) != ES_RETURN_SUCCESS) {
            g_auth_select_failures++;
        }
    } else {
        auth_deselect_locked(pid, token);
    }
    pthread_mutex_unlock(&g_mu);
}

// auth_select_pending is auth_select's AUTH_EXEC form: it SELECTS the
// prospective post-exec token without deselecting the committed one, so a held
// exec that never lands leaves the surviving image's coverage intact. An
// untracked target is a no-op — there is nothing to select and, by definition,
// no committed selection to disturb.
static void auth_select_pending(pid_t pid, const audit_token_t *token, int tracked) {
    if (!tracked) return;
    pthread_mutex_lock(&g_mu);
    auth_mirror_set_pending(pid, token);
    if (g_auth_client != NULL && es_mute_process(g_auth_client, token) != ES_RETURN_SUCCESS) {
        g_auth_select_failures++;
    }
    pthread_mutex_unlock(&g_mu);
}

// esf_select_tracked_locked replays every currently-mirrored pid's selection
// into a freshly created AUTH client. Caller holds g_mu and has just installed
// g_auth_client.
static void esf_select_tracked_locked(void) {
    for (int i = 0; i < AUTH_MIRROR_MAX; i++) {
        if (!g_auth_mirror[i].used) continue;
        if (es_mute_process(g_auth_client, &g_auth_mirror[i].token) != ES_RETURN_SUCCESS) {
            g_auth_select_failures++;
        }
        if (g_auth_mirror[i].has_pending &&
            es_mute_process(g_auth_client, &g_auth_mirror[i].pending) != ES_RETURN_SUCCESS) {
            g_auth_select_failures++;
        }
    }
}

// audit_token_for_pid resolves pid's CURRENT audit token via task_info. Used
// only for esf_seed_auth: an already-running process has no live ES message to
// pull an audit_token_t from, unlike the EXEC/FORK path below which always has
// one. Returns 0 (leaving *token untouched) if the task port or the audit
// token can't be read (pid exited, or (rarely) a permissions edge case) — the
// caller treats that as "can't seed this one", not a fatal error.
static int audit_token_for_pid(pid_t pid, audit_token_t *token) {
    mach_port_name_t task = MACH_PORT_NULL;
    if (task_name_for_pid(mach_task_self(), pid, &task) != KERN_SUCCESS) return 0;
    mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
    kern_return_t kr = task_info(task, TASK_AUDIT_TOKEN, (task_info_t)token, &count);
    mach_port_deallocate(mach_task_self(), task);
    return kr == KERN_SUCCESS;
}

// esf_pidversion_for_pid, see es_bridge_darwin.h.
uint32_t esf_pidversion_for_pid(pid_t pid) {
    audit_token_t tok;
    if (!audit_token_for_pid(pid, &tok)) return 0;
    return audit_token_to_pidversion(tok);
}

// esf_seed_auth: see es_bridge_darwin.h.
void esf_seed_auth(pid_t pid, int tracked) {
    if (tracked) {
        audit_token_t tok;
        if (audit_token_for_pid(pid, &tok)) auth_select(pid, &tok, 1);
        return;
    }
    // A layer change can make esf_seed_tree's walk report !tracked for a pid
    // that was PREVIOUSLY selected — e.g. a long-lived agent process whose
    // profile is not in Block after the change. Without a deselect here the
    // pid stays selected (and mirrored): only a live EXEC/FORK/EXIT
    // deselects, so every one of that process's AUTH-eligible file ops would
    // keep round-tripping into this extension for as long as it runs.
    // Deselect through the same
    // deselect-by-mirrored-token logic the live paths use; NULL fallback is
    // safe because auth_deselect_locked only needs one when the pid ISN'T
    // mirrored, in which case there's nothing to undo anyway.
    pthread_mutex_lock(&g_mu);
    auth_deselect_locked(pid, NULL);
    pthread_mutex_unlock(&g_mu);
}

// Events dropped because the kernel handed us a truncated path. Reported via
// esf_counters so the app can surface capture fidelity rather than silently
// under-reporting (a truncated path is worse than no path: it names the wrong
// file). Peer of the Go-side counters in esfcore_darwin.go.
static _Atomic uint64_t g_truncated = 0;

// es_dropped: ES numbers every message it
// delivers to a client in global_seq_num (message version >= 4). A gap means
// the kernel dropped messages for this client (its queue was full). Only the
// NOTIFY client's handler touches g_last_gseq (ES runs one handler at a time
// per client), so it needs no lock; the drop total is read from Go.
static uint64_t g_last_gseq = 0;
static _Atomic uint64_t g_es_dropped = 0;

static void note_seq(const es_message_t *m) {
    if (m->version < 4) return;
    uint64_t s = m->global_seq_num;
    if (g_last_gseq != 0 && s > g_last_gseq + 1) g_es_dropped += s - g_last_gseq - 1;
    g_last_gseq = s;
}

uint64_t esf_es_dropped_count(void) { return g_es_dropped; }

// A path/signing token's backing string is NUL-terminated (es_string_token_t
// documents length as "equivalent to strlen()"); fall back to "" for an absent
// (zero-length) token.
static const char *tok(es_string_token_t t) {
    return (t.length > 0 && t.data != NULL) ? t.data : "";
}

// file_path returns a usable absolute path for an ES file reference, or NULL
// when the kernel truncated it. ES sets path_truncated when the path exceeded
// its buffer; the string that remains names a DIFFERENT file than the one
// touched, so emitting it would be a correctness bug (a truncated
// "/Users/x/verylongdir/secret" could read as an unrelated path). The OSS
// learning-mode parser skips truncated paths for the same reason; we count them
// so the drop is visible instead of silent.
static const char *file_path(const es_file_t *f) {
    if (f == NULL || f->path_truncated) {
        if (f != NULL) g_truncated++;
        return NULL;
    }
    const char *p = tok(f->path);
    return p[0] == '\0' ? NULL : p;
}

// cdhash is 20 raw bytes; render lowercase hex into out (needs 41 bytes).
static void cdhash_hex(const uint8_t *h, char out[41]) {
    for (int i = 0; i < 20; i++) snprintf(out + i * 2, 3, "%02x", h[i]);
    out[40] = '\0';
}

// Build "dir/name" for the NEW_PATH form of create/rename/link destinations.
// Returns 0 when the result would be truncated (or either part is missing), so
// callers drop the event rather than emit a path naming the wrong file — the
// same rule file_path applies to kernel-truncated paths.
static int join_path(const char *dir, const char *name, char *out, size_t n) {
    if (dir == NULL || name == NULL || dir[0] == '\0' || name[0] == '\0') return 0;
    int wrote = snprintf(out, n, "%s/%s", dir, name);
    if (wrote < 0 || (size_t)wrote >= n) {
        g_truncated++;
        return 0;
    }
    return 1;
}

static int64_t event_ms(const es_message_t *m) {
    return (int64_t)m->time.tv_sec * 1000 + (int64_t)m->time.tv_nsec / 1000000;
}

// parent_pidversion_or_zero reads p's PARENT incarnation via
// parent_audit_token — the SDK-recommended way to identify a process's
// parent (see ESMessageCore.h), preferred over bare ppid because ppid alone
// can't distinguish the real parent from a since-exited, pid-recycled one.
// That field only exists from message version 4 onward; on an older message
// audit_token_to_pidversion(p->parent_audit_token) would read undefined
// memory, so this returns 0 ("unknown") instead — the Go side's
// zero-tolerance rule treats 0 as "can't validate, don't refuse tracking",
// degrading to today's pid-only ppid-inherit behavior.
static uint32_t parent_pidversion_or_zero(const es_message_t *m, const es_process_t *p) {
    if (m->version < 4) return 0;
    return audit_token_to_pidversion(p->parent_audit_token);
}

static void handle_fs(const es_message_t *m) {
    pid_t pid = audit_token_to_pid(m->process->audit_token);
    const char *op = "", *access = "";
    const char *path = NULL, *target = NULL; // NULL = absent/truncated
    int isdir = 0;
    char destbuf[PATH_MAX];

    switch (m->event_type) {
    case ES_EVENT_TYPE_NOTIFY_OPEN: {
        op = "open";
        path = file_path(m->event.open.file);
        int fl = m->event.open.fflag;
        access = (fl & FWRITE) ? ((fl & FREAD) ? "readwrite" : "write") : "read";
        isdir = path && S_ISDIR(m->event.open.file->stat.st_mode) ? 1 : 0;
        break;
    }
    case ES_EVENT_TYPE_NOTIFY_CREATE: {
        op = "create";
        if (m->event.create.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE) {
            path = file_path(m->event.create.destination.existing_file);
            isdir = path && S_ISDIR(m->event.create.destination.existing_file->stat.st_mode) ? 1 : 0;
        } else {
            mode_t mode = m->event.create.destination.new_path.mode;
            if (join_path(file_path(m->event.create.destination.new_path.dir),
                          tok(m->event.create.destination.new_path.filename),
                          destbuf, sizeof(destbuf))) {
                path = destbuf;
            }
            isdir = S_ISDIR(mode) ? 1 : 0;
            // NOTIFY_CREATE is the single macOS source for "a new fs object
            // appeared"; the file type in mode discriminates the normalized op,
            // which is why the wire enum carries mkdir/symlink alongside create.
            if (isdir) op = "mkdir";
            else if (S_ISLNK(mode)) op = "symlink";
        }
        break;
    }
    // A CLOSE that modified the file is the "this file was written" signal.
    // Filtering on `modified` here (before the cgo hop) keeps the far more
    // numerous read-closes out of the hot path entirely. Normalized to
    // op=write.
    case ES_EVENT_TYPE_NOTIFY_CLOSE:
        // A file written only through a writable
        // mapping closes with modified=false; was_mapped_writable (message
        // version >= 6) catches it.
        if (!m->event.close.modified &&
            !(m->version >= 6 && m->event.close.was_mapped_writable)) return;
        op = "write";
        path = file_path(m->event.close.target);
        isdir = path && S_ISDIR(m->event.close.target->stat.st_mode) ? 1 : 0;
        break;
    case ES_EVENT_TYPE_NOTIFY_UNLINK:
        op = "unlink";
        path = file_path(m->event.unlink.target);
        break;
    case ES_EVENT_TYPE_NOTIFY_TRUNCATE:
        op = "truncate";
        path = file_path(m->event.truncate.target);
        break;
    case ES_EVENT_TYPE_NOTIFY_RENAME:
        op = "rename";
        path = file_path(m->event.rename.source);
        if (m->event.rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE) {
            target = file_path(m->event.rename.destination.existing_file);
        } else if (join_path(file_path(m->event.rename.destination.new_path.dir),
                             tok(m->event.rename.destination.new_path.filename),
                             destbuf, sizeof(destbuf))) {
            target = destbuf;
        }
        break;
    case ES_EVENT_TYPE_NOTIFY_LINK:
        op = "link";
        path = file_path(m->event.link.source);
        if (join_path(file_path(m->event.link.target_dir),
                      tok(m->event.link.target_filename), destbuf, sizeof(destbuf))) {
            target = destbuf;
        }
        break;
    // clone(2)/copyfile(2) both materialize a new file from a source. They carry
    // the same source→destination shape as link, so they normalize to op=link
    // (path=source, target_path=destination) rather than widening the wire enum
    // — the wire's op set is closed.
    case ES_EVENT_TYPE_NOTIFY_CLONE:
        op = "link";
        path = file_path(m->event.clone.source);
        if (join_path(file_path(m->event.clone.target_dir),
                      tok(m->event.clone.target_name), destbuf, sizeof(destbuf))) {
            target = destbuf;
        }
        break;
    case ES_EVENT_TYPE_NOTIFY_COPYFILE:
        op = "link";
        path = file_path(m->event.copyfile.source);
        if (m->event.copyfile.target_file != NULL) {
            target = file_path(m->event.copyfile.target_file);
        } else if (join_path(file_path(m->event.copyfile.target_dir),
                             tok(m->event.copyfile.target_name), destbuf, sizeof(destbuf))) {
            target = destbuf;
        }
        break;
    // exchangedata(2) atomically swaps two files' contents — both paths are
    // mutated, which is what rename's source/destination pair already conveys.
    case ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA:
        op = "rename";
        path = file_path(m->event.exchangedata.file1);
        target = file_path(m->event.exchangedata.file2);
        break;
    // Metadata changes all normalize to "setattr"; each ES event carries its own
    // target file (NOT the acting process — that was the earlier placeholder bug).
    case ES_EVENT_TYPE_NOTIFY_SETMODE:
        op = "setattr";
        path = file_path(m->event.setmode.target);
        isdir = path && S_ISDIR(m->event.setmode.target->stat.st_mode) ? 1 : 0;
        break;
    case ES_EVENT_TYPE_NOTIFY_SETOWNER:
        op = "setattr";
        path = file_path(m->event.setowner.target);
        isdir = path && S_ISDIR(m->event.setowner.target->stat.st_mode) ? 1 : 0;
        break;
    case ES_EVENT_TYPE_NOTIFY_SETATTRLIST:
        op = "setattr";
        path = file_path(m->event.setattrlist.target);
        isdir = path && S_ISDIR(m->event.setattrlist.target->stat.st_mode) ? 1 : 0;
        break;
    case ES_EVENT_TYPE_NOTIFY_SETEXTATTR:
        op = "setattr";
        path = file_path(m->event.setextattr.target);
        isdir = path && S_ISDIR(m->event.setextattr.target->stat.st_mode) ? 1 : 0;
        break;
    default:
        return;
    }
    // A NULL path means the kernel truncated it (already counted) — drop rather
    // than emit a frame naming the wrong file. A NULL target is fine: the second
    // path is optional on the wire.
    if (op[0] == '\0' || path == NULL) return;
    // Extracted for lazy adoption (see esfOnFsEvent's Go-side comment): if
    // Go finds pid untracked but its parent tracked (matching incarnation),
    // it adopts pid instead of dropping the event. The parent read mirrors
    // the NOTIFY_FORK case in handle() below — m->process is the ACTOR here
    // (not the parent), so its ppid + parent_audit_token are what's needed.
    uint32_t pidversion = audit_token_to_pidversion(m->process->audit_token);
    uint32_t euid = audit_token_to_euid(m->process->audit_token);
    pid_t ppid = m->process->ppid;
    uint32_t parent_pidversion = parent_pidversion_or_zero(m, m->process);
    if (esfOnFsEvent(pid, (char *)op, (char *)path, (char *)(target ? target : ""),
                      (char *)access, isdir, event_ms(m), pidversion, euid, ppid,
                      parent_pidversion)) {
        // Newly adopted: select it on the AUTH client now so its FUTURE ops
        // are enforced. The op that triggered this adoption already
        // happened — NOTIFY is post-hoc — and was recorded (with
        // deny_unenforceable if a deny rule matched it), not blocked.
        auth_select(pid, &m->process->audit_token, 1);
    }
}

static void handle(const es_message_t *m) {
    switch (m->event_type) {
    case ES_EVENT_TYPE_NOTIFY_EXEC: {
        const es_process_t *p = m->event.exec.target;
        char cd[41];
        cdhash_hex(p->cdhash, cd);
        // The effective uid rides along because an ES client is SYSTEM-WIDE: the
        // "~" in a profile's monitor_paths means the home of whoever is running
        // the tool, and each user has their own layer. See local_darwin.go.
        // With enforcement on (g_auth_client running), the AUTH_EXEC case in
        // handle_auth below decides + selects synchronously while the kernel
        // still holds the exec, closing the select-before-first-op race this
        // NOTIFY alone can't: as a NOTIFY it fires only after the exec has
        // already taken effect, so the new image's first op could otherwise
        // run before this handler reaches the auth_select call below. AUTH_EXEC
        // only fires for a pid ES already delivers AUTH for — i.e. one already
        // selected/tracked pre-exec — so the very first top-level match of an
        // app (nothing selected yet to receive an AUTH_EXEC) still lands here,
        // via this NOTIFY, same as before. This NOTIFY path remains
        // authoritative in capture-only mode (no AUTH client at all, so
        // AUTH_EXEC never fires) and doubles as reconciliation whenever it
        // does run alongside AUTH_EXEC.
        int tracked = esfOnExec(audit_token_to_pid(p->audit_token), p->ppid,
                                 (char *)tok(p->executable->path), (char *)tok(p->signing_id),
                                 (char *)tok(p->team_id), cd, audit_token_to_pidversion(p->audit_token),
                                 audit_token_to_euid(p->audit_token), parent_pidversion_or_zero(m, p));
        // Mirror the tracking decision onto the AUTH client's process
        // selection — see the AUTH selection mirror comment above auth_select.
        auth_select(audit_token_to_pid(p->audit_token), &p->audit_token, tracked);
        // Arguments and signature of the new image,
        // after esfOnExec so the frames' tree entry is current.
        esf_exec_ident(m);
        break;
    }
    case ES_EVENT_TYPE_NOTIFY_FORK: {
        const es_process_t *ch = m->event.fork.child;
        // For a FORK message, m->process IS the forking parent (not ch) —
        // its OWN audit_token/pidversion is the parent incarnation to
        // validate against, with no message-version dependency (unlike
        // parent_audit_token above).
        int tracked = esfOnFork(audit_token_to_pid(ch->audit_token), ch->ppid,
                                 audit_token_to_pidversion(ch->audit_token),
                                 audit_token_to_euid(ch->audit_token),
                                 audit_token_to_pidversion(m->process->audit_token));
        auth_select(audit_token_to_pid(ch->audit_token), &ch->audit_token, tracked);
        break;
    }
    case ES_EVENT_TYPE_NOTIFY_EXIT: {
        pid_t pid = audit_token_to_pid(m->process->audit_token);
        esf_exit_ident(m); // exit record of the session
        esfOnExit(pid);
        auth_select(pid, &m->process->audit_token, 0); // deselect + drop from the mirror
        break;
    }
    default:
        handle_fs(m);
    }
}

// Full audit: no system-prefix mutes. The
// old list muted every event of any process whose EXECUTABLE lives under
// /System, /usr/lib, ... (ES_MUTE_PATH_TYPE_PREFIX matches the process path),
// which also hid NOTIFY_EXEC of tracked descendants and the writes of
// /System/Applications apps. The only kernel mute left is the app's own
// container (esf_mute_path), so the store's writes do not feed back.
//
// Optional event type: OPEN only when a local profile reports reads
// (fs_reads); writes come from CLOSE with modified. Off until Go decides:
// before the first local-layer push no process is tracked, so
// every OPEN would cross cgo only to be dropped. Each push calls
// esf_set_optional_events, and esf_start applies the wanted state, so nothing
// a profile wants is lost.
static int g_want_open = 0;
static int g_have_open = 0;

// apply_optional_locked brings the client's OPEN subscription in line with
// the wanted state. Caller holds g_mu.
static void apply_optional_locked(void) {
    if (g_client == NULL) return;
    es_event_type_t open_ev[] = {ES_EVENT_TYPE_NOTIFY_OPEN};
    if (g_want_open != g_have_open) {
        es_return_t r = g_want_open ? es_subscribe(g_client, open_ev, 1) : es_unsubscribe(g_client, open_ev, 1);
        if (r == ES_RETURN_SUCCESS) g_have_open = g_want_open;
    }
}

void esf_set_optional_events(int want_open) {
    pthread_mutex_lock(&g_mu);
    g_want_open = want_open ? 1 : 0;
    apply_optional_locked();
    pthread_mutex_unlock(&g_mu);
}

int esf_optional_events(void) {
    pthread_mutex_lock(&g_mu);
    int v = g_have_open ? 1 : 0;
    pthread_mutex_unlock(&g_mu);
    return v;
}

int esf_start(void) {
    pthread_mutex_lock(&g_mu);
    if (g_client != NULL) { // already running; starting twice would leak a client
        pthread_mutex_unlock(&g_mu);
        return GWFS_OK;
    }
    es_client_t *client = NULL;
    g_last_gseq = 0; // a new client numbers its messages from the start
    es_new_client_result_t r = es_new_client(&client, ^(es_client_t *c, const es_message_t *m) {
        (void)c;
        note_seq(m);
        handle(m);
    });
    if (r != ES_NEW_CLIENT_RESULT_SUCCESS) {
        pthread_mutex_unlock(&g_mu);
        switch (r) {
        // No Full Disk Access — the common first-run state (entitlement present,
        // TCC consent not yet granted). The app turns this into a "Grant Full
        // Disk Access" prompt.
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED: return GWFS_NEEDS_FULL_DISK_ACCESS;
        case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED:  return GWFS_NOT_ENTITLED;
        default:                                     return GWFS_ERROR;
        }
    }

    es_event_type_t events[] = {
        ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_EXIT,
        ES_EVENT_TYPE_NOTIFY_CREATE,
        ES_EVENT_TYPE_NOTIFY_CLOSE, ES_EVENT_TYPE_NOTIFY_UNLINK, ES_EVENT_TYPE_NOTIFY_TRUNCATE,
        ES_EVENT_TYPE_NOTIFY_RENAME, ES_EVENT_TYPE_NOTIFY_LINK, ES_EVENT_TYPE_NOTIFY_CLONE,
        ES_EVENT_TYPE_NOTIFY_COPYFILE, ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA,
        ES_EVENT_TYPE_NOTIFY_SETMODE, ES_EVENT_TYPE_NOTIFY_SETOWNER,
        ES_EVENT_TYPE_NOTIFY_SETATTRLIST, ES_EVENT_TYPE_NOTIFY_SETEXTATTR,
    };
    if (es_subscribe(client, events, sizeof(events) / sizeof(events[0])) != ES_RETURN_SUCCESS) {
        es_delete_client(client);
        pthread_mutex_unlock(&g_mu);
        return GWFS_ERROR;
    }
    g_client = client;
    g_have_open = 0;
    apply_optional_locked();
    pthread_mutex_unlock(&g_mu);
    return GWFS_OK;
}

// esf_mute_path mutes a subtree at the kernel boundary. The app calls this for
// its own executable: the app writes every captured event into its store,
// so without the mute its own writes would feed back in as new fs events.
//
// Mutes live on the ES client, so this only takes effect once esf_start has
// created one — it returns 0 (not queued) if called earlier. The app re-sends on
// every XPC (re)connect, which covers an extension restart.
int esf_mute_path(const char *prefix) {
    if (prefix == NULL || prefix[0] == '\0') return 0;
    pthread_mutex_lock(&g_mu);
    int ok = g_client != NULL &&
             es_mute_path(g_client, prefix, ES_MUTE_PATH_TYPE_PREFIX) == ES_RETURN_SUCCESS;
    pthread_mutex_unlock(&g_mu);
    return ok ? 1 : 0;
}

// esf_mute_token, see es_bridge_darwin.h.
int esf_mute_token(const void *token) {
    if (token == NULL) return 0;
    pthread_mutex_lock(&g_mu);
    int ok = g_client != NULL &&
             es_mute_process(g_client, (const audit_token_t *)token) == ES_RETURN_SUCCESS;
    pthread_mutex_unlock(&g_mu);
    return ok ? 1 : 0;
}

// esf_truncated_count reports how many events were dropped because the kernel
// gave us a truncated path.
uint64_t esf_truncated_count(void) { return g_truncated; }

// esf_auth_select_failures reports how many AUTH-selection operations
// (es_mute_process/es_unmute_process, or a mirror-full drop) silently failed
// to take effect. See g_auth_select_failures above.
uint64_t esf_auth_select_failures(void) { return g_auth_select_failures; }

// esf_auth_client_active: see es_bridge_darwin.h.
int esf_auth_client_active(void) {
    pthread_mutex_lock(&g_mu);
    int active = g_auth_client != NULL;
    pthread_mutex_unlock(&g_mu);
    return active;
}

// esf_set_enforce: see es_bridge_darwin.h.
void esf_set_enforce(int on) {
    pthread_mutex_lock(&g_mu);
    // The !on branch below copies g_auth_client, NULLs the global, and
    // unlocks BEFORE calling es_unsubscribe_all/es_delete_client — the same
    // pattern esf_stop uses. Teardown must not happen while g_mu is held: the
    // AUTH_EXEC case in handle_auth calls auth_select (which takes g_mu) from
    // inside a live client callback, and if es_delete_client/unsubscribe_all
    // wait for in-flight handler invocations to finish, holding g_mu here
    // would deadlock against that callback's own g_mu acquisition — or, short
    // of a hard deadlock, needlessly stall the exec being held for the
    // AUTH_EXEC decision for the whole teardown.
    if (on && g_auth_client == NULL) {
        es_client_t *client = NULL;
        es_new_client_result_t ncr = es_new_client(&client, ^(es_client_t *c, const es_message_t *m) {
            handle_auth(c, m);
        });
        if (ncr != ES_NEW_CLIENT_RESULT_SUCCESS) {
            fprintf(stderr, "[greywatch:esf] AUTH client creation failed (%d); fs enforcement inactive\n", (int)ncr);
        } else if (es_invert_muting(client, ES_MUTE_INVERSION_TYPE_PROCESS) != ES_RETURN_SUCCESS) {
            // CRITICAL: without inversion, this client uses NORMAL process
            // muting. Combined with es_unmute_all_paths below (which clears
            // the default mute set), an unsubscribed client with no process
            // mutes delivers AUTH for EVERY process machine-wide — the exact
            // opposite of "only tracked pids pay enforcement latency". Refuse
            // to proceed rather than subscribe under that condition.
            fprintf(stderr, "[greywatch:esf] es_invert_muting failed; refusing to subscribe the AUTH client\n");
            es_delete_client(client);
        } else {
            // Inversion succeeded FIRST, before subscribing: with process
            // muting inverted, an empty selected-set means NO process
            // delivers AUTH — fail-open by construction until
            // esf_select_tracked_locked below selects the currently tracked
            // pids.
            es_unmute_all_paths(client); // path mutes don't apply to this client's selection model
            if (es_subscribe(client, kAuthEvents,
                              sizeof(kAuthEvents) / sizeof(kAuthEvents[0])) == ES_RETURN_SUCCESS) {
                g_auth_client = client;
                esf_select_tracked_locked();
                fprintf(stderr, "[greywatch:esf] AUTH client subscribed (fs enforcement active)\n");
            } else {
                fprintf(stderr, "[greywatch:esf] AUTH client subscribe failed; fs enforcement inactive\n");
                es_delete_client(client);
            }
        }
    } else if (!on && g_auth_client != NULL) {
        es_client_t *client = g_auth_client;
        g_auth_client = NULL;
        pthread_mutex_unlock(&g_mu); // see the comment above: teardown must happen unlocked
        es_unsubscribe_all(client);
        es_delete_client(client);
        fprintf(stderr, "[greywatch:esf] AUTH client torn down (fs enforcement inactive)\n");
        return;
    }
    pthread_mutex_unlock(&g_mu);
}

static void respond_flags(es_client_t *c, const es_message_t *m, uint32_t flags) {
    es_respond_flags_result(c, m, flags, false /* never cache: rules are path- and identity-specific */);
}

static void respond_auth(es_client_t *c, const es_message_t *m, int allow) {
    es_respond_auth_result(c, m, allow ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false);
}

// handle_auth answers every AUTH event delivered to g_auth_client. Every path
// through this function calls exactly one of respond_flags/respond_auth,
// including the truncated-path and unmatched-default cases — an ES AUTH
// client that fails to respond before the deadline hangs the calling process,
// so every branch below is fail-open (allow/flags-unchanged) rather than
// fail-silent.
//
// Field extraction for each non-open case mirrors handle_fs's NOTIFY handling
// exactly (same create/mkdir/symlink discrimination, clone/copyfile -> link,
// exchangedata -> rename, set* -> setattr normalization) because AUTH and
// NOTIFY variants of the same operation share the identical event struct (see
// the es_events_t union in EndpointSecurity/ESMessage.h) — the only structural
// difference is action_type.
static void handle_auth(es_client_t *c, const es_message_t *m) {
    pid_t pid = audit_token_to_pid(m->process->audit_token);
    const char *op = "";
    const char *path = NULL, *target = NULL;
    char destbuf[PATH_MAX];

    switch (m->event_type) {
    case ES_EVENT_TYPE_AUTH_EXEC: {
        // Not an fs op — handled first, separately from the generic fs cases
        // below. Field extraction mirrors handle()'s NOTIFY_EXEC case
        // exactly (see its comment for the effective-uid rationale). Unlike
        // that NOTIFY, this AUTH form is delivered BEFORE the new image
        // runs, which is what lets the selection decision land while the
        // kernel still holds the exec, so the new image's very first op
        // already sees the correct AUTH-client selection state — closing the
        // select-before-first-op race described in handle()'s NOTIFY_EXEC
        // case above. Exec itself is never denied; this event exists purely
        // to hold the process here long enough to select it.
        //
        // What it must NOT do is COMMIT the transition. The exec is still
        // prospective: image activation can fail afterward, and another ES
        // client subscribed to AUTH_EXEC can deny it — Apple delivers AUTH
        // messages to every subscriber and resolves them
        // most-restrictive-wins, so being the last subscriber to run
        // guarantees nothing about the outcome. A failed exec produces no
        // NOTIFY_EXEC, so nothing would ever arrive to undo a premature
        // commit, and the surviving process would keep running under the
        // target image's policy — an enforced agent that merely ATTEMPTS to
        // exec a laxer app's binary would silently lose its deny rules.
        //
        // So esfOnAuthExec records the outcome as pending (consulted for a
        // pid with no committed entry, or once an op carries the post-exec
        // pidversion — see onAuthExec/procForAuth) and the selection
        // is ADDITIVE: the post-exec token is selected alongside the
        // committed one rather than replacing it. If the exec lands,
        // NOTIFY_EXEC commits both the identity and the selection, unmuting
        // whichever token is now dead; if it doesn't, the surviving image
        // stays selected and enforced, and the dead prospective token is
        // reclaimed at the pid's next exec or exit.
        const es_process_t *p = m->event.exec.target;
        char cd[41];
        cdhash_hex(p->cdhash, cd);
        int tracked = esfOnAuthExec(audit_token_to_pid(p->audit_token), p->ppid,
                                 (char *)tok(p->executable->path), (char *)tok(p->signing_id),
                                 (char *)tok(p->team_id), cd, audit_token_to_pidversion(p->audit_token),
                                 audit_token_to_euid(p->audit_token), parent_pidversion_or_zero(m, p));
        auth_select_pending(audit_token_to_pid(p->audit_token), &p->audit_token, tracked);
        respond_auth(c, m, 1); // exec is never denied
        return;
    }
    case ES_EVENT_TYPE_AUTH_OPEN: {
        const char *p = file_path(m->event.open.file);
        if (p == NULL) { respond_flags(c, m, m->event.open.fflag); return; } // fail-open: can't name the file
        uint32_t allowed = esfAuthOpenFlags(pid, audit_token_to_pidversion(m->process->audit_token),
                                            audit_token_to_euid(m->process->audit_token),
                                            (char *)p, (uint32_t)m->event.open.fflag, event_ms(m));
        respond_flags(c, m, allowed);
        return;
    }
    case ES_EVENT_TYPE_AUTH_CREATE: {
        op = "create";
        if (m->event.create.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE) {
            path = file_path(m->event.create.destination.existing_file);
        } else {
            mode_t mode = m->event.create.destination.new_path.mode;
            if (join_path(file_path(m->event.create.destination.new_path.dir),
                          tok(m->event.create.destination.new_path.filename),
                          destbuf, sizeof(destbuf))) {
                path = destbuf;
            }
            if (S_ISDIR(mode)) op = "mkdir";
            else if (S_ISLNK(mode)) op = "symlink";
        }
        break;
    }
    case ES_EVENT_TYPE_AUTH_UNLINK:
        op = "unlink";
        path = file_path(m->event.unlink.target);
        break;
    case ES_EVENT_TYPE_AUTH_TRUNCATE:
        op = "truncate";
        path = file_path(m->event.truncate.target);
        break;
    case ES_EVENT_TYPE_AUTH_RENAME:
        op = "rename";
        path = file_path(m->event.rename.source);
        if (m->event.rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE) {
            target = file_path(m->event.rename.destination.existing_file);
        } else if (join_path(file_path(m->event.rename.destination.new_path.dir),
                              tok(m->event.rename.destination.new_path.filename),
                              destbuf, sizeof(destbuf))) {
            target = destbuf;
        }
        break;
    case ES_EVENT_TYPE_AUTH_LINK:
        op = "link";
        path = file_path(m->event.link.source);
        if (join_path(file_path(m->event.link.target_dir),
                       tok(m->event.link.target_filename), destbuf, sizeof(destbuf))) {
            target = destbuf;
        }
        break;
    // clone/copyfile normalize to op=link exactly as handle_fs does — see its
    // NOTIFY_CLONE/NOTIFY_COPYFILE comment.
    case ES_EVENT_TYPE_AUTH_CLONE:
        op = "link";
        path = file_path(m->event.clone.source);
        if (join_path(file_path(m->event.clone.target_dir),
                       tok(m->event.clone.target_name), destbuf, sizeof(destbuf))) {
            target = destbuf;
        }
        break;
    case ES_EVENT_TYPE_AUTH_COPYFILE:
        op = "link";
        path = file_path(m->event.copyfile.source);
        if (m->event.copyfile.target_file != NULL) {
            target = file_path(m->event.copyfile.target_file);
        } else if (join_path(file_path(m->event.copyfile.target_dir),
                              tok(m->event.copyfile.target_name), destbuf, sizeof(destbuf))) {
            target = destbuf;
        }
        break;
    // exchangedata mutates both files, same as rename's source/destination pair.
    case ES_EVENT_TYPE_AUTH_EXCHANGEDATA:
        op = "rename";
        path = file_path(m->event.exchangedata.file1);
        target = file_path(m->event.exchangedata.file2);
        break;
    case ES_EVENT_TYPE_AUTH_SETMODE:
        op = "setattr";
        path = file_path(m->event.setmode.target);
        break;
    case ES_EVENT_TYPE_AUTH_SETOWNER:
        op = "setattr";
        path = file_path(m->event.setowner.target);
        break;
    case ES_EVENT_TYPE_AUTH_SETATTRLIST:
        op = "setattr";
        path = file_path(m->event.setattrlist.target);
        break;
    case ES_EVENT_TYPE_AUTH_SETEXTATTR:
        op = "setattr";
        path = file_path(m->event.setextattr.target);
        break;
    // Chflags (uchg, hidden, ...) and an ACL
    // (chmod +a) change a file's attributes like setmode.
    case ES_EVENT_TYPE_AUTH_SETFLAGS:
        op = "setattr";
        path = file_path(m->event.setflags.target);
        break;
    case ES_EVENT_TYPE_AUTH_SETACL:
        op = "setattr";
        path = file_path(m->event.setacl.target);
        break;
    default:
        // A subscribed-but-unhandled AUTH event would hang its caller until
        // the deadline: allow anything unexpected.
        if (m->action_type == ES_ACTION_TYPE_AUTH) respond_auth(c, m, 1);
        return;
    }

    // A NULL path here means either the kernel truncated it (already counted
    // by file_path) or join_path couldn't build the destination — either way
    // we can't name the file with confidence, so fail open rather than decide
    // on a possibly-wrong path.
    if (op[0] == '\0' || path == NULL) { respond_auth(c, m, 1); return; }
    // The live audit token is the only source of pidversion, and a DENIED op
    // never produces a NOTIFY event — so for a process the startup walk seeded
    // with 0, this can be the only place its real incarnation is ever seen.
    int allow = esfAuthFsAllow(pid, audit_token_to_pidversion(m->process->audit_token),
                               audit_token_to_euid(m->process->audit_token),
                               (char *)op, (char *)path, (char *)(target ? target : ""), event_ms(m));
    respond_auth(c, m, allow);
}

void esf_stop(void) {
    pthread_mutex_lock(&g_mu);
    es_client_t *client = g_client;
    g_client = NULL;
    es_client_t *auth_client = g_auth_client;
    g_auth_client = NULL;
    memset(g_auth_mirror, 0, sizeof(g_auth_mirror));
    pthread_mutex_unlock(&g_mu);
    if (client) {
        es_unsubscribe_all(client);
        es_delete_client(client);
    }
    if (auth_client) {
        es_unsubscribe_all(auth_client);
        es_delete_client(auth_client);
    }
    esf_sensitive_stop();
}

// --- sensitive-read client (tier 3) ---------
//
// A third ES client that subscribes only to NOTIFY_OPEN. On macOS 13+ its
// target-path muting is inverted, so its mute list is a SELECT list: the
// kernel builds an open event only when the opened file is under one of the
// sensitive prefixes, for every process. Separate client, so the inversion
// does not touch the main client. On older macOS it receives every open and
// Go filters by path (the old cost, on old systems only).

static es_client_t *g_sens_client = NULL;
static int g_sens_inverted = 0;
static pthread_mutex_t g_sens_mu = PTHREAD_MUTEX_INITIALIZER;

static void handle_sensitive(const es_message_t *m) {
    if (m->event_type != ES_EVENT_TYPE_NOTIFY_OPEN) return;
    const es_process_t *p = m->process;
    const char *path = file_path(m->event.open.file);
    if (path == NULL) return;
    int fl = m->event.open.fflag;
    const char *access = (fl & FWRITE) ? ((fl & FREAD) ? "readwrite" : "write") : "read";
    char cd[41];
    cdhash_hex(p->cdhash, cd);
    long long ts = (long long)m->time.tv_sec * 1000 + m->time.tv_nsec / 1000000;
    esfOnSensitiveOpen(audit_token_to_pid(p->audit_token), (char *)path, (char *)access,
                       audit_token_to_pidversion(p->audit_token), audit_token_to_euid(p->audit_token),
                       p->ppid, (char *)tok(p->executable->path), (char *)tok(p->signing_id),
                       (char *)tok(p->team_id), cd, ts, g_sens_inverted);
}

int esf_sensitive_start(void) {
    pthread_mutex_lock(&g_sens_mu);
    if (g_sens_client != NULL) {
        pthread_mutex_unlock(&g_sens_mu);
        return GWFS_OK;
    }
    es_client_t *client = NULL;
    es_new_client_result_t r = es_new_client(&client, ^(es_client_t *c, const es_message_t *m) {
        (void)c;
        handle_sensitive(m);
    });
    if (r != ES_NEW_CLIENT_RESULT_SUCCESS) {
        pthread_mutex_unlock(&g_sens_mu);
        return r == ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED ? GWFS_NEEDS_FULL_DISK_ACCESS : GWFS_ERROR;
    }
    g_sens_inverted = 0;
    if (__builtin_available(macOS 13.0, *)) {
        // Clear the default target-path mute set first, or inversion would
        // SELECT it (ESClient.h). NOTIFY-only client, so this is allowed.
        if (es_unmute_all_target_paths(client) == ES_RETURN_SUCCESS &&
            es_invert_muting(client, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS) {
            g_sens_inverted = 1;
        }
    }
    es_event_type_t ev[] = {ES_EVENT_TYPE_NOTIFY_OPEN};
    if (es_subscribe(client, ev, 1) != ES_RETURN_SUCCESS) {
        es_delete_client(client);
        pthread_mutex_unlock(&g_sens_mu);
        return GWFS_ERROR;
    }
    g_sens_client = client;
    pthread_mutex_unlock(&g_sens_mu);
    return GWFS_OK;
}

// esf_sensitive_set_paths replaces the selected prefixes. Returns the number
// of prefixes applied, or -1 when the client is not inverted (Go filters).
int esf_sensitive_set_paths(const char **paths, int n) {
    pthread_mutex_lock(&g_sens_mu);
    int applied = -1;
    if (g_sens_client != NULL && g_sens_inverted) {
        applied = 0;
        if (__builtin_available(macOS 13.0, *)) {
            es_unmute_all_target_paths(g_sens_client);
            for (int i = 0; i < n; i++) {
                if (es_mute_path(g_sens_client, paths[i], ES_MUTE_PATH_TYPE_TARGET_PREFIX) == ES_RETURN_SUCCESS) {
                    applied++;
                }
            }
        }
    }
    pthread_mutex_unlock(&g_sens_mu);
    return applied;
}

void esf_sensitive_stop(void) {
    pthread_mutex_lock(&g_sens_mu);
    es_client_t *c = g_sens_client;
    g_sens_client = NULL;
    pthread_mutex_unlock(&g_sens_mu);
    if (c) {
        es_unsubscribe_all(c);
        es_delete_client(c);
    }
}
