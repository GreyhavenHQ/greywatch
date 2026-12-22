// The all-programs AUTH client. See
// allauth_darwin.h and allauth_darwin.go.
#include "allauth_darwin.h"
#include "es_bridge_darwin.h" // GWFS_* codes
#include "_cgo_export.h"

#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fcntl.h>
#include <sys/param.h>

static es_client_t *g_all = NULL;
static pthread_mutex_t g_all_mu = PTHREAD_MUTEX_INITIALIZER;

// The host app's processes (esf_all_mute_token, audit tokens), applied at
// every start (by process, not by executable path, which a
// program that replaces the file at that path would get too). Bounded: the
// app sends one per (re)connect; the oldest (a quit app's) goes first.
#define ALL_HOST_MUTES 16
static audit_token_t g_all_host[ALL_HOST_MUTES];
static int g_all_nhost = 0;

static _Atomic uint64_t g_all_late = 0;
static _Atomic uint64_t g_all_unnamed = 0;
static _Atomic int g_all_late_logged = 0;

// A message with less than this much time left before its deadline is
// allowed at once (fail open): ES kills a client that misses deadlines, and
// a late answer would stall the caller anyway. In mach_absolute_time units
// (set at start).
#define ALL_DEADLINE_MARGIN_NS (250ull * 1000 * 1000)
static uint64_t g_all_margin_abs = 0;

uint64_t esf_all_late_count(void) { return g_all_late; }
uint64_t esf_all_unnamed_count(void) { return g_all_unnamed; }

static const char *all_tok(es_string_token_t t) {
    return (t.length > 0 && t.data != NULL) ? t.data : "";
}

// all_path is the file's path, or NULL when the kernel truncated it (it
// would name another file: fail open).
static const char *all_path(const es_file_t *f) {
    if (f == NULL || f->path_truncated) return NULL;
    const char *p = all_tok(f->path);
    return p[0] == '\0' ? NULL : p;
}

// all_join builds dir/name; 0 when a part is missing or it does not fit.
static int all_join(const char *dir, const char *name, char *out, size_t n) {
    if (dir == NULL || name == NULL || dir[0] == '\0' || name[0] == '\0') return 0;
    int w = snprintf(out, n, "%s/%s", dir, name);
    return w >= 0 && (size_t)w < n;
}

static void all_cdhash(const uint8_t *h, char out[41]) {
    for (int i = 0; i < 20; i++) snprintf(out + i * 2, 3, "%02x", h[i]);
    out[40] = '\0';
}

static int all_near_deadline(const es_message_t *m) {
    uint64_t now = mach_absolute_time();
    return m->deadline <= now || m->deadline - now < g_all_margin_abs;
}

static void all_allow(es_client_t *c, const es_message_t *m) {
    if (m->event_type == ES_EVENT_TYPE_AUTH_OPEN) {
        es_respond_flags_result(c, m, (uint32_t)m->event.open.fflag, false);
    } else {
        es_respond_auth_result(c, m, ES_AUTH_RESULT_ALLOW, false);
    }
}

// handle_all answers every AUTH message exactly once. Field extraction
// follows handle_auth (es_bridge_darwin.c): create/mkdir/symlink,
// clone/copyfile -> link, exchangedata -> rename, set* (setflags and setacl
// too) -> setattr. exec is
// its own op (the image and, for a script, the script).
static void handle_all(es_client_t *c, const es_message_t *m) {
    if (m->action_type != ES_ACTION_TYPE_AUTH) return;
    if (all_near_deadline(m)) {
        g_all_late++;
        if (atomic_exchange(&g_all_late_logged, 1) == 0) {
            fprintf(stderr, "[greywatch:esf] all-programs AUTH: a message near its deadline was allowed (fail open)\n");
        }
        all_allow(c, m);
        return;
    }
    const es_process_t *p = m->process;
    pid_t pid = audit_token_to_pid(p->audit_token);
    uint32_t pv = audit_token_to_pidversion(p->audit_token);
    uint32_t euid = audit_token_to_euid(p->audit_token);
    char cd[41];
    all_cdhash(p->cdhash, cd);
    char *exe = (char *)all_tok(p->executable->path);
    char *sid = (char *)all_tok(p->signing_id);
    char *tid = (char *)all_tok(p->team_id);
    long long ts = (long long)m->time.tv_sec * 1000 + m->time.tv_nsec / 1000000;

    const char *op = "", *path = NULL, *target = NULL;
    char destbuf[PATH_MAX];
    switch (m->event_type) {
    case ES_EVENT_TYPE_AUTH_OPEN: {
        const char *fp = all_path(m->event.open.file);
        if (fp == NULL) {
            g_all_unnamed++;
            all_allow(c, m);
            return;
        }
        uint32_t allowed = esfAllAuthOpen(pid, pv, euid, (char *)fp, (uint32_t)m->event.open.fflag,
                                          exe, sid, tid, cd, ts);
        es_respond_flags_result(c, m, allowed, false);
        return;
    }
    case ES_EVENT_TYPE_AUTH_EXEC:
        op = "exec";
        path = all_path(m->event.exec.target->executable);
        if (m->version >= 2 && m->event.exec.script != NULL) target = all_path(m->event.exec.script);
        break;
    case ES_EVENT_TYPE_AUTH_CREATE:
        op = "create";
        if (m->event.create.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE) {
            path = all_path(m->event.create.destination.existing_file);
        } else {
            mode_t mode = m->event.create.destination.new_path.mode;
            if (all_join(all_path(m->event.create.destination.new_path.dir),
                         all_tok(m->event.create.destination.new_path.filename), destbuf, sizeof(destbuf))) {
                path = destbuf;
            }
            if (S_ISDIR(mode)) op = "mkdir";
            else if (S_ISLNK(mode)) op = "symlink";
        }
        break;
    case ES_EVENT_TYPE_AUTH_UNLINK:
        op = "unlink";
        path = all_path(m->event.unlink.target);
        break;
    case ES_EVENT_TYPE_AUTH_TRUNCATE:
        op = "truncate";
        path = all_path(m->event.truncate.target);
        break;
    case ES_EVENT_TYPE_AUTH_RENAME:
        op = "rename";
        path = all_path(m->event.rename.source);
        if (m->event.rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE) {
            target = all_path(m->event.rename.destination.existing_file);
        } else if (all_join(all_path(m->event.rename.destination.new_path.dir),
                            all_tok(m->event.rename.destination.new_path.filename), destbuf, sizeof(destbuf))) {
            target = destbuf;
        }
        break;
    case ES_EVENT_TYPE_AUTH_LINK:
        op = "link";
        path = all_path(m->event.link.source);
        if (all_join(all_path(m->event.link.target_dir), all_tok(m->event.link.target_filename),
                     destbuf, sizeof(destbuf))) {
            target = destbuf;
        }
        break;
    case ES_EVENT_TYPE_AUTH_CLONE:
        op = "link";
        path = all_path(m->event.clone.source);
        if (all_join(all_path(m->event.clone.target_dir), all_tok(m->event.clone.target_name),
                     destbuf, sizeof(destbuf))) {
            target = destbuf;
        }
        break;
    case ES_EVENT_TYPE_AUTH_COPYFILE:
        op = "link";
        path = all_path(m->event.copyfile.source);
        if (m->event.copyfile.target_file != NULL) {
            target = all_path(m->event.copyfile.target_file);
        } else if (all_join(all_path(m->event.copyfile.target_dir), all_tok(m->event.copyfile.target_name),
                            destbuf, sizeof(destbuf))) {
            target = destbuf;
        }
        break;
    case ES_EVENT_TYPE_AUTH_EXCHANGEDATA:
        op = "rename";
        path = all_path(m->event.exchangedata.file1);
        target = all_path(m->event.exchangedata.file2);
        break;
    case ES_EVENT_TYPE_AUTH_SETMODE:
        op = "setattr";
        path = all_path(m->event.setmode.target);
        break;
    case ES_EVENT_TYPE_AUTH_SETOWNER:
        op = "setattr";
        path = all_path(m->event.setowner.target);
        break;
    case ES_EVENT_TYPE_AUTH_SETATTRLIST:
        op = "setattr";
        path = all_path(m->event.setattrlist.target);
        break;
    case ES_EVENT_TYPE_AUTH_SETEXTATTR:
        op = "setattr";
        path = all_path(m->event.setextattr.target);
        break;
    case ES_EVENT_TYPE_AUTH_SETFLAGS: // chflags
        op = "setattr";
        path = all_path(m->event.setflags.target);
        break;
    case ES_EVENT_TYPE_AUTH_SETACL: // chmod +a
        op = "setattr";
        path = all_path(m->event.setacl.target);
        break;
    default:
        all_allow(c, m);
        return;
    }
    if (path == NULL) {
        g_all_unnamed++;
        all_allow(c, m);
        return;
    }
    // A second path that cannot be named (truncated): the first is still
    // decided; the count shows the gap.
    if (target == NULL && (strcmp(op, "rename") == 0 || strcmp(op, "link") == 0)) g_all_unnamed++;
    int allow = esfAllAuthFs(pid, pv, euid, (char *)op, (char *)path, (char *)(target ? target : ""),
                             exe, sid, tid, cd, ts);
    es_respond_auth_result(c, m, allow ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false);
}

static const es_event_type_t kAllEvents[] = {
    ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_AUTH_EXEC, ES_EVENT_TYPE_AUTH_CREATE, ES_EVENT_TYPE_AUTH_UNLINK,
    ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_TRUNCATE, ES_EVENT_TYPE_AUTH_LINK,
    ES_EVENT_TYPE_AUTH_CLONE, ES_EVENT_TYPE_AUTH_COPYFILE, ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
    ES_EVENT_TYPE_AUTH_SETMODE, ES_EVENT_TYPE_AUTH_SETOWNER,
    ES_EVENT_TYPE_AUTH_SETATTRLIST, ES_EVENT_TYPE_AUTH_SETEXTATTR,
    ES_EVENT_TYPE_AUTH_SETFLAGS, ES_EVENT_TYPE_AUTH_SETACL,
};

int esf_all_start(void) {
    pthread_mutex_lock(&g_all_mu);
    if (g_all != NULL) {
        pthread_mutex_unlock(&g_all_mu);
        return GWFS_OK;
    }
    if (g_all_margin_abs == 0) {
        mach_timebase_info_data_t tb;
        mach_timebase_info(&tb);
        g_all_margin_abs = ALL_DEADLINE_MARGIN_NS * tb.denom / tb.numer;
    }
    int status = GWFS_ERROR;
    if (__builtin_available(macOS 13.0, *)) {
        es_client_t *client = NULL;
        es_new_client_result_t r = es_new_client(&client, ^(es_client_t *c, const es_message_t *m) {
            handle_all(c, m);
        });
        if (r != ES_NEW_CLIENT_RESULT_SUCCESS) {
            pthread_mutex_unlock(&g_all_mu);
            if (r == ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED) return GWFS_NEEDS_FULL_DISK_ACCESS;
            if (r == ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED) return GWFS_NOT_ENTITLED;
            return GWFS_ERROR;
        }
        audit_token_t self;
        mach_msg_type_number_t n = TASK_AUDIT_TOKEN_COUNT;
        // Order matters: clear the default target-path mutes (inversion would
        // SELECT them), invert (an empty selection then delivers nothing),
        // mute our own process (a file operation of ours must never wait on
        // our own handler), then subscribe.
        if (es_unmute_all_target_paths(client) != ES_RETURN_SUCCESS ||
            es_invert_muting(client, ES_MUTE_INVERSION_TYPE_TARGET_PATH) != ES_RETURN_SUCCESS) {
            fprintf(stderr, "[greywatch:esf] all-programs AUTH: target-path inversion failed; not started\n");
            es_delete_client(client);
        } else if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self, &n) != KERN_SUCCESS ||
                   es_mute_process(client, &self) != ES_RETURN_SUCCESS) {
            fprintf(stderr, "[greywatch:esf] all-programs AUTH: could not mute our own process; not started\n");
            es_delete_client(client);
        } else {
            for (int i = 0; i < g_all_nhost; i++) {
                // The host app's process; a token of a process
                // that exited fails or matches nothing.
                if (es_mute_process(client, &g_all_host[i]) != ES_RETURN_SUCCESS) {
                    fprintf(stderr, "[greywatch:esf] all-programs AUTH: mute of the host app failed\n");
                }
            }
            if (es_subscribe(client, kAllEvents, sizeof(kAllEvents) / sizeof(kAllEvents[0])) == ES_RETURN_SUCCESS) {
                g_all = client;
                status = GWFS_OK;
                fprintf(stderr, "[greywatch:esf] all-programs AUTH client subscribed\n");
            } else {
                fprintf(stderr, "[greywatch:esf] all-programs AUTH: subscribe failed\n");
                es_delete_client(client);
            }
        }
    }
    pthread_mutex_unlock(&g_all_mu);
    return status;
}

void esf_all_stop(void) {
    pthread_mutex_lock(&g_all_mu);
    es_client_t *c = g_all;
    g_all = NULL;
    pthread_mutex_unlock(&g_all_mu);
    // Teardown unlocked: es_delete_client waits for running handlers.
    if (c) {
        es_unsubscribe_all(c);
        es_delete_client(c);
        fprintf(stderr, "[greywatch:esf] all-programs AUTH client torn down\n");
    }
}

int esf_all_running(void) {
    pthread_mutex_lock(&g_all_mu);
    int on = g_all != NULL;
    pthread_mutex_unlock(&g_all_mu);
    return on;
}

int esf_all_select(const char *path, int literal, int on) {
    if (path == NULL || path[0] == '\0') return 0;
    int ok = 0;
    pthread_mutex_lock(&g_all_mu);
    if (g_all != NULL) {
        if (__builtin_available(macOS 13.0, *)) {
            es_mute_path_type_t t = literal ? ES_MUTE_PATH_TYPE_TARGET_LITERAL : ES_MUTE_PATH_TYPE_TARGET_PREFIX;
            es_return_t r = on ? es_mute_path(g_all, path, t) : es_unmute_path(g_all, path, t);
            ok = r == ES_RETURN_SUCCESS;
        }
    }
    pthread_mutex_unlock(&g_all_mu);
    return ok;
}

int esf_all_mute_token(const void *token) {
    if (token == NULL) return 0;
    const audit_token_t *tok = (const audit_token_t *)token;
    int ok = 0;
    pthread_mutex_lock(&g_all_mu);
    int known = 0;
    for (int i = 0; i < g_all_nhost; i++) {
        if (memcmp(&g_all_host[i], tok, sizeof(*tok)) == 0) known = 1;
    }
    if (!known) {
        if (g_all_nhost == ALL_HOST_MUTES) {
            memmove(&g_all_host[0], &g_all_host[1], sizeof(g_all_host[0]) * (ALL_HOST_MUTES - 1));
            g_all_nhost--;
        }
        g_all_host[g_all_nhost++] = *tok;
    }
    if (g_all != NULL) {
        ok = es_mute_process(g_all, tok) == ES_RETURN_SUCCESS;
    } else {
        ok = 1; // recorded for the next start
    }
    pthread_mutex_unlock(&g_all_mu);
    return ok;
}
