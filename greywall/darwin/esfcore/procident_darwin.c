// Process identity capture. See
// procident_darwin.h and procident_darwin.go.
#include "procident_darwin.h"
#include "_cgo_export.h"

#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>
#include <libproc.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

// csops is exported by libsystem_kernel but not declared in a public header.
int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
#define ESF_CS_OPS_STATUS 0
#define ESF_CS_OPS_CDHASH 5

// resolve_pid is identity_darwin.c's SecCode lookup (signing id, team id).
void resolve_pid(pid_t pid, char **path, char **signingID, char **teamID, char **cdhash);

static const char *ident_tok(es_string_token_t t) {
    return (t.length > 0 && t.data != NULL) ? t.data : "";
}

static void hex20(const uint8_t *h, char out[41]) {
    for (int i = 0; i < 20; i++) snprintf(out + i * 2, 3, "%02x", h[i]);
    out[40] = '\0';
}

static int64_t msg_ms(const es_message_t *m) {
    return (int64_t)m->time.tv_sec * 1000 + (int64_t)m->time.tv_nsec / 1000000;
}

// ESF_THREAD_ENV is procinfo.ThreadEnv with its '=': the one environment
// variable that the identity record reads (the agent thread of a tool
// command). ESF_THREAD_MAX bounds its value and ESF_ENV_MAX the variables
// that are looked at.
#define ESF_THREAD_ENV "CODEX_THREAD_ID="
#define ESF_THREAD_MAX 64
#define ESF_ENV_MAX 1024

// exec_thread copies the value of ESF_THREAD_ENV in the exec's environment
// to out ("" when it has none, or the value is too long).
static void exec_thread(const es_event_exec_t *e, char out[ESF_THREAD_MAX + 1]) {
    out[0] = '\0';
    const size_t nl = sizeof(ESF_THREAD_ENV) - 1;
    uint32_t n = es_exec_env_count(e);
    if (n > ESF_ENV_MAX) n = ESF_ENV_MAX;
    for (uint32_t i = 0; i < n; i++) {
        es_string_token_t v = es_exec_env(e, i);
        if (v.data == NULL || v.length <= nl || memcmp(v.data, ESF_THREAD_ENV, nl) != 0) continue;
        size_t l = v.length - nl;
        if (l <= ESF_THREAD_MAX) {
            memcpy(out, v.data + nl, l);
            out[l] = '\0';
        }
        return;
    }
}

void esf_exec_ident(const void *msg) {
    const es_message_t *m = (const es_message_t *)msg;
    // m->process is the image before the exec: its session ends here (the
    // exec bumps the pidversion).
    esfIdentEnd(audit_token_to_pid(m->process->audit_token),
                audit_token_to_pidversion(m->process->audit_token), msg_ms(m));
    const es_process_t *p = m->event.exec.target;
    uint32_t euid = audit_token_to_euid(p->audit_token);
    if (!esfIdentWanted(euid)) return;

    // The parent's session: parent_audit_token is exact (message version
    // >= 4); before that, the live parent if it started before this process.
    pid_t ppid = 0;
    uint32_t ppv = 0;
    if (m->version >= 4) {
        ppid = audit_token_to_pid(p->parent_audit_token);
        ppv = audit_token_to_pidversion(p->parent_audit_token);
    } else if (m->version >= 3 && esf_parent_incarnation(p->ppid, &p->start_time, &ppv)) {
        ppid = p->ppid;
    }

    // argv as NUL-separated strings, each cut at ESF_IDENT_MAX_ARG bytes
    // (Go cuts it again at a UTF-8 boundary).
    uint32_t n = es_exec_arg_count(&m->event.exec);
    if (n > ESF_IDENT_MAX_ARGS) n = ESF_IDENT_MAX_ARGS;
    char *args = malloc((size_t)n * (ESF_IDENT_MAX_ARG + 1) + 1);
    size_t len = 0;
    if (args == NULL) n = 0;
    for (uint32_t i = 0; i < n; i++) {
        es_string_token_t a = es_exec_arg(&m->event.exec, i);
        size_t l = a.length;
        if (l > ESF_IDENT_MAX_ARG) l = ESF_IDENT_MAX_ARG;
        if (l > 0 && a.data != NULL) memcpy(args + len, a.data, l);
        len += l;
        args[len++] = '\0';
    }
    char cd[41];
    hex20(p->cdhash, cd);
    // The working folder at the exec: message version >= 3.
    const char *cwd = "";
    if (m->version >= 3 && m->event.exec.cwd != NULL) cwd = ident_tok(m->event.exec.cwd->path);
    char thread[ESF_THREAD_MAX + 1];
    exec_thread(&m->event.exec, thread);
    esfOnExecIdent(audit_token_to_pid(p->audit_token), p->ppid,
                   audit_token_to_pidversion(p->audit_token), euid,
                   (char *)ident_tok(p->executable->path), (char *)ident_tok(p->signing_id),
                   (char *)ident_tok(p->team_id), cd, p->is_platform_binary ? 1 : 0,
                   p->codesigning_flags, args != NULL ? args : (char *)"", (int)len, (int)n, msg_ms(m),
                   ppid, ppv, (char *)cwd, thread);
    free(args);
}

void esf_exit_ident(const void *msg) {
    const es_message_t *m = (const es_message_t *)msg;
    esfIdentEnd(audit_token_to_pid(m->process->audit_token),
                audit_token_to_pidversion(m->process->audit_token), msg_ms(m));
}

static int token_for_pid(pid_t pid, audit_token_t *token) {
    mach_port_name_t task = MACH_PORT_NULL;
    if (task_name_for_pid(mach_task_self(), pid, &task) != KERN_SUCCESS) return 0;
    mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
    kern_return_t kr = task_info(task, TASK_AUDIT_TOKEN, (task_info_t)token, &count);
    mach_port_deallocate(mach_task_self(), task);
    return kr == KERN_SUCCESS;
}

// proc_start reads pid's start time (its fork) from kern.proc.pid, which
// works for any user's process. Returns 0 when there is no such process.
static int proc_start(pid_t pid, struct timeval *tv) {
    struct kinfo_proc kp;
    size_t len = sizeof(kp);
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    if (sysctl(mib, 4, &kp, &len, NULL, 0) != 0 || len != sizeof(kp)) return 0;
    *tv = kp.kp_proc.p_starttime;
    return 1;
}

int esf_parent_incarnation(pid_t ppid, const struct timeval *child_start, uint32_t *pv) {
    if (ppid <= 0) return 0;
    // The token first, then the start time: a pid reused in between gives
    // a later start time, which is refused.
    audit_token_t tok;
    struct timeval ps;
    if (!token_for_pid(ppid, &tok) || !proc_start(ppid, &ps)) return 0;
    if (timercmp(&ps, child_start, >)) return 0;
    *pv = audit_token_to_pidversion(tok);
    return 1;
}

int esf_proc_identity(pid_t pid, esf_proc_id *o) {
    memset(o, 0, sizeof(*o));
    audit_token_t tok;
    if (!token_for_pid(pid, &tok)) return 0;
    o->pidversion = audit_token_to_pidversion(tok);
    o->euid = audit_token_to_euid(tok);

    struct proc_bsdshortinfo si;
    if (proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &si, sizeof(si)) == (int)sizeof(si)) {
        o->ppid = (int32_t)si.pbsi_ppid;
    }
    struct timeval start;
    if (o->ppid > 0 && proc_start(pid, &start)) {
        o->parent_ok = esf_parent_incarnation(o->ppid, &start, &o->ppidversion);
    }
    char buf[PROC_PIDPATHINFO_MAXSIZE];
    if (proc_pidpath(pid, buf, sizeof(buf)) > 0) o->path = strdup(buf);
    // The working folder now: not the one at its start.
    struct proc_vnodepathinfo vpi;
    if (proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &vpi, sizeof(vpi)) == (int)sizeof(vpi) &&
        vpi.pvi_cdir.vip_path[0] == '/') {
        vpi.pvi_cdir.vip_path[sizeof(vpi.pvi_cdir.vip_path) - 1] = '\0';
        o->cwd = strdup(vpi.pvi_cdir.vip_path);
    }

    uint32_t flags = 0;
    if (csops(pid, ESF_CS_OPS_STATUS, &flags, sizeof(flags)) == 0) {
        o->csflags = flags;
        o->cs_ok = 1;
    }
    uint8_t h[20];
    if (csops(pid, ESF_CS_OPS_CDHASH, h, sizeof(h)) == 0) hex20(h, o->cdhash);

    char *bundle = NULL, *cd = NULL;
    resolve_pid(pid, &bundle, &o->signing_id, &o->team_id, &cd);
    free(bundle);
    free(cd);

    // The process must still be the same incarnation, or the identity read
    // above may belong to a later exec (or a reused pid).
    audit_token_t after;
    if (!token_for_pid(pid, &after) || audit_token_to_pidversion(after) != o->pidversion) {
        esf_proc_id_free(o);
        return 0;
    }
    return 1;
}

void esf_proc_id_free(esf_proc_id *o) {
    free(o->path);
    free(o->signing_id);
    free(o->team_id);
    free(o->cwd);
    o->path = o->signing_id = o->team_id = o->cwd = NULL;
}
