#ifndef GREYWATCH_PROCIDENT_H
#define GREYWATCH_PROCIDENT_H

// Process identity capture. The C side only
// copies what ES or the kernel hands over; the Go side (procident_darwin.go)
// classifies, deduplicates and emits.

#include <stdint.h>
#include <sys/time.h>
#include <sys/types.h>

// Caps on the captured argv (procinfo.Redact applies the same caps).
#define ESF_IDENT_MAX_ARGS 64
#define ESF_IDENT_MAX_ARG 1024

// esf_exec_ident captures the identity of a NOTIFY_EXEC target (msg is the
// const es_message_t *) and hands it to Go when its uid has a local layer.
// It first ends the session of the image before the exec.
void esf_exec_ident(const void *msg);

// esf_exit_ident hands a NOTIFY_EXIT (msg is the const es_message_t *) to Go,
// which writes an exit record when the session had an identity.
void esf_exit_ident(const void *msg);

// esf_parent_incarnation sets *pv to ppid's live pidversion and returns 1
// when that process started at or before child_start (so it is the parent,
// not a later process that reused the pid); else 0.
int esf_parent_incarnation(pid_t ppid, const struct timeval *child_start, uint32_t *pv);

// esf_proc_id is the identity of a running process, read on first sight.
typedef struct {
    uint32_t pidversion;
    uint32_t euid;
    int32_t ppid;
    uint32_t ppidversion; // the parent's pidversion when parent_ok
    int parent_ok;        // the parent started at or before this process
    uint32_t csflags;
    int cs_ok;          // csflags valid (csops succeeded)
    char *path;         // proc_pidpath, malloc'd or NULL
    char *signing_id;   // SecCode, malloc'd or NULL
    char *team_id;      // SecCode, malloc'd or NULL
    char *cwd;          // PROC_PIDVNODEPATHINFO working folder, malloc'd or NULL
    char cdhash[41];    // csops CS_OPS_CDHASH as hex, "" when unknown
} esf_proc_id;

// esf_proc_identity fills o for a running pid. Returns 0 when the process
// is gone or exec'd during the lookup (the pidversion changed).
int esf_proc_identity(pid_t pid, esf_proc_id *o);

// esf_proc_id_free frees the strings of o.
void esf_proc_id_free(esf_proc_id *o);

#endif /* GREYWATCH_PROCIDENT_H */
