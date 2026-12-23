#ifndef GW_IDENTITY_H
#define GW_IDENTITY_H

#include <stdint.h>

// A node in the process tree: its pid's parent, plus the kernel's monotonic
// unique ids (never reused) for reuse-safe ancestry walking.
typedef struct {
    int      ppid;            // parent pid, -1 on error
    uint64_t uniqueid;        // this process's persistent unique id
    uint64_t parent_uniqueid; // unique id of this process's parent at fork
} gw_proc_link;

// Resolved signing identity for a binary. String fields are malloc'd (or NULL
// when unavailable) and must be released with gw_identity_free.
typedef struct {
    char *path;
    char *signing_id;
    char *team_id;
    char *cdhash; // lowercase hex
    int   pid;    // process id the identity was resolved from
    int   valid;  // 1 if SecCodeCheckValidity passed under strict flags
} gw_identity;

// Resolves the identity for the given audit_token_t bytes (token_len must be
// sizeof(audit_token_t)). out->pid is set from the token even on failure.
// Returns 0 if a code object was obtained, nonzero on hard failure. Always call
// gw_identity_free on `out` afterwards.
int gw_resolve_identity(const unsigned char *token, int token_len, gw_identity *out);

// Resolves the identity for a process by pid (used for ancestry, where no audit
// token is available). Weaker than the token path: subject to pid reuse.
int gw_resolve_pid(int pid, gw_identity *out);

// Fills `out` with the parent pid and unique ids for `pid`. Returns 0 on
// success, -1 on error.
int gw_proc_link_info(int pid, gw_proc_link *out);

void gw_identity_free(gw_identity *id);

// The argument vector of a process, read from the kernel's KERN_PROCARGS2 blob.
// argv_blob holds argc NUL-terminated argv strings back-to-back (as the kernel
// stores them); argv_blob_len is its total byte length. exec_path is the
// executable path the kernel recorded (distinct from argv[0]). All pointers are
// malloc'd (or NULL) and must be released with gw_argv_free.
typedef struct {
    char *exec_path;    // recorded executable path, or NULL
    char *argv_blob;    // argc NUL-separated argv strings, or NULL
    int   argv_blob_len; // byte length of argv_blob
    int   argc;         // number of argv entries
} gw_argv;

// Reads the argument vector of `pid` via sysctl(KERN_PROCARGS2). The extension
// runs as root, so it can read any process's args (the same source `ps` uses).
// The copied buffer is bounded (KERN_ARGMAX, hard-capped) so a hostile process
// cannot balloon memory, and argc is clamped. Returns 0 on success (out filled),
// -1 on failure (out zeroed). Always call gw_argv_free on `out`.
int gw_read_argv(int pid, gw_argv *out);

void gw_argv_free(gw_argv *out);

#endif /* GW_IDENTITY_H */
