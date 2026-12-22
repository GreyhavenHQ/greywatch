#ifndef GREYWATCH_ES_BRIDGE_H
#define GREYWATCH_ES_BRIDGE_H

#include <stdint.h>
#include <sys/types.h> // pid_t

// esf_start status codes (mirrored in Go gwfs_status and Swift). The ES client
// needs BOTH the endpoint-security entitlement AND Full Disk Access; a fresh
// install has the entitlement but not FDA, so NEEDS_FULL_DISK_ACCESS is the
// common first-run state and the app surfaces it as an actionable prompt.
#define GWFS_OK 0                     // es client created + subscribed
#define GWFS_NEEDS_FULL_DISK_ACCESS 1 // es_new_client ERR_NOT_PERMITTED (no FDA)
#define GWFS_NOT_ENTITLED 2           // es_new_client ERR_NOT_ENTITLED
#define GWFS_ERROR 3                  // any other es_new_client / subscribe error

// Control surface the Go core (esfcore_darwin.go) calls. esf_start creates the
// PRIMARY es_new_client, subscribes to the fs + process NOTIFY event set, and
// mutes system noise, returning one of the GWFS_* codes above. A SECOND,
// AUTH-subscribed client (esf_set_enforce) is created/torn down independently
// as local layers are pushed — see its declaration below and es_bridge_darwin.c's
// file header. The message handler blocks invoke the Go-exported esfOn*/
// esfAuth* callbacks (declared in the cgo-generated _cgo_export.h) for each
// event.
int esf_start(void);
void esf_stop(void);

// esf_mute_path mutes a path prefix at the kernel boundary (on top of the
// profile path scope applied in Go). The prefix is matched against the acting
// process's executable path (ES_MUTE_PATH_TYPE_PREFIX). Used for the app's own
// executable so the store the app writes can't feed back in as fs
// events (was passed the container, which matched nothing).
// Returns 1 on success, 0 if the client isn't running or the mute failed.
int esf_mute_path(const char *prefix);

// esf_mute_token mutes one process, by its
// audit_token_t (the host app, the XPC peer), on the primary client: its
// own writes do not feed back, and a program that replaces the file at its
// path is not muted with it. Returns 1 on success, 0 if the client isn't
// running or the mute failed.
int esf_mute_token(const void *token);

// esf_truncated_count reports events dropped because the kernel handed us a
// truncated path (emitting one would name the wrong file). Surfaced in
// gwfs_stats so capture fidelity is observable rather than silently degraded.
uint64_t esf_truncated_count(void);

// esf_es_dropped_count reports messages the kernel dropped for the NOTIFY
// client (global_seq_num gaps). Audit reason: es_dropped.
uint64_t esf_es_dropped_count(void);

// esf_set_optional_events sets whether the NOTIFY client subscribes to OPEN;
// applied now if the client runs, else at start.
void esf_set_optional_events(int want_open);

// esf_optional_events reports the live subscription: 1 when OPEN is on.
int esf_optional_events(void);

// The sensitive-read client (tier 3).
int esf_sensitive_start(void);
int esf_sensitive_set_paths(const char **paths, int n);
void esf_sensitive_stop(void);

// esf_auth_select_failures reports how many AUTH-selection operations
// (es_mute_process/es_unmute_process returning non-success, or a mirror-full
// drop) silently failed to take effect — each degrades toward fail-open for
// one pid, but must still be observable rather than silent. Surfaced in
// gwfs_stats.
uint64_t esf_auth_select_failures(void);

// esf_auth_client_active reports whether the AUTH client is actually running
// (g_auth_client != NULL) right now — as opposed to Go's fsEnforceOn, which
// only records whether the pushed LAYERS want enforcement. The two can
// diverge (es_new_client/es_invert_muting/es_subscribe failing in
// esf_set_enforce leaves fsEnforceOn true with no client actually up), and
// esf_set_enforce is void, so this is how that divergence becomes observable
// without changing its signature. Surfaced in gwfs_stats as
// "auth_client_active", alongside Go's "fs_enforce_on"-derived state.
int esf_auth_client_active(void);

// Seed the monitored process tree from CURRENTLY-running processes: enumerate
// every pid, resolve its signing identity, and feed it through esfOnExec (the
// same match + tree-insert path a live EXEC uses). Called after a local layer
// is (re)pushed, so programs already running when monitoring starts are
// covered without waiting for them to relaunch. Defined in identity_darwin.c.
void esf_seed_tree(void);

// esf_seed_auth mirrors one esf_seed_tree result into the AUTH selection
// mirror: when tracked is nonzero, resolves pid's current audit token (via
// task_info — a live ES message isn't available for an already-running
// process) and selects it on the AUTH client, so a process that was running
// before enforcement came up is covered without waiting for its next exec.
// No-op when tracked is 0. Defined in es_bridge_darwin.c.
void esf_seed_auth(pid_t pid, int tracked);

// esf_pidversion_for_pid is pid's current
// incarnation (its audit token's pidversion, as audit_token_for_pid), or 0
// when it cannot be read. The seed walk notes it, so seedInherit can tell
// the walked process from another that took the pid since.
uint32_t esf_pidversion_for_pid(pid_t pid);

// esf_set_enforce creates or tears down the second, AUTH-subscribed es_client
// (inverted process muting — see es_bridge_darwin.c) based on whether the
// current local layers need fs enforcement. Called by the Go core
// (updateAuthClient) after every layer push. Idempotent: on==1 with a
// client already running, or on==0 with none running, is a no-op.
void esf_set_enforce(int on);

#endif /* GREYWATCH_ES_BRIDGE_H */
