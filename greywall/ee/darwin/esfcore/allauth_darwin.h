#ifndef GREYWATCH_ALLAUTH_H
#define GREYWATCH_ALLAUTH_H

// The all-programs AUTH client ("Block for
// all programs"). A fourth ES client, separate from the per-profile AUTH
// client (es_bridge_darwin.c): its TARGET-path muting is inverted, so the
// kernel builds an AUTH message only for an operation on a selected path,
// for every process. Its own process and the host app's process (audit
// token) are muted (process mutes stay normal under target-path
// inversion). Every message is answered: a late one (near its deadline), a
// path the kernel truncated, or a Go panic is allowed (fail open). Answers
// are never cached: rules depend on the path, the other path of a rename or
// link, and the acting program (except).

#include <stdint.h>

// esf_all_start creates and subscribes the client with an empty selection
// (no message until esf_all_select). Returns GWFS_OK, or a GWFS_* error;
// GWFS_ERROR also when the OS has no target-path inversion (macOS < 13),
// the inversion or the self mute failed. Idempotent.
int esf_all_start(void);

// esf_all_stop tears the client down (no-op when it is not running).
void esf_all_stop(void);

// esf_all_running reports whether the client runs.
int esf_all_running(void);

// esf_all_select selects (on=1) or deselects (on=0) a target path: a
// prefix (literal=0, the subtree) or one exact path (literal=1). Returns 1
// when ES took it.
int esf_all_select(const char *path, int literal, int on);

// esf_all_mute_token mutes one process, by its audit_token_t (the host
// app), on the client now and at every start. Returns 1 when
// applied to a running client or recorded for the next.
int esf_all_mute_token(const void *token);

// Fail-open counters: messages answered allow because they were near their
// deadline, or because a path could not be named (truncated).
uint64_t esf_all_late_count(void);
uint64_t esf_all_unnamed_count(void);

#endif /* GREYWATCH_ALLAUTH_H */
