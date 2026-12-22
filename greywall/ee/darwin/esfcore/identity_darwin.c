// Process enumeration + code-signing identity resolution for seeding the
// monitored process tree at startup. When filesystem monitoring comes up, the ES
// client only sees processes that exec AFTER it starts — so an already-running
// Claude Code / Cursor would be invisible until relaunched. esf_seed_tree walks
// the currently-running processes, resolves each one's identity the same way an
// EXEC event carries it (path + signing_id + team_id + cdhash), and pushes it
// through esfOnExec so it lands in the tree if a profile owns it.
//
// Identity resolution mirrors the network core (core/identity_darwin.c): a
// SecCode looked up by pid (kSecGuestAttributePid), then its static signing
// info. Unlike the net path this skips SecCodeCheckValidity — seeding only needs
// the identifiers for rule matching, and validating every process on the box
// would be needlessly slow.
#include "es_bridge_darwin.h"
#include "_cgo_export.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <libproc.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static char *cfstring_dup(CFStringRef s) {
    if (s == NULL) return NULL;
    CFIndex len = CFStringGetLength(s);
    CFIndex max = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
    char *buf = malloc((size_t)max);
    if (buf == NULL) return NULL;
    if (!CFStringGetCString(s, buf, max, kCFStringEncodingUTF8)) {
        free(buf);
        return NULL;
    }
    return buf;
}

static char *cfdata_hex(CFDataRef d) {
    if (d == NULL) return NULL;
    CFIndex n = CFDataGetLength(d);
    const UInt8 *bytes = CFDataGetBytePtr(d);
    char *hex = malloc((size_t)(n * 2 + 1));
    if (hex == NULL) return NULL;
    for (CFIndex i = 0; i < n; i++) snprintf(hex + i * 2, 3, "%02x", bytes[i]);
    hex[n * 2] = '\0';
    return hex;
}

// Resolve a pid's path + signing identity (malloc'd strings, or NULL). No
// validity check — identifiers only.
// Not static, procident_darwin.c reuses it.
void resolve_pid(pid_t pid, char **path, char **signingID, char **teamID, char **cdhash) {
    *path = *signingID = *teamID = *cdhash = NULL;

    CFNumberRef pidNum = CFNumberCreate(NULL, kCFNumberIntType, &pid);
    if (pidNum == NULL) return;
    const void *keys[] = {kSecGuestAttributePid};
    const void *vals[] = {pidNum};
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, vals, 1,
                                               &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
    CFRelease(pidNum);
    if (attrs == NULL) return;

    SecCodeRef code = NULL;
    OSStatus st = SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code);
    CFRelease(attrs);
    if (st != errSecSuccess || code == NULL) return;

    SecStaticCodeRef sc = NULL;
    if (SecCodeCopyStaticCode(code, kSecCSDefaultFlags, &sc) == errSecSuccess && sc != NULL) {
        CFURLRef url = NULL;
        if (SecCodeCopyPath(sc, kSecCSDefaultFlags, &url) == errSecSuccess && url != NULL) {
            CFStringRef p = CFURLCopyFileSystemPath(url, kCFURLPOSIXPathStyle);
            *path = cfstring_dup(p);
            if (p != NULL) CFRelease(p);
            CFRelease(url);
        }
        CFDictionaryRef info = NULL;
        if (SecCodeCopySigningInformation(sc, kSecCSSigningInformation, &info) == errSecSuccess && info != NULL) {
            *signingID = cfstring_dup(CFDictionaryGetValue(info, kSecCodeInfoIdentifier));
            *teamID = cfstring_dup(CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier));
            *cdhash = cfdata_hex(CFDictionaryGetValue(info, kSecCodeInfoUnique));
            CFRelease(info);
        }
        CFRelease(sc);
    }
    CFRelease(code);
}

// uid_for_pid returns a running process's effective uid, or 0 when it can't be
// read (the process exited mid-walk, or we lack access). The uid selects which
// user's home the app's "~" path patterns expand against — a live NOTIFY_EXEC
// carries it in the audit token, but a bare pid from the seed walk does not.
// Also the parent pid (0 when unknown).
static uint32_t uid_for_pid(pid_t pid, pid_t *ppid) {
    struct proc_bsdshortinfo info;
    *ppid = 0;
    int n = proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, sizeof(info));
    if (n != (int)sizeof(info)) return 0;
    *ppid = (pid_t)info.pbsi_ppid;
    return info.pbsi_uid;
}

void esf_seed_tree(void) {
    int size = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0); // bytes needed
    if (size <= 0) return;
    size += 16 * (int)sizeof(pid_t); // slack for procs spawned during the walk
    pid_t *pids = (pid_t *)calloc(1, (size_t)size);
    if (pids == NULL) return;

    int got = proc_listpids(PROC_ALL_PIDS, 0, pids, size);
    int count = got / (int)sizeof(pid_t);
    for (int i = 0; i < count; i++) {
        pid_t pid = pids[i];
        if (pid <= 0) continue;
        char *path = NULL, *sid = NULL, *tid = NULL, *cd = NULL;
        resolve_pid(pid, &path, &sid, &tid, &cd);
        // Skip processes with no resolvable identity at all (kernel threads, or
        // ones that exited mid-walk). pidversion is unknown from a bare pid, so
        // seed with 0 — session_id is an opaque key, and a later live event for
        // the same pid refreshes it. ppid is seeded as 0 deliberately, not
        // because esfOnExec ignores it: proc_listpids's walk order is
        // arbitrary, so a parent pid may not have been seeded (and inserted
        // into tree) yet when a child is visited, making ppid-inherit
        // untrustworthy at seed time. A live EXEC/FORK always observes the
        // parent first, where ppid IS used (see onExec/onFork).
        if (path != NULL || sid != NULL || cd != NULL) {
            // Trailing 0 is the parent-incarnation arg (parentPidversion):
            // seeding has no live ES message to read parent_audit_token
            // from (ppid itself is seeded as 0 above, for the same reason),
            // so pass unknown — Go's zero-tolerance rule means this never
            // refuses to track, only skips validating an incarnation this
            // path can't observe anyway.
            // esfSeedExec is esfOnExec with
            // ppid 0 as above, and notes the real parent for esfSeedDone.
            // And its incarnation, for seedInherit.
            pid_t ppid = 0;
            uint32_t uid = uid_for_pid(pid, &ppid);
            uint32_t pv = esf_pidversion_for_pid(pid);
            int tracked = esfSeedExec(pid, ppid,
                                      path != NULL ? path : (char *)"",
                                      sid != NULL ? sid : (char *)"",
                                      tid != NULL ? tid : (char *)"",
                                      cd != NULL ? cd : (char *)"", uid, pv);
            // Mirror the same seeding into the AUTH selection mirror, so an
            // already-running tracked process is covered by fs enforcement
            // without waiting for its next exec. No-op if AUTH isn't active.
            esf_seed_auth(pid, tracked);
        }
        free(path);
        free(sid);
        free(tid);
        free(cd);
    }
    free(pids);
    // A running child of a user profile's
    // process takes that profile, parent first (the walk order is arbitrary).
    esfSeedDone();
}
