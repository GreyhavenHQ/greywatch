#include "identity_darwin.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <bsm/libbsm.h>
#include <libproc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>

// proc_uniqidentifierinfo / PROC_PIDUNIQIDENTIFIERINFO are a stable proc_pidinfo
// flavor but are not in the public SDK headers, so declare them locally (as
// Santa/osquery do). The layout matches XNU's bsd/sys/proc_info.h.
#ifndef PROC_PIDUNIQIDENTIFIERINFO
#define PROC_PIDUNIQIDENTIFIERINFO 17
struct proc_uniqidentifierinfo {
    uint8_t  p_uuid[16];
    uint64_t p_uniqueid;
    uint64_t p_puniqueid;
    uint64_t p_reserve2;
    uint64_t p_reserve3;
    uint64_t p_reserve4;
};
#endif

static char *cfstring_dup(CFStringRef s) {
    if (s == NULL) {
        return NULL;
    }
    CFIndex len = CFStringGetLength(s);
    CFIndex max = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
    char *buf = malloc(max);
    if (buf == NULL) {
        return NULL;
    }
    if (!CFStringGetCString(s, buf, max, kCFStringEncodingUTF8)) {
        free(buf);
        return NULL;
    }
    return buf;
}

static char *cfdata_hex(CFDataRef d) {
    if (d == NULL) {
        return NULL;
    }
    CFIndex n = CFDataGetLength(d);
    const UInt8 *bytes = CFDataGetBytePtr(d);
    char *hex = malloc(n * 2 + 1);
    if (hex == NULL) {
        return NULL;
    }
    for (CFIndex i = 0; i < n; i++) {
        snprintf(hex + i * 2, 3, "%02x", bytes[i]);
    }
    hex[n * 2] = '\0';
    return hex;
}

// Fills identity fields from a code object: validates, then extracts path and
// signing info. Leaves out->pid untouched.
static void fill_identity(SecCodeRef code, gw_identity *out) {
    // Validate before trusting any field. Note: kSecCSCheckNestedCode and
    // kSecCSCheckAllArchitectures are static-validation-only flags — passing
    // them to the dynamic SecCodeCheckValidity returns errSecCSInvalidFlags and
    // validates nothing. Strict dynamic validation ties the check to the running
    // process identified by the audit token.
    out->valid = (SecCodeCheckValidity(code, kSecCSStrictValidate, NULL) == errSecSuccess) ? 1 : 0;

    SecStaticCodeRef staticCode = NULL;
    if (SecCodeCopyStaticCode(code, kSecCSDefaultFlags, &staticCode) != errSecSuccess || staticCode == NULL) {
        return;
    }

    CFURLRef url = NULL;
    if (SecCodeCopyPath(staticCode, kSecCSDefaultFlags, &url) == errSecSuccess && url != NULL) {
        CFStringRef p = CFURLCopyFileSystemPath(url, kCFURLPOSIXPathStyle);
        out->path = cfstring_dup(p);
        if (p != NULL) {
            CFRelease(p);
        }
        CFRelease(url);
    }

    CFDictionaryRef info = NULL;
    if (SecCodeCopySigningInformation(staticCode, kSecCSSigningInformation, &info) == errSecSuccess && info != NULL) {
        out->signing_id = cfstring_dup(CFDictionaryGetValue(info, kSecCodeInfoIdentifier));
        out->team_id = cfstring_dup(CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier));
        out->cdhash = cfdata_hex(CFDictionaryGetValue(info, kSecCodeInfoUnique));
        CFRelease(info);
    }

    CFRelease(staticCode);
}

static int resolve_from_attrs(CFDictionaryRef attrs, gw_identity *out) {
    SecCodeRef code = NULL;
    OSStatus st = SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code);
    if (st != errSecSuccess || code == NULL) {
        return -1;
    }
    fill_identity(code, out);
    CFRelease(code);
    return 0;
}

int gw_resolve_identity(const unsigned char *token, int token_len, gw_identity *out) {
    memset(out, 0, sizeof(*out));
    if (token == NULL || token_len != (int)sizeof(audit_token_t)) {
        return -1;
    }

    audit_token_t at;
    memcpy(&at, token, sizeof(at));
    out->pid = audit_token_to_pid(at);

    CFDataRef tokenData = CFDataCreate(NULL, token, token_len);
    if (tokenData == NULL) {
        return -1;
    }
    const void *keys[] = {kSecGuestAttributeAudit};
    const void *vals[] = {tokenData};
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, vals, 1,
                                               &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
    CFRelease(tokenData);
    if (attrs == NULL) {
        return -1;
    }

    int rc = resolve_from_attrs(attrs, out);
    CFRelease(attrs);
    return rc;
}

int gw_resolve_pid(int pid, gw_identity *out) {
    memset(out, 0, sizeof(*out));
    out->pid = pid;

    CFNumberRef pidNum = CFNumberCreate(NULL, kCFNumberIntType, &pid);
    if (pidNum == NULL) {
        return -1;
    }
    const void *keys[] = {kSecGuestAttributePid};
    const void *vals[] = {pidNum};
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, vals, 1,
                                               &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
    CFRelease(pidNum);
    if (attrs == NULL) {
        return -1;
    }

    int rc = resolve_from_attrs(attrs, out);
    CFRelease(attrs);
    return rc;
}

int gw_proc_link_info(int pid, gw_proc_link *out) {
    out->ppid = -1;
    out->uniqueid = 0;
    out->parent_uniqueid = 0;

    struct proc_bsdshortinfo sinfo;
    if (proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &sinfo, sizeof(sinfo)) != (int)sizeof(sinfo)) {
        return -1;
    }
    out->ppid = (int)sinfo.pbsi_ppid;

    struct proc_uniqidentifierinfo uinfo;
    if (proc_pidinfo(pid, PROC_PIDUNIQIDENTIFIERINFO, 0, &uinfo, sizeof(uinfo)) != (int)sizeof(uinfo)) {
        return -1;
    }
    out->uniqueid = uinfo.p_uniqueid;
    out->parent_uniqueid = uinfo.p_puniqueid;
    return 0;
}

void gw_identity_free(gw_identity *id) {
    free(id->path);
    free(id->signing_id);
    free(id->team_id);
    free(id->cdhash);
    id->path = NULL;
    id->signing_id = NULL;
    id->team_id = NULL;
    id->cdhash = NULL;
}

// Hard ceiling on the KERN_PROCARGS2 buffer we copy, independent of the system's
// KERN_ARGMAX, so a large ARGMAX can't be turned into a big per-flow allocation.
#define GW_ARGV_MAX_BYTES (1 << 20) // 1 MiB
// Clamp on the argv entry count parsed out of a (possibly hostile/corrupt) blob.
#define GW_ARGV_MAX_ARGC 4096

// The KERN_PROCARGS2 blob layout (see XNU kern_sysctl.c) is:
//   int32 argc; char exec_path[]; \0-padding; argv[0]\0 argv[1]\0 ... ; env... ; apple...
// We copy out exec_path and the contiguous argv region (already NUL-separated).
int gw_read_argv(int pid, gw_argv *out) {
    memset(out, 0, sizeof(*out));
    if (pid <= 0) {
        return -1;
    }

    // KERN_ARGMAX bounds the blob size; cap it so a huge ARGMAX can't balloon us.
    int argmax = 0;
    size_t argmax_len = sizeof(argmax);
    int mib_max[2] = {CTL_KERN, KERN_ARGMAX};
    if (sysctl(mib_max, 2, &argmax, &argmax_len, NULL, 0) != 0 || argmax <= (int)sizeof(int)) {
        return -1;
    }
    if (argmax > GW_ARGV_MAX_BYTES) {
        argmax = GW_ARGV_MAX_BYTES;
    }

    char *buf = malloc((size_t)argmax);
    if (buf == NULL) {
        return -1;
    }

    size_t size = (size_t)argmax;
    int mib[3] = {CTL_KERN, KERN_PROCARGS2, pid};
    if (sysctl(mib, 3, buf, &size, NULL, 0) != 0 || size < sizeof(int)) {
        free(buf); // process gone, protected, or truncated
        return -1;
    }

    char *bend = buf + size;
    int argc = 0;
    memcpy(&argc, buf, sizeof(argc));
    if (argc <= 0) {
        free(buf);
        return -1;
    }
    if (argc > GW_ARGV_MAX_ARGC) {
        argc = GW_ARGV_MAX_ARGC;
    }

    char *cp = buf + sizeof(int);

    // exec_path: the first NUL-terminated string.
    char *exec_start = cp;
    while (cp < bend && *cp != '\0') {
        cp++;
    }
    if (cp < bend) {
        out->exec_path = strndup(exec_start, (size_t)(cp - exec_start));
    }
    // Skip the NUL terminator and any alignment padding before argv[0]. This is
    // the canonical KERN_PROCARGS2 parse (as ps/libtop do): the format gives no
    // way to distinguish alignment padding from an empty argv[0], so a process
    // that execs with an empty argv[0] shifts this window by one and can make an
    // env string surface as argv[0]. Bounded (never reads past bend) and benign
    // for our use — real interpreters have a non-empty argv[0], the Go side reads
    // only argv[1..], and a process spoofing its OWN argv is already outside the
    // v0 observe threat model (argv is user-controllable; see the identity doc).
    while (cp < bend && *cp == '\0') {
        cp++;
    }

    // The argv region spans argv[0] up to (but not including) the first env
    // string. Walk argc entries, then copy that byte span verbatim — it is
    // already the NUL-separated form the Go side splits on.
    char *argv_start = cp;
    int found = 0;
    for (; found < argc && cp < bend; found++) {
        while (cp < bend && *cp != '\0') {
            cp++;
        }
        if (cp < bend) {
            cp++; // step over this entry's NUL terminator
        }
    }

    int blob_len = (int)(cp - argv_start);
    if (blob_len > 0) {
        char *blob = malloc((size_t)blob_len);
        if (blob == NULL) {
            free(buf);
            gw_argv_free(out);
            return -1;
        }
        memcpy(blob, argv_start, (size_t)blob_len);
        out->argv_blob = blob;
        out->argv_blob_len = blob_len;
    }
    out->argc = found;

    free(buf);
    return 0;
}

void gw_argv_free(gw_argv *out) {
    free(out->exec_path);
    free(out->argv_blob);
    out->exec_path = NULL;
    out->argv_blob = NULL;
    out->argv_blob_len = 0;
    out->argc = 0;
}
