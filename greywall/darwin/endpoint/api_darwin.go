package main

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <Security/Security.h>

typedef void (*gw_endpoint_layer_cb)(void);
static void gw_endpoint_invoke_layer(gw_endpoint_layer_cb cb) { cb(); }

// The unlock callback runs the user-presence check and copies the store's
// private key into out. It returns the key length, or -1 when the user did
// not confirm.
typedef int (*gw_local_unlock_cb)(unsigned char *out, int cap);
static int gw_invoke_unlock(gw_local_unlock_cb cb, unsigned char *out, int cap) { return cb(out, cap); }

// The confirm callback asks the user to confirm one change
// with Touch ID or the password; reason completes "… is trying to". It
// returns 1 when the user confirmed.
typedef int (*gw_local_confirm_cb)(const char *reason);
static int gw_invoke_confirm(gw_local_confirm_cb cb, const char *reason) { return cb(reason); }

// gw_self_team copies the host app's own team id into out (empty when the
// build is unsigned). Returns 1 when a team id was found.
static int gw_self_team(char *out, int outlen) {
    SecCodeRef self = NULL;
    if (SecCodeCopySelf(kSecCSDefaultFlags, &self) != errSecSuccess) return 0;
    SecStaticCodeRef st = NULL;
    int ok = 0;
    if (SecCodeCopyStaticCode(self, kSecCSDefaultFlags, &st) == errSecSuccess) {
        CFDictionaryRef info = NULL;
        if (SecCodeCopySigningInformation(st, kSecCSSigningInformation, &info) == errSecSuccess && info) {
            CFStringRef team = CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
            if (team && CFStringGetCString(team, out, outlen, kCFStringEncodingUTF8)) ok = 1;
            CFRelease(info);
        }
        CFRelease(st);
    }
    CFRelease(self);
    return ok;
}

// gw_peer_signed checks that the process on the other end of the Unix
// socket fd is validly signed by team: its code, found by its audit token
// (not its pid, which can be recycled), must satisfy
// `anchor apple generic and certificate leaf[subject.OU] = team`.
// Returns 1 when it does.
static int gw_peer_signed(int fd, const char *team) {
    audit_token_t tok;
    socklen_t len = sizeof(tok);
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &tok, &len) != 0) return 0;
    CFDataRef data = CFDataCreate(NULL, (const UInt8 *)&tok, sizeof(tok));
    const void *keys[] = { kSecGuestAttributeAudit };
    const void *vals[] = { data };
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, vals, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    SecCodeRef code = NULL;
    OSStatus st = SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code);
    CFRelease(attrs);
    CFRelease(data);
    if (st != errSecSuccess) return 0;
    char req[256];
    snprintf(req, sizeof(req), "anchor apple generic and certificate leaf[subject.OU] = \"%s\"", team);
    CFStringRef rs = CFStringCreateWithCString(NULL, req, kCFStringEncodingUTF8);
    SecRequirementRef r = NULL;
    st = SecRequirementCreateWithString(rs, kSecCSDefaultFlags, &r);
    CFRelease(rs);
    if (st != errSecSuccess) { CFRelease(code); return 0; }
    st = SecCodeCheckValidity(code, kSecCSDefaultFlags, r);
    CFRelease(r);
    CFRelease(code);
    return st == errSecSuccess;
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/api"
	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// The local API the desktop app uses,
// on a Unix socket in the user-only store directory.

var (
	apiMu      sync.Mutex
	apiServer  *api.Server
	layerCB    C.gw_endpoint_layer_cb
	layerCBSet bool

	unlockCB    C.gw_local_unlock_cb
	unlockCBSet bool
	// unlockMu makes concurrent requests share one prompt.
	unlockMu sync.Mutex

	confirmCB    C.gw_local_confirm_cb
	confirmCBSet bool
	// confirmMu shows one change prompt at a time.
	confirmMu sync.Mutex
)

// unlockTTL is how long one user-presence check opens sealed content.
const unlockTTL = 5 * time.Minute

// endpoint_set_local_unlock_cb registers the host's unlock callback (Touch ID
// or login password, then the Keychain read of the store's private key).
//
//export endpoint_set_local_unlock_cb
func endpoint_set_local_unlock_cb(cb C.gw_local_unlock_cb) {
	apiMu.Lock()
	unlockCB, unlockCBSet = cb, cb != nil
	apiMu.Unlock()
}

// endpoint_set_local_confirm_cb registers the host's change confirmation
// (Touch ID or the login password for each change).
//
//export endpoint_set_local_confirm_cb
func endpoint_set_local_confirm_cb(cb C.gw_local_confirm_cb) {
	apiMu.Lock()
	confirmCB, confirmCBSet = cb, cb != nil
	apiMu.Unlock()
}

// confirmWaiting counts the changes at confirmLocal: the one being asked
// and those waiting behind it.
var confirmWaiting atomic.Int32

// confirmMaxWaiting bounds the changes waiting behind the open prompt
// (each holds its request body).
const confirmMaxWaiting = 1

// confirmLocal is the API's Confirm hook: one prompt per change, never
// reused (each change asks), naming the change (ConfirmCall.Text). The
// callback blocks until the user answers; ctx cannot cancel it, so a
// request whose client has gone is not asked, and one that went during the
// prompt is not applied. Without the callback every
// change is refused.
func confirmLocal(ctx context.Context, c api.ConfirmCall) error {
	if confirmWaiting.Add(1) > 1+confirmMaxWaiting {
		confirmWaiting.Add(-1)
		return errors.New("another change is waiting for your confirmation")
	}
	defer confirmWaiting.Add(-1)
	confirmMu.Lock()
	defer confirmMu.Unlock()
	if ctx.Err() != nil {
		return errors.New("the request was cancelled")
	}
	apiMu.Lock()
	cb, ok := confirmCB, confirmCBSet
	apiMu.Unlock()
	if !ok {
		return errors.New("no confirmation handler")
	}
	reason := C.CString(c.Text())
	defer C.free(unsafe.Pointer(reason))
	if C.gw_invoke_confirm(cb, reason) != 1 {
		return errors.New("you did not confirm")
	}
	if ctx.Err() != nil {
		return errors.New("the request was cancelled while you confirmed")
	}
	return nil
}

// unlocked is the end of the current unlock; zero when locked. It is set a
// second before the keys expire, so the hook never reports unlocked while a
// key has already dropped.
var (
	unlockedMu    sync.Mutex
	unlockedUntil time.Time
)

// isUnlocked: the last unlock is still in force (and localExt.unlocked,
// when set, agrees).
func isUnlocked() bool {
	unlockedMu.Lock()
	ok := time.Now().Before(unlockedUntil)
	unlockedMu.Unlock()
	return ok && (localExt.unlocked == nil || localExt.unlocked())
}

// lockLocal drops every key the unlock installed (lock.post). It holds
// unlockedMu, as installUnlock does, so a lock that lands while an unlock is
// being installed cannot leave the keys locked with isUnlocked() still true.
func lockLocal(key *seal.BoxKey) func() {
	return func() {
		unlockedMu.Lock()
		defer unlockedMu.Unlock()
		unlockedUntil = time.Time{}
		key.Lock()
		if localExt.lock != nil {
			localExt.lock()
		}
	}
}

// unlockReply is what the host's unlock callback returns: the local store's
// private key.
type unlockReply struct {
	Local []byte `json:"local"`
}

// maxUnlockReply bounds the callback's answer.
const maxUnlockReply = 64 << 10

// unlockLocal is the API's Unlock hook. The callback blocks until the user
// answers the prompt; ctx cannot cancel it.
func unlockLocal(key *seal.BoxKey) func(context.Context) error {
	return func(context.Context) error {
		if isUnlocked() {
			return nil
		}
		unlockMu.Lock()
		defer unlockMu.Unlock()
		if isUnlocked() { // another request unlocked while we waited
			return nil
		}
		apiMu.Lock()
		cb, ok := unlockCB, unlockCBSet
		apiMu.Unlock()
		if !ok {
			return errors.New("no unlock handler")
		}
		buf := make([]byte, maxUnlockReply)
		defer clear(buf)
		n := C.gw_invoke_unlock(cb, (*C.uchar)(&buf[0]), C.int(len(buf)))
		if n <= 0 || int(n) > len(buf) {
			return errors.New("user did not confirm")
		}
		return installUnlock(key, buf[:n], time.Now())
	}
}

// installUnlock applies the callback's reply.
func installUnlock(key *seal.BoxKey, raw []byte, now time.Time) error {
	var r unlockReply
	if err := json.Unmarshal(raw, &r); err != nil {
		return fmt.Errorf("unlock reply: %w", err)
	}
	defer clear(r.Local)
	// The keys and unlockedUntil change together under unlockedMu (see
	// lockLocal).
	unlockedMu.Lock()
	defer unlockedMu.Unlock()
	if err := key.Unlock(r.Local, unlockTTL); err != nil {
		return err
	}
	if localExt.unlock != nil {
		localExt.unlock(raw)
	}
	unlockedUntil = now.Add(unlockTTL - time.Second)
	return nil
}

// endpoint_set_layer_changed_cb registers the host sink called after the
// desktop app changed the local layer (the host re-pushes it).
//
//export endpoint_set_layer_changed_cb
func endpoint_set_layer_changed_cb(cb C.gw_endpoint_layer_cb) {
	apiMu.Lock()
	layerCB, layerCBSet = cb, cb != nil
	apiMu.Unlock()
}

func layerChanged() {
	apiMu.Lock()
	cb, ok := layerCB, layerCBSet
	apiMu.Unlock()
	if ok {
		C.gw_endpoint_invoke_layer(cb)
	}
}

// selfTeam is the host app's team id, or "" for an unsigned build.
func selfTeam() string {
	var buf [64]C.char
	if C.gw_self_team(&buf[0], C.int(len(buf))) == 0 {
		return ""
	}
	return C.GoString(&buf[0])
}

// signedPeerCheck returns the PeerCheck for team: the peer must be signed by
// the same team as the host app.
func signedPeerCheck(team string) func(*net.UnixConn) error {
	cteam := C.CString(team) // lives for the process
	return func(c *net.UnixConn) error {
		raw, err := c.SyscallConn()
		if err != nil {
			return err
		}
		ok := false
		if err := raw.Control(func(fd uintptr) { ok = C.gw_peer_signed(C.int(fd), cteam) == 1 }); err != nil {
			return err
		}
		if !ok {
			return errors.New("peer is not validly signed by team " + team +
				" (unsigned, another team, or its code on disk changed since it started)")
		}
		return nil
	}
}

// endpoint_api_start starts the local API next to the local store (call
// after endpoint_local_start). Returns NULL on success or a malloc'd error.
//
//export endpoint_api_start
func endpoint_api_start() *C.char {
	if err := startAPI(); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

func startAPI() error {
	localMu.Lock()
	st, w, dir, key := localStore, localWriter, localStoreDir, localKey
	localMu.Unlock()
	if st == nil {
		return errors.New("local store not started")
	}
	apiMu.Lock()
	defer apiMu.Unlock()
	if apiServer != nil {
		return nil
	}
	stateDir := filepath.Dir(dir)
	cfg := api.Config{
		Socket: filepath.Join(dir, "api.sock"), Store: st, Writer: w, UID: uint32(C.getuid()),
		LayerFile: filepath.Join(stateDir, "local-layer.json"), OnLayerChanged: func() { go layerChanged() },
		Unlock: unlockLocal(key),
		// Every change of the profiles, file rules, body
		// capture or settings asks for Touch ID or the password.
		Confirm: confirmLocal,
		// The key-log switch and its hint; and
		// the session's certificate variables.
		OnSettingsChanged: func(before, after store.Settings) {
			if before.KeylogCapture != after.KeylogCapture || before.CAEnvSession != after.CAEnvSession {
				go settingsChanged()
			}
		},
		CAEnv:     caEnvState,
		Learned:   learnedEntries,
		OnRefused: func(err error) { endpointLogf("local API: refused a connection: %v", err) },
		Locked:    func() bool { return !isUnlocked() },
		Lock:      lockLocal(key),
		Mode: func() string {
			if localExt.mode != nil {
				return localExt.mode(stateDir)
			}
			return "local"
		},
		Alive: sessionAlive, // agent session state
		// The ES extension blocks a program's file rules
		// (per-profile AUTH client) and the all-programs rules (the
		// all-programs AUTH client, target-path inversion: macOS 13+, below
		// the deployment target).
		FsBlock: func() (programs, all bool) { return true, true },
		// The app and its system extensions.
		UsageName: "Greywatch",
		Usage:     extUsageSamples,
	}
	if team := selfTeam(); team != "" {
		cfg.PeerCheck = signedPeerCheck(team)
		// The built-in rule excepts this host app; the
		// same identity the host pushes to the ES extension (LocalLayer.swift).
		cfg.HostApp = []engine.MatchRule{{TeamID: team, SigningID: "co.greywatch.app"}}
	} else {
		endpointLogf("local API: unsigned build, peer code-signature check off (uid check only)")
	}
	s, err := api.Listen(cfg)
	if err != nil {
		return err
	}
	apiServer = s
	endpointLogf("local API on %s", cfg.Socket)
	return nil
}

// endpoint_api_stop stops the local API (app quit).
//
//export endpoint_api_stop
func endpoint_api_stop() {
	apiMu.Lock()
	s := apiServer
	apiServer = nil
	apiMu.Unlock()
	if s != nil {
		_ = s.Close()
	}
}

// notifyAPI feeds the live stream (writer OnFlush).
func notifyAPI(rows int) {
	apiMu.Lock()
	s := apiServer
	apiMu.Unlock()
	if s != nil {
		s.Notify(rows)
	}
}
