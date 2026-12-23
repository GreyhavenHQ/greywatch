package main

/*
#include <stdlib.h>
#include "es_bridge_darwin.h"
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// The local layer in the Endpoint Security extension.
// The host app pushes one compiled layer per
// user over XPC. A process the local layer owns is tracked for NOTIFY
// events. It is selected on the AUTH client only when its
// local profile enforces fs rules: selecting every process would
// put every file operation on the machine through the AUTH round trip.

// localLayers holds the pushed layers, by uid.
var localLayers profile.Layers

// fsEnforceOn is whether the installed local layers need the AUTH client
// subscribed (updateAuthClient), so gwfs_enforce_active can answer without
// reading the layers.
var fsEnforceOn atomic.Bool

// boolToC is the bridge between a Go bool and the C.int the ES control
// surface (esf_set_enforce and the other on/off switches) expects.
func boolToC(b bool) C.int {
	if b {
		return 1
	}
	return 0
}

// gwfs_enforce_active reports whether the installed local layers need the
// AUTH client subscribed (see updateAuthClient), so the C/Swift side can ask
// without reading the layers.
//
//export gwfs_enforce_active
func gwfs_enforce_active() C.int {
	return boolToC(fsEnforceOn.Load())
}

// gwfs_set_local_layer installs the local layer for one user (a profile.Push
// JSON blob) and re-seeds the tree, so processes that were already running
// are tracked without a relaunch. A bad push keeps the previous layer.
// peerUID is the XPC caller's effective uid: a push for any other uid is
// refused, so one user's host app cannot set another user's
// layer.
//
//export gwfs_set_local_layer
func gwfs_set_local_layer(peerUID C.uint, ptr *C.uint8_t, length C.int) {
	if ptr == nil || length <= 0 {
		return
	}
	data := C.GoBytes(unsafe.Pointer(ptr), length)
	layerMu.Lock()
	err := applyLocalLayer(uint32(peerUID), data)
	layerMu.Unlock()
	if err != nil {
		statBadPush.Add(1)
		return
	}
	layerPushed.Store(true)
	// Kept for the next start (savedlayer_darwin.go): the built-in rule is
	// then in force before the host app runs.
	if err := saveLayer(uint32(peerUID), data); err != nil {
		statLayerSaveFailed.Add(1)
	}
	layersChanged()
	// Identity of the user's processes that were running before this push
	// (after the walk, so their frames' tree entries are current).
	identSeed(uint32(peerUID))
}

// layersChanged applies the installed local layers to the ES clients and
// re-seeds the tree, so processes that were already running are tracked
// without a relaunch.
func layersChanged() {
	identEnable() // process identity capture
	updateOptionalEvents()
	updateSensitive()
	// No es_clear_cache: both AUTH clients answer with
	// cache=false, and the call clears every ES client's cache on the
	// machine (other vendors' too) and is rate-limited.
	updateAuthClient()
	updateAllAuthClient() // Block for all programs
	// The walk re-decides every running process, so a profile that now
	// enforces fs rules gets its processes selected without a relaunch.
	C.esf_seed_tree()
}

// applyLocalLayer parses a push and installs it when it is for peerUID.
func applyLocalLayer(peerUID uint32, data []byte) error {
	uid, l, err := profile.ParsePush(data)
	if err != nil {
		return err
	}
	if uid != peerUID {
		return fmt.Errorf("local layer push for uid %d from uid %d", uid, peerUID)
	}
	localLayers.Set(uid, l)
	return nil
}

// updateAuthClient subscribes the AUTH client when any local profile
// enforces fs rules, and reports whether it is on.
func updateAuthClient() bool {
	on := localLayers.AnyFsEnforcing()
	fsEnforceOn.Store(on)
	C.esf_set_enforce(boolToC(on))
	return on
}

// localFsEnforcing reports whether the process's local profile enforces fs
// rules (then the process is selected on the AUTH client).
func localFsEnforcing(pi procInfo) bool {
	if pi.local == "" {
		return false
	}
	l := localLayers.Get(pi.uid)
	return l != nil && l.FsEnforcing(pi.local)
}

// noLocalRule is the outcome when no local fs rule decides.
var noLocalRule = profile.FsRuleDecision{Result: engine.ResultObserve, RuleIndex: -1}

// pickFsRule folds the outcomes of the two sides of a rename/link: a deny
// on either side blocks; otherwise the stronger result is reported.
func pickFsRule(d, t profile.FsRuleDecision) profile.FsRuleDecision {
	if t.Block && !d.Block || strongerFsResult(d.Result, t.Result) != d.Result {
		t.Block = t.Block || d.Block
		return t
	}
	return d
}

// selfOf is the process's own identity for the rules' excepts; an entry without one (none today) falls back to identity.
func selfOf(pi procInfo) engine.Identity {
	if pi.self == (engine.Identity{}) {
		return pi.identity
	}
	return pi.self
}

// localFsRule is the local fs rule outcome for one operation, by both
// chains (the profile's, and all programs'), matched on the
// process's own identity (fsRuleOp). A process no local profile owns gets
// the all-programs chain.
func localFsRule(pi procInfo, path, targetPath, op, access string) profile.FsRuleDecision {
	l := localLayers.Get(pi.uid)
	if l == nil || pi.local == "" && !l.AllFsRules() {
		return noLocalRule
	}
	self := selfOf(pi)
	if isHostApp(self) {
		return noLocalRule // the host app (isHostApp)
	}
	return fsRuleOp(l, pi.local, self, op, path, targetPath, access)
}

// fsRuleOp is the local fs rule outcome of one operation for a process of
// profile prof ("": the all-programs chain only) whose own identity is
// self. Both sides of a rename or link count (a deny on
// either side blocks; otherwise the stronger result is reported). A link
// (a hard link, a clone, a copyfile: ES op "link") also counts as a read
// of its source: the new name gives the same data (a
// read-denied key could be copied out with `cp -c` or `ln`).
func fsRuleOp(l *profile.Layer, prof string, self engine.Identity, op, path, targetPath, access string) profile.FsRuleDecision {
	d := l.FsOpFor(prof, self, path, op, access)
	if targetPath != "" {
		d = pickFsRule(d, l.FsOpFor(prof, self, targetPath, op, access))
	}
	if op == "link" {
		d = pickFsRule(d, l.FsClassFor(prof, self, path, "read"))
	}
	return d
}

// localFsClass is localFsRule for one access class (AUTH_OPEN strips the
// read and write bits one by one).
func localFsClass(pi procInfo, path, class string) profile.FsRuleDecision {
	l := localLayers.Get(pi.uid)
	if l == nil || pi.local == "" && !l.AllFsRules() || isHostApp(selfOf(pi)) {
		return noLocalRule
	}
	return l.FsClassFor(pi.local, selfOf(pi), path, class)
}

// emitLocalFsDeny records an operation the local layer's AUTH check refused.
// The local tag carries the deny; the frame's own result is observe. rule is the deciding rule's ref (d.Ref).
func emitLocalFsDeny(pi procInfo, pid int32, op, path, targetPath, access, rule string, tsMillis int64) {
	// The rule is in the key: one refused call can report a
	// profile's rule and an all-programs rule.
	if !coalesce(pid, op, access+"|local-deny|"+rule, path, tsMillis) {
		statCoalesced.Add(1)
		return
	}
	frame := endpointwire.FsEventFrame{
		TS: tsMillis, Kind: endpointwire.FsEventKind,
		SessionID: sessionID(bootUUID, pid, pi.pidversion),
		Payload: endpointwire.FsEventPayload{
			Path: path, Op: op, Access: access, TargetPath: targetPath, Result: engine.ResultObserve,
		},
		Local: profile.Tag(localProfileOf(pi), pi.identity),
	}
	frame.Local.UID = pi.uid // The host keeps only its own user's frames
	frame.Local.Result = engine.ResultDeny
	frame.Local.Rule = rule
	identFirstSight(frame.SessionID, pid, pi.pidversion, pi.uid, tsMillis)
	if line, err := json.Marshal(frame); err == nil {
		appendFrame(line)
	}
}

// updateOptionalEvents sets the OPEN subscription of the NOTIFY client:
// on when a local profile reports reads. WRITE stays off:
// a written file is reported once, at CLOSE with the modified flag.
func updateOptionalEvents() {
	C.esf_set_optional_events(boolToC(localLayers.AnyWantsReads()))
}

// localProfileFor returns the local profile id that owns the process, or "".
func localProfileFor(uid uint32, id engine.Identity) string {
	l := localLayers.Get(uid)
	if l == nil {
		return ""
	}
	return l.ProfileID(id)
}

// withLocal records an exec of image self in a tree entry of uid:
// self is the process's own identity;
// the local profile is the one a user profile that owns the image gives,
// else the one the entry inherited while it still owns its identity (a
// program's per-app rules and scope reach its children), else the default
// profile (Layer.ChildProfile). Without a layer the profile stays (nothing
// is reported locally).
func withLocal(pi procInfo, uid uint32, self engine.Identity) procInfo {
	pi.self = self
	if l := localLayers.Get(uid); l != nil {
		pi.local, pi.localID = l.ChildProfile(pi.local, pi.localID, self)
	}
	return pi
}

// localFs is the local layer's verdict for one file operation of a tracked
// process (both sides of a rename/link count):
// the scope of its profile, decided on the identity that owns it.
func localFs(pi procInfo, path, targetPath, op, access string) profile.FsDecision {
	if pi.local == "" {
		return profile.FsDecision{}
	}
	l := localLayers.Get(pi.uid)
	if l == nil {
		return profile.FsDecision{}
	}
	owner := pi.localID
	if owner == (engine.Identity{}) {
		owner = pi.identity
	}
	d := l.Fs(owner, path, op, access)
	if !d.Matched && targetPath != "" {
		d = l.Fs(owner, targetPath, op, access)
	}
	return d
}

// --- capture audit log -------------------------------

// auditBuf holds this extension's audit events until the host drains them.
var (
	auditBuf     audit.Buffer
	auditCounter audit.Counter
	startLogged  atomic.Int32
)

// auditCounters turns the capture counters into audit events: each drain
// reports what grew since the previous one.
func auditCounters() {
	allAuditCounters()
	now := time.Now().UnixMilli()
	for _, c := range []struct {
		r audit.Reason
		v uint64
		d string
	}{
		{audit.ESDropped, uint64(C.esf_es_dropped_count()), "kernel dropped ES messages (global_seq_num gap)"},
		{audit.RingOverflow, statOverflow.Load(), "extension buffer full; oldest frames discarded"},
		{audit.TreeOverflow, statTreeOverflow.Load(), "process tree at its bound; process not tracked"},
	} {
		if n := auditCounter.Delta(c.r, c.v); n > 0 {
			auditBuf.Add(audit.Event{TS: now, Reason: c.r, Count: n, Detail: c.d})
		}
	}
	// ES client did not start: one event per distinct status.
	if s := startStatus.Load(); s != int32(C.GWFS_OK) && startLogged.Swap(s) != s {
		auditBuf.Add(audit.Event{
			TS: now, Reason: audit.ESClientError, Code: int64(s),
			Detail: "es_new_client failed (1 = needs Full Disk Access, 2 = not entitled, 3 = other)",
		})
	}
}

// gwfs_drain_audit returns the buffered audit events as NDJSON, or NULL.
// Caller frees with gwfs_free.
//
//export gwfs_drain_audit
func gwfs_drain_audit() *C.char {
	auditCounters()
	out := auditBuf.Drain()
	if out == nil {
		return nil
	}
	return C.CString(string(out))
}

// --- sensitive-read client (tier 3) ---------------------------

var sensitiveStatus atomic.Int32

// isSensitiveFor reports whether path is sensitive for uid's local layer.
func isSensitiveFor(uid uint32, path string) bool {
	l := localLayers.Get(uid)
	return l != nil && l.IsSensitive(path)
}

// localProfileOf is the local profile that owns a tracked process; a
// process no local profile owns reports as the default
// profile (the tracked root's profile is not its
// profile, and its rules do not apply).
func localProfileOf(pi procInfo) string {
	if pi.local != "" {
		return pi.local
	}
	return profile.DefaultID
}

// updateSensitive starts the sensitive-read client when there is anything to
// watch and selects the union of every user's sensitive prefixes.
func updateSensitive() {
	paths := localLayers.SensitivePaths()
	if len(paths) == 0 {
		return
	}
	if s := C.esf_sensitive_start(); s != C.GWFS_OK {
		if sensitiveStatus.Swap(int32(s)) != int32(s) {
			auditBuf.Add(audit.Event{
				Reason: audit.ESClientError, Code: int64(s),
				Detail: "sensitive-read client did not start; sensitive reads are covered only by profiles with fs_reads",
			})
		}
		return
	}
	sensitiveStatus.Store(int32(C.GWFS_OK))
	cs := make([]*C.char, len(paths))
	for i, p := range paths {
		cs[i] = C.CString(p)
	}
	defer func() {
		for _, c := range cs {
			C.free(unsafe.Pointer(c))
		}
	}()
	if n := C.esf_sensitive_set_paths(&cs[0], C.int(len(cs))); n >= 0 && int(n) < len(cs) {
		auditBuf.Add(audit.Event{
			Reason: audit.ESMuteFailed, Count: int64(len(cs) - int(n)),
			Detail: "sensitive-read client: some prefixes were not selected",
		})
	}
}

//export esfOnSensitiveOpen
func esfOnSensitiveOpen(pid C.int, path, access *C.char, pidversion, uid C.uint, ppid C.int,
	exe, signingID, teamID, cdhash *C.char, ts C.longlong, inverted C.int,
) {
	_ = ppid
	onSensitiveOpen(int32(pid), C.GoString(path), C.GoString(access), uint32(pidversion), uint32(uid),
		engine.Identity{Path: C.GoString(exe), SigningID: C.GoString(signingID), TeamID: C.GoString(teamID), CDHash: C.GoString(cdhash)},
		int64(ts), inverted != 0, C.esf_optional_events()&1 != 0)
}

// isOpenEcho reports whether an open at ts is the echo of a refused open:
// a marker is there (hasAuthDeny), the rules refuse this access (blocks),
// and the marker is consumed. Most opens have no marker, so blocks runs
// only for the few that do.
func isOpenEcho(pid int32, path string, ts int64, blocks func() bool) bool {
	return hasAuthDeny(pid, "open", path, "", ts) && blocks() && consumeAuthDeny(pid, "open", path, "", ts)
}

// onSensitiveOpen records one open seen by the sensitive-read client, unless
// the main client owns it (it is subscribed to OPEN and tracks the pid, and
// then emits the read itself, tagged sensitive).
func onSensitiveOpen(pid int32, path, access string, pidversion, uid uint32, id engine.Identity, ts int64, inverted, mainHasOpen bool) {
	l := localLayers.Get(uid)
	if l == nil || !l.IsSensitive(path) { // not inverted: userspace filter; inverted: exact subtree check
		return
	}
	treeMu.Lock()
	pi, tracked := tree[pid]
	treeMu.Unlock()
	if tracked && mainHasOpen {
		return
	}
	// The NOTIFY echo of an open an AUTH
	// client refused is not a read (the deny frame reports it). Only an
	// open the rules refuse for this access can be that echo (a read after a refused write must not take the write's marker).
	// The marker first (a map lookup); the rules (both chains) only
	// when there is one.
	rp, self := "", id
	if tracked {
		rp, self = pi.local, selfOf(pi)
	}
	if isOpenEcho(pid, path, ts, func() bool {
		return fsRuleOp(l, rp, self, "open", path, "", access).Block
	}) {
		statAuthDenyEcho.Add(1)
		return
	}
	// The rules' outcome for this read (both chains, as onFsEvent): a read
	// that only this client sees (an untracked process, or a tracked one
	// while the main client has no OPEN) gets would_deny in Watch, and
	// deny_unenforceable for a Block that no AUTH client refused.
	lr := noLocalRule
	if (rp != "" || l.AllFsRules()) && !isHostApp(self) {
		lr = fsRuleOp(l, rp, self, "open", path, "", access)
		if lr.Block {
			lr.Result = engine.ResultDenyUnenforceable
		}
	}
	prof := l.ProfileID(id)
	if prof == "" {
		prof = profile.DefaultID
	}
	frame := endpointwire.FsEventFrame{
		TS: ts, Kind: endpointwire.FsEventKind, SessionID: sessionID(bootUUID, pid, pidversion),
		Payload: endpointwire.FsEventPayload{Path: path, Op: "open", Access: access, Result: engine.ResultObserve},
	}
	frame.Local = profile.Tag(prof, id)
	frame.Local.UID = uid
	frame.Local.Sensitive = true
	if r := lr.Result; profile.Decided(r) {
		frame.Local.Result, frame.Local.Rule = r, lr.Ref(rp)
	}
	identFirstSight(frame.SessionID, pid, pidversion, uid, ts)
	if line, err := json.Marshal(frame); err == nil {
		appendFrame(line)
	}
	_ = inverted
}
