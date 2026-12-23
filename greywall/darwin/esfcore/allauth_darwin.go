package main

/*
#include <stdlib.h>
#include <bsm/libbsm.h>
#include "allauth_darwin.h"
#include "es_bridge_darwin.h"
*/
import "C"

import (
	"bytes"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// Block for all programs. The
// all-programs file rule chain applies to every process of a user with a
// layer. Its Block runs on a separate AUTH client (allauth_darwin.c) with
// inverted target-path muting: the kernel asks only for operations on the
// literal prefixes of the chain's enforceable deny rules
// (Layers.AllFsBlockPrefixes), and on the folders that hold them (exact
// path: a create, rename or link into a folder names the folder). The
// per-profile AUTH client (es_bridge_darwin.c) is unchanged; it evaluates
// both chains for the processes it selects (localFsRule). Reports:
// the per-profile client reports the denies of the
// profile's chain; an all-chain deny is reported once, by the first of
// the two clients to decide it when the kernel asks both (claimAllReport),
// else by the one asked.

var (
	allMu  sync.Mutex
	allOn  bool            // the client runs
	allSel map[string]bool // selected target paths: "p:"+prefix, "l:"+literal

	allActive atomic.Bool // the client runs with a selected subtree
	// allCover is the selected subtrees (sorted), nil while the client does
	// not run: the kernel asks this client about an operation on a path
	// under one (allCovers).
	allCover       atomic.Pointer[[]string]
	statAllDenied  atomic.Uint64 // operations this client refused
	statAllPanic   atomic.Uint64 // decisions that panicked (answered allow)
	statAllSelFail atomic.Uint64 // selections ES refused
	allStartStatus atomic.Int32
	allLogged      [4]atomic.Bool // causes logged once (allCause*)
)

const (
	allCauseStart = iota
	allCauseLate
	allCauseUnnamed
	allCausePanic
)

// allSelection is the target-path selection for the Block prefixes: each
// prefix (ES TARGET_PREFIX: a string prefix, so "/private/etc/cron" covers
// "/private/etc/crontab" too), and the folder that holds the names it
// starts (path.Dir: "/private/etc" for "/private/etc/cron", "/a/b" for
// "/a/b/") as an exact path, so a create, rename or link of a new name
// there is asked whichever path ES checks for a destination that does not
// exist yet. A folder a selected prefix covers needs no literal.
func allSelection(prefixes []string) (subtrees, literals []string) {
	subtrees = append([]string(nil), prefixes...)
	sort.Strings(subtrees)
	seen := map[string]bool{}
	for _, p := range subtrees {
		dir := path.Dir(p)
		if dir == p || seen[dir] || coveredBy(dir, subtrees) {
			continue
		}
		seen[dir] = true
		literals = append(literals, dir)
	}
	sort.Strings(literals)
	return subtrees, literals
}

// coveredBy reports whether ES selects p through one of prefixes (a string
// prefix, as ES_MUTE_PATH_TYPE_TARGET_PREFIX).
func coveredBy(p string, prefixes []string) bool {
	for _, q := range prefixes {
		if strings.HasPrefix(p, q) {
			return true
		}
	}
	return false
}

// allSelectionKeys is the selection as keys ("p:" subtree, "l:" literal).
func allSelectionKeys(prefixes []string) map[string]bool {
	sub, lit := allSelection(prefixes)
	out := make(map[string]bool, len(sub)+len(lit))
	for _, p := range sub {
		out["p:"+p] = true
	}
	for _, p := range lit {
		out["l:"+p] = true
	}
	return out
}

// selectionDiff is what to select and deselect to go from cur to want.
func selectionDiff(cur, want map[string]bool) (add, del []string) {
	for k := range want {
		if !cur[k] {
			add = append(add, k)
		}
	}
	for k := range cur {
		if !want[k] {
			del = append(del, k)
		}
	}
	sort.Strings(add)
	sort.Strings(del)
	return add, del
}

// updateAllAuthClient starts the all-programs AUTH client while any user's
// all-programs chain can block, brings its selection in line with the
// Block prefixes, and stops it when none can. Called after every layer push.
func updateAllAuthClient() {
	allMu.Lock()
	defer allMu.Unlock()
	if !localLayers.AnyAllFsEnforcing() {
		setAllCover(nil)
		if allOn {
			C.esf_all_stop()
			allOn, allSel = false, nil
		}
		allActive.Store(false)
		return
	}
	if !allOn {
		s := C.esf_all_start()
		allStartStatus.Store(int32(s))
		if s != C.GWFS_OK {
			allLogOnce(allCauseStart, audit.Event{
				Reason: audit.ESClientError, Code: int64(s),
				Detail: "all-programs AUTH client did not start (needs macOS 13); Block for all programs runs as Watch",
			})
			setAllCover(nil)
			allActive.Store(false)
			return
		}
		allOn, allSel = true, map[string]bool{}
	}
	want := allSelectionKeys(localLayers.AllFsBlockPrefixes())
	add, del := selectionDiff(allSel, want)
	// Select the new paths first: a path in both the old and new rules is
	// never left unselected.
	for _, k := range add {
		if allSelect(k, true) {
			allSel[k] = true
		} else {
			statAllSelFail.Add(1)
			auditBuf.Add(audit.Event{
				Reason: audit.ESMuteFailed, Path: k[2:],
				Detail: "all-programs AUTH: path not selected; Block for all programs does not cover it",
			})
		}
	}
	// The cover follows the kernel: a new path once ES took it, a removed
	// one before ES drops it (the per-profile client never stays silent
	// about a deny this client no longer sees).
	setAllCover(allSel, del...)
	for _, k := range del {
		allSelect(k, false)
		delete(allSel, k)
	}
	setAllCover(allSel)
}

// stopAllAuthClient stops the all-programs AUTH client (extension stop).
func stopAllAuthClient() {
	allMu.Lock()
	defer allMu.Unlock()
	setAllCover(nil)
	C.esf_all_stop()
	allOn, allSel = false, nil
	allActive.Store(false)
}

// setAllCover publishes the selected subtrees of sel without the keys in
// drop; allActive is whether there is one (a client whose every
// selection failed does not block anything).
func setAllCover(sel map[string]bool, drop ...string) {
	var ps []string
	for k := range sel {
		if strings.HasPrefix(k, "p:") && !slices.Contains(drop, k) {
			ps = append(ps, k[2:])
		}
	}
	if len(ps) == 0 {
		allCover.Store(nil)
		allActive.Store(false)
		return
	}
	sort.Strings(ps)
	allCover.Store(&ps)
	allActive.Store(true)
}

// allCovers reports whether the kernel asks the all-programs AUTH client
// about an operation on these paths: one is under a selected subtree (ES
// TARGET_PREFIX is a string prefix; a rename, link, clone or copyfile is
// asked when either side is selected; a create names the new path).
func allCovers(paths ...string) bool {
	cov := allCover.Load()
	if cov == nil {
		return false
	}
	for _, p := range paths {
		if p != "" && coveredBy(p, *cov) {
			return true
		}
	}
	return false
}

// allChainRule is the all-programs chain's own deny of an operation of a
// selected process, as the all-programs client decides it (the rule ref,
// "" when it does not refuse): the per-profile client's combined decision
// can hide it behind the profile's rule.
func allChainRule(pi procInfo, op, p, target string) string {
	l := localLayers.Get(pi.uid)
	if l == nil || !l.AllFsEnforcing() {
		return ""
	}
	if d := allFsDecision(l, selfOf(pi), op, p, target); d.Block {
		return d.Ref("")
	}
	return ""
}

// allChainOpenRule is allChainRule for an open: the ref of the first bit the
// all-programs chain strips.
func allChainOpenRule(pi procInfo, p string, fflags uint32) string {
	l := localLayers.Get(pi.uid)
	if l == nil || !l.AllFsEnforcing() {
		return ""
	}
	if allowed, rule := allOpenDecision(l, selfOf(pi), p, fflags); allowed != fflags {
		return rule
	}
	return ""
}

// appChainRule is the profile chain's own deny of an operation (the first
// side or access class it refuses), "" when it refuses none. In the
// combined decision a tie goes to the profile's chain, so a side or class
// the all-programs chain decides is one the profile's chain does not
// refuse.
func appChainRule(pi procInfo, op, p, target, access string) string {
	l := localLayers.Get(pi.uid)
	if l == nil || pi.local == "" {
		return ""
	}
	self := selfOf(pi)
	classes := []string{engine.FsOpClass(op, access)}
	if classes[0] == "readwrite" {
		classes = []string{"read", "write"}
	}
	check := func(path, class string) string {
		if d := l.FsClassFor(pi.local, self, path, class); d.Block && d.Chain != profile.ChainAll {
			return d.Ref(pi.local)
		}
		return ""
	}
	for _, c := range classes {
		if r := check(p, c); r != "" {
			return r
		}
		if target != "" {
			if r := check(target, c); r != "" {
				return r
			}
		}
	}
	if op == "link" {
		return check(p, "read")
	}
	return ""
}

// reportProfileDeny reports a deny of the per-profile AUTH client: the profile chain's rule (appRule) always; the
// all-programs chain's (allRule) unless the all-programs client, asked
// too (allAsked), decided it first; fallback when neither names a rule
// (the report is never lost). One echo marker per refused call: with the
// all-chain report when there is one (the all-programs client plants it
// when it reports), else with the profile chain's.
func reportProfileDeny(pi procInfo, pid int32, op, p, target, access, appRule, allRule, fallback string, allAsked bool, ts int64) {
	if appRule == "" && allRule == "" {
		appRule = fallback
	}
	mark := allRule == ""
	if allRule != "" && (!allAsked || claimAllReport(claimProfile, claimKey(pid, op, p, target, access), ts)) {
		emitLocalFsDeny(pi, pid, op, p, target, access, allRule, ts)
		mark = true
	}
	if appRule != "" {
		emitLocalFsDeny(pi, pid, op, p, target, access, appRule, ts)
	}
	if mark {
		markAuthDeny(pid, op, p, target, ts) // last, as in authFsAllow
	}
}

// Claims: the kernel asks both AUTH clients about one call
// on a selected path of a selected process, each on its own queue, in no
// order. The first to refuse it reports the all-chain deny (and plants the
// echo marker) and leaves a claim; the second finds that claim, consumes
// it and only refuses. A client that fails open (near its deadline, a
// truncated path) leaves no claim, so the other reports. A claim no one
// consumes only waits for the window; one consumed by the next call of
// the same key shifts the pairs by one call, still one report per call.
const (
	claimProfile = 1 // the per-profile AUTH client
	claimAll     = 2 // the all-programs AUTH client

	claimWindowMs = 1000 // both clients answer one call within its deadline
	claimMax      = 1 << 12
)

type reportClaim struct {
	ts     int64
	client uint8
}

var (
	claimMu    sync.Mutex
	claims     = map[string][]reportClaim{}
	claimCount int
)

// claimKey identifies one call for claimAllReport.
func claimKey(pid int32, op, p, target, access string) string {
	return authDenyKey(pid, op, p, target) + "|" + access
}

// claimAllReport reports whether client reports this all-chain deny: no
// claim of the other client within the window (then it leaves its own),
// or false when it consumed one.
func claimAllReport(client uint8, key string, ts int64) bool {
	claimMu.Lock()
	defer claimMu.Unlock()
	cs := claims[key]
	keep := cs[:0]
	hit := false
	for _, c := range cs {
		switch {
		case ts-c.ts >= claimWindowMs: // too old for this or a later call
			claimCount--
		case !hit && c.client != client && c.ts-ts < claimWindowMs:
			hit = true
			claimCount--
		default:
			keep = append(keep, c)
		}
	}
	if !hit {
		if claimCount >= claimMax {
			// Claims are not being consumed at this rate: drop them all (at
			// worst one more report and marker per call).
			claims = map[string][]reportClaim{}
			claimCount = 0
			keep = nil
		}
		keep = append(keep, reportClaim{ts: ts, client: client})
		claimCount++
	}
	if len(keep) == 0 {
		delete(claims, key)
	} else {
		claims[key] = keep
	}
	return !hit
}

// allSelect selects or deselects one selection key on the client.
func allSelect(key string, on bool) bool {
	cs := C.CString(key[2:])
	defer C.free(unsafe.Pointer(cs))
	literal := C.int(0)
	if strings.HasPrefix(key, "l:") {
		literal = 1
	}
	return C.esf_all_select(cs, literal, boolToC(on)) == 1
}

// allLogOnce records ev the first time cause happens.
func allLogOnce(cause int, ev audit.Event) {
	if allLogged[cause].Swap(true) {
		return
	}
	if ev.TS == 0 {
		ev.TS = time.Now().UnixMilli()
	}
	auditBuf.Add(ev)
}

// allAuditCounters logs the C-side fail-open causes once each (called with
// the other audit counters).
func allAuditCounters() {
	if C.esf_all_late_count() > 0 {
		allLogOnce(allCauseLate, audit.Event{
			Reason: audit.VerdictFailOpen, Count: int64(C.esf_all_late_count()),
			Detail: "all-programs AUTH: a message near its deadline was allowed",
		})
	}
	if C.esf_all_unnamed_count() > 0 {
		allLogOnce(allCauseUnnamed, audit.Event{
			Reason: audit.VerdictFailOpen, Count: int64(C.esf_all_unnamed_count()),
			Detail: "all-programs AUTH: a path the kernel truncated was allowed (or only its other side decided)",
		})
	}
}

// allFsDecision is the all-programs chain's decision for one operation of
// a process whose own identity is id (fsRuleOp: both sides of a rename or
// link, and a link's source as a read).
func allFsDecision(l *profile.Layer, id engine.Identity, op, p, target string) profile.FsRuleDecision {
	return fsRuleOp(l, "", id, op, p, target, "")
}

// allOpenDecision strips the read and write bits the all-programs chain
// blocks, as authOpenFlags does; rule is the ref of the first that did.
func allOpenDecision(l *profile.Layer, id engine.Identity, p string, fflags uint32) (allowed uint32, rule string) {
	const fread, fwrite = 0x1, 0x2
	allowed = fflags
	for _, c := range []struct {
		bit   uint32
		class string
	}{{fread, "read"}, {fwrite, "write"}} {
		if fflags&c.bit == 0 {
			continue
		}
		if d := l.FsClassFor("", id, p, c.class); d.Block {
			allowed &^= c.bit
			if rule == "" {
				rule = d.Ref("")
			}
		}
	}
	return allowed, rule
}

// allAuthOpen decides an AUTH_OPEN on the all-programs client.
func allAuthOpen(pid int32, pidversion, uid uint32, id engine.Identity, p string, fflags uint32, ts int64) uint32 {
	l := localLayers.Get(uid)
	if l == nil || !l.AllFsEnforcing() || isHostApp(id) {
		return fflags
	}
	allowed, rule := allOpenDecision(l, id, p, fflags)
	if allowed != fflags {
		acc := "read"
		if fflags&0x2 != 0 {
			acc = "write"
			if fflags&0x1 != 0 {
				acc = "readwrite"
			}
		}
		allReport(pid, pidversion, uid, id, "open", p, "", acc, rule, ts)
	}
	return allowed
}

// allAuthFs decides every other AUTH event on the all-programs client:
// 1 allow, 0 deny.
func allAuthFs(pid int32, pidversion, uid uint32, id engine.Identity, op, p, target string, ts int64) int32 {
	l := localLayers.Get(uid)
	if l == nil || !l.AllFsEnforcing() || isHostApp(id) {
		return 1
	}
	d := allFsDecision(l, id, op, p, target)
	if !d.Block {
		return 1
	}
	allReport(pid, pidversion, uid, id, op, p, target, "", d.Ref(""), ts)
	return 0
}

// allReport records a deny of the all-programs client. It reports every
// deny of its chain, except one the per-profile AUTH client
// reported first (claimAllReport, for a process the Go tree has
// selected there; a wrong view of that selection costs at most a second
// report, never a lost one). The echo marker is planted for every refused
// call but an exec (a refused exec has no NOTIFY; the per-profile client
// never refuses an exec).
func allReport(pid int32, pidversion, uid uint32, id engine.Identity, op, p, target, access, rule string, ts int64) {
	statAllDenied.Add(1)
	pi, tracked := procForAuth(pid, pidversion, uid)
	if !tracked {
		pi = procInfo{identity: id, self: id, uid: uid, pidversion: pidversion, local: localProfileFor(uid, id), localID: id}
	}
	if tracked && op != "exec" && pi.selected() && !claimAllReport(claimAll, claimKey(pid, op, p, target, access), ts) {
		return
	}
	emitLocalFsDeny(pi, pid, op, p, target, access, rule, ts)
	// Every refused call but an exec gets the echo marker, also for a
	// process the tree does not know yet: a new child (mv, ln) is often
	// refused here before the main client has its fork, and its NOTIFY
	// echo then arrives tracked (device test: deny + deny_unenforceable).
	// A marker whose echo never comes is pruned (auth_deny_echo_unused).
	if op != "exec" {
		markAuthDeny(pid, op, p, target, ts) // last, as in authFsAllow
	}
}

func cIdentity(exe, signingID, teamID, cdhash *C.char) engine.Identity {
	return engine.Identity{Path: C.GoString(exe), SigningID: C.GoString(signingID), TeamID: C.GoString(teamID), CDHash: C.GoString(cdhash)}
}

// esfAllAuthOpen is the //export shim for allAuthOpen: a panic answers
// with the flags unchanged (fail open), counted and logged once.
//
//export esfAllAuthOpen
func esfAllAuthOpen(pid C.int, pidversion, uid C.uint, p *C.char, fflags C.uint, exe, signingID, teamID, cdhash *C.char, ts C.longlong) (allowed C.uint) {
	defer func() {
		if r := recover(); r != nil {
			allPanicked()
			allowed = fflags
		}
	}()
	return C.uint(allAuthOpen(int32(pid), uint32(pidversion), uint32(uid), cIdentity(exe, signingID, teamID, cdhash),
		C.GoString(p), uint32(fflags), int64(ts)))
}

// esfAllAuthFs is the //export shim for allAuthFs (fail open on a panic).
//
//export esfAllAuthFs
func esfAllAuthFs(pid C.int, pidversion, uid C.uint, op, p, target, exe, signingID, teamID, cdhash *C.char, ts C.longlong) (allow C.int) {
	defer func() {
		if r := recover(); r != nil {
			allPanicked()
			allow = 1
		}
	}()
	return C.int(allAuthFs(int32(pid), uint32(pidversion), uint32(uid), cIdentity(exe, signingID, teamID, cdhash),
		C.GoString(op), C.GoString(p), C.GoString(target), int64(ts)))
}

func allPanicked() {
	statAllPanic.Add(1)
	allLogOnce(allCausePanic, audit.Event{Reason: audit.VerdictFailOpen, Detail: "all-programs AUTH: a decision failed; the operation was allowed"})
}

// hostApps are the host app's identities (exact executable path, team id
// and signing id, from gwfs_mute_host): no local file rule applies to them
// (the host writes the local layer file and the store;
// the layer file's folder is denied to every other program).
// The path alone is not the host (an admin user can replace
// the file in /Applications); the team id and the signing id come from the
// kernel's code signing information of the acting process.
// Read on every file event: a copy-on-write list.
type hostApp struct{ path, teamID, signingID string }

var (
	hostMu   sync.Mutex // writers
	hostApps atomic.Pointer[[]hostApp]
)

// isHostApp reports whether id is the host app: its executable path (an
// exact path: not a prefix), team id and signing id all match.
func isHostApp(id engine.Identity) bool {
	h := hostApps.Load()
	if h == nil || id.Path == "" || id.TeamID == "" || id.SigningID == "" {
		return false
	}
	return slices.Contains(*h, hostApp{id.Path, id.TeamID, id.SigningID})
}

// noteHostApp records the host app's identity (bounded, as the C side).
func noteHostApp(h hostApp) bool {
	if h.path == "" || h.teamID == "" || h.signingID == "" {
		return false
	}
	hostMu.Lock()
	defer hostMu.Unlock()
	var cur []hostApp
	if p := hostApps.Load(); p != nil {
		cur = *p
	}
	if slices.Contains(cur, h) {
		return true
	}
	if len(cur) >= 16 {
		return false
	}
	next := append(slices.Clone(cur), h)
	hostApps.Store(&next)
	return true
}

// gwfs_mute_host exempts the host app. The
// extension calls it for the XPC peer once the peer passed the host app's
// code requirement: exe is the peer's executable path, token its
// audit_token_t (tokenLen bytes), teamID and signingID the host app's
// (the build's constants that requirement checks). The process is muted
// by its token on the primary client (its own writes do not feed back)
// and on the all-programs AUTH client; the identity exempts it from the
// local file rules on the other clients. Returns 1 when the primary
// client took the mute, 2 when the mute waits for that client's late start
// (no Full Disk Access yet; gwfs_start), 0 when it failed.
//
//export gwfs_mute_host
func gwfs_mute_host(exe *C.char, token unsafe.Pointer, tokenLen C.int, teamID, signingID *C.char) C.int {
	if exe == nil || token == nil || teamID == nil || signingID == nil || tokenLen != C.int(C.sizeof_audit_token_t) {
		return 0
	}
	h := hostApp{path: C.GoString(exe), teamID: C.GoString(teamID), signingID: C.GoString(signingID)}
	if !noteHostApp(h) {
		auditBuf.Add(audit.Event{
			Reason: audit.ESMuteFailed, Path: h.path,
			Detail: "host app not recorded; local file rules apply to it",
		})
	}
	if C.esf_all_mute_token(token) == 0 {
		auditBuf.Add(audit.Event{
			Reason: audit.ESMuteFailed, Path: h.path,
			Detail: "all-programs AUTH: the host app's process not muted",
		})
	}
	// Under startMu: a late start cannot complete between the mute and the
	// keep of the token.
	startMu.Lock()
	ok := C.esf_mute_token(token)
	waits := ok == 0 && startRetryStop != nil
	if waits {
		// No primary client yet: the late start mutes the process
		// (remuteHosts), so this is not a failure to report.
		noteHostToken(C.GoBytes(token, tokenLen))
	}
	startMu.Unlock()
	if waits {
		return 2
	}
	if ok == 0 {
		auditBuf.Add(audit.Event{
			Reason: audit.ESMuteFailed, Path: h.path,
			Detail: "es_mute_process failed; the store's own writes may feed back as events",
		})
	}
	return ok
}

// maxHostTokens bounds the host processes kept for the late start (one per
// logged-in user's app; an app restart adds one).
const maxHostTokens = 8

var (
	hostTokMu  sync.Mutex
	hostTokens [][]byte // audit tokens whose mute waits for the primary client
)

// noteHostToken keeps a host process's audit token for remuteHosts. At the
// bound the oldest goes: it is most likely a process that exited.
func noteHostToken(tok []byte) {
	hostTokMu.Lock()
	defer hostTokMu.Unlock()
	for _, t := range hostTokens {
		if bytes.Equal(t, tok) {
			return
		}
	}
	if len(hostTokens) >= maxHostTokens {
		hostTokens = hostTokens[1:]
	}
	hostTokens = append(hostTokens, tok)
}

// takeHostTokens returns the kept tokens and forgets them.
func takeHostTokens() [][]byte {
	hostTokMu.Lock()
	defer hostTokMu.Unlock()
	out := hostTokens
	hostTokens = nil
	return out
}

// remuteHosts mutes, on the primary client that started late, each host
// process that asked for its mute while there was no client. A token of a
// process that exited does not mute (ES refuses it) and is not reported:
// the next host app sends its own on connect.
func remuteHosts() {
	for _, tok := range takeHostTokens() {
		C.esf_mute_token(unsafe.Pointer(&tok[0]))
	}
}
