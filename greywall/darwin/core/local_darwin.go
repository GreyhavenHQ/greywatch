package main

/*
#include <stdint.h>
*/
import "C"

import (
	"encoding/binary"
	"sync"
	"time"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// The local layer in the network extension. The host app pushes one compiled layer per user
// (profile.Push) over the provider-message channel; a flow is decided by the
// local layer of the flow's uid: capture (a metadata event for every matched
// flow, bodies for capture_bodies hosts) and the profile's rules.

// localLayers holds the pushed layers, by uid.
var localLayers profile.Layers

// gw_set_local_layer installs the local layer for one user (a profile.Push
// JSON blob). A bad push keeps the previous layer for that uid.
//
//export gw_set_local_layer
func gw_set_local_layer(buf *C.uint8_t, length C.int) {
	if buf == nil || length <= 0 {
		return
	}
	data := C.GoBytes(unsafe.Pointer(buf), length)
	uid, err := localLayers.Apply(data)
	if err != nil {
		logf(catCore, "local layer: %v (keeping previous)", err)
		return
	}
	// The user's persisted entries go into that user's set only.
	learnedFor(uid).Add(localLayers.Get(uid).LearnedBypass(), time.Now())
	logf(catCore, "local layer: applied for uid %d (%d bytes)", uid, len(data))
}

// auditTokenUID extracts the effective uid (val[1]) from an audit_token_t;
// 0 for a short or absent token. See auditTokenIDs for the layout.
func auditTokenUID(token []byte) uint32 {
	if len(token) < 32 {
		return 0
	}
	return binary.LittleEndian.Uint32(token[4:8])
}

// localFlow is the local layer's verdict for one flow; the zero value when
// the uid has no layer.
func localFlow(uid uint32, id engine.Identity, host string) profile.FlowDecision {
	l := localLayers.Get(uid)
	if l == nil {
		return profile.FlowDecision{}
	}
	return l.Flow(id, host)
}

// netLocalTag builds the frame tag for a flow, or nil when the local layer
// did not match it (then no frame is made). When a local rule decided the
// flow, the tag carries its result and rule for the local store; the frame's
// own Result stays observe. The tag carries the flow's
// uid, so a host app takes only its own user's frames.
func netLocalTag(ld profile.FlowDecision, id engine.Identity, uid uint32, verified bool) *endpointwire.LocalTag {
	if !ld.Matched {
		return nil
	}
	t := verifiedTag(profile.Tag(ld.ProfileID, id), verified)
	t.UID = uid
	if r := ld.Result; profile.Decided(r) {
		t.Result, t.Rule = r, profile.RuleRef(ld.ProfileID, ld.RuleIndex, ld.Result)
	}
	return t
}

// localHold is the flow's local request-rule check for the MITM hold hook
// (engine.Flow.LocalHold): the local rule's ref when it refuses the request.
func localHold(uid uint32, id engine.Identity) func(host, method, uri string) string {
	return func(host, method, uri string) string {
		l := localLayers.Get(uid)
		if l == nil {
			return ""
		}
		h := l.HTTP(id, host, method, uri)
		if !h.Block {
			return ""
		}
		logf(catProfile, "deny (local profile %q) %s https://%s%s", h.ProfileID, method, host, uri)
		return profile.RuleRef(h.ProfileID, h.RuleIndex, h.Result)
	}
}

// Sessions (one per process incarnation) that have a local layer, so the
// MITM transaction callbacks, which see only the session id, can evaluate the
// local layer per transaction host. Ref-counted by live flows.
var (
	sessMu   sync.Mutex
	sessions = map[string]*sessionInfo{}
)

type sessionInfo struct {
	uid  uint32
	id   engine.Identity
	refs int
	// verified: id's code signature passed validation (its TeamID goes on
	// the frames' tags only then: verifiedTag).
	verified bool
}

// retainSession records a flow's session while the flow lives. Only flows
// whose uid has a local layer are recorded; it reports whether it took a
// reference (the flow must then release it once).
func retainSession(session string, uid uint32, id engine.Identity, verified bool) bool {
	if localLayers.Get(uid) == nil {
		return false
	}
	sessMu.Lock()
	defer sessMu.Unlock()
	if s, ok := sessions[session]; ok {
		s.refs++
		s.id, s.verified = id, verified
		return true
	}
	sessions[session] = &sessionInfo{uid: uid, id: id, refs: 1, verified: verified}
	return true
}

// flowSession is a flow's reference on its session: taken at
// most once, never after the flow closed, and released only when taken. A
// flow that closed while it sniffed used to retain after its release (a
// leaked entry) and to release a reference it never took (another flow's).
// Guarded by the flow's mu.
type flowSession struct {
	retained, closed bool
}

// retain takes the reference unless the flow closed or already holds it.
// The caller holds the flow's mu.
func (s *flowSession) retain(session string, uid uint32, id engine.Identity, verified bool) {
	if !s.closed && !s.retained {
		s.retained = retainSession(session, uid, id, verified)
	}
}

// close marks the flow closed and reports whether it must release. The
// caller holds the flow's mu.
func (s *flowSession) close() bool {
	r := s.retained
	s.retained, s.closed = false, true
	return r
}

// releaseSession drops one flow's reference.
func releaseSession(session string) {
	sessMu.Lock()
	defer sessMu.Unlock()
	if s, ok := sessions[session]; ok {
		if s.refs--; s.refs <= 0 {
			delete(sessions, session)
		}
	}
}

// sessionIdentity returns the identity recorded for a session, or nil.
func sessionIdentity(session string) *engine.Identity {
	sessMu.Lock()
	defer sessMu.Unlock()
	if s, ok := sessions[session]; ok {
		id := s.id
		return &id
	}
	return nil
}

// httpLocalTag is the tag for a captured HTTP transaction of session on host:
// nil when the session has no local layer or the layer did not match the
// host.
func httpLocalTag(session, host string) *endpointwire.LocalTag {
	sessMu.Lock()
	s, ok := sessions[session]
	var uid uint32
	var id engine.Identity
	var verified bool
	if ok {
		uid, id, verified = s.uid, s.id, s.verified
	}
	sessMu.Unlock()
	if !ok {
		return nil
	}
	ld := localFlow(uid, id, host)
	if !ld.Matched {
		return nil
	}
	t := verifiedTag(profile.Tag(ld.ProfileID, id), verified)
	t.UID = uid
	return t
}

// verifiedTag keeps the tag's TeamID only when the code signature passed
// validation (SecCodeCheckValidity). The identity carries the TeamID of a
// signature that failed it too, and a crafted signature can name any team;
// the local writer drops Greywatch's own programs by their team.
func verifiedTag(t *endpointwire.LocalTag, verified bool) *endpointwire.LocalTag {
	if t != nil && !verified {
		t.TeamID = ""
	}
	return t
}

// --- capture audit log -------------------------------

// auditBuf holds this extension's audit events until the host polls them.
var auditBuf audit.Buffer

// learnedSets is the learned MITM bypass, one set per uid:
// (program, host) pairs whose client rejected our leaf, or whose server wants
// a client certificate. Per uid: one user's failures, or the
// learned-bypass.json in that user's own store, never bypass another user's
// flows. As the shared netcap (LocalBypass.For).
var (
	learnedMu   sync.Mutex
	learnedSets = map[uint32]*bypass.Learned{}
)

// learnedFor returns uid's learned set, made on first use.
func learnedFor(uid uint32) *bypass.Learned {
	learnedMu.Lock()
	defer learnedMu.Unlock()
	l := learnedSets[uid]
	if l == nil {
		// An entry for an AI host is tried again (bypass.Learned.Check).
		l = &bypass.Learned{RetryHost: profile.IsAIHost}
		learnedSets[uid] = l
	}
	return l
}

// learnedIfAny returns uid's learned set, or nil when the uid has none.
func learnedIfAny(uid uint32) *bypass.Learned {
	learnedMu.Lock()
	defer learnedMu.Unlock()
	return learnedSets[uid]
}

// learnedBypass reports whether the flow is on its owner's learned bypass.
// verified: the identity's code signature passed validation (bypass.Program
// keys a team-signed program by team only then). pid is the flow's process
// (certvars_darwin.go).
func learnedBypass(uid uint32, id engine.Identity, verified bool, host string, pid int) bool {
	if host == "" {
		return false
	}
	l := learnedIfAny(uid)
	if l == nil || !l.Applies(bypass.Program(id, verified), host, time.Now(), func() bool { return hasCertVars(pid) }) {
		return false
	}
	auditFlow(audit.BypassLearned, uid, id, host, "host on the learned bypass list")
	return true
}

// learnedCheck is learnedBypass for a TCP flow, which can be a retry of its
// entry: retry not 0 means that the flow is intercepted to test the entry,
// and that its result goes to onTLSAccepted or onTLSFailure.
func learnedCheck(uid uint32, id engine.Identity, verified bool, host string, pid int) (bypassed bool, retry uint64) {
	if host == "" {
		return false, 0
	}
	l := learnedIfAny(uid)
	if l == nil {
		return false, 0
	}
	bypassed, retry = l.Check(bypass.Program(id, verified), host, time.Now(), func() bool { return hasCertVars(pid) })
	if bypassed {
		auditFlow(audit.BypassLearned, uid, id, host, "host on the learned bypass list")
	}
	return bypassed, retry
}

// onTLSAccepted records that the flow's program accepted our leaf (a bare
// close of its next connections is then no rejection: bypass.AcceptedFor),
// and ends the learned bypass that the flow was a retry of (retry). The
// host app then removes the entry from its file. Only for a uid with a
// local layer, as onTLSFailure.
func onTLSAccepted(uid uint32, id engine.Identity, verified bool, host string, pid int, retry uint64) {
	layer := localLayers.Get(uid)
	if layer == nil {
		return
	}
	now := time.Now()
	e, ok := learnedFor(uid).Accepted(bypass.Program(id, verified), host, now, func() bool { return hasCertVars(pid) }, pid, retry)
	if ok {
		logf(catCore, "learned bypass of %s for %s ended: the program accepted interception", e.Exe, host)
		auditBuf.Add(audit.Event{
			Reason: audit.BypassLearned, Profile: layer.ProfileID(id), Exe: e.Exe, Host: host,
			Code: bypass.CodeEnded, Detail: bypass.EndedAt(now),
		})
	}
}

// onTLSFailure audits a failed MITM handshake and learns a bypass when the
// failure says the client or server cannot be intercepted. Only a
// uid with a local layer learns: its flows are the only ones the learned
// bypass can relay, and its host app persists the entry. retry: the flow
// was a retry of a learned entry (learnedCheck); the entry stays, and its
// next retry moves.
func onTLSFailure(uid uint32, id engine.Identity, verified bool, host string, side string, err error, pid int, retry uint64) {
	f := bypass.Classify(side, err)
	auditFlow(f.Reason, uid, id, host, f.Detail)
	layer := localLayers.Get(uid)
	if layer == nil {
		return
	}
	if f.Strikes > 0 {
		f.Vars = hasCertVars(pid)
	}
	if retry != 0 {
		if e, retried, changed := learnedFor(uid).Retried(bypass.Program(id, verified), host, f, time.Now(), retry); retried {
			if changed {
				logf(catCore, "learned bypass of %s for %s: retry failed (%s, %d rejected)", e.Exe, host, e.Reason, e.Tries)
				auditBuf.Add(audit.Event{
					Reason: audit.BypassLearned, Profile: layer.ProfileID(id), Exe: e.Exe, Host: host,
					Code: bypass.CodeRetried, Detail: e.Detail(),
				})
			}
			return
		}
	}
	if e, ok := learnedFor(uid).Strike(bypass.Program(id, verified), host, f, time.Now()); ok {
		// Exe is the entry's key: the host persists it as is.
		auditBuf.Add(audit.Event{
			Reason: audit.BypassLearned, Profile: layer.ProfileID(id), Exe: e.Exe, Host: host,
			Code: bypass.CodeLearned, Detail: e.Detail(),
		})
	}
}

// auditFlow records why a flow was not (fully) captured. Only flows of a uid
// with a local layer are audited: those are the users whose host app reads
// the log.
func auditFlow(reason audit.Reason, uid uint32, id engine.Identity, host, detail string) {
	auditFlowCode(reason, uid, id, host, 0, detail)
}

// auditFlowCode is auditFlow with a code.
func auditFlowCode(reason audit.Reason, uid uint32, id engine.Identity, host string, code int64, detail string) {
	l := localLayers.Get(uid)
	if l == nil {
		return
	}
	exe := id.SigningID
	if exe == "" {
		exe = id.Path
	}
	auditBuf.Add(audit.Event{Reason: reason, Profile: l.ProfileID(id), Exe: exe, Host: host, Code: code, Detail: detail})
}

// gw_drain_audit returns the buffered audit events as NDJSON, or NULL.
// Caller frees with gw_free.
//
//export gw_drain_audit
func gw_drain_audit() *C.char {
	out := auditBuf.Drain()
	if out == nil {
		return nil
	}
	return C.CString(string(out))
}
