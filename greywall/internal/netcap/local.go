package netcap

import (
	"sync"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/logx"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// The local layer in the shared capture. A flow's
// owner uid picks the user's layer, which decides the flow. Without
// SetLocalLayers nothing is captured.

// LocalLayers returns a uid's compiled local layer, or nil when the uid has
// no local capture (out of scope).
type LocalLayers func(uid uint32) *profile.Layer

// SetLocalLayers installs the per-uid layer source.
func (c *Capture) SetLocalLayers(fn LocalLayers) { c.localLayers.Store(&fn) }

func (c *Capture) layerFor(uid uint32, known bool) *profile.Layer {
	if !known {
		return nil
	}
	fn := c.localLayers.Load()
	if fn == nil || *fn == nil {
		return nil
	}
	return (*fn)(uid)
}

// localSession is a process incarnation with a local layer, so the MITM
// transaction callback, which sees only the session id, can tag its frames.
type localSession struct {
	uid  uint32
	id   engine.Identity
	refs int
}

type localSessions struct {
	mu sync.Mutex
	m  map[string]*localSession
}

func (s *localSessions) retain(session string, uid uint32, id engine.Identity) {
	if session == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*localSession{}
	}
	if ls, ok := s.m[session]; ok {
		ls.refs++
		return
	}
	s.m[session] = &localSession{uid: uid, id: id, refs: 1}
}

func (s *localSessions) release(session string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ls, ok := s.m[session]; ok {
		if ls.refs--; ls.refs <= 0 {
			delete(s.m, session)
		}
	}
}

func (s *localSessions) get(session string) (*localSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ls, ok := s.m[session]
	return ls, ok
}

// netLocalTag builds a flow frame's local tag, or nil when the local layer
// did not match (the flow is then not reported). A local result other than
// observe goes in the tag, with its rule.
func netLocalTag(ld profile.FlowDecision, id engine.Identity, uid uint32) *endpointwire.LocalTag {
	if !ld.Matched {
		return nil
	}
	t := profile.Tag(ld.ProfileID, id)
	t.UID = uid
	if r := ld.Result; profile.Decided(r) {
		t.Result, t.Rule = r, profile.RuleRef(ld.ProfileID, ld.RuleIndex, ld.Result)
	}
	return t
}

// localHold is the MITM hold hook's local request rule: the rule ref when
// the local layer refuses the request.
func localHold(l *profile.Layer, id engine.Identity) func(host, method, uri string) string {
	return func(host, method, uri string) string {
		h := l.HTTP(id, host, method, uri)
		if !h.Block {
			return ""
		}
		logx.Logf(logx.Profile, "deny (local profile %q) %s https://%s%s", h.ProfileID, method, host, uri)
		return profile.RuleRef(h.ProfileID, h.RuleIndex, h.Result)
	}
}

// httpLocalTag tags a decrypted transaction for its session's user: nil when
// the session has no local layer or the layer does not match the host.
func (c *Capture) httpLocalTag(session, host string) *endpointwire.LocalTag {
	ls, ok := c.sessions.get(session)
	if !ok {
		return nil
	}
	l := c.layerFor(ls.uid, true)
	if l == nil {
		return nil
	}
	ld := l.Flow(ls.id, host)
	if !ld.Matched {
		return nil
	}
	t := profile.Tag(ld.ProfileID, ls.id)
	t.UID = ls.uid
	return t
}

// localDecision computes and records the flow's local verdict: the owner's
// layer (nil when the uid is unknown or out of scope) for this host. A
// matched flow's session is retained, so its transactions can be tagged.
func (f *flow) localDecision(id engine.Identity, host string) profile.FlowDecision {
	f.mu.Lock()
	uid, known, session := f.uid, f.uidKnown, f.sessionID
	f.mu.Unlock()
	l := f.c.layerFor(uid, known)
	if l == nil {
		return profile.FlowDecision{}
	}
	ld := l.Flow(id, host)
	f.mu.Lock()
	f.layer, f.local = l, ld
	if ld.Matched && session != "" && f.localSession == "" {
		f.localSession = session
		f.c.sessions.retain(session, uid, id)
	}
	f.mu.Unlock()
	return ld
}

func (f *flow) setLocal(ld profile.FlowDecision) {
	f.mu.Lock()
	f.local = ld
	f.mu.Unlock()
}

func (f *flow) getLayer() *profile.Layer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.layer
}

// getLocal returns the local verdict and the owner uid for the net event.
func (f *flow) getLocal() (profile.FlowDecision, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.local, f.uid
}

// releaseLocal drops the flow's retained session (at close).
func (f *flow) releaseLocal() {
	f.mu.Lock()
	s := f.localSession
	f.localSession = ""
	f.mu.Unlock()
	if s != "" {
		f.c.sessions.release(s)
	}
}

// --- learned MITM bypass and flow audit ------

// LocalBypass is the per-user learned MITM bypass: (program, host) pairs
// whose client rejected the MITM leaf, or whose server wants a client
// certificate, are relayed without interception for bypass.TTL. As the
// macOS core (local_darwin.go learnedBypass / onTLSFailure).
type LocalBypass struct {
	// For returns uid's learned set; nil = the uid does not learn (out of
	// scope), and its flows stay fail-closed as before.
	For func(uid uint32) *bypass.Learned
	// HasVars reports whether process pid has Greywatch's certificate
	// variables (bypass.Learned.Applies); nil: the platform cannot tell.
	HasVars func(pid int) bool
	// OnLearned is called once per newly learned entry (persist it, tell
	// the user). It must not block.
	OnLearned func(uid uint32, e bypass.Entry)
	// OnRetried is called with an entry's new state after a retry that the
	// program rejected (persist it). It must not block.
	OnRetried func(uid uint32, e bypass.Entry)
	// OnEnded is called when a retry removed an entry: the program accepts
	// interception again, at at (unix ms). Remove it from the file, but not
	// an entry learned at or after at. It must not block.
	OnEnded func(uid uint32, e bypass.Entry, at int64)
}

// SetLocalBypass installs the learned bypass.
func (c *Capture) SetLocalBypass(b LocalBypass) { c.localBypass.Store(&b) }

// LocalAudit receives a user's capture audit events (why a flow was not
// captured, or not in full).
type LocalAudit func(uid uint32, e audit.Event)

// SetLocalAudit installs the audit sink.
func (c *Capture) SetLocalAudit(fn LocalAudit) { c.localAudit.Store(&fn) }

func exeOf(id engine.Identity) string {
	if id.SigningID != "" {
		return id.SigningID
	}
	return id.Path
}

// audit records why this flow was not (fully) captured, for an owner with a
// local layer (the users whose app reads the log), as the macOS core's
// auditFlow.
func (f *flow) audit(reason audit.Reason, id engine.Identity, host string, code int64, detail string) {
	fn := f.c.localAudit.Load()
	l := f.getLayer()
	if fn == nil || *fn == nil || l == nil {
		return
	}
	f.mu.Lock()
	uid := f.uid
	f.mu.Unlock()
	(*fn)(uid, audit.Event{
		TS: time.Now().UnixMilli(), Reason: reason, Profile: l.ProfileID(id),
		Exe: exeOf(id), Host: host, Code: code, Detail: detail,
	})
}

// learned is the owner's learned set, or nil.
func (f *flow) learned() (*bypass.Learned, *LocalBypass, uint32) {
	b := f.c.localBypass.Load()
	if b == nil || b.For == nil {
		return nil, nil, 0
	}
	f.mu.Lock()
	uid, known := f.uid, f.uidKnown
	f.mu.Unlock()
	if !known {
		return nil, nil, 0
	}
	return b.For(uid), b, uid
}

// hasVars is b.HasVars for the flow's process; nil when it is not known.
func (f *flow) hasVars(b *LocalBypass) func() bool {
	f.mu.Lock()
	pid := f.pid
	f.mu.Unlock()
	if b == nil || b.HasVars == nil || pid <= 0 {
		return nil
	}
	return func() bool { return b.HasVars(pid) }
}

// learnedBypass reports whether (program, host) is on the owner's learned
// bypass.
func (f *flow) learnedBypass(id engine.Identity, host string) bool {
	if host == "" {
		return false
	}
	l, b, _ := f.learned()
	if l == nil {
		return false
	}
	// Keyed by path and script, not by a
	// signing ID (bypass.Program). From time to time one flow of an entry
	// is intercepted again, to test the entry (bypass.Learned.Check); its
	// result goes to onTLSAccepted or onTLSFailure.
	bypassed, retry := l.Check(bypass.Program(id, false), host, time.Now(), f.hasVars(b))
	if !bypassed {
		f.bypassRetry.Store(retry)
		return false
	}
	f.audit(audit.BypassLearned, id, host, 0, "host on the learned bypass list")
	return true
}

// onTLSAccepted records that the flow's program accepted the leaf (a bare
// close of its next connections is then no rejection: bypass.AcceptedFor),
// and ends the learned bypass that the flow was a retry of.
func (f *flow) onTLSAccepted(id engine.Identity, host string) {
	retry := f.bypassRetry.Swap(0)
	l, b, uid := f.learned()
	if l == nil {
		return
	}
	f.mu.Lock()
	pid := f.pid
	f.mu.Unlock()
	now := time.Now()
	e, ok := l.Accepted(bypass.Program(id, false), host, now, f.hasVars(b), pid, retry)
	if !ok {
		return
	}
	logx.Logf(logx.Core, "flow %d: learned MITM bypass for %s -> %s ended: the program accepted interception", f.id, e.Exe, e.Host)
	f.audit(audit.BypassLearned, id, host, bypass.CodeEnded, bypass.EndedAt(now))
	if b.OnEnded != nil {
		b.OnEnded(uid, e, now.UnixMilli())
	}
}

// onTLSFailure audits a failed MITM handshake and learns the bypass when the
// failure says the client or the server cannot be intercepted. Code 1 on
// bypass_learned marks the newly learned entry, as on macOS.
func (f *flow) onTLSFailure(id engine.Identity, host string, side string, err error) {
	fl := bypass.Classify(side, err)
	logx.Logf(logx.Core, "flow %d: MITM %s handshake with %s failed: %v (%s, strikes %d)", f.id, side, host, err, fl.Reason, fl.Strikes)
	f.audit(fl.Reason, id, host, 0, fl.Detail)
	l, b, uid := f.learned()
	if l == nil {
		return
	}
	if has := f.hasVars(b); has != nil && fl.Strikes > 0 {
		fl.Vars = has()
	}
	// The flow was a retry of a learned entry: the entry stays. One result
	// per retry.
	if retry := f.bypassRetry.Swap(0); retry != 0 {
		if e, retried, changed := l.Retried(bypass.Program(id, false), host, fl, time.Now(), retry); retried {
			if changed {
				logx.Logf(logx.Core, "flow %d: retry of the learned MITM bypass for %s -> %s failed (%s, %d rejected)",
					f.id, e.Exe, e.Host, e.Reason, e.Tries)
				f.audit(audit.BypassLearned, id, host, bypass.CodeRetried, e.Detail())
				if b.OnRetried != nil {
					b.OnRetried(uid, e)
				}
			}
			return
		}
	}
	e, ok := l.Strike(bypass.Program(id, false), host, fl, time.Now())
	if !ok {
		return
	}
	logx.Logf(logx.Core, "flow %d: learned MITM bypass for %s -> %s (%s)", f.id, e.Exe, e.Host, e.Reason)
	f.audit(audit.BypassLearned, id, host, bypass.CodeLearned, e.Detail())
	if b.OnLearned != nil {
		b.OnLearned(uid, e)
	}
}
