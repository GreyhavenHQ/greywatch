package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

const localUID = 501

func withLocalLayer(t *testing.T) {
	t.Helper()
	l, err := profile.Compile(nil, profile.Options{Home: "/Users/dev"})
	if err != nil {
		t.Fatal(err)
	}
	localLayers.Set(localUID, l)
	t.Cleanup(func() { localLayers.Set(localUID, nil) })
}

// withLocalEngine installs an engine with MITM off.
func withLocalEngine(t *testing.T) {
	t.Helper()
	orig := proxyEngine
	t.Cleanup(func() { proxyEngine = orig })
	proxyEngine, _ = engine.New(engine.Config{})
}

// withLayerJSON installs the local layer compiled from a profile file.
func withLayerJSON(t *testing.T, file string) {
	t.Helper()
	f, err := profile.Parse([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	l, err := profile.Compile(f, profile.Options{Home: "/Users/dev"})
	if err != nil {
		t.Fatal(err)
	}
	localLayers.Set(localUID, l)
	t.Cleanup(func() { localLayers.Set(localUID, nil) })
}

// captureAllLayer is a profile file whose default profile wants the bodies
// of every host, so any TLS flow of the user is intercepted.
const captureAllLayer = `{"version":1,"default_profile":{"capture_all_bodies":true}}`

func localTestFlow(signingID string) *flowState {
	fs := newTestFlow(nil)
	fs.uid = localUID
	fs.pid, fs.pidVersion = 4242, 7
	fs.dstIP, fs.dstPort = "203.0.113.9", 443
	fs.setProfile(appProfile{SigningID: &signingID}, "")
	close(fs.identityDone)
	return fs
}

func TestAuditTokenUID(t *testing.T) {
	tok := make([]byte, 32)
	binary.LittleEndian.PutUint32(tok[4:8], 501)
	if auditTokenUID(tok) != 501 || auditTokenUID(nil) != 0 {
		t.Fatal("auditTokenUID")
	}
}

// A flow is reported and tagged; an AI host is marked for body capture,
// another host is not.
func TestLocalFlowReportedAndTagged(t *testing.T) {
	resetNetEventBuf()
	withLocalEngine(t)
	withLocalLayer(t)

	fs := localTestFlow("com.example.editor")
	fs.setSniffed("example.com", "tls")
	if ld := fs.resolveLocal("example.com"); !ld.Matched || ld.CaptureBodies {
		t.Fatalf("example.com: %+v", ld)
	}
	fs.emitNetEvent()
	frames := drainNetFrames(t)
	if len(frames) != 1 || frames[0].Local == nil || frames[0].Local.Profile != profile.DefaultID || frames[0].Local.UID != localUID {
		t.Fatalf("frames = %+v", frames)
	}

	ai := localTestFlow("com.example.editor")
	if ld := ai.resolveLocal("api.anthropic.com"); !ld.CaptureBodies {
		t.Fatalf("AI host not marked for bodies: %+v", ld)
	}
	releaseSession(sessionID(fs.pid, fs.pidVersion))
	releaseSession(sessionID(ai.pid, ai.pidVersion))
}

// No local layer for the uid: the flow is silent.
func TestNoLocalLayerFlowSilent(t *testing.T) {
	resetNetEventBuf()
	withLocalEngine(t)
	fs := localTestFlow("com.example.editor")
	fs.setSniffed("example.com", "tls")
	fs.resolveLocal("example.com")
	fs.emitNetEvent()
	if frames := drainNetFrames(t); len(frames) != 0 {
		t.Fatalf("frames = %+v", frames)
	}
}

// The HTTP callback finds the session's identity and tags per host.
func TestHTTPLocalTagBySession(t *testing.T) {
	withLocalLayer(t)
	id := engine.Identity{SigningID: "com.example.editor"}
	retainSession("s-1", localUID, id, true)
	defer releaseSession("s-1")
	if tg := httpLocalTag("s-1", "api.anthropic.com"); tg == nil || tg.Exe != "com.example.editor" || tg.UID != localUID {
		t.Fatalf("tag = %+v", tg)
	}
	if tg := httpLocalTag("unknown", "api.anthropic.com"); tg != nil {
		t.Fatalf("unknown session tagged: %+v", tg)
	}
}

func drainAuditEvents(t *testing.T) []audit.Event {
	t.Helper()
	var out []audit.Event
	for _, l := range strings.Split(strings.TrimSpace(string(auditBuf.Drain())), "\n") {
		if l == "" {
			continue
		}
		var e audit.Event
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

// Bodies wanted (AI host, default profile) but MITM is off: the flow relays
// and the audit log says why.
func TestAuditNoCA(t *testing.T) {
	auditBuf.Drain()
	withLocalEngine(t)
	withLocalLayer(t)
	fs := localTestFlow("com.example.editor")
	fs.resolveLocal("api.anthropic.com")
	defer releaseSession(sessionID(fs.pid, fs.pidVersion))
	if fs.shouldMITM("api.anthropic.com", "tls") {
		t.Fatal("intercepted with MITM off")
	}
	evs := drainAuditEvents(t)
	if len(evs) != 1 || evs[0].Reason != audit.NoCA || evs[0].Host != "api.anthropic.com" || evs[0].Exe != "com.example.editor" {
		t.Fatalf("audit = %+v", evs)
	}
	// A host nobody wants bodies for leaves no audit row.
	other := localTestFlow("com.example.editor")
	other.resolveLocal("example.com")
	defer releaseSession(sessionID(other.pid, other.pidVersion))
	other.shouldMITM("example.com", "tls")
	if evs := drainAuditEvents(t); len(evs) != 0 {
		t.Fatalf("unexpected audit: %+v", evs)
	}
}

// A client that rejects our leaf learns the bypass at once; the next flow to
// the same host from the same program is relayed (audited bypass_learned).
func TestLearnedBypassFlow(t *testing.T) {
	auditBuf.Drain()
	withLocalLayer(t)
	id := engine.Identity{Path: "/Applications/Pinned.app", SigningID: "com.example.pinned", TeamID: "TEAM123456"}
	key := "team:TEAM123456:com.example.pinned"
	t.Cleanup(func() { learnedFor(localUID).Load(nil, time.Now()) })

	onTLSFailure(localUID, id, true, "api.pinned.test", "client", errors.New("remote error: tls: bad certificate"), 0, 0)
	if !learnedFor(localUID).Has(key, "api.pinned.test", time.Now()) {
		t.Fatal("not learned")
	}
	got := map[audit.Reason]int64{}
	var learnedExe string
	for _, e := range drainAuditEvents(t) {
		got[e.Reason] += 1 + e.Code*10
		if e.Code == 1 {
			learnedExe = e.Exe
		}
	}
	if got[audit.ClientAlert] != 1 || got[audit.BypassLearned] != 11 || learnedExe != key {
		t.Fatalf("audit = %v, learned exe %q", got, learnedExe)
	}
	if !learnedBypass(localUID, id, true, "api.pinned.test", 0) {
		t.Fatal("learned entry not honored")
	}
}

// An ad-hoc process that claims a real app's signing ID, or one
// of another user, cannot put the real app's flows on the learned bypass.
func TestLearnedBypassIsolation(t *testing.T) {
	auditBuf.Drain()
	withLocalLayer(t)
	const otherUID = 502
	l, err := profile.Compile(nil, profile.Options{Home: "/Users/other"})
	if err != nil {
		t.Fatal(err)
	}
	localLayers.Set(otherUID, l)
	t.Cleanup(func() {
		localLayers.Set(otherUID, nil)
		learnedFor(localUID).Load(nil, time.Now())
		learnedFor(otherUID).Load(nil, time.Now())
	})
	real := engine.Identity{Path: "/Applications/Real.app", SigningID: "com.example.real", TeamID: "TEAM123456"}
	fake := engine.Identity{Path: "/tmp/fake", SigningID: "com.example.real"}
	bad := errors.New("remote error: tls: bad certificate")

	// Ad-hoc (no team), and a broken signature that still names the team.
	onTLSFailure(localUID, fake, true, "api.real.test", "client", bad, 0, 0)
	forged := fake
	forged.TeamID = "TEAM123456"
	onTLSFailure(localUID, forged, false, "api.real.test", "client", bad, 0, 0)
	if learnedBypass(localUID, real, true, "api.real.test", 0) {
		t.Fatal("ad-hoc or unverified identity bypassed the team-signed app")
	}
	// Another user's failure.
	onTLSFailure(otherUID, real, true, "api.real.test", "client", bad, 0, 0)
	if learnedBypass(localUID, real, true, "api.real.test", 0) {
		t.Fatal("another user's failure bypassed this user")
	}
	if !learnedBypass(otherUID, real, true, "api.real.test", 0) {
		t.Fatal("not learned for the other user")
	}
}

// With the CA on, a flow whose (program, host) is on the owner's learned
// bypass is relayed; the same host from another program is intercepted.
func TestLearnedBypassStopsMITM(t *testing.T) {
	auditBuf.Drain()
	_, _, caCertPEM, caKeyPEM := genCA(t)
	orig := proxyEngine
	t.Cleanup(func() { proxyEngine = orig })
	var err error
	proxyEngine, err = engine.New(engine.Config{MITMCACertPEM: caCertPEM, MITMCAKeyPEM: caKeyPEM})
	if err != nil || !proxyEngine.MITMEnabled() {
		t.Fatalf("engine: %v", err)
	}
	withLocalLayer(t)
	t.Cleanup(func() { learnedFor(localUID).Load(nil, time.Now()) })

	other := localTestFlow("com.anthropic.claude-code")
	learned := localTestFlow("com.example.editor")
	for _, fs := range []*flowState{other, learned} {
		p := fs.getProfile()
		path := "/Applications/" + *p.SigningID
		p.Path = &path
		fs.setProfile(p, "")
		fs.resolveLocal("api.anthropic.com")
		defer releaseSession(sessionID(fs.pid, fs.pidVersion))
	}
	id := learned.getProfile().engineIdentity()
	learnedFor(localUID).Add([]bypass.Entry{{Exe: bypass.Program(id, false), Host: "api.anthropic.com", Since: time.Now().UnixMilli()}}, time.Now())
	if !other.shouldMITM("api.anthropic.com", "tls") {
		t.Fatal("another program's learned entry turned off MITM")
	}
	if learned.shouldMITM("api.anthropic.com", "tls") {
		t.Fatal("flow on the learned bypass intercepted")
	}
}

// A flow that closes while it sniffs neither leaks its session
// (retain after release) nor drops another flow's reference on the same
// session (release without retain).
func TestSessionNotLeakedOnCloseDuringSniff(t *testing.T) {
	withLocalLayer(t)
	resetNetEventBuf()
	live := localTestFlow("com.example.editor")
	live.id = 101
	live.resolveLocal("example.com")
	sess := sessionID(live.pid, live.pidVersion)

	early := localTestFlow("com.example.editor") // same process, same session
	early.id = 102
	early.close()
	if sessionIdentity(sess) == nil {
		t.Fatal("closing a flow that never retained dropped the live flow's session")
	}
	early.resolveLocal("example.com") // the sniff ends after the close
	live.close()
	if sessionIdentity(sess) != nil {
		t.Fatal("session leaked by a retain after close")
	}
}

// A tag carries the TeamID only when the code signature
// passed validation; the identity of a failed signature still names a team.
func TestVerifiedTag(t *testing.T) {
	tag := func() *endpointwire.LocalTag {
		return profile.Tag("default", engine.Identity{Path: "/Applications/Greywatch.app/Contents/MacOS/Greywatch", SigningID: "co.greywatch.app", TeamID: "ABCDE12345"})
	}
	if got := verifiedTag(tag(), true); got.TeamID != "ABCDE12345" {
		t.Fatalf("verified: TeamID %q", got.TeamID)
	}
	if got := verifiedTag(tag(), false); got.TeamID != "" || got.ExePath == "" {
		t.Fatalf("not verified: TeamID %q path %q", got.TeamID, got.ExePath)
	}
	if verifiedTag(nil, false) != nil {
		t.Fatal("nil tag")
	}
}

// A learned entry for an AI host is tested again: a failed retry keeps the
// entry and tells the host its new state; an accepted one removes it and
// tells the host (code 2).
func TestLearnedBypassRetry(t *testing.T) {
	auditBuf.Drain()
	withLocalLayer(t)
	id := engine.Identity{Path: "/usr/local/bin/codex", SigningID: "codex", TeamID: "2DC432GLL2"}
	key, host := "team:2DC432GLL2:codex", "chatgpt.com"
	l := learnedFor(localUID)
	t.Cleanup(func() { l.Load(nil, time.Now()) })
	bad := errors.New("remote error: tls: bad certificate")
	// Learned long enough ago that a retry is due.
	l.Load([]bypass.Entry{{Exe: key, Host: host, Since: time.Now().Add(-time.Hour).UnixMilli(), Reason: audit.ClientAlert}}, time.Now())

	// A UDP flow never is a retry; the first TCP flow is.
	if !learnedBypass(localUID, id, true, host, 0) {
		t.Fatal("the entry is not honored")
	}
	b, retry := learnedCheck(localUID, id, true, host, 0)
	if b || retry == 0 {
		t.Fatalf("no retry: bypassed %v retry %v", b, retry)
	}
	if b, r := learnedCheck(localUID, id, true, host, 0); !b || r != 0 {
		t.Fatal("a second flow is not bypassed while the retry runs")
	}
	drainAuditEvents(t)

	// The program rejects our leaf again.
	onTLSFailure(localUID, id, true, host, "client", bad, 0, retry)
	var state bypass.Entry
	n := 0
	for _, e := range drainAuditEvents(t) {
		if e.Reason == audit.BypassLearned && e.Code == bypass.CodeRetried && e.Exe == key {
			state = bypass.ParseDetail(e.Detail)
			n++
		}
	}
	if n != 1 || state.Tries != 1 || state.Retry <= time.Now().UnixMilli() {
		t.Fatalf("failed retry: %d events, state %+v", n, state)
	}
	if b, r := learnedCheck(localUID, id, true, host, 0); !b || r != 0 {
		t.Fatal("retried again at once")
	}

	// Its next retry is accepted: the entry ends.
	e := state
	e.Exe, e.Host, e.Since, e.Retry = key, host, time.Now().Add(-time.Hour).UnixMilli(), time.Now().Add(-time.Minute).UnixMilli()
	l.Load(nil, time.Now()) // as after a restart: the idle time starts again
	l.Load([]bypass.Entry{e}, time.Now())
	if b, retry = learnedCheck(localUID, id, true, host, 0); b || retry == 0 {
		t.Fatalf("no second retry: bypassed %v retry %v", b, retry)
	}
	drainAuditEvents(t)
	onTLSAccepted(localUID, id, true, host, 0, retry)
	ended := 0
	for _, e := range drainAuditEvents(t) {
		if e.Reason == audit.BypassLearned && e.Code == bypass.CodeEnded && e.Exe == key && e.Host == host {
			ended++
		}
	}
	if ended != 1 || l.Has(key, host, time.Now()) {
		t.Fatalf("accepted retry: %d events, entry stays %v", ended, l.Has(key, host, time.Now()))
	}
	// A report of another flow changes nothing.
	onTLSAccepted(localUID, id, true, host, 0, 0)
	if evs := drainAuditEvents(t); len(evs) != 0 {
		t.Fatalf("unexpected audit: %+v", evs)
	}
}
