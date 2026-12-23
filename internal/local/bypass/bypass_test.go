package bypass

import (
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		side    string
		err     error
		reason  audit.Reason
		strikes int
	}{
		{"client", errors.New("remote error: tls: bad certificate"), audit.ClientAlert, StrikesToLearn},
		{"client", fmt.Errorf("wrap: %w", errors.New("remote error: tls: unknown certificate authority")), audit.CAUntrusted, StrikesToLearn},
		{"client", io.EOF, audit.ClientAlert, 1},
		{"client", errors.New("tls: first record does not look like a TLS handshake"), audit.ClientAlert, 0},
		{"client", errors.New("local error: tls: bad record MAC"), audit.ClientAlert, 1},
		{"upstream", errors.New("local error: tls: bad record MAC"), audit.UpstreamResetAfterHello, 0},
		{"upstream", errors.New("remote error: tls: certificate required"), audit.ClientCertRequested, StrikesToLearn},
		{"upstream", io.EOF, audit.UpstreamResetAfterHello, 0},
	}
	for _, c := range cases {
		f := Classify(c.side, c.err)
		if f.Reason != c.reason || f.Strikes != c.strikes {
			t.Errorf("%s %v: %+v", c.side, c.err, f)
		}
	}
}

func TestLearning(t *testing.T) {
	var l Learned
	now := time.Now()
	alert := Classify("client", errors.New("remote error: tls: bad certificate"))
	closed := Classify("client", io.EOF)

	// A clear alert learns at once.
	if e, ok := l.Strike("com.app", "api.pinned.com", alert, now); !ok || e.Reason != audit.ClientAlert {
		t.Fatal("alert did not learn")
	}
	if !l.Has("com.app", "api.pinned.com", now) || l.Has("com.other", "api.pinned.com", now) {
		t.Fatal("Has")
	}
	// A bare close needs two within the window.
	if _, ok := l.Strike("com.app", "x.com", closed, now); ok {
		t.Fatal("one close learned")
	}
	if _, ok := l.Strike("com.app", "x.com", closed, now.Add(StrikeWindow+time.Second)); ok {
		t.Fatal("strikes outside the window learned")
	}
	if _, ok := l.Strike("com.app", "x.com", closed, now.Add(StrikeWindow+2*time.Second)); !ok {
		t.Fatal("two closes in the window did not learn")
	}
	// Expiry.
	if l.Has("com.app", "api.pinned.com", now.Add(TTL+time.Hour)) {
		t.Fatal("did not expire")
	}
	// Load drops expired entries.
	l.Load([]Entry{{Exe: "a", Host: "h", Since: now.UnixMilli()}, {Exe: "b", Host: "h", Since: now.Add(-TTL - time.Hour).UnixMilli()}}, now)
	if !l.Has("a", "h", now) || l.Has("b", "h", now) {
		t.Fatal("Load")
	}
	m := Merge([]Entry{{Exe: "a", Host: "h", Since: 1}}, []Entry{{Exe: "a", Host: "h", Since: now.UnixMilli()}}, now)
	if len(m) != 1 || m[0].Since != now.UnixMilli() {
		t.Fatalf("Merge = %+v", m)
	}
}

// The key never lets an ad-hoc or unverified identity match a team-signed
// one, and keeps scripts of one interpreter apart.
func TestProgram(t *testing.T) {
	chrome := engine.Identity{Path: "/Applications/Google Chrome.app", SigningID: "com.google.Chrome", TeamID: "EQHXZ8M8AV"}
	adhoc := engine.Identity{Path: "/tmp/fake", SigningID: "com.google.Chrome"}
	forged := engine.Identity{Path: "/tmp/fake", SigningID: "com.google.Chrome", TeamID: "EQHXZ8M8AV"}
	real := Program(chrome, true)
	if real != "team:EQHXZ8M8AV:com.google.Chrome" {
		t.Fatalf("team key = %q", real)
	}
	if k := Program(adhoc, true); k == real || k != "/tmp/fake" {
		t.Fatalf("ad-hoc key = %q", k)
	}
	if k := Program(forged, false); k == real || k != "/tmp/fake" {
		t.Fatalf("unverified team key = %q", k)
	}
	py := engine.Identity{Path: "/usr/bin/python3", SigningID: "com.apple.python3"}
	a, b := py, py
	a.Script, b.Script = "/u/a.py", "/u/b.py"
	if Program(a, true) == Program(b, true) || Program(a, true) == Program(py, true) {
		t.Fatal("scripts share a key")
	}
	if Program(engine.Identity{SigningID: "x"}, true) != "" {
		t.Fatal("bare signing ID keyed")
	}
}

// Stale strikes are pruned; the map never grows past MaxPending.
func TestStrikesBounded(t *testing.T) {
	var l Learned
	now := time.Now()
	closed := Classify("client", io.EOF)
	for i := 0; i < MaxPending; i++ {
		l.Strike("p", fmt.Sprintf("h%d.test", i), closed, now)
	}
	if _, ok := l.Strike("p", "new.test", closed, now); ok || len(l.strikes) != MaxPending {
		t.Fatalf("full map: %d", len(l.strikes))
	}
	later := now.Add(StrikeWindow + time.Second)
	l.Strike("p", "new.test", closed, later)
	if len(l.strikes) != 1 {
		t.Fatalf("stale strikes not pruned: %d", len(l.strikes))
	}
}

// A program learned without the certificate variables is tried again in a
// process that has them, and only there; one that fails with them too is
// bypassed for every process.
func TestVars(t *testing.T) {
	now := time.Now()
	yes, no := func() bool { return true }, func() bool { return false }
	never := func() bool { t.Error("asked for the variables"); return false }
	fail := func(vars bool) Failure {
		return Failure{Reason: audit.ClientAlert, Strikes: StrikesToLearn, Vars: vars}
	}
	var l Learned
	if l.Applies("/py", "h", now, never) {
		t.Fatal("applies with no entry")
	}
	if _, ok := l.Strike("/py", "h", fail(false), now); !ok {
		t.Fatal("not learned")
	}
	if !l.Applies("/py", "h", now, no) || l.Applies("/py", "h", now, yes) || !l.Applies("/py", "h", now, nil) {
		t.Fatal("learned without the variables")
	}
	if _, ok := l.Strike("/py", "h", fail(false), now); ok {
		t.Fatal("learned twice")
	}
	e, ok := l.Strike("/py", "h", fail(true), now.Add(time.Second))
	if !ok || !e.Vars {
		t.Fatalf("a failure with the variables: %+v %v", e, ok)
	}
	if !l.Applies("/py", "h", now, never) {
		t.Fatal("does not apply to a process with the variables")
	}
	// The host's list (a push) is older than what was just learned.
	l.Add([]Entry{{Exe: "/py", Host: "h", Since: now.UnixMilli(), Reason: audit.ClientAlert}}, now)
	if !l.Applies("/py", "h", now, yes) {
		t.Fatal("an older entry replaced the newer one")
	}
	// Single strikes of the two kinds do not add up.
	one := Failure{Reason: audit.ClientAlert, Strikes: 1}
	oneVars := one
	oneVars.Vars = true
	if _, ok := l.Strike("/py", "two", one, now); ok {
		t.Fatal("learned at one strike")
	}
	if _, ok := l.Strike("/py", "two", oneVars, now); ok {
		t.Fatal("a strike without the variables counted for a process with them")
	}
	if e, ok := l.Strike("/py", "two", oneVars, now); !ok || !e.Vars {
		t.Fatalf("two strikes with them: %+v %v", e, ok)
	}
	// A server that wants a client certificate: the variables change nothing.
	if _, ok := l.Strike("/vpn", "h", Failure{Reason: audit.ClientCertRequested, Strikes: StrikesToLearn}, now); !ok {
		t.Fatal("not learned")
	}
	if !l.Applies("/vpn", "h", now, never) {
		t.Fatal("tried again")
	}
	if l.Applies("/py", "h", now.Add(TTL+time.Hour), never) {
		t.Fatal("applies after its time")
	}
}

func TestDetail(t *testing.T) {
	for _, e := range []Entry{{Reason: audit.ClientAlert}, {Reason: audit.CAUntrusted, Vars: true}} {
		if r, v := ParseDetail(e.Detail()); r != e.Reason || v != e.Vars {
			t.Errorf("%q: %q %v", e.Detail(), r, v)
		}
	}
	if d := (Entry{Reason: audit.ClientAlert}).Detail(); d != "learned: client_alert" { // what older extensions send
		t.Errorf("%q", d)
	}
}
