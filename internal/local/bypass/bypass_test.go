package bypass

import (
	"errors"
	"fmt"
	"io"
	"strings"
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
	for _, e := range []Entry{
		{Reason: audit.ClientAlert},
		{Reason: audit.CAUntrusted, Vars: true},
		{Reason: audit.ClientAlert, Retry: 1798402550359},
		{Reason: audit.ClientAlert, Vars: true, Retry: 1798402550359, Tries: 3},
	} {
		if p := ParseDetail(e.Detail()); p != e {
			t.Errorf("%q: %+v", e.Detail(), p)
		}
	}
	if d := (Entry{Reason: audit.ClientAlert, Vars: true, Retry: 5, Tries: 2}).Detail(); d != "learned: client_alert (with the certificate variables) [retry 2 at 5]" {
		t.Errorf("%q", d)
	}
	// Not the retry state: the text stays the reason.
	if p := ParseDetail("learned: client_alert [retry x]"); p.Reason != "client_alert [retry x]" || p.Retry != 0 {
		t.Errorf("%+v", p)
	}
	if d := (Entry{Reason: audit.ClientAlert}).Detail(); d != "learned: client_alert" { // what older extensions send
		t.Errorf("%q", d)
	}
}

var rejected = Failure{Reason: audit.ClientAlert, Strikes: StrikesToLearn}

// aiHost is the test's RetryHost.
func aiHost(h string) bool { return h == "ai.test" }

func learn(t *testing.T, l *Learned, exe, host string, now time.Time) Entry {
	t.Helper()
	e, ok := l.Strike(exe, host, rejected, now)
	if !ok {
		t.Fatal("not learned")
	}
	return e
}

// An entry for a retry host is tested again: the first connection after
// RetryAfter[0] that follows RetryIdle without one.
func TestRetrySchedule(t *testing.T) {
	l := &Learned{RetryHost: aiHost}
	t0 := time.Now()
	if e := learn(t, l, "/codex", "ai.test", t0); e.Retry != t0.Add(RetryAfter[0]).UnixMilli() || e.Tries != 0 {
		t.Fatalf("new entry: %+v", e)
	}
	if e := learn(t, l, "/codex", "other.test", t0); e.Retry != 0 {
		t.Fatalf("not a retry host: %+v", e)
	}
	check := func(host string, at time.Duration) (bool, uint64) { return l.Check("/codex", host, t0.Add(at), nil) }
	if b, r := check("ai.test", time.Minute); !b || r != 0 {
		t.Fatal("retried before its time")
	}
	// Due, but in a burst of connections: not now.
	check("ai.test", RetryAfter[0]-time.Second)
	if b, r := check("ai.test", RetryAfter[0]+time.Second); !b || r != 0 {
		t.Fatal("retried in a burst")
	}
	// After the idle time: this connection is the retry, the next ones are
	// bypassed while it runs.
	at := RetryAfter[0] + time.Second + RetryIdle
	if b, r := check("ai.test", at); b || r == 0 {
		t.Fatalf("no retry: bypassed %v retry %v", b, r)
	}
	if b, r := check("ai.test", at+RetryIdle+time.Second); !b || r != 0 {
		t.Fatal("two retries at a time")
	}
	// A program that is never idle: the retry takes a connection when it
	// is due for RetryOverdue.
	l3 := &Learned{RetryHost: aiHost}
	learn(t, l3, "/codex", "ai.test", t0)
	for d := time.Duration(0); d < RetryAfter[0]+RetryOverdue; d += RetryIdle / 2 {
		if b, r := l3.Check("/codex", "ai.test", t0.Add(d), nil); !b || r != 0 {
			t.Fatalf("a busy program was retried %v after learning", d)
		}
	}
	if b, r := l3.Check("/codex", "ai.test", t0.Add(RetryAfter[0]+RetryOverdue), nil); b || r == 0 {
		t.Fatal("a busy program is never retried")
	}
	// An entry that ended by age, or that a load dropped, keeps no state.
	l4 := &Learned{RetryHost: aiHost}
	learn(t, l4, "/codex", "ai.test", t0)
	learn(t, l4, "/codex", "ai2.test", t0)
	l4.Check("/codex", "ai.test", t0.Add(time.Minute), nil)
	l4.Check("/codex", "ai2.test", t0.Add(time.Minute), nil)
	l4.Applies("/codex", "ai.test", t0.Add(TTL+time.Minute), nil)
	l4.Load(nil, t0.Add(2*time.Minute))
	if len(l4.run) != 0 {
		t.Fatalf("state of ended entries stays: %v", l4.run)
	}
	// A host that is no retry host is never retried.
	if b, r := check("other.test", 3*24*time.Hour); !b || r != 0 {
		t.Fatal("retried a host that is not a retry host")
	}
	// No entry: no bypass, no retry.
	if b, r := check("none.test", time.Hour); b || r != 0 {
		t.Fatal("no entry")
	}
	// Applies never starts a retry (a UDP flow has no result to report).
	l2 := &Learned{RetryHost: aiHost}
	learn(t, l2, "/codex", "ai.test", t0)
	if !l2.Applies("/codex", "ai.test", t0.Add(time.Hour), nil) {
		t.Fatal("Applies retried")
	}
}

func TestRetryAccepted(t *testing.T) {
	l := &Learned{RetryHost: aiHost}
	t0 := time.Now()
	old := learn(t, l, "/codex", "ai.test", t0)
	if _, ok := l.Accepted("/codex", "ai.test", t0, nil, 0, 1); ok {
		t.Fatal("accepted without a retry")
	}
	at := t0.Add(RetryAfter[0])
	_, id := l.Check("/codex", "ai.test", at, nil)
	if id == 0 {
		t.Fatal("no retry")
	}
	if _, ok := l.Accepted("/codex", "ai.test", at, nil, 0, id+1); ok {
		t.Fatal("another retry's number ended the entry")
	}
	e, ok := l.Accepted("/codex", "ai.test", at.Add(time.Second), nil, 0, id)
	if !ok || e.Exe != "/codex" || e.Host != "ai.test" {
		t.Fatalf("accepted: %+v %v", e, ok)
	}
	if l.Has("/codex", "ai.test", at.Add(2*time.Second)) {
		t.Fatal("the entry stays")
	}
	// The host's file can still have the entry: a push does not bring it back.
	l.Add([]Entry{old}, at.Add(3*time.Second))
	if l.Has("/codex", "ai.test", at.Add(3*time.Second)) {
		t.Fatal("a push brought the removed entry back")
	}
	// The program can be learned again, and that entry is kept.
	again := learn(t, l, "/codex", "ai.test", at.Add(time.Hour))
	l.Add([]Entry{again}, at.Add(time.Hour))
	if !l.Has("/codex", "ai.test", at.Add(time.Hour)) {
		t.Fatal("not learned again")
	}
}

func TestRetryFailed(t *testing.T) {
	l := &Learned{RetryHost: aiHost}
	t0 := time.Now()
	learn(t, l, "/codex", "ai.test", t0)
	if _, ok, _ := l.Retried("/codex", "ai.test", rejected, t0, 1); ok {
		t.Fatal("a failed retry without a retry")
	}
	now := t0
	for tries := 1; tries <= len(RetryAfter)+1; tries++ {
		now = now.Add(retryAfter(tries-1) + RetryIdle)
		b, id := l.Check("/codex", "ai.test", now, nil)
		if b || id == 0 {
			t.Fatalf("try %d: no retry", tries)
		}
		e, ok, changed := l.Retried("/codex", "ai.test", rejected, now, id)
		if !ok || !changed || e.Tries != tries || e.Retry != now.Add(retryAfter(tries)).UnixMilli() || e.Since != now.UnixMilli() {
			t.Fatalf("try %d: %+v %v", tries, e, ok)
		}
		// Not before the next time, also after the idle time.
		if b, r := l.Check("/codex", "ai.test", now.Add(retryAfter(tries)-time.Second), nil); !b || r != 0 {
			t.Fatalf("try %d: retried early", tries)
		}
	}
	if got := retryAfter(99); got != RetryAfter[len(RetryAfter)-1] {
		t.Fatalf("the last wait does not repeat: %v", got)
	}
}

// A failure that says nothing of the program (the server reset), and a retry
// without a result, do not count as a rejection.
func TestRetryNoResult(t *testing.T) {
	l := &Learned{RetryHost: aiHost}
	t0 := time.Now()
	learn(t, l, "/codex", "ai.test", t0)
	at := t0.Add(RetryAfter[0])
	_, id := l.Check("/codex", "ai.test", at, nil)
	e, ok, changed := l.Retried("/codex", "ai.test", Failure{Reason: audit.UpstreamResetAfterHello}, at, id)
	if !ok || changed || e.Tries != 0 || e.Since != t0.UnixMilli() || e.Retry != at.Add(RetryAfter[0]).UnixMilli() {
		t.Fatalf("no result: %+v %v", e, ok)
	}
	at = at.Add(RetryAfter[0] + RetryIdle)
	if b, r := l.Check("/codex", "ai.test", at, nil); b || r == 0 {
		t.Fatal("no second retry")
	}
	// It never reports: after RetryTimeout the entry is bypassed again, and
	// retried RetryAfter[0] later.
	at = at.Add(RetryTimeout + RetryIdle)
	if b, r := l.Check("/codex", "ai.test", at, nil); !b || r != 0 {
		t.Fatal("retried at once after a retry without a result")
	}
	if b, r := l.Check("/codex", "ai.test", at.Add(RetryAfter[0]+RetryIdle), nil); b || r == 0 {
		t.Fatal("no retry after a retry without a result")
	}
}

// The retry timeout does not need another connection: a result that comes
// after it is not the retry's result, and the next retry is due
// RetryAfter[0] after the timeout, also when the next connection is much
// later.
func TestRetryTimeoutIsExact(t *testing.T) {
	t0 := time.Now()
	start := t0.Add(RetryAfter[0])
	late := start.Add(10 * time.Minute)
	open := func() (*Learned, uint64) {
		l := &Learned{RetryHost: aiHost}
		learn(t, l, "/codex", "ai.test", t0)
		_, id := l.Check("/codex", "ai.test", start, nil)
		if id == 0 {
			t.Fatal("no retry")
		}
		return l, id
	}
	due := start.Add(RetryTimeout + RetryAfter[0]).UnixMilli()

	l, id := open()
	if _, ok := l.Accepted("/codex", "ai.test", late, nil, 1, id); ok || !l.Has("/codex", "ai.test", late) {
		t.Fatal("an acceptance after the timeout removed the entry")
	}
	if e := l.entries[key{"/codex", "ai.test"}]; e.Retry != due || e.Tries != 0 {
		t.Fatalf("after a late acceptance: %+v, want retry at %d", e, due)
	}

	l, id = open()
	if e, retried, changed := l.Retried("/codex", "ai.test", rejected, late, id); retried || changed {
		t.Fatalf("a refusal after the timeout counted: %+v", e)
	}
	if e := l.entries[key{"/codex", "ai.test"}]; e.Retry != due || e.Tries != 0 || e.Since != t0.UnixMilli() {
		t.Fatalf("after a late refusal: %+v, want retry at %d", e, due)
	}

	// A result just before the timeout is the retry's.
	l, id = open()
	if _, ok := l.Accepted("/codex", "ai.test", start.Add(RetryTimeout-time.Second), nil, 1, id); !ok {
		t.Fatal("an acceptance before the timeout did not count")
	}

	// The next connection comes a day later: it is the retry.
	l, _ = open()
	if b, r := l.Check("/codex", "ai.test", start.Add(24*time.Hour), nil); b || r == 0 {
		t.Fatalf("a connection long after a retry without a result is no retry: bypassed %v", b)
	}
}

// An entry learned before retries existed has no retry time: it is due
// RetryAfter[0] after it was learned. A client-certificate entry is never
// retried.
func TestRetryOldAndClientCert(t *testing.T) {
	l := &Learned{RetryHost: aiHost}
	t0 := time.Now()
	l.Load([]Entry{
		{Exe: "/codex", Host: "ai.test", Since: t0.Add(-6 * 24 * time.Hour).UnixMilli(), Reason: audit.ClientAlert},
		{Exe: "/vpn", Host: "ai.test", Since: t0.Add(-time.Hour).UnixMilli(), Reason: audit.ClientCertRequested},
	}, t0)
	if b, r := l.Check("/codex", "ai.test", t0, nil); b || r == 0 {
		t.Fatal("an old entry is not retried")
	}
	if b, r := l.Check("/vpn", "ai.test", t0, nil); !b || r != 0 {
		t.Fatal("a client-certificate entry is retried")
	}
}

// The file keeps the newer state of the same entry, and Without removes one.
func TestMergeRetryState(t *testing.T) {
	now := time.Now()
	since := now.Add(-time.Hour).UnixMilli()
	a := Entry{Exe: "/codex", Host: "ai.test", Since: since, Reason: audit.ClientAlert, Retry: since + 1}
	b := a
	b.Tries, b.Retry = 2, since+9
	for _, in := range [][2][]Entry{{{a}, {b}}, {{b}, {a}}} {
		if got := Merge(in[0], in[1], now); len(got) != 1 || got[0] != b {
			t.Fatalf("Merge = %+v", got)
		}
	}
	l := &Learned{}
	l.Add([]Entry{b}, now)
	l.Add([]Entry{a}, now) // an older push
	if got := Merge(nil, []Entry{l.entries[key{"/codex", "ai.test"}]}, now); got[0] != b {
		t.Fatalf("Add = %+v", got)
	}
	other := Entry{Exe: "/py", Host: "ai.test", Since: since, Reason: audit.ClientAlert}
	if got := Without([]Entry{a, other}, "/codex", "ai.test", 0); len(got) != 1 || got[0] != other {
		t.Fatalf("Without = %+v", got)
	}
	// A removal that comes late keeps an entry learned at or after it.
	if got := Without([]Entry{a, other}, "/codex", "ai.test", a.Since+1); len(got) != 1 || got[0] != other {
		t.Fatalf("Without an older entry = %+v", got)
	}
	if got := Without([]Entry{a, other}, "/codex", "ai.test", a.Since); len(got) != 2 {
		t.Fatalf("Without removed a newer entry: %+v", got)
	}
	at := time.UnixMilli(a.Since)
	if got := ParseEnded(EndedAt(at)); got != a.Since || ParseEnded(EndedDetail) != 0 || !strings.HasPrefix(EndedAt(at), EndedDetail) {
		t.Fatalf("ParseEnded = %d", got)
	}
}

var bareClose = Failure{Reason: audit.ClientAlert, Strikes: 1}

// A program that accepted our leaf is not learned from bare closes; an
// alert still learns at once, and after AcceptedFor bare closes count again.
func TestAcceptedStopsWeakStrikes(t *testing.T) {
	l := &Learned{RetryHost: aiHost}
	t0 := time.Now()
	strike := func(f Failure, at time.Duration) bool {
		_, ok := l.Strike("/codex", "ai.test", f, t0.Add(at))
		return ok
	}
	l.Accepted("/codex", "ai.test", t0, nil, 0, 0)
	for i := 0; i < 5; i++ {
		if strike(bareClose, time.Duration(i+1)*time.Second) {
			t.Fatal("bare closes learned a bypass right after an accepted connection")
		}
	}
	// Other pairs are not covered.
	for _, k := range [][2]string{{"/codex", "other.test"}, {"/py", "ai.test"}} {
		l.Strike(k[0], k[1], bareClose, t0.Add(time.Second))
		if _, ok := l.Strike(k[0], k[1], bareClose, t0.Add(2*time.Second)); !ok {
			t.Fatalf("%v: not learned", k)
		}
	}
	// The record ends: two bare closes learn again (none of the ignored
	// ones counts).
	if strike(bareClose, AcceptedFor+time.Second) {
		t.Fatal("one bare close learned")
	}
	if !strike(bareClose, AcceptedFor+2*time.Second) {
		t.Fatal("bare closes do not learn after the record ended")
	}
	// A clear rejection learns at once, also right after an acceptance.
	l2 := &Learned{}
	l2.Accepted("/codex", "ai.test", t0, nil, 0, 0)
	if _, ok := l2.Strike("/codex", "ai.test", rejected, t0.Add(time.Second)); !ok {
		t.Fatal("an alert did not learn")
	}
}

// An acceptance of a process with the certificate variables says nothing of
// one without them, and it is asked for at most once per acceptedEvery.
func TestAcceptedVars(t *testing.T) {
	l := &Learned{}
	t0 := time.Now()
	asked := 0
	with := func() bool { asked++; return true }
	l.Accepted("/py", "ai.test", t0, with, 7, 0)
	l.Accepted("/py", "ai.test", t0.Add(time.Second), with, 7, 0)
	if asked != 1 {
		t.Fatalf("asked %d times", asked)
	}
	l.Accepted("/py", "ai.test", t0.Add(acceptedEvery), with, 7, 0)
	if asked != 2 {
		t.Fatalf("asked %d times after acceptedEvery", asked)
	}
	weakVars := bareClose
	weakVars.Vars = true
	for i := 0; i < 3; i++ {
		if _, ok := l.Strike("/py", "ai.test", weakVars, t0.Add(2*time.Minute)); ok {
			t.Fatal("learned from a process like the one that accepted")
		}
	}
	l.Strike("/py", "ai.test", bareClose, t0.Add(2*time.Minute))
	if _, ok := l.Strike("/py", "ai.test", bareClose, t0.Add(2*time.Minute)); !ok {
		t.Fatal("a process without the variables is covered by one with them")
	}
	// Two processes of one program, one with the variables and one without,
	// accept in the same minute: both are recorded.
	l = &Learned{}
	l.Accepted("/py", "ai.test", t0, func() bool { return false }, 1, 0)
	l.Accepted("/py", "ai.test", t0.Add(time.Second), func() bool { return true }, 2, 0)
	for _, vars := range []bool{false, true} {
		f := bareClose
		f.Vars = vars
		l.Strike("/py", "ai.test", f, t0.Add(2*time.Second))
		if _, ok := l.Strike("/py", "ai.test", f, t0.Add(3*time.Second)); ok {
			t.Fatalf("bare closes learned after an acceptance (variables %v)", vars)
		}
	}
}

// After a retry ended an entry, bare closes do not bring it back.
func TestRetryThenBareCloses(t *testing.T) {
	l := &Learned{RetryHost: aiHost}
	t0 := time.Now()
	learn(t, l, "/codex", "ai.test", t0)
	at := t0.Add(RetryAfter[0])
	_, id := l.Check("/codex", "ai.test", at, nil)
	// Another flow's acceptance does not end the entry.
	if _, ok := l.Accepted("/codex", "ai.test", at, nil, 0, 0); ok || !l.Has("/codex", "ai.test", at) {
		t.Fatal("a flow that is no retry ended the entry")
	}
	if _, ok := l.Accepted("/codex", "ai.test", at, nil, 0, id); !ok {
		t.Fatal("the retry did not end the entry")
	}
	for i := 1; i <= 3; i++ {
		if _, ok := l.Strike("/codex", "ai.test", bareClose, at.Add(time.Duration(i)*time.Second)); ok {
			t.Fatal("bare closes learned the entry again")
		}
	}
}

// One bare close of a retry is no rejection (the program can have dropped
// the connection): the retry comes again after RetryAfter[0]. The second in
// a row counts as one.
func TestRetryWeakFailure(t *testing.T) {
	l := &Learned{RetryHost: aiHost}
	t0 := time.Now()
	learn(t, l, "/codex", "ai.test", t0)
	at := t0.Add(RetryAfter[0])
	retry := func() uint64 {
		t.Helper()
		b, r := l.Check("/codex", "ai.test", at, nil)
		if b || r == 0 {
			t.Fatal("no retry")
		}
		return r
	}
	id := retry()
	e, ok, changed := l.Retried("/codex", "ai.test", bareClose, at, id)
	if !ok || changed || e.Tries != 0 || e.Retry != at.Add(RetryAfter[0]).UnixMilli() {
		t.Fatalf("first bare close: %+v %v %v", e, ok, changed)
	}
	at = at.Add(RetryAfter[0] + RetryIdle)
	id = retry()
	e, ok, changed = l.Retried("/codex", "ai.test", bareClose, at, id)
	if !ok || !changed || e.Tries != 1 || e.Retry != at.Add(RetryAfter[1]).UnixMilli() {
		t.Fatalf("second bare close: %+v %v %v", e, ok, changed)
	}
	// The count starts again.
	at = at.Add(RetryAfter[1] + RetryIdle)
	id = retry()
	if e, _, changed = l.Retried("/codex", "ai.test", bareClose, at, id); changed || e.Tries != 1 {
		t.Fatalf("third bare close: %+v %v", e, changed)
	}
	// A failure with no signal between two bare closes: they are not in a
	// row. The same for a retry without a result.
	for _, between := range []string{"server", "timeout"} {
		at = at.Add(RetryAfter[1] + RetryIdle)
		id = retry()
		if between == "server" {
			l.Retried("/codex", "ai.test", Failure{Reason: audit.UpstreamResetAfterHello}, at, id)
		} else {
			at = at.Add(RetryTimeout + RetryIdle)
			l.Check("/codex", "ai.test", at, nil) // ends the retry without a result
		}
		at = at.Add(RetryAfter[0] + RetryIdle)
		id = retry()
		if e, _, changed = l.Retried("/codex", "ai.test", bareClose, at, id); changed || e.Tries != 1 {
			t.Fatalf("a bare close after a %s result counted as the second in a row: %+v", between, e)
		}
		at = at.Add(RetryAfter[0] + RetryIdle)
		id = retry()
		if e, _, changed = l.Retried("/codex", "ai.test", Failure{Reason: audit.UpstreamResetAfterHello}, at, id); changed {
			t.Fatalf("server result: %+v", e) // and the row is empty again
		}
	}
}

// Only the result of the retry under way counts: not that of a retry whose
// entry was replaced, and not a late one of a retry that got no result in
// time.
func TestRetryStaleResult(t *testing.T) {
	without, with := func() bool { return false }, func() bool { return true }
	// The entry is replaced while its retry runs: a process with the
	// variables rejects the leaf too.
	l := &Learned{RetryHost: aiHost}
	t0 := time.Now()
	learn(t, l, "/py", "ai.test", t0)
	at := t0.Add(RetryAfter[0])
	_, id := l.Check("/py", "ai.test", at, without)
	if id == 0 {
		t.Fatal("no retry")
	}
	withVars := rejected
	withVars.Vars = true
	if e, ok := l.Strike("/py", "ai.test", withVars, at.Add(time.Second)); !ok || !e.Vars {
		t.Fatalf("not learned with the variables: %+v %v", e, ok)
	}
	if _, ok := l.Accepted("/py", "ai.test", at.Add(2*time.Second), without, 1, id); ok {
		t.Fatal("the retry of the replaced entry removed the new one")
	}
	if !l.Applies("/py", "ai.test", at.Add(3*time.Second), with) {
		t.Fatal("the new entry is gone")
	}
	// A push that brings an entry learned again elsewhere does the same.
	l = &Learned{RetryHost: aiHost}
	e := learn(t, l, "/py", "ai.test", t0)
	_, id = l.Check("/py", "ai.test", at, nil)
	e.Since = at.UnixMilli()
	l.Add([]Entry{e}, at)
	if _, ok := l.Accepted("/py", "ai.test", at.Add(time.Second), nil, 0, id); ok {
		t.Fatal("the retry of the entry that a push replaced removed the new one")
	}
	// The same entry again (the host's file follows this set): the retry stays.
	_, id = l.Check("/py", "ai.test", at.Add(2*RetryAfter[0]), nil)
	have := l.entries[key{"/py", "ai.test"}]
	l.Add([]Entry{have}, at.Add(2*RetryAfter[0]))
	l.Load([]Entry{have}, at.Add(2*RetryAfter[0]))
	if _, ok := l.Accepted("/py", "ai.test", at.Add(2*RetryAfter[0]), nil, 0, id); !ok {
		t.Fatal("a push of the same entry stopped its retry")
	}

	// Retry 1 gets no result in time; its late failure is not retry 2's.
	l = &Learned{RetryHost: aiHost}
	learn(t, l, "/codex", "ai.test", t0)
	_, first := l.Check("/codex", "ai.test", at, nil)
	at = at.Add(RetryTimeout + RetryIdle)
	l.Check("/codex", "ai.test", at, nil)
	at = at.Add(RetryAfter[0] + RetryIdle)
	_, second := l.Check("/codex", "ai.test", at, nil)
	if first == 0 || second == 0 || first == second {
		t.Fatalf("retries %d %d", first, second)
	}
	if _, ok, _ := l.Retried("/codex", "ai.test", rejected, at, first); ok {
		t.Fatal("the late failure of retry 1 counted for retry 2")
	}
	if _, ok := l.Accepted("/codex", "ai.test", at, nil, 0, first); ok {
		t.Fatal("the late acceptance of retry 1 ended the entry")
	}
	if _, ok := l.Accepted("/codex", "ai.test", at, nil, 0, second); !ok {
		t.Fatal("retry 2 did not end the entry")
	}
}

// A retry finds that the server wants a client certificate: the entry is of
// that kind from then on, and it is not retried.
func TestRetryClientCert(t *testing.T) {
	l := &Learned{RetryHost: aiHost}
	t0 := time.Now()
	learn(t, l, "/codex", "ai.test", t0)
	at := t0.Add(RetryAfter[0])
	_, id := l.Check("/codex", "ai.test", at, nil)
	e, ok, changed := l.Retried("/codex", "ai.test", Failure{Reason: audit.ClientCertRequested, Strikes: StrikesToLearn}, at, id)
	if !ok || !changed || e.Reason != audit.ClientCertRequested || e.Retry != 0 || e.Tries != 0 || e.Since != at.UnixMilli() {
		t.Fatalf("entry: %+v %v %v", e, ok, changed)
	}
	if got := ParseDetail(e.Detail()); got.Reason != audit.ClientCertRequested || got.Retry != 0 {
		t.Fatalf("detail %q: %+v", e.Detail(), got)
	}
	if b, r := l.Check("/codex", "ai.test", at.Add(24*time.Hour), nil); !b || r != 0 {
		t.Fatal("a client certificate entry was retried")
	}
	// Also for a process with the certificate variables.
	if !l.Applies("/codex", "ai.test", at.Add(time.Hour), func() bool { return true }) {
		t.Fatal("not bypassed with the variables")
	}
}
