// Package bypass is the learned MITM bypass: when an
// app rejects the MITM leaf (it pins its certificate, or its runtime does not
// trust our CA) or the server asks for a client certificate we cannot
// forward, the endpoint stops intercepting that (program, host) and relays
// it. Every step is audited.
package bypass

import (
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
)

// Learning rules.
const (
	// TTL: a learned entry expires, so an app update that stops pinning is
	// captured again.
	TTL = 7 * 24 * time.Hour
	// StrikeWindow and StrikesToLearn: a clear signal (a certificate alert, a
	// client-certificate request) learns at once; a bare close during the
	// handshake needs StrikesToLearn of them within StrikeWindow, because a
	// client can also give up for unrelated reasons.
	StrikeWindow   = 10 * time.Minute
	StrikesToLearn = 2
	// MaxEntries bounds one learned set: random host names must not grow
	// it (and its file) without end.
	MaxEntries = 512
	// MaxPending bounds the (program, host) pairs with pending strikes, so
	// random host names cannot grow the strikes map without end.
	MaxPending = 4096
)

// Program is the learned-bypass key of a process: an entry learned from one
// process applies to the processes with the same key.
//
//   - A team-signed program whose signature verified (teamVerified, macOS)
//     is keyed "team:<TeamID>:<SigningID>": only code signed by that team
//     matches it.
//   - Any other program (ad-hoc, platform, unsigned or not verified on
//     macOS; every program elsewhere) is keyed by its path. A signing ID alone is never
//     the key: any ad-hoc binary can claim any signing ID.
//
// An interpreter's script is added (" script:<Script>"), so the failure of
// one script does not bypass every script that interpreter runs. "" (no
// learning, no bypass) when there is nothing to key on.
func Program(id engine.Identity, teamVerified bool) string {
	var p string
	switch {
	case teamVerified && id.TeamID != "" && id.SigningID != "":
		p = "team:" + id.TeamID + ":" + id.SigningID
	case id.Path != "":
		p = id.Path
	default:
		return ""
	}
	if id.Script != "" {
		p += " script:" + id.Script
	}
	return p
}

// Failure is a classified handshake failure.
type Failure struct {
	Reason audit.Reason
	Detail string
	// Strikes counts toward learning: StrikesToLearn learns at once; 0 means
	// the failure says nothing about interception.
	Strikes int
	// Vars: the process had Greywatch's certificate variables (Entry.Vars).
	Vars bool
}

// certAlerts are client alerts that mean "I do not accept this certificate".
var certAlerts = []string{
	"bad certificate", "unsupported certificate", "certificate revoked", "certificate expired",
	"certificate unknown", "unknown certificate authority", "access denied",
}

// Classify maps a TLS failure reported by the MITM ("client": our leaf
// toward the app; "upstream": our handshake toward the server).
func Classify(side string, err error) Failure {
	msg := err.Error()
	alert := ""
	if i := strings.Index(msg, "remote error: tls: "); i >= 0 {
		alert = msg[i+len("remote error: tls: "):]
	}
	closed := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, net.ErrClosed)
	switch side {
	case "client":
		for _, a := range certAlerts {
			if alert == a {
				reason := audit.ClientAlert
				if a == "unknown certificate authority" {
					reason = audit.CAUntrusted
				}
				return Failure{Reason: reason, Detail: "client rejected the MITM leaf: " + alert, Strikes: StrikesToLearn}
			}
		}
		if closed {
			return Failure{Reason: audit.ClientAlert, Detail: "client closed the connection during or right after the MITM handshake", Strikes: 1}
		}
		// OpenSSL (Python, curl) sends its alert for a rejected leaf before
		// it switches to the handshake keys; Go cannot decrypt it and
		// reports "bad record MAC". One strike: rarely it is corruption.
		if strings.Contains(msg, "bad record MAC") {
			return Failure{Reason: audit.ClientAlert, Detail: "client sent an unreadable alert during the MITM handshake (OpenSSL rejecting the leaf): " + msg, Strikes: 1}
		}
		return Failure{Reason: audit.ClientAlert, Detail: msg}
	case "upstream":
		if alert == "certificate required" || strings.Contains(msg, "client certificate") {
			return Failure{Reason: audit.ClientCertRequested, Detail: "server requires a client certificate: " + msg, Strikes: StrikesToLearn}
		}
		if closed {
			return Failure{Reason: audit.UpstreamResetAfterHello, Detail: msg}
		}
		return Failure{Reason: audit.UpstreamResetAfterHello, Detail: msg}
	}
	return Failure{Reason: audit.ClientAlert, Detail: msg}
}

// Entry is one learned (program, host).
type Entry struct {
	Exe    string       `json:"exe"`
	Host   string       `json:"host"`
	Since  int64        `json:"since"` // unix ms
	Reason audit.Reason `json:"reason"`
	// Vars: the program rejected our leaf although its process had
	// Greywatch's certificate variables (SSL_CERT_FILE or
	// REQUESTS_CA_BUNDLE). Without it, a process of
	// the program that has them is tried again (Applies).
	Vars bool `json:"vars,omitempty"`
}

// rejected: the client refused our leaf. Else the server wants a client
// certificate, which no variable changes.
func (e Entry) rejected() bool { return e.Reason != audit.ClientCertRequested }

// withVars ends the audit detail of an entry with Vars.
const withVars = " (with the certificate variables)"

// Detail is the audit text of a newly learned entry; ParseDetail reads it (the
// macOS host gets entries as audit events).
func (e Entry) Detail() string {
	d := "learned: " + string(e.Reason)
	if e.Vars {
		d += withVars
	}
	return d
}

// ParseDetail returns the reason and Vars of a Detail.
func ParseDetail(d string) (reason audit.Reason, vars bool) {
	d, vars = strings.CutSuffix(d, withVars)
	return audit.Reason(strings.TrimPrefix(d, "learned: ")), vars
}

type key struct{ exe, host string }

// strikeKey keeps the strikes of processes with and without the variables
// apart: one kind says nothing about the other.
type strikeKey struct {
	key
	vars bool
}

// Learned is the set of learned bypasses plus pending strikes.
type Learned struct {
	mu      sync.Mutex
	entries map[key]Entry
	strikes map[strikeKey][]time.Time
}

// Has reports whether (exe, host) is bypassed now.
func (l *Learned) Has(exe, host string, now time.Time) bool {
	return l.Applies(exe, host, now, nil)
}

// Applies is Has for one process of exe. hasVars tells whether it has
// Greywatch's certificate variables; it is asked only when that matters. A
// program learned without them can accept our leaf with them, so such a
// process is tried; the others stay bypassed. nil: the platform cannot tell.
func (l *Learned) Applies(exe, host string, now time.Time, hasVars func() bool) bool {
	l.mu.Lock()
	e, ok := l.entries[key{exe, host}]
	if ok && now.Sub(time.UnixMilli(e.Since)) > TTL {
		delete(l.entries, key{exe, host})
		ok = false
	}
	l.mu.Unlock()
	if !ok {
		return false
	}
	return hasVars == nil || e.Vars || !e.rejected() || !hasVars()
}

// Strike records a failure; it returns the new entry when this strike
// learns the bypass.
func (l *Learned) Strike(exe, host string, f Failure, now time.Time) (Entry, bool) {
	if f.Strikes <= 0 || exe == "" || host == "" {
		return Entry{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries == nil {
		l.entries, l.strikes = map[key]Entry{}, map[strikeKey][]time.Time{}
	}
	k := strikeKey{key{exe, host}, f.Vars}
	if have, ok := l.entries[k.key]; ok {
		// Learned without the variables, and now it failed with them.
		if have.Vars || !f.Vars || !have.rejected() {
			return Entry{}, false
		}
	} else if len(l.entries) >= MaxEntries {
		return Entry{}, false
	}
	if _, ok := l.strikes[k]; !ok && len(l.strikes) >= MaxPending {
		l.pruneStrikes(now)
		if len(l.strikes) >= MaxPending {
			// Full of live strikes: do not learn (the flow stays
			// intercepted) rather than grow the map.
			return Entry{}, false
		}
	}
	var recent []time.Time
	for _, t := range l.strikes[k] {
		if now.Sub(t) <= StrikeWindow {
			recent = append(recent, t)
		}
	}
	for i := 0; i < f.Strikes; i++ {
		recent = append(recent, now)
	}
	if len(recent) < StrikesToLearn {
		l.strikes[k] = recent
		return Entry{}, false
	}
	delete(l.strikes, k)
	e := Entry{Exe: exe, Host: host, Since: now.UnixMilli(), Reason: f.Reason, Vars: f.Vars}
	l.entries[k.key] = e
	return e, true
}

// pruneStrikes drops the pairs whose strikes are all outside the window.
// l.mu is held.
func (l *Learned) pruneStrikes(now time.Time) {
	for k, ts := range l.strikes {
		if len(ts) == 0 || now.Sub(ts[len(ts)-1]) > StrikeWindow {
			delete(l.strikes, k)
		}
	}
}

// Add merges entries into the set without clearing it (another user's push
// must not drop this user's entries); expired ones are skipped, and so is one
// older than what is here.
func (l *Learned) Add(entries []Entry, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries == nil {
		l.entries, l.strikes = map[key]Entry{}, map[strikeKey][]time.Time{}
	}
	for _, e := range entries {
		if old, ok := l.entries[key{e.Exe, e.Host}]; ok && old.Since > e.Since {
			continue
		}
		if now.Sub(time.UnixMilli(e.Since)) <= TTL && e.Exe != "" && e.Host != "" {
			l.entries[key{e.Exe, e.Host}] = e
		}
	}
}

// Load replaces the learned entries (from the host's file); expired ones are
// dropped.
func (l *Learned) Load(entries []Entry, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries, l.strikes = map[key]Entry{}, map[strikeKey][]time.Time{}
	for _, e := range entries {
		if now.Sub(time.UnixMilli(e.Since)) <= TTL && e.Exe != "" && e.Host != "" {
			l.entries[key{e.Exe, e.Host}] = e
		}
	}
}

// Merge adds entries (newest wins) and drops expired ones; for the host's
// persisted file.
func Merge(have []Entry, add []Entry, now time.Time) []Entry {
	m := map[key]Entry{}
	for _, e := range append(append([]Entry(nil), have...), add...) {
		if now.Sub(time.UnixMilli(e.Since)) > TTL {
			continue
		}
		if old, ok := m[key{e.Exe, e.Host}]; !ok || e.Since > old.Since {
			m[key{e.Exe, e.Host}] = e
		}
	}
	out := make([]Entry, 0, len(m))
	for _, e := range m {
		out = append(out, e)
	}
	return out
}
