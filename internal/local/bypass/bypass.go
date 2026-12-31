// Package bypass is the learned MITM bypass: when an
// app rejects the MITM leaf (it pins its certificate, or its runtime does not
// trust our CA) or the server asks for a client certificate we cannot
// forward, the endpoint stops intercepting that (program, host) and relays
// it. Every step is audited.
package bypass

import (
	"errors"
	"fmt"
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

// Retry rules. A learned entry can be wrong (two connections that closed for
// another reason) or become wrong (an app update, a certificate that is
// trusted now), and for TTL the traffic of that program to that host is not
// read. For the hosts where that matters most (Learned.RetryHost: the AI
// hosts), one connection is intercepted again from time to time: when the
// program accepts our leaf the entry is removed; when it rejects it again,
// that one connection fails (the program connects again, to the bypass) and
// the next retry comes later.
var (
	// RetryAfter is the time from learning to the first retry, and then
	// from each failed retry to the next one; the last value repeats.
	RetryAfter = []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour, 4 * time.Hour, 24 * time.Hour}
)

const (
	// RetryIdle: a retry takes the first connection after the program had
	// none to that host for this long (the start of new work, not a
	// connection in a burst of them).
	RetryIdle = 30 * time.Second
	// RetryOverdue: a program that is never idle for RetryIdle (an agent in
	// a loop) would never be retried. A retry that is due for this long
	// takes the next connection, idle or not.
	RetryOverdue = 10 * time.Minute
	// RetryTimeout: a retry with no result after this long (the connection
	// sent nothing and failed in no way that says something) is over: a
	// result that comes later is not its result, and the next retry is due
	// RetryAfter[0] after this time (Learned.expire).
	RetryTimeout = time.Minute
)

// A program that just accepted our leaf does not reject it. A bare close
// during or right after the handshake is a weak signal (Failure.Strikes
// below StrikesToLearn): a client that checks the certificate without an
// alert closes so, and so does one that cancels a request, drops a spare
// connection or exits. Two of them learned a bypass for a program that
// accepted our leaf on its other connections. So a weak signal does not
// count for AcceptedFor after the program sent data on an intercepted
// connection to the same host. A certificate alert still learns at once.
const (
	AcceptedFor = time.Hour
	// acceptedEvery: an acceptance is recorded at most this often per
	// program and host (recording asks for the process's variables).
	acceptedEvery = time.Minute
)

// retryAfter is the wait after tries failed retries.
func retryAfter(tries int) time.Duration {
	return RetryAfter[min(max(tries, 0), len(RetryAfter)-1)]
}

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
	// Retry (unix ms): when a connection of this entry is next intercepted
	// again (Learned.Check); 0: this entry is not retried. Tries counts the
	// retries the program rejected.
	Retry int64 `json:"retry,omitempty"`
	Tries int   `json:"tries,omitempty"`
}

// rejected: the client refused our leaf. Else the server wants a client
// certificate, which no variable changes.
func (e Entry) rejected() bool { return e.Reason != audit.ClientCertRequested }

// withVars ends the audit detail of an entry with Vars.
const withVars = " (with the certificate variables)"

// Detail is the audit text of a learned entry (new, or after a failed
// retry); ParseDetail reads it (the macOS host gets entries as audit events).
// The retry state is at the end: "learned: client_alert [retry 2 at
// 1798402550359]" (the tries, then the time of the next one in unix ms).
func (e Entry) Detail() string {
	d := "learned: " + string(e.Reason)
	if e.Vars {
		d += withVars
	}
	if e.Retry != 0 {
		d += fmt.Sprintf(" [retry %d at %d]", e.Tries, e.Retry)
	}
	return d
}

// ParseDetail returns the fields of an entry that its Detail holds: Reason,
// Vars, Tries and Retry.
func ParseDetail(d string) Entry {
	var e Entry
	if i := strings.LastIndex(d, " [retry "); i >= 0 && strings.HasSuffix(d, "]") {
		if _, err := fmt.Sscanf(d[i:], " [retry %d at %d]", &e.Tries, &e.Retry); err == nil {
			d = d[:i]
		} else {
			e.Tries, e.Retry = 0, 0
		}
	}
	d, e.Vars = strings.CutSuffix(d, withVars)
	e.Reason = audit.Reason(strings.TrimPrefix(d, "learned: "))
	return e
}

// EndedDetail is the audit text of an entry that a retry removed (code
// CodeEnded on bypass_learned).
const EndedDetail = "ended: the program accepted interception again"

// EndedAt is EndedDetail with the time the entry was removed (unix ms);
// ParseEnded reads it (0: the detail has none). Who removes the stored
// entry needs it: a stored entry that was learned at or after that time is
// a new one (Without).
func EndedAt(at time.Time) string { return fmt.Sprintf("%s [at %d]", EndedDetail, at.UnixMilli()) }

func ParseEnded(d string) int64 {
	var at int64
	if i := strings.LastIndex(d, " [at "); i >= 0 && strings.HasSuffix(d, "]") {
		if _, err := fmt.Sscanf(d[i:], " [at %d]", &at); err != nil {
			return 0
		}
	}
	return at
}

// Codes of a bypass_learned audit event that changes the learned set (code
// 0: a flow that was relayed because of an entry).
const (
	CodeLearned = 1 // a new entry (Detail)
	CodeEnded   = 2 // the entry is removed (EndedDetail)
	CodeRetried = 3 // the entry's state after a retry that the program rejected (Detail)
)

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
	// RetryHost says for which hosts an entry is retried (the AI hosts);
	// nil: none. Set it before the set is used.
	RetryHost func(host string) bool
	// run is what is known of an entry in this process only: its last
	// connection, and the retry under way.
	run map[key]runState
	// ended: when a retry removed an entry (unix ms); Add skips an entry
	// learned before that. Emptied at MaxEntries.
	ended map[key]int64
	// accepted: when a process of the program last sent data on an
	// intercepted connection to the host, apart for processes with and
	// without the certificate variables (as the strikes); acceptedAt: the
	// last time it was recorded for one process (which state a process has
	// is what the slow question tells). Emptied at MaxPending.
	accepted   map[strikeKey]time.Time
	acceptedAt map[procKey]time.Time
	// seq numbers the retries (Check).
	seq uint64
}

// procKey is one process of a program for a host; proc 0: not known.
type procKey struct {
	key
	proc int
}

type runState struct {
	last     time.Time // the last connection of the entry
	retrying time.Time // the start of the retry under way (zero: none)
	id       uint64    // the retry under way: only its result counts
	weak     int       // retries in a row that failed with a weak signal
}

// stop ends the retry under way with no result: what it tested is gone or
// replaced, so its result says nothing of the entry that is there now.
// l.mu is held.
func (l *Learned) stop(k key) {
	if r, ok := l.run[k]; ok {
		r.retrying, r.id, r.weak = time.Time{}, 0, 0
		l.run[k] = r
	}
}

// expire ends the retry under way of k when it has no result RetryTimeout
// after its start: that is not a failure of the program. The next retry is
// due RetryAfter[0] after the timeout, whenever this is called (the next
// connection can be much later). It also ends a row of weak failures.
// l.mu is held.
func (l *Learned) expire(k key, now time.Time) {
	r, ok := l.run[k]
	if !ok || r.retrying.IsZero() || now.Sub(r.retrying) < RetryTimeout {
		return
	}
	over := r.retrying.Add(RetryTimeout)
	r.retrying, r.id, r.weak = time.Time{}, 0, 0
	l.run[k] = r
	if e, ok := l.entries[k]; ok {
		e.Retry = over.Add(retryAfter(0)).UnixMilli()
		l.entries[k] = e
	}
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
		delete(l.run, key{exe, host})
		ok = false
	}
	l.mu.Unlock()
	if !ok {
		return false
	}
	return hasVars == nil || e.Vars || !e.rejected() || !hasVars()
}

// retryDue is when entry e is next retried; ok false: never. An entry
// learned before retries existed (Retry 0) is due RetryAfter[0] after it was
// learned. l.mu is held.
func (l *Learned) retryDue(e Entry) (time.Time, bool) {
	if !e.rejected() || l.RetryHost == nil || !l.RetryHost(e.Host) {
		return time.Time{}, false
	}
	if e.Retry != 0 {
		return time.UnixMilli(e.Retry), true
	}
	return time.UnixMilli(e.Since).Add(retryAfter(e.Tries)), true
}

// Check is Applies for a new connection that can be a retry: one whose
// result the caller reports with Accepted or Retried (a TCP flow under the
// MITM). retry not 0: the entry stands, but this connection is intercepted
// to test it (bypassed is then false); the caller gives the number back with
// the result, so that only this retry's result counts. One retry runs at a
// time per entry.
func (l *Learned) Check(exe, host string, now time.Time, hasVars func() bool) (bypassed bool, retry uint64) {
	if !l.Applies(exe, host, now, hasVars) {
		return false, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	k := key{exe, host}
	if _, ok := l.entries[k]; !ok {
		return false, 0 // removed since Applies
	}
	if l.run == nil {
		l.run = map[key]runState{}
	}
	l.expire(k, now)
	e, r := l.entries[k], l.run[k]
	idle := r.last.IsZero() || now.Sub(r.last) >= RetryIdle
	r.last = now
	due, can := l.retryDue(e)
	if can && r.retrying.IsZero() && !now.Before(due) && (idle || now.Sub(due) >= RetryOverdue) {
		l.seq++
		r.retrying, r.id = now, l.seq
		l.run[k] = r
		return false, r.id
	}
	l.run[k] = r
	return true, 0
}

// Accepted reports that a process of exe sent data on an intercepted
// connection to host: it accepted our leaf. hasVars tells whether the
// process has Greywatch's certificate variables (nil: the platform cannot
// tell); it is asked at most once per acceptedEvery for one process (proc:
// its pid, 0 when not known), because processes of one program can differ
// in it. retry: the number of the retry that the connection was (Check), or
// 0; when that retry is still the one under way, the entry is removed and
// returned (ok true).
func (l *Learned) Accepted(exe, host string, now time.Time, hasVars func() bool, proc int, retry uint64) (Entry, bool) {
	if exe == "" || host == "" {
		return Entry{}, false
	}
	k := key{exe, host}
	pk := procKey{k, proc}
	l.mu.Lock()
	at, ok := l.acceptedAt[pk]
	record := !ok || now.Sub(at) >= acceptedEvery || now.Before(at)
	if record {
		if l.accepted == nil || len(l.accepted) >= MaxPending || len(l.acceptedAt) >= MaxPending {
			l.accepted, l.acceptedAt = map[strikeKey]time.Time{}, map[procKey]time.Time{}
		}
		l.acceptedAt[pk] = now
	}
	l.mu.Unlock()
	if record {
		vars := hasVars != nil && hasVars() // can be slow: not under l.mu
		l.mu.Lock()
		if l.accepted != nil {
			l.accepted[strikeKey{k, vars}] = now
		}
		l.mu.Unlock()
	}
	if retry == 0 {
		return Entry{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expire(k, now)
	e, ok := l.entries[k]
	if r := l.run[k]; !ok || r.retrying.IsZero() || r.id != retry {
		return Entry{}, false
	}
	delete(l.entries, k)
	delete(l.run, k)
	for _, vars := range []bool{false, true} {
		delete(l.strikes, strikeKey{k, vars})
	}
	if l.ended == nil || len(l.ended) >= MaxEntries {
		l.ended = map[key]int64{}
	}
	l.ended[k] = now.UnixMilli()
	return e, true
}

// Retried reports the failure of the connection of retry number retry
// (Check); retried false when that retry is not the one under way (the
// failure is then a Strike).
//
//   - The server wants a client certificate: the entry gets that reason and
//     is not retried again (no variable and no trust changes it). changed
//     is true.
//   - The program rejected our leaf: a certificate alert, or the second
//     weak signal in a row (a bare close can also be a request that the
//     program dropped, so one is not enough). The entry counts the try,
//     its next retry moves further away, and it is learned again as of
//     now (its TTL starts again). changed is true: the caller persists
//     the returned entry.
//   - Any other failure (the first weak signal, the server): it says
//     nothing, and the next retry comes after RetryAfter[0]. That is kept
//     in this process only. A failure with no signal ends a row of weak
//     ones.
func (l *Learned) Retried(exe, host string, f Failure, now time.Time, retry uint64) (e Entry, retried, changed bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := key{exe, host}
	l.expire(k, now)
	e, ok := l.entries[k]
	r := l.run[k]
	if !ok || retry == 0 || r.retrying.IsZero() || r.id != retry {
		return Entry{}, false, false
	}
	r.retrying, r.id = time.Time{}, 0
	strong := f.Strikes >= StrikesToLearn
	if strong || f.Strikes <= 0 {
		r.weak = 0
	} else {
		r.weak++
	}
	if strong && f.Reason == audit.ClientCertRequested {
		e.Reason, e.Since, e.Retry = f.Reason, now.UnixMilli(), 0
		changed = true
	} else if strong || r.weak >= StrikesToLearn {
		r.weak = 0
		e.Tries++
		e.Since = now.UnixMilli()
		e.Retry = now.Add(retryAfter(e.Tries)).UnixMilli()
		if f.Vars {
			e.Vars = true // it rejects our leaf with the variables too
		}
		changed = true
	} else {
		e.Retry = now.Add(retryAfter(0)).UnixMilli()
	}
	l.run[k] = r
	l.entries[k] = e
	return e, true, changed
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
	// A weak signal from a program that just accepted our leaf: not a
	// rejection.
	if at, ok := l.accepted[k]; ok && f.Strikes < StrikesToLearn && now.Sub(at) < AcceptedFor && !now.Before(at) {
		return Entry{}, false
	}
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
	if _, ok := l.retryDue(e); ok {
		e.Retry = now.Add(retryAfter(0)).UnixMilli()
	}
	l.stop(k.key) // a retry of the entry that this one replaces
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
		if old, ok := l.entries[key{e.Exe, e.Host}]; ok && !newer(e, old) {
			continue
		}
		// An entry that a retry removed here: the host's file can still
		// have it (it follows the audit events).
		if since, ok := l.ended[key{e.Exe, e.Host}]; ok && e.Since <= since {
			continue
		}
		if now.Sub(time.UnixMilli(e.Since)) <= TTL && e.Exe != "" && e.Host != "" {
			if old, ok := l.entries[key{e.Exe, e.Host}]; ok && old.Since != e.Since {
				l.stop(key{e.Exe, e.Host}) // learned again elsewhere: not what the retry tests
			}
			l.entries[key{e.Exe, e.Host}] = e
		}
	}
}

// newer reports whether e replaces old, an entry of the same program and
// host: learned later, or the same entry after more retries.
func newer(e, old Entry) bool {
	if e.Since != old.Since {
		return e.Since > old.Since
	}
	if e.Tries != old.Tries {
		return e.Tries > old.Tries
	}
	return e.Retry > old.Retry
}

// Load replaces the learned entries (from the host's file); expired ones are
// dropped.
func (l *Learned) Load(entries []Entry, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	old := l.entries
	l.entries, l.strikes = map[key]Entry{}, map[strikeKey][]time.Time{}
	for _, e := range entries {
		if now.Sub(time.UnixMilli(e.Since)) <= TTL && e.Exe != "" && e.Host != "" {
			l.entries[key{e.Exe, e.Host}] = e
		}
	}
	// A retry tests the entry that was there when it started; an entry
	// that is gone keeps no state.
	for k := range l.run {
		if e, ok := l.entries[k]; !ok {
			delete(l.run, k)
		} else if e.Since != old[k].Since {
			l.stop(k)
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
		if old, ok := m[key{e.Exe, e.Host}]; !ok || newer(e, old) {
			m[key{e.Exe, e.Host}] = e
		}
	}
	out := make([]Entry, 0, len(m))
	for _, e := range m {
		out = append(out, e)
	}
	return out
}

// Without is entries without the entry of (exe, host) that was learned
// before before (unix ms; 0: whenever). A removal can come after a new
// entry of the pair was learned and stored: that one stays.
func Without(entries []Entry, exe, host string, before int64) []Entry {
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		if e.Exe != exe || e.Host != host || (before > 0 && e.Since >= before) {
			out = append(out, e)
		}
	}
	return out
}
