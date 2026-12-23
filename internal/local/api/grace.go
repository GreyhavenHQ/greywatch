package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// The confirmation grace: after a confirmed change of the
// settings or of body capture (the Settings page), the app that made it can
// make more of them for confirmGrace without a new prompt. It proves that with
// a secret the confirmed request's answer carried (HeaderGrace): on Linux every
// program of the user reaches the API, so the time alone would open the
// settings to all of them.
//
// Some changes always ask: AI access, and what makes Greywatch record, keep or
// report less than before that confirmation and than what it confirmed
// (graceBase: so the user can undo what they just turned on, and turn off again
// what they just confirmed). Other confirmed changes (profiles, file rules, the
// agent list, body capture for one program) neither use nor start the grace.

// HeaderGrace carries the secret, in the answer to a confirmed change and in
// the app's later change requests.
const HeaderGrace = "X-Greywatch-Confirm-Grace"

// confirmGrace is how long one confirmation counts. Later changes in it do not
// make it longer.
const confirmGrace = 5 * time.Minute

// graceBase is what a later change is compared with: the state right before a
// confirmed change, and the state it made. A change that leaves at least what
// one of them has needs no prompt.
type graceBase struct {
	settings []store.Settings
	capture  [][]byte // layer files
}

// grace holds the secret of the last confirmed change.
type grace struct {
	mu     sync.Mutex
	secret string
	at     time.Time
	base   graceBase
}

// issue makes a new secret; the one before ends.
func (g *grace) issue(now time.Time, base graceBase) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "" // no grace: the next change asks
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.secret, g.at, g.base = base64.RawURLEncoding.EncodeToString(b), now, base
	return g.secret
}

// valid reports whether the secret counts now, and the state before its
// confirmation.
func (g *grace) valid(secret string, now time.Time) (graceBase, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.activeLocked(now) || subtle.ConstantTimeCompare([]byte(secret), []byte(g.secret)) != 1 {
		return graceBase{}, false
	}
	return g.base, true
}

// until is when the grace ends, in unix ms; 0: none is active.
func (g *grace) until(now time.Time) int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.activeLocked(now) {
		return 0
	}
	return g.at.Add(confirmGrace).UnixMilli()
}

func (g *grace) activeLocked(now time.Time) bool {
	if g.secret == "" {
		return false
	}
	// Both clocks: the monotonic one stands still while some systems
	// sleep, and the wall clock can be set back.
	wall := now.Round(0).Sub(g.at.Round(0))
	if now.Sub(g.at) >= confirmGrace || wall >= confirmGrace || wall < 0 {
		g.secret = ""
		return false
	}
	return true
}

func (g *grace) end() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.secret = ""
}

// graceState is the state now. Not called with layerMu held.
func (s *Server) graceState() graceBase {
	b := graceBase{settings: []store.Settings{s.cfg.Store.Settings()}}
	if s.cfg.LayerFile == "" {
		return b
	}
	s.layerMu.Lock()
	data, err := s.readLayer()
	s.layerMu.Unlock()
	if err == nil {
		b.capture = [][]byte{data}
	}
	return b
}

// startGrace is called when a change that mayGrace was saved, before the
// answer: it makes the secret if a prompt confirmed this request. settings or
// layer is the state it saved, the other one is nil.
func (s *Server) startGrace(w http.ResponseWriter, r *http.Request, settings *store.Settings, layer []byte) {
	p, _ := r.Context().Value(confirmKey{}).(*pendingConfirm)
	if p == nil || p.before == nil {
		return
	}
	b := *p.before
	if settings != nil {
		b.settings = append(b.settings, *settings)
	}
	if layer != nil {
		b.capture = append(b.capture, layer)
	}
	if secret := s.grace.issue(p.confirmedAt, b); secret != "" {
		w.Header().Set(HeaderGrace, secret)
	}
}

// settingsGrace reports whether the change from a to b may use the grace of a
// confirmation with these bases: each field leaves at least what a or one of
// the bases has. Each field is checked and then taken out of the comparison,
// so one that is not listed here makes the change ask.
func settingsGrace(bases []store.Settings, a, b store.Settings) bool {
	rest := a
	refs := append([]store.Settings{a}, bases...)
	// enough: ok holds against one of the references.
	enough := func(ok func(ref store.Settings) bool) bool { return slices.ContainsFunc(refs, ok) }
	kinds := map[string]bool{}
	for _, m := range []map[string]int{a.RetentionDays, b.RetentionDays} {
		for k := range m {
			kinds[k] = true
		}
	}
	for k := range kinds {
		// Kept shorter: days are deleted.
		v, ok := b.RetentionDays[k]
		if !ok || !enough(func(r store.Settings) bool { return !less(int64(r.RetentionDays[k]), int64(v)) }) {
			return false
		}
	}
	rest.RetentionDays = b.RetentionDays
	if !enough(func(r store.Settings) bool { return !less(r.DiskCapBytes, b.DiskCapBytes) }) {
		return false
	}
	rest.DiskCapBytes = b.DiskCapBytes
	// On: the unlock is asked besides (putSettings). Off: an index goes,
	// nothing that was recorded.
	rest.ConversationSearch = b.ConversationSearch
	for _, f := range []func(store.Settings) bool{
		func(s store.Settings) bool { return s.KeylogCapture },
		func(s store.Settings) bool { return s.CAEnvSession },
		func(s store.Settings) bool { return s.ScopeCheck },
	} {
		if !enough(func(r store.Settings) bool { return f(b) || !f(r) }) {
			return false
		}
	}
	rest.KeylogCapture, rest.CAEnvSession, rest.ScopeCheck = b.KeylogCapture, b.CAEnvSession, b.ScopeCheck
	// A longer list is fewer alerts or flags.
	if !enough(func(r store.Settings) bool { return subset(b.PQIgnoreHosts, r.PQIgnoreHosts) }) ||
		!enough(func(r store.Settings) bool { return subset(b.ScopeAllowed, r.ScopeAllowed) }) {
		return false
	}
	rest.PQIgnoreHosts, rest.ScopeAllowed = b.PQIgnoreHosts, b.ScopeAllowed
	// AIAccess, AIContent and AIMonthlyTokenCap are not here: they ask.
	return reflect.DeepEqual(rest, b)
}

// less reports whether the limit new keeps less than old; 0 is no limit.
func less(old, new int64) bool { return new != 0 && (old == 0 || new < old) }

func subset(a, b []string) bool {
	return !slices.ContainsFunc(a, func(s string) bool { return !slices.Contains(b, s) })
}

// endGrace is grace.end (the "Ask again now" link): the next change asks. The
// lock does it too, but the app shows that only while content is unlocked.
func (s *Server) endGrace(w http.ResponseWriter, _ *http.Request) {
	s.grace.end()
	w.WriteHeader(http.StatusNoContent)
}
