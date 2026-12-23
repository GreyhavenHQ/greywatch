package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// Change confirmation: every route that changes what
// Greywatch records or keeps (the profiles file, body capture, file rules,
// the settings) asks the user to confirm with their password first, so
// another program of the user cannot change it through the API. The host
// runs the check (Config.Confirm): macOS Touch ID or the password, Linux
// polkit (auth_self, no keep).
//
// A handler validates its request first and calls s.confirmed before it
// changes anything: a request that fails asks for nothing. The layer
// editors check under layerMu, confirm without it (a prompt must not hold
// the reads), then edit again under it.

// ConfirmCall is one change to confirm.
type ConfirmCall struct {
	// Route is the route pattern ("PUT /v1/profiles").
	Route string
	// Reason completes "Greywatch is trying to …" (macOS) and names the
	// change.
	Reason string
	// Detail says what this change does, in a few words ("conversation
	// search on", "program card claude-code"); "" when the route has none.
	// The prompt shows it (a change queued by another
	// program must not look like a retry of the user's own).
	Detail string
	// Grace: the confirmation also counts for later changes of the same
	// program for a few minutes (grace.go). A host whose callers are not
	// only Greywatch's programs says so in its prompt.
	Grace bool
}

// confirmRoutes are the routes that need a confirmation, with the prompt's
// reason.
var confirmRoutes = map[string]string{
	"PUT /v1/settings":               "change the Greywatch settings",
	"PUT /v1/profiles":               "change your Greywatch profiles",
	"PUT /v1/capture":                "change what Greywatch records",
	"POST /v1/capture/app":           "record the request and response bodies of a program",
	"PUT /v1/rules/all":              "change the file rules for all programs",
	"POST /v1/rules/programs":        "add file rules for a program",
	"PUT /v1/rules/programs/{id}":    "change the file rules of a program",
	"DELETE /v1/rules/programs/{id}": "remove the file rules of a program",
	// The list decides which changes are flags (own state, scope flags), so a program must not change it unseen.
	"PUT /v1/agents": "change the AI agent list",
}

// noConfirmRoutes are the other routes that are not GET, and why they need
// no confirmation (TestEveryWriteRouteIsListed keeps both lists complete).
var noConfirmRoutes = map[string]string{
	"POST /v1/rules/preview":        "computes a preview, writes nothing",
	"POST /v1/lock":                 "locks content: safer",
	"POST /v1/grace/end":            "the next change asks again: safer",
	"POST /v1/open":                 "is the unlock check itself",
	"POST /v1/ai/app-ticket":        "a one-time ticket for the app's own run",
	"POST /v1/ai/runs":              "the helper's own run records",
	"PUT /v1/ai/runs/{id}":          "the helper's own run records",
	"POST /v1/ai/runs/{id}/cancel":  "stops a run",
	"POST /v1/ai/threads/{id}/runs": "links a run to a chat",
}

// maxConfirmBody bounds a change's body: the largest route's (a profiles
// file).
const maxConfirmBody = profile.MaxFileBytes + 1024

type confirmKey struct{}

// pendingConfirm is a change request read by withConfirm.
type pendingConfirm struct {
	route, reason string
	grace         string // HeaderGrace

	// Set by confirmedOr: before and confirmedAt when a prompt confirmed a
	// change that starts the grace (startGrace); graced when none was needed.
	before      *graceBase
	confirmedAt time.Time
	graced      bool

	// For the change record (recordChange), set by confirmedOr: the change's
	// detail, and how the request passed (passed) or why it did not
	// (refused). Both empty: the request asked for nothing, or it is not
	// finished (a proof is needed first).
	detail, passed, refused string
	// exe is the program that sent the request (peerExe), read before the
	// handler runs: the prompt can take long, and the program could become
	// another one in that time (exec keeps the pid).
	exe string
	// partial: the handler answered an error, but a part of the change is
	// in force (settings.put: the settings are saved and the search index
	// was not emptied).
	partial bool
}

// withConfirm reads the body of a change route (bounded) and gives the
// handler the same bytes. After the handler it writes the change record.
func (s *Server) withConfirm(route, reason string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxConfirmBody))
		if err != nil {
			fail(w, http.StatusRequestEntityTooLarge, "bad_request", err)
			return
		}
		_ = r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(body))
		p := &pendingConfirm{route: route, reason: reason, grace: r.Header.Get(HeaderGrace)}
		p.exe = peerExe(ConnFrom(r.Context()))
		sw := &statusWriter{ResponseWriter: w}
		h(sw, r.WithContext(context.WithValue(r.Context(), confirmKey{}, p)))
		s.recordChange(p, sw.status)
	}
}

// statusWriter keeps the status a handler answered.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap gives http.ResponseController the writer below.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// recordChange writes the audit record of a change request (audit.KindChange):
// applied, refused by the user, or confirmed and then failed. A request that
// asked for nothing (a bad request, no change) leaves no record. The record
// has metadata only: the route, the prompt's text (what the user saw) and
// the program that asked. It is written after the answer is decided, so a
// failure to write it does not undo the change.
func (s *Server) recordChange(p *pendingConfirm, status int) {
	if p.passed == "" && p.refused == "" {
		return
	}
	text := ConfirmCall{Reason: p.reason, Detail: p.detail}.Text()
	e := audit.Event{TS: s.cfg.Now().UnixMilli(), Path: p.route, Exe: p.exe}
	switch {
	case p.refused != "":
		e.Reason, e.Detail = audit.ChangeRefused, text+"; "+p.refused
	case status == 0 || (status >= 200 && status < 300):
		e.Reason, e.Detail = audit.ChangeApplied, text+"; "+p.passed
	case p.partial:
		e.Reason, e.Code = audit.ChangeApplied, int64(status)
		e.Detail = text + "; " + p.passed + "; applied in part: the API answered an error"
	default:
		e.Reason, e.Code, e.Detail = audit.ChangeFailed, int64(status), text+"; "+p.passed
	}
	s.writeChange(e)
}

// recordAIChange records a change request of an AI helper, which the AI
// gate refuses before any handler (ai.go): an agent that tries to change
// what Greywatch records belongs in the change record, not only in the AI
// call log. why is the gate's reason.
func (s *Server) recordAIChange(r *http.Request, pattern, client, why string) {
	reason, ok := confirmRoutes[pattern]
	if !ok {
		return
	}
	if len(client) > 64 {
		client = client[:64]
	}
	detail := reason + "; AI request"
	if client != "" {
		detail += " (" + client + ")"
	}
	s.writeChange(audit.Event{
		TS: s.cfg.Now().UnixMilli(), Reason: audit.ChangeRefused, Path: pattern,
		Exe: peerExe(ConnFrom(r.Context())), Detail: detail + ": " + why,
	})
}

// Change records wait for the writer's queue this long, in this many tries.
const (
	changeAuditTries = 10
	changeAuditWait  = 500 * time.Millisecond
)

// writeChange stores a change record. With a writer it goes through its
// queue: the day file has one writer (its string cache has no lock), so the
// store is not written directly beside it. A full queue (much file
// activity) drops the event, so it is tried again for a few seconds, in the
// background: the answer does not wait. After that only the writer's own
// queue_full count shows the loss.
func (s *Server) writeChange(e audit.Event) {
	if s.cfg.Writer == nil {
		_ = s.cfg.Store.WriteAudit([]audit.Event{e})
		return
	}
	try := func() bool { return s.cfg.Writer.Audit(e) }
	if try() {
		return
	}
	go retry(try, changeAuditTries, changeAuditWait)
}

// retry calls try until it reports true, at most n times, wait apart.
func retry(try func() bool, n int, wait time.Duration) bool {
	for range n {
		time.Sleep(wait)
		if try() {
			return true
		}
	}
	return false
}

// confirmed asks the host to confirm the request's change and answers the
// refusal; true means go on. A route without withConfirm is refused (fail
// closed: a route must not change anything unconfirmed by mistake).
func (s *Server) confirmed(w http.ResponseWriter, r *http.Request, detail string) bool {
	return s.confirmedOr(w, r, detail, nil)
}

// confirmedOr is confirmed, but a confirmation the same app made a short time
// ago is enough when mayGrace allows this change after it (grace.go); it gets
// the state before that confirmation. nil: never.
func (s *Server) confirmedOr(w http.ResponseWriter, r *http.Request, detail string, mayGrace func(graceBase) bool) bool {
	p, _ := r.Context().Value(confirmKey{}).(*pendingConfirm)
	if p == nil {
		fail(w, http.StatusInternalServerError, "internal", errors.New("route is not set up for confirmation"))
		return false
	}
	if isAI(r) { // the AI gate refuses these routes first; never confirm one
		fail(w, http.StatusForbidden, "ai_forbidden", errors.New("this route is not open to AI requests"))
		return false
	}
	p.detail = detail
	if s.cfg.Confirm == nil {
		p.passed = "this host asks for no confirmation"
		return true
	}
	if mayGrace != nil && p.grace != "" {
		if base, ok := s.grace.valid(p.grace, s.cfg.Now()); ok && mayGrace(base) {
			p.graced = true
			p.passed = "no prompt: a confirmation of the same program a short time before counts"
			return true
		}
	}
	c := ConfirmCall{Route: p.route, Reason: p.reason, Detail: detail, Grace: mayGrace != nil}
	err := s.cfg.Confirm(r.Context(), c)
	if err == nil {
		p.passed = "confirmed by the user"
		if mayGrace != nil {
			b := s.graceState()
			p.before, p.confirmedAt = &b, s.cfg.Now()
		}
		return true
	}
	p.refused = "not confirmed: " + err.Error()
	fail(w, http.StatusForbidden, "not_confirmed", errors.New("not changed: "+err.Error()))
	return false
}

// Text is the prompt's text: the reason, then the detail.
func (c ConfirmCall) Text() string {
	if c.Detail == "" {
		return c.Reason
	}
	return c.Reason + " (" + c.Detail + ")"
}
