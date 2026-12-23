// Package api is the local API: the desktop app reads
// the local store through it. HTTP/JSON over a Unix socket that only the
// user can open; every connection is checked against the peer's uid and,
// on macOS, the peer's code signature (a hook the host supplies).
//
// The desktop app never opens SQLite or the sealing key itself.
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
	"github.com/GreyhavenHQ/greywatch/internal/local/usage"
	"github.com/GreyhavenHQ/greywatch/internal/local/writer"
)

// Version is the API version, in every Status.
const Version = 1

// Config wires the server to the host.
type Config struct {
	// Socket is the Unix socket path; its directory must be user-only.
	Socket string
	Store  *store.Store
	// Writer is optional: its stats go into Status.
	Writer *writer.Writer
	// UID is the only uid allowed to connect (the host's user).
	UID uint32
	// PeerCheck runs after the uid check (macOS: code signature of the peer).
	// nil accepts any process of UID.
	PeerCheck func(c *net.UnixConn) error
	// OnRefused is told why a connection was refused (uid or PeerCheck), so
	// the host can log it. Called at most once per minute per reason text.
	OnRefused func(err error)
	// Unlock is called before sealed content (bodies, turns) is returned; it
	// runs the user-presence check. nil means no unlock step.
	Unlock func(ctx context.Context) error
	// Locked reports whether sealed content needs an unlock now (status).
	// Lock drops the unlocked key (lock.post). nil = no lock state.
	Locked func() bool
	Lock   func()
	// Confirm asks the user to confirm a change before a
	// change route applies it (confirmRoutes): macOS Touch ID or the
	// password, Linux polkit. An error refuses the change (403
	// not_confirmed). nil: changes need no confirmation (tests, devapi).
	Confirm func(ctx context.Context, c ConfirmCall) error
	// LayerFile is the user's local-layer file (profiles.get / .put).
	LayerFile string
	// HostApp is the host app's identity, excepted from the built-in rule
	// that protects the layer file's folder on macOS (optional: capture
	// exempts the host's executables itself).
	HostApp []engine.MatchRule
	// Home is the user's home folder (file rules: "~" and the preview).
	// "": the home of UID.
	Home string
	// FsBlock reports what file rule Block can block on this OS: a
	// program's rules, and the all-programs rules. nil:
	// programs yes, all programs no.
	FsBlock func() (programs, all bool)
	// OnLayerChanged is called after a valid profiles.put (the host re-pushes
	// the layer to the extensions).
	OnLayerChanged func()
	// CAEnv reports what the host did with Settings.CAEnvSession (macOS):
	// CAEnvOn and the values below; nil = the platform has no such switch.
	CAEnv func() string
	// OnSettingsChanged is called after a successful settings.put with the
	// settings before and after (the host applies the key-log switch).
	OnSettingsChanged func(before, after store.Settings)
	// Learned lists the learned MITM bypass: the apps whose
	// bodies are not captured, for the key-log hint. nil: none.
	Learned func() []bypass.Entry
	// Mode names how this build runs; "local" when it has no server.
	Mode func() string
	// Capture reports whether capture runs, and why not (summary.get's
	// recording). starting: it does not run yet and did not fail (the
	// service just started). nil: recording while Writer is set.
	Capture func() (recording bool, reason string, starting bool)
	// Alive reports whether the process of a session runs now. known=false:
	// the host cannot tell (then the state is "unknown"). nil: never known.
	// A session of another boot is (false, true).
	Alive func(session string) (alive, known bool)
	// UsageName names this host process in usage.get.
	// "": the executable's name.
	UsageName string
	// Usage adds the host's other processes to usage.get: on macOS the
	// system extensions, which report themselves (a user process cannot
	// read a root process's usage). nil: this process only.
	Usage func() []usage.Sample
	// Now is the clock (tests).
	Now func() time.Time
}

// Server is one user's local API. Listen serves it on its own socket
// (macOS); ListenMulti serves several users' Servers on one socket (Linux).
type Server struct {
	cfg     Config
	handler http.Handler
	ln      *net.UnixListener
	http    *http.Server

	mu   sync.Mutex
	subs map[chan event]struct{}
	// lastRefused rate-limits OnRefused, by reason.
	lastRefused map[string]time.Time

	// layerMu serializes the edits of the layer file (profiles.put and the
	// body capture settings read, change and write it).
	layerMu sync.Mutex
	// settingsMu makes a settings.put's read, check and save one step
	// after its prompt.
	settingsMu sync.Mutex
	// patterns are the registered routes (tests: every change route is
	// confirmed or listed in noConfirmRoutes).
	patterns []string
	// heavy shares and bounds the runs of the scan routes (heavy.go).
	heavy heavyGroup
	// appTickets are the app's one-time tickets for trigger app (aiticket.go).
	appTickets appTickets
	// grace is the last confirmation, for the app that made it (grace.go).
	grace grace
	// meter turns the processes' CPU times into rates (usage.get).
	meter usage.Meter
}

// Change is one live-stream notification: new rows were stored.
// Sessions: agent sessions that started or ended with them (the pages that
// list sessions reload at once, not at their range's interval).
type Change struct {
	TS       int64 `json:"ts"`
	Rows     int   `json:"rows"`
	Sessions int64 `json:"sessions"`
}

// NewServer builds one user's API without a socket (for ListenMulti).
// Config.Socket, UID and PeerCheck are not used: the multi-user listener
// checks the peer.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("api: Store is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &Server{cfg: cfg, subs: map[chan event]struct{}{}}
	s.handler = s.routes()
	return s, nil
}

// Handler serves this user's API.
func (s *Server) Handler() http.Handler { return s.handler }

// ConnFrom returns the Unix connection a request came on (the host's Unlock
// reads the peer from it), or nil.
func ConnFrom(ctx context.Context) *net.UnixConn {
	c, _ := ctx.Value(connKey{}).(*net.UnixConn)
	return c
}

// Listen creates the socket (mode 0600) and starts serving.
func Listen(cfg Config) (*Server, error) {
	if cfg.Socket == "" {
		return nil, errors.New("api: Socket is required")
	}
	s, err := NewServer(cfg)
	if err != nil {
		return nil, err
	}
	cfg = s.cfg
	if err := os.MkdirAll(filepath.Dir(cfg.Socket), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(cfg.Socket) // a stale socket from a previous run
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: cfg.Socket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(cfg.Socket, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	s.ln = ln
	s.http = &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		},
	}
	go func() { _ = s.http.Serve(&checkedListener{UnixListener: ln, s: s}) }()
	return s, nil
}

// Close stops serving and removes the socket.
func (s *Server) Close() error {
	var err error
	if s.http != nil { // a NewServer server has no socket of its own
		err = s.http.Close()
		_ = os.Remove(s.cfg.Socket)
	}
	s.mu.Lock()
	for ch := range s.subs {
		close(ch)
		delete(s.subs, ch)
	}
	s.mu.Unlock()
	s.heavy.cancelAll()
	return err
}

// Notify tells live-stream subscribers that rows were stored (wire it to
// writer.Options.OnFlush). It never blocks.
func (s *Server) Notify(rows int) {
	s.publish(event{name: "change", data: Change{TS: s.cfg.Now().UnixMilli(), Rows: rows, Sessions: s.cfg.Store.TakeSessionChanges()}})
}

// Notice is a live-stream message for the user (event "notice"). Kind
// "bypass_learned": MITM failed for (Exe, Host), so its bodies are not
// captured; the key-log tier (Settings) can capture apps that write
// SSLKEYLOGFILE.
type Notice struct {
	TS     int64  `json:"ts"`
	Kind   string `json:"kind"`
	Exe    string `json:"exe,omitempty"`
	Host   string `json:"host,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Vars: the program's process had the certificate variables, so they do
	// not help it (bypass.Entry).
	Vars bool `json:"vars,omitempty"`
}

// PostNotice sends a notice to every live-stream subscriber.
func (s *Server) PostNotice(n Notice) {
	if n.TS == 0 {
		n.TS = s.cfg.Now().UnixMilli()
	}
	s.publish(event{name: "notice", data: n})
}

type event struct {
	name string
	data any
}

func (s *Server) publish(e event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.subs {
		select {
		case ch <- e:
		default: // a slow subscriber misses one; it re-queries anyway
		}
	}
}

type connKey struct{}

// checkedListener refuses connections from another uid, or that fail the
// host's PeerCheck, before any request is read.
type checkedListener struct {
	*net.UnixListener
	s *Server
}

func (l *checkedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if err := l.s.checkPeer(c); err != nil {
			_ = c.Close()
			l.s.refused(err)
			continue
		}
		return c, nil
	}
}

// refused reports a refused connection, at most once a minute per reason.
func (s *Server) refused(err error) {
	if s.cfg.OnRefused == nil {
		return
	}
	now := s.cfg.Now()
	s.mu.Lock()
	if s.lastRefused == nil {
		s.lastRefused = map[string]time.Time{}
	}
	last, seen := s.lastRefused[err.Error()]
	report := !seen || now.Sub(last) >= time.Minute
	if report {
		s.lastRefused[err.Error()] = now
	}
	s.mu.Unlock()
	if report {
		s.cfg.OnRefused(err)
	}
}

func (s *Server) checkPeer(c *net.UnixConn) error {
	uid, err := peerUID(c)
	if err != nil {
		return fmt.Errorf("api: peer uid: %w", err)
	}
	if uid != s.cfg.UID {
		return fmt.Errorf("api: peer uid %d, want %d", uid, s.cfg.UID)
	}
	if s.cfg.PeerCheck != nil {
		return s.cfg.PeerCheck(c)
	}
	return nil
}

// --- routing ------------------------------------------------------------------

func (s *Server) routes() http.Handler {
	m := http.NewServeMux()
	// handle registers a route; a change route (confirmRoutes) asks for the
	// user's confirmation (confirm.go).
	handle := func(pattern string, h http.HandlerFunc) {
		s.patterns = append(s.patterns, pattern)
		if reason, ok := confirmRoutes[pattern]; ok {
			h = s.withConfirm(pattern, reason, h)
		}
		m.HandleFunc(pattern, h)
	}
	handle("GET /v1/status", s.status)
	handle("GET /v1/usage", s.usage)
	handle("GET /v1/events/net", s.eventsNet)
	handle("GET /v1/events/fs", s.eventsFs)
	handle("GET /v1/events/http", s.eventsHTTP)
	handle("GET /v1/events/stream", s.stream)
	handle("GET /v1/http/{day}/{id}/content", s.httpContent)
	handle("GET /v1/http/export", s.httpExport)
	handle("GET /v1/conversations", s.conversations)
	handle("GET /v1/conversations/{id}", s.conversation)
	handle("GET /v1/search", s.search)
	handle("GET /v1/reads", s.reads)
	handle("GET /v1/files/sensitive", s.filesSensitive)
	handle("GET /v1/files/reads", s.filesReads)
	handle("GET /v1/totals/fs", s.totalsFs)
	handle("GET /v1/totals/net", s.totalsNet)
	handle("GET /v1/audit/counts", s.auditCounts)
	handle("GET /v1/audit/samples", s.auditSamples)
	handle("GET /v1/audit/export", s.auditExport)
	handle("GET /v1/settings", s.getSettings)
	handle("PUT /v1/settings", s.putSettings)
	handle("GET /v1/profiles", s.getProfiles)
	handle("PUT /v1/profiles", s.putProfiles)
	handle("GET /v1/capture", s.getCapture)
	handle("PUT /v1/capture", s.putCapture)
	handle("POST /v1/capture/app", s.postCaptureApp)
	handle("GET /v1/rules", s.getRules)
	handle("PUT /v1/rules/all", s.putRulesAll)
	handle("POST /v1/rules/programs", s.postRulesProgram)
	handle("PUT /v1/rules/programs/{id}", s.putRulesProgram)
	handle("DELETE /v1/rules/programs/{id}", s.deleteRulesProgram)
	handle("POST /v1/rules/preview", s.postRulesPreview)
	handle("POST /v1/lock", s.lock)
	handle("POST /v1/grace/end", s.endGrace)
	handle("POST /v1/open", s.open)
	handle("GET /v1/bypass", s.learned)
	handle("POST /v1/ai/app-ticket", s.appTicket)
	handle("POST /v1/ai/runs", s.createRun)
	handle("GET /v1/ai/runs", s.listRuns)
	handle("GET /v1/ai/runs/{id}", s.getRun)
	handle("PUT /v1/ai/runs/{id}", s.updateRun)
	handle("POST /v1/ai/runs/{id}/cancel", s.cancelRun)
	handle("GET /v1/ai/calls", s.listCalls)
	handle("GET /v1/ai/threads", s.listThreads)
	handle("GET /v1/ai/threads/{id}", s.getThread)
	handle("POST /v1/ai/threads/{id}/runs", s.addThreadRun)
	handle("GET /v1/summary", s.heavy.wrap(s.summary))
	handle("GET /v1/processes", s.heavy.wrap(s.processes))
	handle("GET /v1/processes/{session}", s.heavy.wrap(s.process))
	handle("GET /v1/destinations", s.heavy.wrap(s.destinations))
	handle("GET /v1/tls", s.tlsHosts)
	handle("GET /v1/tls/conn", s.tlsConn)
	handle("GET /v1/http/{day}/{id}/tls", s.httpTLS)
	handle("GET /v1/sessions", s.heavy.wrap(s.sessions))
	handle("GET /v1/sessions/{session}", s.heavy.wrap(s.session))
	handle("GET /v1/sessions/{session}/timeline", s.timeline)
	handle("GET /v1/sessions/{session}/timeline/overview", s.timelineOverview)
	handle("GET /v1/home", s.heavy.wrap(s.home))
	handle("GET /v1/agents", s.getAgents)
	handle("PUT /v1/agents", s.putAgents)
	// AI requests (greywatch-ai) pass the AI gate first (ai.go).
	return s.gate(m)
}

// --- helpers ------------------------------------------------------------------

// Error is every error body.
type Error struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code string, err error) {
	writeJSON(w, status, Error{Error: err.Error(), Code: code})
}

// Page is one page of a list; Next continues it (empty at the end).
type Page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next,omitempty"`
}

func encodeCursor(c *store.Cursor) string {
	if c == nil {
		return ""
	}
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (*store.Cursor, error) {
	if s == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	var c store.Cursor
	return &c, json.Unmarshal(b, &c)
}

func intParam(r *http.Request, name string) (int64, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return 0, nil
	}
	return strconv.ParseInt(v, 10, 64)
}

// query reads the common event filters: from, to (unix ms), app, host,
// domain, path_prefix, hits, limit (max 1000), after (cursor).
func query(r *http.Request) (store.Query, error) {
	var q store.Query
	var err error
	if q.From, err = intParam(r, "from"); err != nil {
		return q, fmt.Errorf("from: %w", err)
	}
	if q.To, err = intParam(r, "to"); err != nil {
		return q, fmt.Errorf("to: %w", err)
	}
	lim, err := intParam(r, "limit")
	if err != nil {
		return q, fmt.Errorf("limit: %w", err)
	}
	q.Limit = int(min(max(lim, 0), 1000))
	v := r.URL.Query()
	q.Host, q.Domain, q.PathPrefix = v.Get("host"), v.Get("domain"), v.Get("path_prefix")
	q.Exe, q.Session = v.Get("exe"), v.Get("session")
	q.Hits = v.Get("hits") == "1" || v.Get("hits") == "true"
	q.Contains = v.Get("match") == "contains"
	if q.After, err = decodeCursor(v.Get("after")); err != nil {
		return q, fmt.Errorf("after: %w", err)
	}
	return q, nil
}

func (s *Server) unlock(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.Unlock == nil {
		return true
	}
	if err := s.cfg.Unlock(r.Context()); err != nil {
		fail(w, http.StatusForbidden, "locked", err)
		return false
	}
	return true
}

// learned is bypass.list: the learned MITM bypass, newest first.
func (s *Server) learned(w http.ResponseWriter, _ *http.Request) {
	var items []bypass.Entry
	if s.cfg.Learned != nil {
		items = s.cfg.Learned()
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Since > items[j].Since })
	page(w, items, nil, nil)
}

// lock is lock.post: drop the unlocked key now (the app's "Lock" button).
func (s *Server) lock(w http.ResponseWriter, _ *http.Request) {
	s.grace.end() // the next change asks again
	if s.cfg.Lock != nil {
		s.cfg.Lock()
	}
	w.WriteHeader(http.StatusNoContent)
}

// open is open.post: unlock sealed content now (the app's "Unlock" button).
// It asks for the user-presence check as opening content would (macOS:
// Touch ID or the password).
func (s *Server) open(w http.ResponseWriter, r *http.Request) {
	if !s.unlock(w, r) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func sealedErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, "not_found", err)
	case errors.Is(err, store.ErrBadDay):
		fail(w, http.StatusBadRequest, "bad_request", err)
	case errors.Is(err, seal.ErrLocked):
		fail(w, http.StatusForbidden, "locked", err)
	case errors.Is(err, seal.ErrUnknownKey):
		fail(w, http.StatusConflict, "unknown_key", err)
	default:
		fail(w, http.StatusInternalServerError, "internal", err)
	}
}

// --- handlers -----------------------------------------------------------------

// Status is status.get.
type Status struct {
	Version    int                `json:"version"`
	Mode       string             `json:"mode"`
	StoreBytes int64              `json:"store_bytes"`
	Writer     *writer.Stats      `json:"writer,omitempty"`
	Audit24h   []store.AuditCount `json:"audit_24h"`
	Settings   store.Settings     `json:"settings"`
	// Locked: sealed content (bodies, turns) needs an unlock first.
	Locked bool `json:"locked"`
	// CAEnv: the state of the user's certificate variables (macOS,
	// Settings.CAEnvSession): "" (off), "on", "other" (a variable holds
	// another value, which stays), "untrusted" (the certificate is not
	// trusted, so nothing is set) or "failed" (the host could not write
	// the certificate file; it tries again).
	CAEnv string `json:"ca_env,omitempty" ts:"\"on\" | \"other\" | \"untrusted\" | \"failed\""`
	// ConfirmGraceSeconds: how long one confirmation counts for later
	// changes on the Settings page (grace.go); absent: each change asks.
	ConfirmGraceSeconds int `json:"confirm_grace_seconds,omitempty"`
	// ConfirmGraceUntil (unix ms): a confirmation counts until then; absent:
	// the next change asks. grace.end ends it.
	ConfirmGraceUntil int64 `json:"confirm_grace_until,omitempty"`
	// Recording as in Summary: the sidebar's light reads it here, every
	// few seconds, not with the range's summary (30 s and more).
	Recording Recording `json:"recording"`
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	st := Status{Version: Version, Mode: "local", Settings: s.cfg.Store.Settings()}
	if s.cfg.Mode != nil {
		st.Mode = s.cfg.Mode()
	}
	st.StoreBytes, _ = s.cfg.Store.Size()
	if s.cfg.Locked != nil {
		st.Locked = s.cfg.Locked()
	}
	if s.cfg.CAEnv != nil {
		st.CAEnv = s.cfg.CAEnv()
	}
	if s.cfg.Confirm != nil {
		st.ConfirmGraceSeconds = int(confirmGrace / time.Second)
		if !isAI(r) { // an agent need not know when a change asks nothing
			st.ConfirmGraceUntil = s.grace.until(s.cfg.Now())
		}
	}
	if s.cfg.Writer != nil {
		ws := s.cfg.Writer.Stats()
		st.Writer = &ws
	}
	st.Recording = s.recording()
	now := s.cfg.Now()
	counts, err := s.cfg.Store.AuditCounts(store.Query{From: now.Add(-24 * time.Hour).UnixMilli()})
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	// Capture problems only: a change of the settings is not one
	// (audit.KindChange; the Capture audit page lists the changes).
	st.Audit24h = make([]store.AuditCount, 0, len(counts))
	for _, c := range counts {
		if c.Kind != string(audit.KindChange) {
			st.Audit24h = append(st.Audit24h, c)
		}
	}
	writeJSON(w, http.StatusOK, st)
}

// Usage is usage.get: the CPU and memory of the host's
// processes. The app adds its own (window, web view) and shows the sum.
type Usage struct {
	Processes []usage.ProcUsage `json:"processes"`
}

func (s *Server) usage(w http.ResponseWriter, r *http.Request) {
	name := s.cfg.UsageName
	if name == "" {
		exe, _ := os.Executable()
		name = filepath.Base(exe)
	}
	var samples []usage.Sample
	// A sample without its memory (Linux: /proc/self/statm unread) still
	// has the CPU.
	if self, err := usage.Self(name); err == nil || self.PID > 0 {
		samples = append(samples, self)
	}
	if s.cfg.Usage != nil {
		samples = append(samples, s.cfg.Usage()...)
	}
	writeJSON(w, http.StatusOK, Usage{Processes: s.meter.Rates(samples)})
}

func page[T any](w http.ResponseWriter, items []T, next *store.Cursor, err error) {
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	if items == nil {
		items = []T{}
	}
	writeJSON(w, http.StatusOK, Page[T]{Items: items, Next: encodeCursor(next)})
}

func (s *Server) eventsNet(w http.ResponseWriter, r *http.Request) {
	q, err := query(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	items, next, err := s.cfg.Store.Net(q)
	page(w, items, next, err)
}

// eventsFs also reads q (text in the path, rename target or program) and
// changes=1 (changes only): the Files page's Changes tab. With its Rule
// hits toggle the page sends hits=1 alone: a refused read or open is the op
// "open", not a change.
func (s *Server) eventsFs(w http.ResponseWriter, r *http.Request) {
	q, err := query(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	q.Text = strings.TrimSpace(r.URL.Query().Get("q"))
	q.Changes = r.URL.Query().Get("changes") == "1"
	items, next, err := s.cfg.Store.Fs(q)
	page(w, items, next, err)
}

func (s *Server) eventsHTTP(w http.ResponseWriter, r *http.Request) {
	q, err := query(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	items, next, err := s.cfg.Store.HTTP(q)
	page(w, items, next, err)
}

// stream is events.subscribe: Server-Sent Events, one "change" per stored
// batch, and a comment every 15 s to keep the connection alive.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		fail(w, http.StatusInternalServerError, "internal", errors.New("streaming unsupported"))
		return
	}
	ch := make(chan event, 16)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if _, ok := s.subs[ch]; ok {
			delete(s.subs, ch)
			close(ch)
		}
		s.mu.Unlock()
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case c, ok := <-ch:
			if !ok {
				return
			}
			b, _ := json.Marshal(c.data)
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", c.name, b)
			fl.Flush()
		case <-tick.C:
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			fl.Flush()
		}
	}
}

func (s *Server) httpContent(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	// The mux unescapes %2F inside {day}: refuse anything but YYYY-MM-DD
	// before it reaches a file path (the store checks again).
	day := r.PathValue("day")
	if !store.ValidDay(day) {
		fail(w, http.StatusBadRequest, "bad_request", store.ErrBadDay)
		return
	}
	if !s.unlock(w, r) {
		return
	}
	c, err := s.cfg.Store.HTTPContent(store.Ref{Day: day, ID: id})
	if err != nil {
		sealedErr(w, err)
		return
	}
	decodeContent(c)
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) conversations(w http.ResponseWriter, r *http.Request) {
	q, err := query(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	items, err := s.cfg.Store.Conversations(q)
	page(w, items, nil, err)
}

// conversation returns one conversation's calls; with open=1 the turns and
// system prompts are unsealed (needs unlock).
func (s *Server) conversation(w http.ResponseWriter, r *http.Request) {
	q, err := query(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	open := r.URL.Query().Get("open") == "1"
	if open && !s.unlock(w, r) {
		return
	}
	calls, err := s.cfg.Store.ConversationCalls(r.PathValue("id"), q, open)
	if err != nil {
		sealedErr(w, err)
		return
	}
	page(w, calls, nil, nil)
}

func (s *Server) search(w http.ResponseWriter, r *http.Request) {
	q, err := query(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	match := r.URL.Query().Get("q")
	if match == "" {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("q is required"))
		return
	}
	// The index holds sealed words in clear: a query needs the same
	// unlock as bodies. Search off answers without a prompt.
	if !s.cfg.Store.Settings().ConversationSearch {
		fail(w, http.StatusConflict, "search_off", store.ErrSearchOff)
		return
	}
	if !s.unlock(w, r) {
		return
	}
	hits, err := s.cfg.Store.Search(match, q)
	if errors.Is(err, store.ErrSearchOff) {
		fail(w, http.StatusConflict, "search_off", err)
		return
	}
	page(w, hits, nil, err)
}

func (s *Server) reads(w http.ResponseWriter, r *http.Request) {
	q, err := query(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	path := r.URL.Query().Get("path")
	if path == "" || path[0] != '/' {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("path must be absolute"))
		return
	}
	hits, err := s.cfg.Store.WhoRead(path, q)
	page(w, hits, nil, err)
}

func (s *Server) totalsFs(w http.ResponseWriter, r *http.Request) {
	q, err := query(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	t, err := s.cfg.Store.FsTotals(q)
	page(w, t, nil, err)
}

func (s *Server) totalsNet(w http.ResponseWriter, r *http.Request) {
	q, err := query(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	t, err := s.cfg.Store.NetTotals(q)
	page(w, t, nil, err)
}

func (s *Server) auditCounts(w http.ResponseWriter, r *http.Request) {
	q, err := query(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	c, err := s.cfg.Store.AuditCounts(q)
	page(w, c, nil, err)
}

func (s *Server) auditSamples(w http.ResponseWriter, r *http.Request) {
	q, err := query(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	aq := store.AuditQuery{Query: q, Kind: r.URL.Query().Get("kind"), Reason: r.URL.Query().Get("reason")}
	if aq.Reason != "" {
		if _, ok := audit.KindOf(audit.Reason(aq.Reason)); !ok {
			fail(w, http.StatusBadRequest, "bad_request", fmt.Errorf("unknown reason %q", aq.Reason))
			return
		}
	}
	items, next, err := s.cfg.Store.AuditSamples(aq)
	page(w, items, next, err)
}

// auditExport is audit.export: one day's counters and samples as NDJSON
// (metadata only), for a bug report. A read error after the first line
// ends the file with a {"type":"error"} line.
func (s *Server) auditExport(w http.ResponseWriter, r *http.Request) {
	day, err := time.ParseInLocation("2006-01-02", r.URL.Query().Get("day"), time.Local)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", fmt.Errorf("day: %w", err))
		return
	}
	q := store.Query{From: day.UnixMilli(), To: day.AddDate(0, 0, 1).UnixMilli()}
	counts, err := s.cfg.Store.AuditCounts(q)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=greywatch-audit-%s.ndjson", day.Format("2006-01-02")))
	enc := json.NewEncoder(w)
	for _, c := range counts {
		_ = enc.Encode(map[string]any{"type": "count", "count": c})
	}
	aq := store.AuditQuery{Query: store.Query{From: q.From, To: q.To, Limit: 1000}}
	for {
		items, next, err := s.cfg.Store.AuditSamples(aq)
		if err != nil {
			// The 200 is sent: say in the file that it is cut short.
			_ = enc.Encode(map[string]any{"type": "error", "error": err.Error()})
			return
		}
		for _, it := range items {
			_ = enc.Encode(map[string]any{"type": "sample", "sample": it})
		}
		if next == nil {
			return
		}
		aq.After = next
	}
}

func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.cfg.Store.Settings())
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	// Decoded over the current settings: a field the body leaves out keeps
	// its value, so a client from before a setting does not reset it
	// (scope_check is on by default). retention_days merges
	// by kind.
	st := s.cfg.Store.Settings()
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	if st.DiskCapBytes < 0 {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("disk_cap_bytes must be >= 0"))
		return
	}
	if st.AIMonthlyTokenCap < 0 {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("ai_monthly_token_cap must be >= 0"))
		return
	}
	// AI content needs AI access: access off turns content off too.
	if !st.AIAccess {
		st.AIContent = false
	}
	// In normal form (lower case, no trailing dot), once each; null is the
	// empty list as Settings() gives it (no change, no prompt).
	st.PQIgnoreHosts = normHosts(st.PQIgnoreHosts)
	if len(st.PQIgnoreHosts) > 1000 {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("pq_ignore_hosts: at most 1000 hosts"))
		return
	}
	for k, v := range st.RetentionDays {
		if v < 0 || v > 3650 {
			fail(w, http.StatusBadRequest, "bad_request", fmt.Errorf("retention_days[%s] out of range", k))
			return
		}
	}
	var err error
	if st.ScopeAllowed, err = agents.ValidateAllowed(st.ScopeAllowed); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", fmt.Errorf("scope_allowed: %w", err))
		return
	}
	before := s.cfg.Store.Settings()
	if settingsEqual(before, st) { // a Save with no change asks for nothing
		writeJSON(w, http.StatusOK, before)
		return
	}
	// Turning conversation search on writes sealed words in clear into the
	// index: it needs the unlock (the key). Turning it off does not.
	// The AI switches need no key: the confirmation below
	// is their check of the user (before, the unlock was). The
	// unlock comes first.
	turnsOn := st.ConversationSearch && !before.ConversationSearch
	if turnsOn && !s.unlock(w, r) {
		return
	}
	if !s.confirmedOr(w, r, settingsDiff(before, st), func(b graceBase) bool { return settingsGrace(b.settings, before, st) }) {
		return
	}
	// The save is one step from here: read, check and save under one lock.
	// The prompt named the change from the settings before it, so a save
	// that came meanwhile makes this request fail (409), and it is not
	// saved over.
	if !s.saveSettings(w, before, st) {
		// An error after the settings were saved (the search index was not
		// emptied): the change record says applied, not failed.
		if sw, ok := w.(*statusWriter); ok && sw.status >= 500 && !settingsEqual(s.cfg.Store.Settings(), before) {
			if p, _ := r.Context().Value(confirmKey{}).(*pendingConfirm); p != nil {
				p.partial = true
			}
		}
		return
	}
	s.startGrace(w, r, &st, nil)
	writeJSON(w, http.StatusOK, s.cfg.Store.Settings())
}

// saveSettings saves st if the settings are still the ones the prompt was
// about, and tells the host; on false it has answered.
func (s *Server) saveSettings(w http.ResponseWriter, asked, st store.Settings) bool {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	before := s.cfg.Store.Settings()
	if settingsEqual(before, st) {
		return true
	}
	if !settingsEqual(before, asked) {
		// The body is the whole settings, and the prompt named only its
		// difference from the settings before the prompt. A save that came
		// meanwhile would be reverted without a word: a queued request
		// with a harmless prompt undid a change just confirmed. It also covers search turned off meanwhile:
		// turning it on again needs the unlock, which this request did not
		// ask for.
		fail(w, http.StatusConflict, "changed_meanwhile", errors.New("the settings changed while you confirmed; save again"))
		return false
	}
	if err := s.cfg.Store.SetSettings(st); err != nil {
		// Search off saves the setting before it empties the index; when
		// the emptying fails (it is retried later) the rest still applies.
		if after := s.cfg.Store.Settings(); s.cfg.OnSettingsChanged != nil && (after.KeylogCapture != before.KeylogCapture || after.CAEnvSession != before.CAEnvSession) {
			s.cfg.OnSettingsChanged(before, after)
		}
		fail(w, http.StatusInternalServerError, "internal", err)
		return false
	}
	if s.cfg.OnSettingsChanged != nil {
		s.cfg.OnSettingsChanged(before, st)
	}
	return true
}

// settingNames are the prompt's names for settings whose JSON name does
// not read well.
var settingNames = map[string]string{
	"pq_ignore_hosts": "hosts accepted without post-quantum",
	"ca_env_session":  "certificate variables for Python and OpenSSL tools",
	"scope_check":     "flags for changes outside the agent's folder",
	"scope_allowed":   "paths agents may change outside their folder",
}

// settingsDiff names the settings a put changes, for the prompt: "AI
// access on, retention days" (field names from the JSON tags).
func settingsDiff(a, b store.Settings) string {
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	var parts []string
	for i := 0; i < va.NumField(); i++ {
		x, y := va.Field(i), vb.Field(i)
		if reflect.DeepEqual(x.Interface(), y.Interface()) {
			continue
		}
		name, _, _ := strings.Cut(va.Type().Field(i).Tag.Get("json"), ",")
		if n, ok := settingNames[name]; ok {
			name = n
		}
		name = strings.ReplaceAll(name, "_", " ")
		name = strings.Replace(name, "ai ", "AI ", 1)
		switch y.Kind() {
		case reflect.Bool:
			if y.Bool() {
				name += " on"
			} else {
				name += " off"
			}
		case reflect.Int, reflect.Int64:
			if n, ok := strings.CutSuffix(name, " bytes"); ok {
				name = fmt.Sprintf("%s %.1f GB", n, float64(y.Int())/(1<<30))
			} else {
				name += " " + strconv.FormatInt(y.Int(), 10)
			}
		}
		parts = append(parts, name)
	}
	return strings.Join(parts, ", ")
}

// normHosts lowers and trims hosts (as the store keeps them), without
// blanks or repeats; never nil.
func normHosts(hs []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, h := range hs {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// settingsEqual reports whether a settings.put changes nothing. A doubt
// (nil against an empty map) counts as a change: it only asks.
func settingsEqual(a, b store.Settings) bool { return reflect.DeepEqual(a, b) }

// Profiles is profiles.get: the local layer file as stored (null = none,
// defaults apply).
type Profiles struct {
	File json.RawMessage `json:"file"`
}

func (s *Server) getProfiles(w http.ResponseWriter, _ *http.Request) {
	if s.cfg.LayerFile == "" {
		fail(w, http.StatusNotFound, "not_found", errors.New("no local layer file configured"))
		return
	}
	b, err := os.ReadFile(s.cfg.LayerFile)
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusOK, Profiles{File: json.RawMessage("null")})
		return
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	writeJSON(w, http.StatusOK, Profiles{File: b})
}

// putProfiles is profiles.put: validated with the same parser the
// extensions use, written atomically, then pushed by the host.
func (s *Server) putProfiles(w http.ResponseWriter, r *http.Request) {
	if s.cfg.LayerFile == "" {
		fail(w, http.StatusNotFound, "not_found", errors.New("no local layer file configured"))
		return
	}
	var p Profiles
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, profile.MaxFileBytes+1024)).Decode(&p); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	// An explicit null means "no local file": the default profile only, as
	// profiles.get reports a missing file. The file is removed. A body
	// without "file" ({} or a misspelt key) is an error, not a delete.
	t := bytes.TrimSpace(p.File)
	if len(t) == 0 {
		fail(w, http.StatusBadRequest, "bad_request", errors.New(`body needs "file" (null for defaults only)`))
		return
	}
	if string(t) == "null" {
		// No file already: nothing changes, nothing to confirm, and nothing
		// is removed (a file saved after this check is not this request's
		// to remove). Checked under layerMu.
		s.layerMu.Lock()
		_, serr := os.Stat(s.cfg.LayerFile)
		s.layerMu.Unlock()
		if serr == nil {
			if !s.confirmed(w, r, "remove the profiles file: the default profile only") {
				return
			}
			s.layerMu.Lock()
			err := os.Remove(s.cfg.LayerFile)
			s.layerMu.Unlock()
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				fail(w, http.StatusInternalServerError, "internal", err)
				return
			}
		}
		p.File = json.RawMessage("null")
	} else {
		home := s.homeDir()
		next, err := profile.ParseLayer(p.File, home)
		if err != nil {
			fail(w, http.StatusUnprocessableEntity, "invalid_profiles", err)
			return
		}
		// A temp file per request: two concurrent PUTs must not write into
		// one file and install a mix of both. The safety checks refuse a
		// Block card that is new or changed (a stored one runs as
		// Watch and does not block other edits). The first pass only
		// checks (a refused file asks for no confirmation); the
		// confirmation runs without the lock, then the checks run again
		// on the file as it is then.
		pass := func(write bool) (same bool, err error) {
			s.layerMu.Lock()
			defer s.layerMu.Unlock()
			var prev *profile.File
			old, rerr := s.readLayer()
			if rerr == nil && len(old) > 0 {
				prev, _ = profile.Parse(old)
			}
			if err := profile.WriteChecks(prev, next, home, foldPaths); err != nil {
				return false, err
			}
			if rerr == nil && old != nil && bytes.Equal(old, p.File) {
				return true, nil
			}
			if !write {
				return false, nil
			}
			return false, writeFileAtomic(s.cfg.LayerFile, p.File)
		}
		same, err := pass(false)
		if err == nil && !same {
			if !s.confirmed(w, r, fmt.Sprintf("save the profiles file: %d profiles", len(next.Profiles))) {
				return
			}
			same, err = pass(true)
		}
		var ce *profile.ChecksError
		switch {
		case errors.As(err, &ce):
			writeJSON(w, http.StatusUnprocessableEntity, RulesError{Error: err.Error(), Code: "unsafe_rules", Checks: ce.Checks})
			return
		case err != nil:
			fail(w, http.StatusInternalServerError, "internal", err)
			return
		case same:
			writeJSON(w, http.StatusOK, p) // unchanged: nothing to push
			return
		}
	}
	if s.cfg.OnLayerChanged != nil {
		s.cfg.OnLayerChanged()
	}
	writeJSON(w, http.StatusOK, p)
}

// writeFileAtomic writes data to a new 0600 temp file next to path and
// renames it over path.
func writeFileAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".layer-*")
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(f.Name(), path)
	}
	if werr != nil {
		_ = os.Remove(f.Name())
	}
	return werr
}
