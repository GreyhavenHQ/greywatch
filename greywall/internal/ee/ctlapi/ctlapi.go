// Package ctlapi is the endpoint daemon's local control API (Linux: HTTP
// over a Unix socket, ee/linux/internal/ctl).
// Read-only verbs are open to whoever may connect; mutating verbs require an
// administrator peer, which the platform decides per connection (Linux: uid 0
// from SO_PEERCRED).
// greywatchctl is the client.
package ctlapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/logx"
)

// Handlers are the daemon operations the API exposes.
type Handlers struct {
	Status    func() any
	CAInstall func() (any, error)
	CAStatus  func() any
	CARemove  func() error
	FsStats   func() any
}

// ErrForbidden marks a handler's refusal of the peer (HTTP 403).
var ErrForbidden = errors.New("forbidden")

// Peer is the authorization result for one connection.
type Peer struct {
	// Admin may call mutating verbs.
	Admin bool
	// Desc identifies the peer in the denial log line ("uid 1000").
	Desc string
	// User identifies the account, "" when unknown.
	User string
	// UserName is User's display name, for messages.
	UserName string
}

type connKey struct{}

// Server serves the API on a listener the platform bound.
type Server struct {
	Listener net.Listener
	// Where names the listener in the log line ("control socket at …").
	Where string
	// Peer authorizes the connection a mutating request arrived on, after
	// the request has been read (a platform may only be able to identify the client
	// then); nil admits nobody as administrator. Read-only verbs do not
	// call it, except those that are per user.
	Peer func(net.Conn) Peer
	// AdminRequired is the error a non-administrator gets for a mutating
	// verb ("this operation requires root").
	AdminRequired string
	H             Handlers
	srv           *http.Server
}

// Start serves in the background.
func (s *Server) Start() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.get(func() any { return s.H.Status() }))
	mux.HandleFunc("GET /v1/ca/status", s.get(func() any { return s.H.CAStatus() }))
	mux.HandleFunc("GET /v1/fs/stats", s.get(func() any { return s.H.FsStats() }))
	mux.HandleFunc("POST /v1/ca/install", s.adminOnly(func([]byte) (any, error) { return s.H.CAInstall() }))
	mux.HandleFunc("POST /v1/ca/remove", s.adminOnly(func([]byte) (any, error) { return okReply(), s.H.CARemove() }))
	s.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		},
	}
	ln := s.Listener
	go func() {
		if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logx.Logf(logx.Ctl, "serve: %v", err)
		}
	}()
	logx.Logf(logx.Ctl, "control %s", s.Where)
}

// Stop shuts the server down (closing the listener).
func (s *Server) Stop() {
	if s.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(ctx)
	}
}

func okReply() any { return map[string]bool{"ok": true} }

func (s *Server) get(fn func() any) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, fn())
	}
}

func (s *Server) peer(r *http.Request) Peer {
	if c, ok := r.Context().Value(connKey{}).(net.Conn); ok && s.Peer != nil {
		return s.Peer(c)
	}
	return Peer{Desc: "unknown peer"}
}

func (s *Server) adminOnly(fn func(body []byte) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := s.peer(r)
		if !p.Admin {
			logx.Logf(logx.Ctl, "denied %s from %s", r.URL.Path, p.Desc)
			writeJSON(w, http.StatusForbidden, map[string]string{"error": s.AdminRequired})
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		out, err := fn(body)
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "result": out})
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Client talks to the daemon.
type Client struct {
	// Service names the daemon in URLs and errors ("greywatchd").
	Service string
	// Dial connects to the socket / pipe.
	Dial func(ctx context.Context) (net.Conn, error)
	// DescribeDialErr turns a connection failure into an actionable error
	// ("not running", "permission denied"); nil returns it unchanged.
	DescribeDialErr func(error) error
}

func (c Client) http() *http.Client {
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return c.Dial(ctx)
		}},
	}
}

// Get performs GET path and returns the JSON body.
func (c Client) Get(path string) ([]byte, error) {
	resp, err := c.http().Get("http://" + c.Service + path)
	if err != nil {
		return nil, c.dialErr(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return body, c.apiError(body, resp.StatusCode)
	}
	return body, nil
}

// Post performs POST path with a JSON body.
func (c Client) Post(path string, body []byte) ([]byte, error) {
	resp, err := c.http().Post("http://"+c.Service+path, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, c.dialErr(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return out, c.apiError(out, resp.StatusCode)
	}
	return out, nil
}

func (c Client) dialErr(err error) error {
	if c.DescribeDialErr != nil {
		return c.DescribeDialErr(err)
	}
	return err
}

func (c Client) apiError(body []byte, code int) error {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return errors.New(e.Error)
	}
	return fmt.Errorf("%s returned HTTP %d", c.Service, code)
}
