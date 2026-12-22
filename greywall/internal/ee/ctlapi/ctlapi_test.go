package ctlapi

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
)

// The API over a loopback TCP listener, with the peer decided by a flag: the
// platform packages test their own transports and peer checks.
func TestServerAuthorizesMutatingVerbs(t *testing.T) {
	for _, admin := range []bool{false, true} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		installed, removed := false, false
		var peerCalls atomic.Int32
		s := &Server{
			Listener: ln, Where: "test", AdminRequired: "admins only",
			Peer: func(net.Conn) Peer { peerCalls.Add(1); return Peer{Admin: admin, Desc: "test peer"} },
			H: Handlers{
				Status:    func() any { return map[string]string{"phase": "up"} },
				CAStatus:  func() any { return map[string]bool{"installed": true} },
				FsStats:   func() any { return map[string]int{"seen": 1} },
				CAInstall: func() (any, error) { installed = true; return map[string]bool{"system": true}, nil },
				CARemove:  func() error { removed = true; return errors.New("in use") },
			},
		}
		s.Start()
		c := Client{Service: "greywatchd", Dial: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		}}
		for _, p := range []string{"/v1/status", "/v1/ca/status", "/v1/fs/stats"} {
			if _, err := c.Get(p); err != nil {
				t.Fatalf("admin=%v GET %s: %v", admin, p, err)
			}
		}
		body, _ := c.Get("/v1/status")
		if string(body) != "{\"phase\":\"up\"}\n" {
			t.Fatalf("status %q", body)
		}
		if peerCalls.Load() != 0 {
			t.Fatal("read-only verbs must not authorize the peer")
		}
		if admin {
			if _, err := c.Post("/v1/ca/install", nil); err != nil || !installed {
				t.Fatalf("admin install: %v", err)
			}
			if _, err := c.Post("/v1/ca/remove", nil); err == nil || err.Error() != "in use" {
				t.Fatalf("handler error must surface: %v", err)
			}
		} else {
			for _, p := range []string{"/v1/ca/install", "/v1/ca/remove"} {
				if _, err := c.Post(p, []byte(`{}`)); err == nil || err.Error() != "admins only" {
					t.Fatalf("non-admin %s must be forbidden, got %v", p, err)
				}
			}
			if installed || removed {
				t.Fatal("a non-admin request reached a handler")
			}
		}
		if _, err := c.Post("/v1/unknown", nil); err == nil {
			t.Fatal("an unknown verb must fail")
		}
		s.Stop()
	}
	describe := errors.New("not running")
	c := Client{Service: "greywatchd", DescribeDialErr: func(error) error { return describe }, Dial: func(context.Context) (net.Conn, error) {
		return nil, errors.New("refused")
	}}
	if _, err := c.Get("/v1/status"); !errors.Is(err, describe) {
		t.Fatalf("dial error not described: %v", err)
	}
}
