package api

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

func multiClient(sock string) *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
}

// The peer's uid picks its Server; a uid with no store gets 403; the
// unlock sees the peer's connection.
func TestListenMulti(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "gwmulti")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	k, _ := seal.LoadOrCreateFileKey(filepath.Join(dir, "k"))
	st, err := store.Open(filepath.Join(dir, "store"), store.Options{Keys: seal.NewKeyring(k)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	var sawConn, sawProgram atomic.Bool
	srv, err := NewServer(Config{Store: st, Unlock: func(ctx context.Context) error {
		sawConn.Store(ConnFrom(ctx) != nil)
		sawProgram.Store(ConnProgram(ctx) == "prog-at-accept")
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	me := uint32(os.Getuid())
	var serveMe atomic.Bool
	var refused, programs atomic.Int32
	sock := filepath.Join(dir, "local-api.sock")
	m, err := ListenMulti(MultiConfig{
		Socket: sock,
		ForUID: func(uid uint32) *Server {
			if uid == me && serveMe.Load() {
				return srv
			}
			return nil
		},
		OnRefused: func(error) { refused.Add(1) },
		Program: func(c *net.UnixConn) string {
			programs.Add(1)
			return "prog-at-accept"
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o666 {
		t.Fatalf("socket mode: %v %v", fi.Mode().Perm(), err)
	}

	c := multiClient(sock)
	if r, err := c.Get("http://local/v1/status"); err != nil || r.StatusCode != 403 || refused.Load() != 1 {
		t.Fatalf("uid with no store was served (%v, err %v, refused %d)", r, err, refused.Load())
	}
	serveMe.Store(true)
	c = multiClient(sock) // a fresh connection
	r, err := c.Get("http://local/v1/status")
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("status: %v %v", r, err)
	}
	_ = r.Body.Close()
	r, err = c.Get("http://local/v1/conversations/x?open=1")
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
	if !sawConn.Load() {
		t.Fatal("the unlock did not get the peer connection")
	}
	// F11: the program named at accept reaches the request.
	if !sawProgram.Load() || programs.Load() == 0 {
		t.Fatalf("program at accept: seen %v, read %d times", sawProgram.Load(), programs.Load())
	}
}

func multiEnv(t *testing.T, cfg MultiConfig) (*Server, string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "gwmulti")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	k, _ := seal.LoadOrCreateFileKey(filepath.Join(dir, "k"))
	st, err := store.Open(filepath.Join(dir, "store"), store.Options{Keys: seal.NewKeyring(k)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv, err := NewServer(Config{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Socket = filepath.Join(dir, "local-api.sock")
	m, err := ListenMulti(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return srv, cfg.Socket
}

// M14: a slow store open for one connection does not stall the accept loop.
func TestMultiSlowStoreOpenDoesNotBlockAccept(t *testing.T) {
	var srv *Server
	var calls atomic.Int32
	release := make(chan struct{})
	srv, sock := multiEnv(t, MultiConfig{ForUID: func(uint32) *Server {
		if calls.Add(1) == 1 {
			<-release // the first lookup hangs (a slow store open)
		}
		return srv
	}})
	defer close(release)
	go func() {
		if r, err := multiClient(sock).Get("http://local/v1/status"); err == nil {
			_ = r.Body.Close()
		}
	}()
	for calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	c := multiClient(sock)
	c.Timeout = 2 * time.Second
	r, err := c.Get("http://local/v1/status")
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("second connection waited on the first: %v %v", r, err)
	}
	_ = r.Body.Close()
}

// M14: one uid cannot hold more than MaxConnsPerUID connections.
func TestMultiConnCapPerUID(t *testing.T) {
	var srv *Server
	var refused atomic.Int32
	srv, sock := multiEnv(t, MultiConfig{
		MaxConnsPerUID: 2,
		ForUID:         func(uint32) *Server { return srv },
		OnRefused:      func(error) { refused.Add(1) },
	})
	dial := func() net.Conn {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	open := func(c net.Conn) bool { // the server answers a request on c
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(c, "GET /v1/status HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
			return false
		}
		b := make([]byte, 12)
		n, _ := io.ReadFull(c, b)
		return n == 12 && string(b[:12]) == "HTTP/1.1 200"
	}
	a, b := dial(), dial()
	if !open(a) || !open(b) {
		t.Fatal("first two connections refused")
	}
	extra := dial()
	if open(extra) {
		t.Fatal("third connection served")
	}
	for i := 0; refused.Load() != 1; i++ { // reported just after the close
		if i > 200 {
			t.Fatal("refusal not reported")
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = extra.Close()
	_ = a.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		c := dial()
		ok := open(c)
		_ = c.Close()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a closed connection did not free its slot")
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = b.Close()
}
