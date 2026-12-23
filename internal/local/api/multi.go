package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// One socket for every user of a multi-user host
// (Linux greywatchd runs as root). Each connection's peer uid
// (SO_PEERCRED) picks that user's Server, so a user reaches only their own
// store; a uid with no store gets 403 for every request on that connection.
// The Server is looked up on the connection's first request, in that
// connection's goroutine: opening a user's store must not stall the accept
// loop for everyone.

// MultiConfig wires ListenMulti to the host.
type MultiConfig struct {
	// Socket is the shared socket path; it is made 0666 (any local user may
	// connect; the peer uid decides what they see).
	Socket string
	// ForUID returns uid's Server, or nil to refuse the connection.
	ForUID func(uid uint32) *Server
	// OnRefused is told why a connection was refused, at most once a
	// minute per reason.
	OnRefused func(error)
	// MaxConnsPerUID bounds one uid's open connections (default 32): any
	// local user may connect, and each connection holds a descriptor of the
	// root daemon.
	MaxConnsPerUID int
	// Program, if set, names the peer's program when its connection is
	// accepted (Linux: /proc/<pid>/exe); ConnProgram returns it. A prompt
	// that names the program compares it with the program at prompt time,
	// so a client that execs another binary after it connected is not
	// named as that binary. An exec before accept
	// is not seen, and a local process can delay accept, so the name is a
	// hint only. It runs in the accept loop and must be quick.
	Program func(c *net.UnixConn) string
	// Now is the clock (tests).
	Now func() time.Time
}

// Multi is a running multi-user listener.
type Multi struct {
	cfg  MultiConfig
	ln   *net.UnixListener
	http *http.Server

	mu          sync.Mutex
	lastRefused map[string]time.Time
	conns       map[uint32]int // open connections per uid
}

type userConnKey struct{}

// ConnProgram is the peer's program as MultiConfig.Program named it when
// the request's connection was accepted; "" when unknown.
func ConnProgram(ctx context.Context) string {
	uc, _ := ctx.Value(userConnKey{}).(*userConn)
	if uc == nil {
		return ""
	}
	return uc.program
}

// userConn is an accepted connection, its peer uid, and the Server that
// uid picked (looked up once, on the first request).
type userConn struct {
	*net.UnixConn
	m      *Multi
	uid    uint32
	once   sync.Once
	srv    *Server
	closed sync.Once
	// program: MultiConfig.Program at accept.
	program string
}

func (c *userConn) Close() error {
	c.closed.Do(func() {
		c.m.mu.Lock()
		if c.m.conns[c.uid]--; c.m.conns[c.uid] <= 0 {
			delete(c.m.conns, c.uid)
		}
		c.m.mu.Unlock()
	})
	return c.UnixConn.Close()
}

func (c *userConn) server() *Server {
	c.once.Do(func() {
		if c.srv = c.m.cfg.ForUID(c.uid); c.srv == nil {
			c.m.refused(fmt.Errorf("api: no local store for uid %d", c.uid))
		}
	})
	return c.srv
}

// ListenMulti creates the shared socket and starts serving.
func ListenMulti(cfg MultiConfig) (*Multi, error) {
	if cfg.Socket == "" || cfg.ForUID == nil {
		return nil, errors.New("api: Socket and ForUID are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MaxConnsPerUID <= 0 {
		cfg.MaxConnsPerUID = 32
	}
	if err := os.MkdirAll(filepath.Dir(cfg.Socket), 0o755); err != nil { //nolint:gosec // users must reach the socket
		return nil, err
	}
	_ = os.Remove(cfg.Socket)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: cfg.Socket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(cfg.Socket, 0o666); err != nil { //nolint:gosec // the peer uid check guards it
		_ = ln.Close()
		return nil, err
	}
	m := &Multi{cfg: cfg, ln: ln, lastRefused: map[string]time.Time{}, conns: map[uint32]int{}}
	m.http = &http.Server{
		Handler:           http.HandlerFunc(m.serve),
		ReadHeaderTimeout: 10 * time.Second,
		// An idle keep-alive connection is closed (an open live stream is a
		// running request, not idle).
		IdleTimeout: 2 * time.Minute,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			uc := c.(*userConn)
			ctx = context.WithValue(ctx, connKey{}, uc.UnixConn)
			return context.WithValue(ctx, userConnKey{}, uc)
		},
	}
	go func() { _ = m.http.Serve(&multiListener{m: m}) }()
	return m, nil
}

func (m *Multi) serve(w http.ResponseWriter, r *http.Request) {
	uc, _ := r.Context().Value(userConnKey{}).(*userConn)
	var srv *Server
	if uc != nil {
		srv = uc.server()
	}
	if srv == nil {
		http.Error(w, "no store", http.StatusForbidden)
		return
	}
	srv.handler.ServeHTTP(w, r)
}

// Close stops serving and removes the socket. The users' Servers stay
// open (close them for their streams to end).
func (m *Multi) Close() error {
	err := m.http.Close()
	_ = os.Remove(m.cfg.Socket)
	return err
}

type multiListener struct{ m *Multi }

func (l *multiListener) Addr() net.Addr { return l.m.ln.Addr() }
func (l *multiListener) Close() error   { return l.m.ln.Close() }

func (l *multiListener) Accept() (net.Conn, error) {
	for {
		c, err := l.m.ln.AcceptUnix()
		if err != nil {
			return nil, err
		}
		uid, err := peerUID(c)
		if err != nil {
			_ = c.Close()
			l.m.refused(fmt.Errorf("api: peer uid: %w", err))
			continue
		}
		l.m.mu.Lock()
		full := l.m.conns[uid] >= l.m.cfg.MaxConnsPerUID
		if !full {
			l.m.conns[uid]++
		}
		l.m.mu.Unlock()
		if full {
			_ = c.Close()
			l.m.refused(fmt.Errorf("api: uid %d has %d connections open", uid, l.m.cfg.MaxConnsPerUID))
			continue
		}
		uc := &userConn{UnixConn: c, m: l.m, uid: uid}
		if l.m.cfg.Program != nil {
			uc.program = l.m.cfg.Program(c)
		}
		return uc, nil
	}
}

func (m *Multi) refused(err error) {
	if m.cfg.OnRefused == nil {
		return
	}
	now := m.cfg.Now()
	m.mu.Lock()
	last, seen := m.lastRefused[err.Error()]
	report := !seen || now.Sub(last) >= time.Minute
	if report {
		m.lastRefused[err.Error()] = now
	}
	m.mu.Unlock()
	if report {
		m.cfg.OnRefused(err)
	}
}
