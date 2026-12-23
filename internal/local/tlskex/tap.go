package tlskex

import (
	"net"
	"sync"
	"sync/atomic"
)

// TapConn wraps the upstream connection of an intercepted flow: it feeds a
// copy of the first bytes it reads (the server's handshake) to a parser. Once
// the parser is done a read costs one atomic load.
type TapConn struct {
	net.Conn
	mu   sync.Mutex
	p    ServerParser
	done atomic.Bool
}

// NewTapConn wraps c.
func NewTapConn(c net.Conn) *TapConn { return &TapConn{Conn: c} }

func (t *TapConn) Read(b []byte) (int, error) {
	n, err := t.Conn.Read(b)
	if n > 0 && !t.done.Load() {
		t.mu.Lock()
		if t.p.Feed(b[:n]) {
			t.done.Store(true)
		}
		t.mu.Unlock()
	}
	return n, err
}

// Server is what the server's handshake showed so far.
func (t *TapConn) Server() *Server {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.p.Result()
}

// CloseWrite passes a half-close through when the wrapped conn has one.
func (t *TapConn) CloseWrite() error {
	if cw, ok := t.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
