// Package sockmark tags every socket the daemon itself opens with a fixed
// SO_MARK so the nftables redirect rule can skip them. Without it the daemon's
// upstream dials and its package-manager queries would all be redirected back
// into its own listener.
package sockmark

import (
	"context"
	"net"
	"net/http"
	"syscall"
	"time"
)

// Mark is the fwmark value ("GW" in hex, arbitrary but recognisable in
// `nft list ruleset`).
const Mark = 0x4757

// Dialer returns a net.Dialer whose sockets carry Mark.
func Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: control, Resolver: Resolver()}
}

// DialContext is the marked equivalent of net.Dialer.DialContext.
func DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return Dialer(10*time.Second).DialContext(ctx, network, addr)
}

// Resolver returns a net.Resolver whose own dials (TCP fallback for large
// answers) are marked.
func Resolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 5 * time.Second, Control: control}
			return d.DialContext(ctx, network, address)
		},
	}
}

// Transport returns an http.Transport (with the given TLS config applied by
// the caller) that dials through the marked dialer.
func Transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = Dialer(30 * time.Second).DialContext
	t.Proxy = nil // never honour proxy env vars: we ARE the proxy
	return t
}

// Control marks a socket: a net.Dialer or net.ListenConfig Control function.
func Control(network, address string, c syscall.RawConn) error {
	return control(network, address, c)
}

func control(_, _ string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) { serr = setMark(int(fd)) })
	if err != nil {
		return err
	}
	return serr
}
