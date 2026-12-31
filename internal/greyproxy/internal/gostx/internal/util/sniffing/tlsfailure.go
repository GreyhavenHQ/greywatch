package sniffing

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"
)

// A per-connection hook that learns why an
// intercepted TLS handshake failed, so the endpoint can audit it and learn a
// bypass for clients that reject the MITM leaf.

type tlsFailureKey struct{}

// TLSFailureHook receives the side ("client": our leaf toward the app,
// "upstream": our handshake toward the server) and the handshake error.
type TLSFailureHook func(side string, err error)

// WithTLSFailureHook returns ctx carrying hook.
func WithTLSFailureHook(ctx context.Context, hook TLSFailureHook) context.Context {
	return context.WithValue(ctx, tlsFailureKey{}, hook)
}

type tlsAcceptedKey struct{}

// TLSAcceptedHook is told that the client accepted the MITM leaf: after the
// handshake it sent data on the decrypted connection. At most once per
// connection.
type TLSAcceptedHook func()

// WithTLSAcceptedHook returns ctx carrying hook.
func WithTLSAcceptedHook(ctx context.Context, hook TLSAcceptedHook) context.Context {
	return context.WithValue(ctx, tlsAcceptedKey{}, hook)
}

// silentCloseWindow: a client that closes or resets the connection this soon
// after a successful MITM handshake, without sending one byte, is reported
// as a client-side failure. Some clients check the certificate only after
// the handshake (curl with OpenSSL) and then reset the connection with no
// alert; to the MITM the handshake succeeded. A browser's unused preconnect
// closes only after an idle timeout, well past this window.
const silentCloseWindow = time.Second

// watchFirstRead wraps the decrypted client connection after a successful
// handshake: when its first read ends the connection (EOF or reset) with no
// data within silentCloseWindow, the hook is told (side "client").
func watchFirstRead(ctx context.Context, conn net.Conn) net.Conn {
	_, fail := ctx.Value(tlsFailureKey{}).(TLSFailureHook)
	_, accepted := ctx.Value(tlsAcceptedKey{}).(TLSAcceptedHook)
	if !fail && !accepted {
		return conn
	}
	return &firstReadConn{Conn: conn, ctx: ctx, start: time.Now()}
}

type firstReadConn struct {
	net.Conn
	ctx   context.Context
	start time.Time
	done  bool
}

func (c *firstReadConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if !c.done {
		c.done = true
		closed := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET)
		if n == 0 && closed && time.Since(c.start) < silentCloseWindow {
			reportTLSFailure(c.ctx, "client", fmt.Errorf("client closed the connection right after the MITM handshake, before any request: %w", err))
		}
		if n > 0 {
			if h, ok := c.ctx.Value(tlsAcceptedKey{}).(TLSAcceptedHook); ok && h != nil {
				h()
			}
		}
	}
	return n, err
}

func reportTLSFailure(ctx context.Context, side string, err error) {
	if h, ok := ctx.Value(tlsFailureKey{}).(TLSFailureHook); ok && h != nil && err != nil {
		h(side, err)
	}
}
