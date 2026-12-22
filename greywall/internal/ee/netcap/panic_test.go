package netcap

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/attribution"
)

// A panic in a flow's goroutine ends that flow; the capture keeps serving.
// The upstream dialer runs in serve's goroutine, so
// a dialer that panics stands in for any fault on the relay path.
func TestFlowPanicEndsOnlyThatFlow(t *testing.T) {
	var calls int
	c, err := New(Options{ProxyPort: 1, Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		if calls == 1 {
			panic("dialer fault")
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}, selfResolver{}, selfProcs{}, nil, &recSink{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	useLayer(t, c, "default")
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		for {
			s, err := up.Accept()
			if err != nil {
				return
			}
			_, _ = s.Write([]byte("ok"))
			s.Close()
		}
	}()
	dial := intercept(t, c)

	bad := dial(up.Addr().String())
	defer bad.Close()
	_, _ = bad.Write([]byte("hello\n"))
	_ = bad.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := bad.Read(make([]byte, 1)); err == nil {
		t.Fatal("the flow that panicked was not closed")
	}
	waitFor(t, func() bool { return c.OpenFlows() == 0 })

	// The capture still serves the next flow.
	good := dial(up.Addr().String())
	defer good.Close()
	_, _ = good.Write([]byte("hello\n"))
	_ = good.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2)
	if _, err := good.Read(buf); err != nil || string(buf) != "ok" {
		t.Fatalf("next flow: %q %v", buf, err)
	}
}

// panicResolver panics on its first lookup, then attributes to this process.
type panicResolver struct{ calls *atomic.Int32 }

func (r panicResolver) Lookup(src, dst netip.AddrPort) (attribution.Result, bool) {
	if r.calls.Add(1) == 1 {
		panic("identity lookup fault")
	}
	return selfResolver{}.Lookup(src, dst)
}
func (panicResolver) Name() string { return "panic" }

// panicReadConn is an upstream connection whose Read panics: the s->c
// relay pump reads it.
type panicReadConn struct{ net.Conn }

func (panicReadConn) Read([]byte) (int, error) { panic("relay pump fault") }

// echoUpstream accepts connections, writes "ok" and closes.
func echoUpstream(t *testing.T) net.Listener {
	t.Helper()
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = up.Close() })
	go func() {
		for {
			s, err := up.Accept()
			if err != nil {
				return
			}
			_, _ = s.Write([]byte("ok"))
			_ = s.Close()
		}
	}()
	return up
}

// closedSoon reports whether the capture closed conn within d (a read
// error that is not the deadline).
func closedSoon(conn net.Conn, d time.Duration) error {
	_, _ = conn.Write([]byte("hello\n"))
	_ = conn.SetReadDeadline(time.Now().Add(d))
	_, err := io.ReadAll(conn)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}
	return nil
}

// A panic in the identity lookup ends that flow at once (identityDone is
// closed before the recover closes the flow), and the
// capture serves the next flow.
func TestFlowPanicInIdentityLookup(t *testing.T) {
	var calls atomic.Int32
	// 10 s: the old defer order kept the flow open this long. Set on this
	// capture only (a package variable raced other tests' flows).
	c, err := New(Options{ProxyPort: 1, IdentityWait: 10 * time.Second}, panicResolver{&calls}, selfProcs{}, nil, &recSink{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	useLayer(t, c, "default")
	up := echoUpstream(t)
	dial := intercept(t, c)

	bad := dial(up.Addr().String())
	defer bad.Close()
	if err := closedSoon(bad, 3*time.Second); err != nil {
		t.Fatalf("the flow whose identity lookup panicked was not closed in time: %v", err)
	}
	waitFor(t, func() bool { return c.OpenFlows() == 0 })
	if calls.Load() < 1 {
		t.Fatal("the resolver was not called")
	}

	good := dial(up.Addr().String())
	defer good.Close()
	_, _ = good.Write([]byte("hello\n"))
	_ = good.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(good, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("next flow: %q %v", buf, err)
	}
}

// A panic in a relay pump ends that flow, and the capture serves the next.
func TestFlowPanicInRelayPump(t *testing.T) {
	var calls atomic.Int32
	c, err := New(Options{ProxyPort: 1, Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err == nil && calls.Add(1) == 1 {
			return panicReadConn{conn}, nil
		}
		return conn, err
	}}, selfResolver{}, selfProcs{}, nil, &recSink{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	useLayer(t, c, "default")
	up := echoUpstream(t)
	dial := intercept(t, c)

	bad := dial(up.Addr().String())
	defer bad.Close()
	if err := closedSoon(bad, 5*time.Second); err != nil {
		t.Fatalf("the flow whose relay pump panicked was not closed: %v", err)
	}
	waitFor(t, func() bool { return c.OpenFlows() == 0 })

	good := dial(up.Addr().String())
	defer good.Close()
	_, _ = good.Write([]byte("hello\n"))
	_ = good.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(good, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("next flow: %q %v", buf, err)
	}
}
