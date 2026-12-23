package main

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// loopbackIndex is the index of the loopback interface (lo0).
func loopbackIndex(t *testing.T) uint32 {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			return uint32(i.Index)
		}
	}
	t.Skip("no loopback interface")
	return 0
}

// boundIfOf reads a socket's interface binding back from the kernel.
func boundIfOf(t *testing.T, c syscall.Conn, level, opt int) int {
	t.Helper()
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got int
	var gerr error
	if err := rc.Control(func(fd uintptr) { got, gerr = unix.GetsockoptInt(int(fd), level, opt) }); err != nil {
		t.Fatal(err)
	}
	if gerr != nil {
		t.Fatal(gerr)
	}
	return got
}

func loopbackListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return ln
}

// A flow that its client bound to an interface gets an upstream connection
// bound to the same interface; a flow that is not bound gets none.
func TestDialOnBindsToTheInterface(t *testing.T) {
	lo := loopbackIndex(t)
	ln := loopbackListener(t)

	c, err := dialOn(context.Background(), "tcp", ln.Addr().String(), lo)
	if err != nil {
		t.Fatalf("bound dial on loopback: %v", err)
	}
	defer c.Close()
	tc, ok := c.(*trackedConn)
	if !ok {
		t.Fatalf("bound dial returned %T, not a tracked conn", c)
	}
	if got := boundIfOf(t, tc.TCPConn, unix.IPPROTO_IP, unix.IP_BOUND_IF); got != int(lo) {
		t.Fatalf("IP_BOUND_IF = %d, want %d", got, lo)
	}

	u, err := dialOn(context.Background(), "tcp", ln.Addr().String(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if got := boundIfOf(t, u.(*trackedConn).TCPConn, unix.IPPROTO_IP, unix.IP_BOUND_IF); got != 0 {
		t.Fatalf("flow that is not bound: IP_BOUND_IF = %d, want 0", got)
	}
}

// No fallback: a destination that the bound interface cannot reach fails; it
// must not go out on the default route.
func TestDialOnHasNoFallback(t *testing.T) {
	lo := loopbackIndex(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := dialOn(ctx, "tcp", "192.0.2.1:443", lo) // TEST-NET-1, not on loopback
	if err == nil {
		_ = c.Close()
		t.Fatal("a dial bound to loopback reached a remote address")
	}
	// The kernel refuses at once (no route on that interface); a timeout
	// would mean that packets went out somewhere.
	if ctx.Err() != nil {
		t.Fatalf("the bound dial ran into the timeout, not a route error: %v", err)
	}
}

// An interface that does not exist fails the dial with the cause.
func TestDialOnUnknownInterface(t *testing.T) {
	ln := loopbackListener(t)
	c, err := dialOn(context.Background(), "tcp", ln.Addr().String(), 1<<30)
	if err == nil {
		_ = c.Close()
		t.Fatal("dial bound to an interface that does not exist succeeded")
	}
	if !strings.Contains(err.Error(), "bind to interface") {
		t.Fatalf("error does not name the binding: %v", err)
	}
}

func TestDialerFor(t *testing.T) {
	if dialerFor(0) != nil {
		t.Fatal("a flow that is not bound must use the engine's dialer")
	}
	if dialerFor(3) == nil {
		t.Fatal("a bound flow has no dialer")
	}
}

// The UDP socket of a bound flow is bound, and still sends to and receives
// from an IPv4 remote through the dual-stack socket.
func TestListenUDPOnBindsAndRelays(t *testing.T) {
	lo := loopbackIndex(t)
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 64)
		for {
			n, src, err := srv.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = srv.WriteToUDPAddrPort(buf[:n], src)
		}
	}()

	c, err := listenUDPOn(lo)
	if err != nil {
		t.Fatalf("bound UDP socket: %v", err)
	}
	defer c.Close()
	if got := boundIfOf(t, c, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF); got != int(lo) {
		t.Fatalf("IPV6_BOUND_IF = %d, want %d", got, lo)
	}
	dst := srv.LocalAddr().(*net.UDPAddr).AddrPort()
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	if _, err := c.WriteToUDPAddrPort([]byte("ping"), dst); err != nil {
		t.Fatalf("send on the bound socket: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := c.ReadFromUDPAddrPort(buf)
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("reply on the bound socket: %q, %v", buf[:n], err)
	}

	// A remote the bound interface cannot reach gets nothing (no fallback).
	if _, err := c.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("192.0.2.1:443")); err == nil {
		t.Fatal("a loopback-bound socket sent to a remote address")
	}

	u, err := listenUDPOn(0)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if got := boundIfOf(t, u, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF); got != 0 {
		t.Fatalf("socket that is not bound: IPV6_BOUND_IF = %d, want 0", got)
	}
}

// A UDP flow opened with an interface makes its upstream socket on it.
func TestUDPFlowSocketIsBound(t *testing.T) {
	lo := loopbackIndex(t)
	const id = 990001
	openUDPFlowOn(id, nil, "127.0.0.1", 443, lo)
	fs := lookupUDP(id)
	if fs == nil {
		t.Fatal("flow not registered")
	}
	defer fs.closeAndNotify()
	c, err := fs.socket()
	if err != nil {
		t.Fatal(err)
	}
	if got := boundIfOf(t, c, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF); got != int(lo) {
		t.Fatalf("flow socket: IPV6_BOUND_IF = %d, want %d", got, lo)
	}
}
