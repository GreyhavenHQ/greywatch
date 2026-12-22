package main

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// The adapter satisfies net.PacketConn (compile-time check quic-go relies on).
var _ net.PacketConn = (*udpPacketConn)(nil)

// ReadFrom yields pushed client datagrams; WriteTo sends back through the host
// bridge; Close unblocks a pending ReadFrom.
func TestUDPPacketConnReadWriteClose(t *testing.T) {
	c := newUDPPacketConn(7)

	// WriteTo -> host bridge.
	got := make(chan []byte, 1)
	withUDPHostHook(t, func(id uint64, data []byte) {
		if id == 7 {
			cp := make([]byte, len(data))
			copy(cp, data)
			got <- cp
		}
	})
	if n, err := c.WriteTo([]byte("reply"), c.Remote()); err != nil || n != 5 {
		t.Fatalf("WriteTo = %d, %v", n, err)
	}
	select {
	case b := <-got:
		if string(b) != "reply" {
			t.Fatalf("host got %q", b)
		}
	case <-time.After(time.Second):
		t.Fatal("WriteTo did not reach the host bridge")
	}

	// push -> ReadFrom.
	c.Push([]byte("hello"))
	buf := make([]byte, 64)
	n, addr, err := c.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("ReadFrom = %q, %v", buf[:n], err)
	}
	if addr.String() != c.Remote().String() {
		t.Fatalf("ReadFrom addr = %v, want %v", addr, c.Remote())
	}

	// Close unblocks a pending ReadFrom with ErrClosed.
	done := make(chan error, 1)
	go func() { _, _, e := c.ReadFrom(buf); done <- e }()
	time.Sleep(20 * time.Millisecond)
	_ = c.Close()
	select {
	case e := <-done:
		if !errors.Is(e, net.ErrClosed) {
			t.Fatalf("blocked ReadFrom after Close = %v, want ErrClosed", e)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock ReadFrom")
	}
}

// A read past its deadline reports a timeout (net.Error with Timeout()).
func TestUDPPacketConnReadDeadline(t *testing.T) {
	c := newUDPPacketConn(1)
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(-time.Second))
	_, _, err := c.ReadFrom(make([]byte, 8))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired ReadFrom = %v, want deadline exceeded", err)
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("deadline error is not a net.Error Timeout: %v", err)
	}
}
