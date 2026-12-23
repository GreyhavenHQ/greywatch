package quic

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

var _ net.PacketConn = (*PacketConn)(nil)

func TestPacketConnReadWriteClose(t *testing.T) {
	got := make(chan []byte, 1)
	c := NewPacketConn(func(b []byte) { got <- b })
	sent := 0
	c.SentToClient = func(n int) { sent += n }
	buf := []byte("reply")
	if n, err := c.WriteTo(buf, c.Remote()); err != nil || n != 5 {
		t.Fatalf("WriteTo = %d, %v", n, err)
	}
	buf[0] = 'X' // the writer got its own copy
	if b := <-got; string(b) != "reply" || sent != 5 {
		t.Fatalf("wrote %q, counted %d", b, sent)
	}
	in := []byte("hello")
	c.Push(in)
	in[0] = 'X'
	rb := make([]byte, 64)
	n, addr, err := c.ReadFrom(rb)
	if err != nil || string(rb[:n]) != "hello" || addr.String() != c.Remote().String() {
		t.Fatalf("ReadFrom = %q %v %v", rb[:n], addr, err)
	}
	done := make(chan error, 1)
	go func() { _, _, e := c.ReadFrom(rb); done <- e }()
	time.Sleep(20 * time.Millisecond)
	_ = c.Close()
	if e := <-done; !errors.Is(e, net.ErrClosed) {
		t.Fatalf("ReadFrom after Close = %v", e)
	}
	if _, err := c.WriteTo([]byte("x"), nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteTo after Close = %v", err)
	}
}

func TestPacketConnReadDeadlineAndFullQueue(t *testing.T) {
	c := NewPacketConn(func([]byte) {})
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(-time.Second))
	_, _, err := c.ReadFrom(make([]byte, 8))
	var ne net.Error
	if !errors.Is(err, os.ErrDeadlineExceeded) || !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expired ReadFrom = %v", err)
	}
	for range packetQueue + 10 { // never blocks: excess is dropped
		c.Push([]byte("d"))
	}
	if len(c.in) != packetQueue {
		t.Fatalf("queued %d", len(c.in))
	}
}
