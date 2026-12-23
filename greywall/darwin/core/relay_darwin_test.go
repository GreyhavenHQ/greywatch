package main

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// withHostHooks swaps the host delivery hooks for one test, restoring them after.
// The hooks live behind atomic.Value (they're read from live relay/close
// goroutines), so swap and restore through Store/Load — a plain assignment would
// race those readers under -race.
func withHostHooks(t *testing.T, write func(uint64, []byte), closeFn func(uint64)) {
	t.Helper()
	origWrite, origClose := hostWriteFn.Load(), hostCloseFn.Load()
	hostWriteFn.Store(write)
	hostCloseFn.Store(closeFn)
	t.Cleanup(func() {
		hostWriteFn.Store(origWrite)
		hostCloseFn.Store(origClose)
	})
}

func newTestFlow(upstream net.Conn) *flowState {
	return &flowState{
		id:           1,
		outbound:     make(chan []byte, 16),
		writeDone:    make(chan struct{}, 1),
		done:         make(chan struct{}),
		clientDone:   make(chan struct{}),
		identityDone: make(chan struct{}),
		upstream:     upstream,
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

// Client -> upstream: bytes pushed via the inbound queue reach the upstream
// connection (after the sniffer classifies and flushes the first chunk).
func TestPumpOutboundForwardsClientData(t *testing.T) {
	withHostHooks(t, func(uint64, []byte) {}, func(uint64) {})

	srv, up := net.Pipe()
	defer srv.Close()
	fs := newTestFlow(up)
	go fs.pumpOutbound()
	defer close(fs.done)

	req := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	got := make([]byte, len(req))
	readErr := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(srv, got)
		readErr <- err
	}()

	fs.outbound <- req
	if err := <-readErr; err != nil {
		t.Fatalf("read from upstream: %v", err)
	}
	if !bytes.Equal(got, req) {
		t.Fatalf("forwarded %q, want %q", got, req)
	}
}

// Upstream -> client: bytes are delivered via hostWrite with one-at-a-time
// backpressure, and upstream EOF flushes a final empty write then closes the
// flow exactly once.
func TestPumpInboundRelaysAndTearsDown(t *testing.T) {
	var mu sync.Mutex
	var received bytes.Buffer
	eofs, closes := 0, 0

	srv, up := net.Pipe()
	fs := newTestFlow(up)

	withHostHooks(
		t,
		func(_ uint64, data []byte) {
			mu.Lock()
			if len(data) == 0 {
				eofs++
			} else {
				received.Write(data)
			}
			mu.Unlock()
			if len(data) > 0 { // ack like gw_flow_write_done
				select {
				case fs.writeDone <- struct{}{}:
				default:
				}
			}
		},
		func(uint64) { mu.Lock(); closes++; mu.Unlock() },
	)

	go fs.pumpInbound()

	payload := []byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody")
	if _, err := srv.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	srv.Close() // upstream EOF

	waitFor(t, "flow teardown", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return closes == 1
	})

	mu.Lock()
	defer mu.Unlock()
	if !bytes.Contains(received.Bytes(), []byte("body")) {
		t.Fatalf("relayed %q, missing body", received.Bytes())
	}
	if eofs != 1 {
		t.Fatalf("upstream EOF signals = %d, want 1", eofs)
	}
	if closes != 1 {
		t.Fatalf("host close calls = %d, want 1", closes)
	}
}

// Client half-close: the upstream write side is shut (server sees EOF) but the
// flow is NOT torn down, so the response can still relay. Needs a real TCP conn
// because CloseWrite only applies to *net.TCPConn.
func TestHalfCloseShutsUpstreamWriteOnly(t *testing.T) {
	withHostHooks(t, func(uint64, []byte) {}, func(uint64) {})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type accepted struct {
		c net.Conn
		e error
	}
	acceptCh := make(chan accepted, 1)
	go func() { c, e := ln.Accept(); acceptCh <- accepted{c, e} }()

	up, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	got := <-acceptCh
	if got.e != nil {
		t.Fatal(got.e)
	}
	serverConn := got.c
	defer serverConn.Close()

	fs := newTestFlow(up)
	go fs.pumpOutbound()

	fs.outbound <- []byte("bye")
	fs.clientDoneOnce.Do(func() { close(fs.clientDone) })

	_ = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 3)
	if _, err := io.ReadFull(serverConn, buf); err != nil {
		t.Fatalf("read final client bytes: %v", err)
	}
	if string(buf) != "bye" {
		t.Fatalf("got %q, want %q", buf, "bye")
	}
	if _, err := serverConn.Read(make([]byte, 8)); err != io.EOF {
		t.Fatalf("after half-close want EOF, got %v", err)
	}

	select {
	case <-fs.done:
		t.Fatal("flow fully closed on half-close; expected write side only")
	default:
	}
}

// closeAndNotify notifies the host exactly once even if called repeatedly, and
// the host-initiated close() path never notifies back (which would deadlock or
// double-close).
func TestCloseSemantics(t *testing.T) {
	var mu sync.Mutex
	closes := 0
	withHostHooks(t, func(uint64, []byte) {}, func(uint64) { mu.Lock(); closes++; mu.Unlock() })

	srv, up := net.Pipe()
	defer srv.Close()
	fs := newTestFlow(up)

	fs.closeAndNotify()
	fs.closeAndNotify() // idempotent
	fs.close()          // host-initiated: must not notify

	mu.Lock()
	defer mu.Unlock()
	if closes != 1 {
		t.Fatalf("host close calls = %d, want 1", closes)
	}
}
