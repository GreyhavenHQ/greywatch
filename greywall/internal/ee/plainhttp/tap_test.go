package plainhttp

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

type txnLog struct {
	mu  sync.Mutex
	txs []Txn
}

func (l *txnLog) emit(tx Txn) { l.mu.Lock(); l.txs = append(l.txs, tx); l.mu.Unlock() }

func (l *txnLog) get() []Txn { l.mu.Lock(); defer l.mu.Unlock(); return append([]Txn(nil), l.txs...) }

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitDone(t *testing.T, tap *Tap) {
	t.Helper()
	select {
	case <-tap.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("tap goroutine did not exit")
	}
}

// A large body that is not kept is skipped by Feed once the parser read its
// head: far more than the queue bound passes without a backlog.
func TestTapSkipsUnkeptBodies(t *testing.T) {
	var log txnLog
	var stops []StopReason
	tap := NewTap(Options{Emit: log.emit}, 64<<10, func(r StopReason, _ string) { stops = append(stops, r) })
	tap.Feed(ClientToServer, []byte("GET /iso HTTP/1.1\r\nHost: big.test\r\n\r\n"))
	const size = 8 << 20
	tap.Feed(ServerToClient, []byte("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 8388608\r\n\r\n"))
	waitUntil(t, func() bool { return tap.skipTo[ServerToClient].Load() > 0 })
	chunk := bytes.Repeat([]byte("z"), 32<<10)
	for sent := 0; sent < size; sent += len(chunk) {
		tap.Feed(ServerToClient, chunk)
	}
	tap.Feed(ClientToServer, []byte("GET /after HTTP/1.1\r\nHost: big.test\r\n\r\n"))
	tap.Feed(ServerToClient, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	tap.Close()
	waitDone(t, tap)
	got := log.get()
	if len(stops) != 0 || len(got) != 2 || got[0].ResponseBytes != size || got[1].URI != "/after" {
		t.Fatalf("stops %v, %d txns: %s", stops, len(got), summary(got))
	}
	if n := globalQueued.Load(); n != 0 {
		t.Fatalf("global queue %d after close", n)
	}
}

// A parser that cannot keep up stops (backlog) instead of growing; the
// relay's Feed never blocks.
func TestTapBacklog(t *testing.T) {
	release := make(chan struct{})
	stopped := make(chan StopReason, 1)
	tap := NewTap(Options{Emit: func(Txn) { <-release }}, 64<<10, func(r StopReason, _ string) { stopped <- r })
	tap.Feed(ClientToServer, []byte("GET / HTTP/1.1\r\nHost: slow.test\r\n\r\n"))
	tap.Feed(ServerToClient, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	// The goroutine is now blocked in Emit: everything else queues.
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	for range 100 {
		tap.Feed(ClientToServer, bytes.Repeat([]byte("a"), 4096))
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Feed took %v", d)
	}
	close(release)
	select {
	case r := <-stopped:
		if r != StopBacklog {
			t.Fatalf("stop %q", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no stop")
	}
	waitDone(t, tap)
	tap.Feed(ClientToServer, []byte("x")) // after the stop: dropped
	tap.EOF(ClientToServer)
	tap.Close()
	if n := globalQueued.Load(); n != 0 {
		t.Fatalf("global queue %d after stop", n)
	}
}

// The global bound stops a flow too.
func TestTapGlobalBound(t *testing.T) {
	old := GlobalMaxQueueBytes
	GlobalMaxQueueBytes = 1024
	defer func() { GlobalMaxQueueBytes = old }()
	release := make(chan struct{})
	stopped := make(chan StopReason, 1)
	tap := NewTap(Options{Emit: func(Txn) { <-release }}, 1<<20, func(r StopReason, _ string) { stopped <- r })
	tap.Feed(ClientToServer, []byte("GET / HTTP/1.1\r\nHost: g.test\r\n\r\n"))
	tap.Feed(ServerToClient, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	time.Sleep(50 * time.Millisecond)
	tap.Feed(ClientToServer, make([]byte, 2048))
	close(release)
	if r := <-stopped; r != StopBacklog {
		t.Fatalf("stop %q", r)
	}
	waitDone(t, tap)
	if n := globalQueued.Load(); n != 0 {
		t.Fatalf("global queue %d", n)
	}
}

// Close emits a request that got no response, and the goroutine exits.
func TestTapCloseFinishes(t *testing.T) {
	var log txnLog
	tap := NewTap(Options{Emit: log.emit}, 0, nil)
	tap.Feed(ClientToServer, []byte("GET /pending HTTP/1.1\r\nHost: c.test\r\n\r\n"))
	tap.EOF(ClientToServer)
	tap.Close()
	tap.Close()
	waitDone(t, tap)
	if got := log.get(); len(got) != 1 || got[0].StatusCode != 0 || got[0].URI != "/pending" {
		t.Fatalf("%s", summary(got))
	}
	var nilTap *Tap
	nilTap.Feed(0, []byte("x"))
	nilTap.EOF(0)
	nilTap.Close()
}
