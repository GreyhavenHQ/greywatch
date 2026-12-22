package plainhttp

import "testing"

// A panic while parsing (here in the emit
// of a round trip) stops this flow's reader with StopFailed, an audited
// stop; later chunks are not queued and nothing stays counted.
func TestTapPanicStopsReader(t *testing.T) {
	held := globalHeld.Load()
	stopped := make(chan StopReason, 1)
	tap := NewTap(Options{Emit: func(Txn) { panic("emit fault") }}, 64<<10, func(r StopReason, _ string) { stopped <- r })
	// Two pipelined requests: the second's head is held in the parsers'
	// budget when the first one's emit panics.
	tap.Feed(ClientToServer, []byte("GET /x HTTP/1.1\r\nHost: a.test\r\n\r\nGET /y HTTP/1.1\r\nHost: a.test\r\n\r\n"))
	tap.Feed(ServerToClient, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	waitDone(t, tap)
	if r := <-stopped; r != StopFailed || !r.Failure() {
		t.Fatalf("stop %q", r)
	}
	tap.Feed(ClientToServer, []byte("GET /y HTTP/1.1\r\nHost: a.test\r\n\r\n")) // a no-op now
	tap.Close()
	if n := globalQueued.Load(); n != 0 {
		t.Fatalf("global queue %d after the stop", n)
	}
	if n := globalHeld.Load(); n != held {
		t.Fatalf("parsers' budget %d after the stop, was %d: the held head leaked", n, held)
	}
}
