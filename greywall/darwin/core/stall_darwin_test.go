package main

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// withFlowHooks replaces the open and read callbacks for one test.
func withFlowHooks(t *testing.T, open func(*flowState), read func(uint64)) {
	t.Helper()
	origOpen, origRead := hostOpenFn.Load(), hostReadFn.Load()
	hostOpenFn.Store(open)
	hostReadFn.Store(read)
	t.Cleanup(func() {
		hostOpenFn.Store(origOpen)
		hostReadFn.Store(origRead)
	})
}

// The fault of 2026-12-17: one upload to a server that does not read stopped
// all new connections, because the client hand-off blocked the host's
// thread. The hand-off must return at once with a full queue, and ask for
// the next read only when a chunk left the queue.
func TestQueueOutboundNeverBlocksOnAStalledUpstream(t *testing.T) {
	withHostHooks(t, func(uint64, []byte) {}, func(uint64) {})
	var reads atomic.Int32
	withFlowHooks(t, func(fs *flowState) { fs.markHostOpened() }, func(uint64) { reads.Add(1) })

	srv, up := net.Pipe() // srv never reads until told: the upstream write stalls
	defer srv.Close()
	stalled := &writeSignalConn{Conn: up, entered: make(chan struct{})}
	fs := newTestFlow(stalled)
	go fs.pumpOutbound()
	defer fs.close()

	chunk := make([]byte, 1024)
	// The pump must be in the stalled write before the queue fills. If it
	// takes its first chunk after the pause, a chunk left the queue and one
	// read is correct, so the count below would be 1.
	if !fs.queueOutbound(chunk) {
		t.Fatal("the first chunk made the host wait")
	}
	select {
	case <-stalled.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the pump did not write the first chunk")
	}
	accepted, paused := 1, false
	done := make(chan struct{})
	go func() {
		defer close(done)
		// More than the queue holds: the pump takes one chunk and stalls in
		// the write, so the queue fills.
		for range cap(fs.outbound) + 8 {
			accepted++
			if !fs.queueOutbound(chunk) {
				paused = true
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("queueOutbound blocked on a stalled upstream")
	}
	if !paused {
		t.Fatalf("the host was never told to wait (%d chunks accepted)", accepted)
	}
	if accepted > cap(fs.outbound)+1 {
		t.Fatalf("%d chunks accepted, the queue holds %d", accepted, cap(fs.outbound))
	}
	if n := reads.Load(); n != 0 {
		t.Fatalf("read asked %d times while the upstream stalls", n)
	}

	// The server reads again: the pump takes a chunk and asks for one read.
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := srv.Read(buf); err != nil {
				return
			}
		}
	}()
	waitFor(t, "the read callback", func() bool { return reads.Load() == 1 })
}

// writeSignalConn closes entered when the first Write starts.
type writeSignalConn struct {
	net.Conn
	entered chan struct{}
	once    sync.Once
}

func (c *writeSignalConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.entered) })
	return c.Conn.Write(p)
}

// A chunk that comes while the host had to wait cannot be queued or dropped:
// the flow ends, and the call still returns at once.
func TestQueueOutboundOverflowClosesTheFlow(t *testing.T) {
	closed := make(chan struct{})
	withHostHooks(t, func(uint64, []byte) {}, func(uint64) { close(closed) })
	fs := newTestFlow(nil)
	for range cap(fs.outbound) {
		fs.queueOutbound([]byte("x"))
	}
	if fs.queueOutbound([]byte("y")) {
		t.Fatal("a chunk over the queue was accepted")
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("flow not closed")
	}
	if fs.queueOutbound([]byte("z")) {
		t.Fatal("a closed flow asked for more")
	}
}

// A dial that fails closes the flow before the host opens it: the client
// sees a failed connect and can try its next address.
func TestDialFailureClosesTheFlowUnopened(t *testing.T) {
	origEngine := proxyEngine
	proxyEngine = nil
	t.Cleanup(func() { proxyEngine = origEngine })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	_ = ln.Close() // nothing listens there now: the dial is refused

	var opened atomic.Bool
	closed := make(chan struct{})
	withHostHooks(t, func(uint64, []byte) {}, func(uint64) { close(closed) })
	withFlowHooks(t, func(*flowState) { opened.Store(true) }, func(uint64) {})

	fs := newTestFlow(nil)
	fs.dstIP, fs.dstPort = addr.IP.String(), addr.Port
	fs.connectAndRelay(nil)
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("flow not closed")
	}
	if opened.Load() {
		t.Fatal("the host was told to open a flow whose dial failed")
	}
}

// The host opens the flow only after the upstream is connected, and the
// relay starts only after the host's answer.
func TestOpenFollowsTheDial(t *testing.T) {
	origEngine := proxyEngine
	proxyEngine = nil
	t.Cleanup(func() { proxyEngine = origEngine })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)

	openAsked := make(chan *flowState, 1)
	withHostHooks(t, func(uint64, []byte) {}, func(uint64) {})
	withFlowHooks(t, func(fs *flowState) { openAsked <- fs }, func(uint64) {})

	fs := newTestFlow(nil)
	fs.dstIP, fs.dstPort = addr.IP.String(), addr.Port
	go fs.connectAndRelay(nil)
	defer fs.close()

	var srv net.Conn
	select {
	case srv = <-accepted:
		defer srv.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("no upstream connect")
	}
	select {
	case got := <-openAsked:
		if got != fs {
			t.Fatal("open asked for another flow")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the host was not told to open the flow")
	}

	// Before the host's answer nothing is relayed.
	fs.queueOutbound([]byte("hello"))
	_ = srv.SetReadDeadline(time.Now().Add(400 * time.Millisecond)) // > sniffDeadline
	buf := make([]byte, 16)
	if n, _ := srv.Read(buf); n != 0 {
		t.Fatalf("relayed %q before the host opened the flow", buf[:n])
	}
	fs.markHostOpened()
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := srv.Read(buf)
	if err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("after the open: %q, %v", buf[:n], err)
	}
}

// A host that gives no answer to the open callback (no gw_flow_opened, no
// close) must not keep the flow and its upstream connection.
func TestOpenWithNoAnswerClosesTheFlow(t *testing.T) {
	origEngine, origTimeout := proxyEngine, hostOpenTimeout
	proxyEngine, hostOpenTimeout = nil, 50*time.Millisecond
	t.Cleanup(func() { proxyEngine, hostOpenTimeout = origEngine, origTimeout })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	peerClosed := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err != nil {
			close(peerClosed)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)

	closed := make(chan struct{})
	withHostHooks(t, func(uint64, []byte) {}, func(uint64) { close(closed) })
	withFlowHooks(t, func(*flowState) {}, func(uint64) {})

	fs := newTestFlow(nil)
	fs.dstIP, fs.dstPort = addr.IP.String(), addr.Port
	fs.connectAndRelay(nil)
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("flow not closed")
	}
	select {
	case <-peerClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("the upstream connection stayed open")
	}
}

// A flow that closes during the dial closes the connection the dial made.
func TestSetUpstreamAfterCloseClosesTheConn(t *testing.T) {
	withHostHooks(t, func(uint64, []byte) {}, func(uint64) {})
	a, b := net.Pipe()
	defer b.Close()
	fs := newTestFlow(nil)
	fs.close()
	if fs.setUpstream(a) {
		t.Fatal("setUpstream accepted a conn for a closed flow")
	}
	if _, err := a.Write([]byte("x")); err == nil {
		t.Fatal("the conn stayed open")
	}
}

func dialLoopbackTracked(t *testing.T) (*trackedConn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := dialTracked(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	tc, ok := c.(*trackedConn)
	if !ok {
		t.Fatalf("dialTracked returned %T", c)
	}
	t.Cleanup(func() { _ = tc.Close(); _ = peer.Close() })
	return tc, peer
}

func tracked(c *trackedConn) bool {
	upstreamsMu.Lock()
	defer upstreamsMu.Unlock()
	_, ok := upstreams[c.id]
	return ok
}

func TestDialTrackedSetsTheDropTime(t *testing.T) {
	tc, _ := dialLoopbackTracked(t)
	rc, err := tc.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got int
	var gerr error
	if err := rc.Control(func(fd uintptr) {
		got, gerr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_RXT_CONNDROPTIME)
	}); err != nil || gerr != nil {
		t.Fatal(err, gerr)
	}
	if got != rxtDropSeconds {
		t.Fatalf("TCP_RXT_CONNDROPTIME = %d, want %d", got, rxtDropSeconds)
	}
	if !tracked(tc) {
		t.Fatal("not in the list")
	}
	_ = tc.Close()
	if tracked(tc) {
		t.Fatal("still in the list after Close")
	}
}

// After a network change, a connection bound to an address the machine no
// longer has is closed; one on a current address stays.
func TestSweepClosesConnsOnGoneAddresses(t *testing.T) {
	tc, peer := dialLoopbackTracked(t)
	orig := localIPs
	t.Cleanup(func() { localIPs = orig })

	localIPs = func() (map[string]bool, error) { return map[string]bool{"127.0.0.1": true}, nil }
	if n := sweepUpstreams(); n != 0 {
		t.Fatalf("closed %d conns on a current address", n)
	}
	if !tracked(tc) {
		t.Fatal("a live conn left the list")
	}

	localIPs = func() (map[string]bool, error) { return map[string]bool{"192.0.2.7": true}, nil }
	if n := sweepUpstreams(); n != 1 {
		t.Fatalf("closed %d conns, want 1", n)
	}
	if tracked(tc) {
		t.Fatal("the dead conn stayed in the list")
	}
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Fatal("the peer saw no close")
	}
}

func TestAddrGone(t *testing.T) {
	have := map[string]bool{"10.0.0.5": true, "fe80::1": true}
	cases := []struct {
		a    net.Addr
		want bool
	}{
		{&net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 1}, false},
		{&net.TCPAddr{IP: net.ParseIP("10.0.0.6"), Port: 1}, true},
		{&net.UDPAddr{IP: net.ParseIP("192.168.1.2"), Port: 1}, true},
		{&net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 1}, false},
		{&net.TCPAddr{IP: net.IPv4zero, Port: 1}, false}, // not bound to an address
		{&net.TCPAddr{}, false},
		{flowAddr("x"), false},
	}
	for _, c := range cases {
		if got := addrGone(c.a, have); got != c.want {
			t.Errorf("addrGone(%v) = %v, want %v", c.a, got, c.want)
		}
	}
}

// sweepRuns replaces the address list with one that has no address of the
// tracked conn and counts the sweeps.
func sweepRuns(t *testing.T) *atomic.Int32 {
	t.Helper()
	var runs atomic.Int32
	orig := localIPs
	t.Cleanup(func() { localIPs = orig })
	localIPs = func() (map[string]bool, error) {
		runs.Add(1)
		return map[string]bool{"192.0.2.7": true}, nil
	}
	return &runs
}

// A network that is not usable (Wi-Fi down, or not up yet
// after a wake) has no address. A sweep then would close every connection,
// also those that continue when the same address comes back. It must run
// none, and cancel one that waits.
func TestNetworkNotUsableRunsNoSweep(t *testing.T) {
	tc, _ := dialLoopbackTracked(t)
	runs := sweepRuns(t)

	networkChanged(false, 10*time.Millisecond)
	time.Sleep(80 * time.Millisecond)
	if n := runs.Load(); n != 0 {
		t.Fatalf("%d sweeps with no usable network", n)
	}

	networkChanged(true, 60*time.Millisecond)  // a sweep waits...
	networkChanged(false, 60*time.Millisecond) // ...and the network goes away
	time.Sleep(200 * time.Millisecond)
	if n := runs.Load(); n != 0 {
		t.Fatalf("%d sweeps: the sweep that waited was not cancelled", n)
	}
	if !tracked(tc) {
		t.Fatal("the connection was closed with no usable network")
	}
}

// A usable network runs one sweep, delay after the last change.
func TestNetworkUsableRunsOneSweep(t *testing.T) {
	tc, _ := dialLoopbackTracked(t)
	runs := sweepRuns(t)

	for range 5 { // a burst of changes
		networkChanged(true, 40*time.Millisecond)
	}
	waitFor(t, "the sweep", func() bool { return runs.Load() == 1 })
	time.Sleep(120 * time.Millisecond)
	if n := runs.Load(); n != 1 {
		t.Fatalf("%d sweeps for one burst", n)
	}
	if tracked(tc) {
		t.Fatal("the connection on an address that is gone stayed")
	}
}
