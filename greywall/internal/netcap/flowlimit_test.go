package netcap

import (
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/attribution"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
)

// silentServer accepts connections and never reads, writes or closes them
// until the test ends (a server that ignores FIN).
func silentServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	return ln.Addr().String()
}

// idleCapture is a capture with a short HalfCloseIdle and maxFlows.
func idleCapture(t *testing.T, maxFlows int) *Capture {
	t.Helper()
	c, err := New(Options{ProxyPort: 1, MaxFlows: maxFlows, HalfCloseIdle: 300 * time.Millisecond}, selfResolver{}, selfProcs{}, nil, &recSink{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	useLayer(t, c, "default")
	return c
}

// The client half-closes and the server never answers: the flow ends after
// HalfCloseIdle, and the client sees the end.
func TestRelayHalfCloseIdleEndsFlow(t *testing.T) {
	c := idleCapture(t, 0)
	dial := intercept(t, c)
	conn := dial(silentServer(t))
	defer conn.Close()
	if _, err := conn.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	conn.(*net.TCPConn).CloseWrite()
	waitFor(t, func() bool { return c.OpenFlows() == 1 })

	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatalf("client read: %v (want the flow to end)", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("flow ended after %v", d)
	}
	waitFor(t, func() bool { return c.OpenFlows() == 0 })
}

// After the client's half-close, a server that keeps sending, with gaps
// shorter than HalfCloseIdle, is not cut, even when the whole answer takes
// longer than HalfCloseIdle.
func TestRelayHalfCloseIdleKeepsActiveAnswer(t *testing.T) {
	c := idleCapture(t, 0)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const chunks = 8 // 8 x 100 ms = 800 ms, longer than HalfCloseIdle
	go func() {
		s, err := ln.Accept()
		if err != nil {
			return
		}
		defer s.Close()
		_, _ = io.Copy(io.Discard, s) // until the client's half-close
		for i := 0; i < chunks; i++ {
			time.Sleep(100 * time.Millisecond)
			if _, err := s.Write([]byte("x")); err != nil {
				return
			}
		}
	}()
	dial := intercept(t, c)
	conn := dial(ln.Addr().String())
	defer conn.Close()
	if _, err := conn.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	conn.(*net.TCPConn).CloseWrite()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != chunks {
		t.Fatalf("got %d bytes, want %d (answer cut)", len(got), chunks)
	}
}

// Above MaxFlows a connection is closed at once and counted; a freed slot is
// used again.
func TestFlowLimitRefusesAboveMax(t *testing.T) {
	// A closed client is a half-close to the relay; the silent server then
	// keeps the flow until HalfCloseIdle.
	c := idleCapture(t, 2)
	dst := silentServer(t)
	dial := intercept(t, c)
	a := dial(dst)
	defer a.Close()
	b := dial(dst)
	defer b.Close()
	waitFor(t, func() bool { return c.OpenFlows() == 2 })

	refused := dial(dst)
	defer refused.Close()
	_ = refused.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := refused.Read(make([]byte, 1)); err == nil {
		t.Fatal("third connection was not closed")
	}
	if s := c.Status(); s.Refused != 1 || s.OpenFlows != 2 || s.Accepted != 2 {
		t.Fatalf("status refused=%d open=%d accepted=%d, want 1, 2, 2", s.Refused, s.OpenFlows, s.Accepted)
	}

	a.Close() // the flow ends with its client; its slot is free again
	waitFor(t, func() bool { return c.OpenFlows() == 1 })
	d := dial(dst)
	defer d.Close()
	waitFor(t, func() bool { return c.OpenFlows() == 2 })
	if s := c.Status(); s.Refused != 1 || s.Accepted != 3 {
		t.Fatalf("after a slot freed: refused=%d accepted=%d, want 1, 3", s.Refused, s.Accepted)
	}
}

// One owner's flows above MaxFlowsPerUser are closed once the owner is
// known, below the global MaxFlows, and write no net event; the slot is
// given back when a flow ends.
func TestFlowLimitPerUser(t *testing.T) {
	sink := &recSink{}
	c, err := New(Options{ProxyPort: 1, MaxFlows: 10, MaxFlowsPerUser: 2, HalfCloseIdle: 300 * time.Millisecond}, selfResolver{}, selfProcs{}, nil, sink)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	useLayer(t, c, "default")
	dst := silentServer(t)
	dial := intercept(t, c)
	a := dial(dst)
	defer a.Close()
	b := dial(dst)
	defer b.Close()
	waitFor(t, func() bool {
		c.flowsMu.Lock()
		defer c.flowsMu.Unlock()
		return len(c.flows) == 2 && len(c.userFlows) == 1 && sumUserFlows(c) == 2
	})

	third := dial(dst)
	defer third.Close()
	_ = third.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := third.Read(make([]byte, 1)); err == nil {
		t.Fatal("third flow of the same user was not closed")
	}
	waitFor(t, func() bool { return c.OpenFlows() == 2 })
	if s := c.Status(); s.Refused != 1 {
		t.Fatalf("refused=%d, want 1", s.Refused)
	}
	sink.mu.Lock()
	events := len(sink.net)
	sink.mu.Unlock()
	if events != 0 {
		t.Fatalf("%d net events, want none for the refused flow", events)
	}

	a.Close() // half-close, then HalfCloseIdle ends the flow and frees its slot
	waitFor(t, func() bool { return c.OpenFlows() == 1 })
	d := dial(dst)
	defer d.Close()
	waitFor(t, func() bool { return c.OpenFlows() == 2 })
	if s := c.Status(); s.Refused != 1 {
		t.Fatalf("after a slot freed: refused=%d, want 1", s.Refused)
	}
}

func sumUserFlows(c *Capture) int {
	n := 0
	for _, v := range c.userFlows {
		n += v
	}
	return n
}

// slowResolver attributes each flow to this process after a delay (an
// owner resolved after the identity wait).
type slowResolver struct{ delay time.Duration }

func (r slowResolver) Lookup(src, dst netip.AddrPort) (attribution.Result, bool) {
	time.Sleep(r.delay)
	return selfResolver{}.Lookup(src, dst)
}
func (slowResolver) Name() string { return "slow" }

// An owner known only after the identity wait is still
// held to MaxFlowsPerUser; its flows count in the unknown-owner bucket
// until then.
func TestFlowLimitPerUserLateOwner(t *testing.T) {
	c, err := New(Options{ProxyPort: 1, MaxFlows: 20, MaxFlowsPerUser: 2, IdentityWait: 50 * time.Millisecond}, slowResolver{900 * time.Millisecond}, selfProcs{}, nil, &recSink{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	useLayer(t, c, "default")
	dst := silentServer(t)
	dial := intercept(t, c)
	for range 6 {
		conn := dial(dst)
		defer conn.Close()
	}
	// Both counts: the connections are served on their own goroutines, so
	// two open flows alone can come before the other four arrive.
	waitFor(t, func() bool { return c.OpenFlows() == 2 && c.Status().Refused == 4 })
	// The open flows moved to the owner's uid when it arrived: the
	// unknown-owner bucket is free for flows of other users.
	waitFor(t, func() bool {
		c.flowsMu.Lock()
		defer c.flowsMu.Unlock()
		return c.userFlows[unknownOwner] == 0 && len(c.userFlows) == 1 && sumUserFlows(c) == 2
	})
	// A later flow of the same user is refused once its owner arrives.
	late := dial(dst)
	defer late.Close()
	_ = late.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := late.Read(make([]byte, 1)); err == nil {
		t.Fatal("a fifth flow of the same user was not closed")
	}
	if s := c.Status(); s.Refused != 5 {
		t.Fatalf("refused=%d, want 5", s.Refused)
	}
}

// Flows whose owner is never known share the unknown-owner bucket, so they
// cannot fill MaxFlows for every user either.
func TestFlowLimitUnknownOwner(t *testing.T) {
	c, err := New(Options{ProxyPort: 1, MaxFlows: 20, MaxFlowsPerUser: 2, IdentityWait: 50 * time.Millisecond}, noResolver{}, selfProcs{}, nil, &recSink{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	useLayer(t, c, "default")
	dst := silentServer(t)
	dial := intercept(t, c)
	for range 5 {
		conn := dial(dst)
		defer conn.Close()
	}
	waitFor(t, func() bool { return c.OpenFlows() == 2 && c.Status().Refused == 3 })
	c.flowsMu.Lock()
	defer c.flowsMu.Unlock()
	if c.userFlows[unknownOwner] != 2 || len(c.userFlows) != 1 {
		t.Fatalf("slots %v", c.userFlows)
	}
}

// Refusals are audited into the owner's store at most once a minute, with
// the count (nothing in the audit explained them).
func TestFlowLimitAudit(t *testing.T) {
	c, err := New(Options{ProxyPort: 1, MaxFlowsPerUser: 1}, selfResolver{}, selfProcs{}, nil, &recSink{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	var mu sync.Mutex
	var evs []audit.Event
	c.SetLocalAudit(func(uid uint32, e audit.Event) {
		mu.Lock()
		evs = append(evs, e)
		mu.Unlock()
	})
	dst := netip.MustParseAddrPort("192.0.2.1:443")
	for range 3 {
		c.refuseOverLimit(1000, true, dst)
	}
	c.refuseOverLimit(0, false, dst) // unknown owner: no store to audit into
	mu.Lock()
	if len(evs) != 1 || evs[0].Reason != audit.FlowLimit || evs[0].Count != 1 {
		t.Fatalf("events %+v", evs)
	}
	mu.Unlock()
	c.flowsMu.Lock()
	c.limitAudits[1000].last = time.Now().Add(-2 * limitAuditEvery) // a minute later
	c.flowsMu.Unlock()
	c.refuseOverLimit(1000, true, dst)
	mu.Lock()
	defer mu.Unlock()
	if len(evs) != 2 || evs[1].Count != 3 {
		t.Fatalf("second event %+v, want the 2 held back plus this one", evs)
	}
	if s := c.Status(); s.Refused != 5 {
		t.Fatalf("refused=%d", s.Refused)
	}
}

// A flow that already closed takes no slot: close gave its slot back
// once, so a slot taken afterwards would never be returned.
func TestClaimSlotAfterClose(t *testing.T) {
	c, err := New(Options{ProxyPort: 1}, selfResolver{}, selfProcs{}, nil, &recSink{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	f := &flow{c: c, id: 99}
	if c.claimSlot(f, 1000, true) {
		t.Fatal("a flow not in the table took a slot")
	}
	c.flowsMu.Lock()
	c.flows[f.id] = f
	c.flowsMu.Unlock()
	if !c.claimSlot(f, 0, false) || !c.claimSlot(f, 1000, true) || !c.claimSlot(f, 1000, true) {
		t.Fatal("claim refused")
	}
	c.flowsMu.Lock()
	defer c.flowsMu.Unlock()
	got := map[uint32]int{}
	for k, v := range c.userFlows {
		got[k] = v
	}
	delete(c.flows, f.id) // a bare flow: Stop must not close it
	c.releaseUserSlot(f)
	if got[1000] != 1 || got[unknownOwner] != 0 {
		t.Fatalf("slots %v: the move from unknown to the uid is not exact", got)
	}
}
