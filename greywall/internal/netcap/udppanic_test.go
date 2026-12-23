package netcap

import (
	"sync/atomic"
	"testing"
	"time"
)

// panicControl panics when the capture sends a datagram from the client's
// socket (the forward path, outside f.mu), from send number from on.
type panicControl struct {
	fakeControl
	from  int
	sends atomic.Int32
}

func (p *panicControl) Send(b []byte) error {
	if int(p.sends.Add(1)) >= p.from {
		panic("platform send fault")
	}
	return p.fakeControl.Send(b)
}

func setUDPTestPanic(t *testing.T, fn func(stage string)) {
	t.Helper()
	udpTestPanic.Store(&fn)
	t.Cleanup(func() { udpTestPanic.Store(nil) })
}

func udpOpen(c *Capture) int {
	return len(c.snapshotUDPFlows())
}

// datagram calls UDPDatagram as the platform's read loop does and fails the
// test if it does not return (a lock left held) or a panic escapes.
func datagram(t *testing.T, c *Capture, key uint64, b []byte) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.UDPDatagram(key, b)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("UDPDatagram blocked: the read loop would stop for every flow")
	}
}

// A panic while classifying a datagram (under
// f.mu, on the platform's read loop) drops that flow only; the read loop
// goes on and the next flow is forwarded.
func TestUDPPanicWhileClassifying(t *testing.T) {
	setUDPTestPanic(t, func(stage string) {
		if stage == "classify" {
			panic("classify fault")
		}
	})
	c := newCapture(t, &recSink{})
	up := newUDPEcho(t)
	bad := &fakeControl{}
	c.OpenUDP(1, clientAddr, up.addr(), selfHint(), (&replies{}).fn, bad)
	datagram(t, c, 1, []byte("first"))
	waitFor(t, func() bool { return udpOpen(c) == 0 })
	datagram(t, c, 1, []byte("again")) // the flow is gone: counted unknown
	if s, rel, _ := bad.snapshot(); len(s) != 0 || rel != 0 {
		t.Fatalf("a dropped flow was forwarded: sent %v released %d", s, rel)
	}

	udpTestPanic.Store(nil)
	good := &fakeControl{}
	c.OpenUDP(2, clientAddr, up.addr(), selfHint(), (&replies{}).fn, good)
	datagram(t, c, 2, []byte("next"))
	waitFor(t, func() bool { _, rel, _ := good.snapshot(); return rel == 1 })
}

// A panic in decide while it holds f.mu gives the lock back and closes the
// flow: a later datagram for it does not block the read loop.
func TestUDPPanicWhileDecidingLocked(t *testing.T) {
	setUDPTestPanic(t, func(stage string) {
		if stage == "decide" {
			panic("decide fault")
		}
	})
	c := newCapture(t, &recSink{})
	up := newUDPEcho(t)
	c.OpenUDP(1, clientAddr, up.addr(), selfHint(), (&replies{}).fn, &fakeControl{})
	datagram(t, c, 1, []byte("first"))
	waitFor(t, func() bool { return udpOpen(c) == 0 })
	datagram(t, c, 1, []byte("again"))
}

// A panic outside f.mu (the platform's send, from decide's forward and from
// the read loop) closes the flow; the read loop goes on.
func TestUDPPanicInForward(t *testing.T) {
	c := newCapture(t, &recSink{})
	up := newUDPEcho(t)
	c.OpenUDP(1, clientAddr, up.addr(), selfHint(), (&replies{}).fn, &panicControl{from: 1})
	datagram(t, c, 1, []byte("first")) // decide forwards it: panics there
	waitFor(t, func() bool { return udpOpen(c) == 0 })

	// On the read loop: forwarded and released, then a late datagram's send
	// panics in UDPDatagram itself.
	late := &panicControl{from: 2}
	c.OpenUDP(3, clientAddr, up.addr(), selfHint(), (&replies{}).fn, late)
	datagram(t, c, 3, []byte("first"))
	waitFor(t, func() bool { _, rel, _ := late.snapshot(); return rel == 1 })
	datagram(t, c, 3, []byte("late"))
	waitFor(t, func() bool { return udpOpen(c) == 0 })

	good := &fakeControl{}
	c.OpenUDP(2, clientAddr, up.addr(), selfHint(), (&replies{}).fn, good)
	datagram(t, c, 2, []byte("next"))
	waitFor(t, func() bool { _, rel, _ := good.snapshot(); return rel == 1 })
}

// A panic while routeLocked holds f.mu (on the read loop): the defer gives
// the lock back, the read loop's recover closes the flow, and the loop goes
// on (the recover must not assume f.mu is free).
func TestUDPPanicWhileRouting(t *testing.T) {
	setUDPTestPanic(t, func(stage string) {
		if stage == "route" {
			panic("route fault")
		}
	})
	c := newCapture(t, &recSink{})
	up := newUDPEcho(t)
	c.OpenUDP(1, clientAddr, up.addr(), selfHint(), (&replies{}).fn, &fakeControl{})
	datagram(t, c, 1, []byte("first"))
	waitFor(t, func() bool { return udpOpen(c) == 0 })
	datagram(t, c, 1, []byte("again"))

	udpTestPanic.Store(nil)
	good := &fakeControl{}
	c.OpenUDP(2, clientAddr, up.addr(), selfHint(), (&replies{}).fn, good)
	datagram(t, c, 2, []byte("next"))
	waitFor(t, func() bool { _, rel, _ := good.snapshot(); return rel == 1 })
}
