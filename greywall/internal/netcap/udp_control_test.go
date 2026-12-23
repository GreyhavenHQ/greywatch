package netcap

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

// fakeControl records what the capture asks the platform to do.
type fakeControl struct {
	mu       sync.Mutex
	sent     []string
	released int
	blocked  int
	sendErr  error
}

func (f *fakeControl) Send(b []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sendErr != nil {
		return f.sendErr
	}
	f.sent = append(f.sent, string(b))
	return nil
}

func (f *fakeControl) Release() error {
	f.mu.Lock()
	f.released++
	f.mu.Unlock()
	return nil
}

func (f *fakeControl) Block() error {
	f.mu.Lock()
	f.blocked++
	f.mu.Unlock()
	return nil
}

func (f *fakeControl) snapshot() (sent []string, released, blocked int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sent...), f.released, f.blocked
}

// A flow the capture won't intercept goes back to the platform: what it held
// is sent from the client's socket, in order, then the diversion stops; it
// never touches an upstream socket of the service's.
func TestUDPForwardsAndReleases(t *testing.T) {
	c := newCapture(t, &recSink{})
	up := newUDPEcho(t)
	ctl := &fakeControl{}
	c.OpenUDP(1, clientAddr, up.addr(), selfHint(), (&replies{}).fn, ctl)
	c.UDPDatagram(1, []byte("first"))
	waitFor(t, func() bool { _, rel, _ := ctl.snapshot(); return rel == 1 })
	c.UDPDatagram(1, []byte("late")) // diverted before the release took effect
	waitFor(t, func() bool { s, _, _ := ctl.snapshot(); return len(s) == 2 })
	sent, released, blocked := ctl.snapshot()
	if strings.Join(sent, ",") != "first,late" || released != 1 || blocked != 0 {
		t.Fatalf("sent %v released %d blocked %d", sent, released, blocked)
	}
	if up.received() != 0 {
		t.Fatal("a released flow was relayed from the service")
	}
	if c.Status().UDPReleased != 1 {
		t.Fatal("release not counted")
	}
}

// Nothing has left as the client yet when the first send fails: relay the
// whole flow from the service instead, so it keeps one address.
func TestUDPForwardFallsBackToRelay(t *testing.T) {
	c := newCapture(t, &recSink{})
	up := newUDPEcho(t)
	r := &replies{}
	ctl := &fakeControl{sendErr: errors.New("no endpoint")}
	c.OpenUDP(2, clientAddr, up.addr(), selfHint(), r.fn, ctl)
	c.UDPDatagram(2, []byte("x"))
	waitFor(t, func() bool { return r.count() == 1 })
	c.UDPDatagram(2, []byte("y"))
	waitFor(t, func() bool { return r.count() == 2 })
	if _, released, _ := ctl.snapshot(); released != 0 {
		t.Fatal("released a flow it relays")
	}
}

// A denied flow is blocked in the platform: the client's sends fail, so it
// falls back to TCP at once.
func TestUDPDenyBlocksInPlatform(t *testing.T) {
	c := newCapture(t, &recSink{})
	useLayer(t, c, selfProfile(`,"enforcement_mode":"enforce","default_action":"deny"`))
	ctl := &fakeControl{}
	c.OpenUDP(3, clientAddr, newUDPEcho(t).addr(), selfHint(), (&replies{}).fn, ctl)
	c.UDPDatagram(3, []byte("x"))
	waitFor(t, func() bool { _, _, b := ctl.snapshot(); return b == 1 })
	if s, rel, _ := ctl.snapshot(); len(s) != 0 || rel != 0 {
		t.Fatalf("denied flow sent %v / released %d", s, rel)
	}
}
