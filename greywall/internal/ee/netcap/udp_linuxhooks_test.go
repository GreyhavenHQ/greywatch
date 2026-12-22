package netcap

import (
	"errors"
	"os"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/attribution"
)

// takingControl is a fakeControl on a platform that holds the datagrams
// (UDPTaker).
type takingControl struct {
	fakeControl
	taken atomic.Int32
}

func (c *takingControl) Take() { c.taken.Add(1) }

// The owner the platform did not record comes from Hint.Lookup, on the
// flow's goroutine: the flow is attributed and its events carry the session.
func TestUDPHintLookup(t *testing.T) {
	sink := &recSink{}
	c := newCapture(t, sink)
	useLayer(t, c, "default")
	var calls atomic.Int32
	h := Hint{Lookup: func() (attribution.Result, bool) {
		calls.Add(1)
		return selfHint().Owner, true
	}}
	ctl := &fakeControl{}
	c.OpenUDP(21, clientAddr, newUDPEcho(t).addr(), h, (&replies{}).fn, ctl)
	c.UDPDatagram(21, []byte("x"))
	waitFor(t, func() bool { _, rel, _ := ctl.snapshot(); return rel == 1 })
	if calls.Load() != 1 {
		t.Fatalf("lookup calls: %d", calls.Load())
	}
	if st := c.Status(); st.Attributed != 1 || st.Unattributed != 0 {
		t.Fatalf("attributed %d unattributed %d", st.Attributed, st.Unattributed)
	}
	c.CloseUDP(21)
	waitFor(t, func() bool { return netFrames(sink) >= 1 })
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if got, want := sink.net[0].SessionID, (selfProcs{}).SessionID(os.Getpid(), selfStart); got != want {
		t.Fatalf("session %q, want %q", got, want)
	}
}

// A platform that looks the owner up after the flow opened, and finds
// none, gets the flow refused: released, the same addresses would carry
// QUIC with no owner, no rule and no event.
func TestUDPHintLookupMiss(t *testing.T) {
	c := newCapture(t, &recSink{})
	h := Hint{Lookup: func() (attribution.Result, bool) { return attribution.Result{}, false }}
	ctl := &fakeControl{}
	up := newUDPEcho(t)
	c.OpenUDP(22, clientAddr, up.addr(), h, (&replies{}).fn, ctl)
	c.UDPDatagram(22, []byte("x"))
	waitFor(t, func() bool { _, _, b := ctl.snapshot(); return b == 1 })
	st := c.Status()
	if sent, rel, _ := ctl.snapshot(); len(sent) != 0 || rel != 0 || up.received() != 0 || st.Unattributed != 1 || st.UDPUnowned != 1 || st.UDPReleased != 0 {
		t.Fatalf("sent %d released %d upstream %d status %+v", len(sent), rel, up.received(), st)
	}
}

// The socket of the kernel (a tunnel) has no process: the flow is let
// through, as a flow with no owner is on a platform with no lookup.
func TestUDPHintLookupNoProcess(t *testing.T) {
	c := newCapture(t, &recSink{})
	h := Hint{Lookup: func() (attribution.Result, bool) { return attribution.Result{NoProcess: true}, false }}
	ctl := &fakeControl{}
	c.OpenUDP(27, clientAddr, newUDPEcho(t).addr(), h, (&replies{}).fn, ctl)
	c.UDPDatagram(27, []byte("x"))
	waitFor(t, func() bool { _, rel, _ := ctl.snapshot(); return rel == 1 })
	if st := c.Status(); st.UDPUnowned != 0 {
		t.Fatalf("unowned %d", st.UDPUnowned)
	}
}

// No lookup (macOS records the owner with the flow): a flow with no
// owner is handed back, as before.
func TestUDPNoOwnerNoLookup(t *testing.T) {
	c := newCapture(t, &recSink{})
	ctl := &fakeControl{}
	c.OpenUDP(28, clientAddr, newUDPEcho(t).addr(), Hint{}, (&replies{}).fn, ctl)
	c.UDPDatagram(28, []byte("x"))
	waitFor(t, func() bool { _, rel, _ := ctl.snapshot(); return rel == 1 })
	if st := c.Status(); st.UDPUnowned != 0 {
		t.Fatalf("unowned %d", st.UDPUnowned)
	}
}

// A platform that holds the datagrams is told when the capture relays a
// flow itself (the first send from the client's socket failed).
func TestUDPRelayFallbackTakes(t *testing.T) {
	c := newCapture(t, &recSink{})
	r := &replies{}
	ctl := &takingControl{fakeControl: fakeControl{sendErr: errors.New("no endpoint")}}
	c.OpenUDP(23, clientAddr, newUDPEcho(t).addr(), selfHint(), r.fn, ctl)
	c.UDPDatagram(23, []byte("x"))
	waitFor(t, func() bool { return r.count() == 1 })
	if ctl.taken.Load() != 1 {
		t.Fatalf("taken %d", ctl.taken.Load())
	}
}

// A flow that is handed back is not taken.
func TestUDPForwardDoesNotTake(t *testing.T) {
	c := newCapture(t, &recSink{})
	ctl := &takingControl{}
	c.OpenUDP(24, clientAddr, newUDPEcho(t).addr(), selfHint(), (&replies{}).fn, ctl)
	c.UDPDatagram(24, []byte("x"))
	waitFor(t, func() bool { _, rel, _ := ctl.snapshot(); return rel == 1 })
	if ctl.taken.Load() != 0 {
		t.Fatal("a released flow was taken")
	}
}

// Options.UDPSocketControl runs on the socket the capture opens to a
// server: the relay's upstream.
func TestUDPSocketControl(t *testing.T) {
	var relay atomic.Int32
	c, err := New(Options{ProxyPort: 1, UDPSocketControl: func(string, string, syscall.RawConn) error {
		relay.Add(1)
		return nil
	}}, selfResolver{}, selfProcs{}, nil, &recSink{})
	if err != nil {
		t.Fatal(err)
	}
	r := &replies{}
	c.OpenUDP(25, clientAddr, newUDPEcho(t).addr(), selfHint(), r.fn, nil)
	c.UDPDatagram(25, []byte("x"))
	waitFor(t, func() bool { return r.count() == 1 })
	if relay.Load() != 1 {
		t.Fatalf("control calls on the relay socket: %d", relay.Load())
	}
}
