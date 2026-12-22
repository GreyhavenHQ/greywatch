package netcap

import (
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/attribution"
	core "github.com/GreyhavenHQ/greywatch/greywall/internal/ee/netcap"
)

// fakeQueue records the verdicts.
type fakeQueue struct {
	mu       sync.Mutex
	verdicts []string // "<id>:accept", "<id>:release", "<id>:block", "<id>:drop"
	err      error
}

func (q *fakeQueue) add(id uint32, v string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.err != nil {
		return q.err
	}
	q.verdicts = append(q.verdicts, string(rune('0'+id))+":"+v)
	return nil
}

func (q *fakeQueue) Accept(id uint32, mark uint32) error {
	switch mark {
	case MarkUDPRelease:
		return q.add(id, "release")
	case MarkUDPBlock:
		return q.add(id, "block")
	}
	return q.add(id, "accept")
}

func (q *fakeQueue) Drop(id uint32) error { return q.add(id, "drop") }

func (q *fakeQueue) got() []string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.verdicts)
}

// fakeSink is the capture: it records the calls and can answer a datagram
// from inside UDPDatagram, as the capture does for a released flow.
type fakeSink struct {
	mu        sync.Mutex
	opened    []uint64
	closed    []uint64
	datagrams []string
	ctl       map[uint64]core.UDPControl
	reply     map[uint64]core.UDPReply
	hints     map[uint64]core.Hint
	src, dst  map[uint64]netip.AddrPort
	onData    func(key uint64, ctl core.UDPControl)
}

func newFakeSink() *fakeSink {
	return &fakeSink{
		ctl: map[uint64]core.UDPControl{}, reply: map[uint64]core.UDPReply{}, hints: map[uint64]core.Hint{},
		src: map[uint64]netip.AddrPort{}, dst: map[uint64]netip.AddrPort{},
	}
}

func (s *fakeSink) OpenUDP(key uint64, src, dst netip.AddrPort, h core.Hint, reply core.UDPReply, ctl core.UDPControl) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opened = append(s.opened, key)
	s.ctl[key], s.reply[key], s.hints[key], s.src[key], s.dst[key] = ctl, reply, h, src, dst
}

func (s *fakeSink) UDPDatagram(key uint64, data []byte) {
	s.mu.Lock()
	s.datagrams = append(s.datagrams, string(data))
	fn, ctl := s.onData, s.ctl[key]
	s.mu.Unlock()
	if fn != nil {
		fn(key, ctl)
	}
}

func (s *fakeSink) CloseUDP(key uint64) {
	s.mu.Lock()
	s.closed = append(s.closed, key)
	s.mu.Unlock()
}

func newTestDiverter() (*udpDiverter, *fakeQueue, *fakeSink, *time.Time) {
	q, s := &fakeQueue{}, newFakeSink()
	d := newUDPDiverter(q, s)
	now := time.Unix(1000, 0)
	d.now = func() time.Time { return now }
	return d, q, s, &now
}

func want(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// The first datagrams of a flow are held; the capture hands them back in
// order and releases the flow; a datagram that still comes through the
// queue (its set entry ended) is released again without the capture.
func TestUDPDivertHoldAndRelease(t *testing.T) {
	d, q, s, _ := newTestDiverter()
	d.onPacket(1, ip4UDP(client4, server4, []byte("a")))
	d.onPacket(2, ip4UDP(client4, server4, []byte("b")))
	want(t, q.got(), nil) // both wait in the kernel
	want(t, s.datagrams, []string{"a", "b"})
	if len(s.opened) != 1 || s.src[1] != client4 || s.dst[1] != server4 {
		t.Fatalf("opened %v %v -> %v", s.opened, s.src[1], s.dst[1])
	}
	ctl := s.ctl[1]
	if err := ctl.Send([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := ctl.Send([]byte("b")); err != nil {
		t.Fatal(err)
	}
	if err := ctl.Release(); err != nil {
		t.Fatal(err)
	}
	want(t, q.got(), []string{"1:release", "2:release"})
	d.onPacket(3, ip4UDP(client4, server4, []byte("c")))
	want(t, q.got(), []string{"1:release", "2:release", "3:release"})
	want(t, s.datagrams, []string{"a", "b"}) // the capture does not see a released flow
	if d.open() != 1 {
		t.Fatalf("open %d", d.open())
	}
}

// Release gives what is still held its verdict, also when the capture sent
// none of it.
func TestUDPDivertReleaseFlushes(t *testing.T) {
	d, q, s, _ := newTestDiverter()
	d.onPacket(1, ip4UDP(client4, server4, []byte("a")))
	d.onPacket(2, ip4UDP(client4, server4, []byte("b")))
	_ = s.ctl[1].Release()
	want(t, q.got(), []string{"1:release", "2:release"})
	// A send with nothing held is not an error (the capture would relay).
	if err := s.ctl[1].Send([]byte("late")); err != nil {
		t.Fatal(err)
	}
	want(t, q.got(), []string{"1:release", "2:release"})
}

// A datagram the capture hands back from inside UDPDatagram (a flow it has
// already decided to forward) is the one just queued.
func TestUDPDivertSendInsideDatagram(t *testing.T) {
	d, q, s, _ := newTestDiverter()
	s.onData = func(_ uint64, ctl core.UDPControl) { _ = ctl.Send(nil) }
	d.onPacket(7, ip4UDP(client4, server4, []byte("a")))
	want(t, q.got(), []string{"7:release"})
}

// A blocked flow: the held datagrams are rejected, and later ones too.
func TestUDPDivertBlock(t *testing.T) {
	d, q, s, _ := newTestDiverter()
	d.onPacket(1, ip6UDP(client6, server6, []byte("a")))
	_ = s.ctl[1].Block()
	d.onPacket(2, ip6UDP(client6, server6, []byte("b")))
	want(t, q.got(), []string{"1:block", "2:block"})
	want(t, s.datagrams, []string{"a"})
}

// A flow the capture takes (the QUIC MITM): its datagrams are dropped in
// the kernel and still go to the capture.
func TestUDPDivertTake(t *testing.T) {
	d, q, s, _ := newTestDiverter()
	d.onPacket(1, ip4UDP(client4, server4, []byte("a")))
	s.ctl[1].(core.UDPTaker).Take()
	d.onPacket(2, ip4UDP(client4, server4, []byte("b")))
	want(t, q.got(), []string{"1:drop", "2:drop"})
	want(t, s.datagrams, []string{"a", "b"})
	// The capture gives up on it (MITM trust revoked): released.
	_ = s.ctl[1].Release()
	d.onPacket(3, ip4UDP(client4, server4, []byte("c")))
	want(t, q.got(), []string{"1:drop", "2:drop", "3:release"})
}

// Flows are by address pair: another source port or server is another flow.
func TestUDPDivertFlowsByTuple(t *testing.T) {
	d, _, s, _ := newTestDiverter()
	other := netip.MustParseAddrPort("192.0.2.10:50001")
	d.onPacket(1, ip4UDP(client4, server4, []byte("a")))
	d.onPacket(2, ip4UDP(other, server4, []byte("b")))
	d.onPacket(3, ip4UDP(client4, netip.MustParseAddrPort("203.0.113.8:443"), []byte("c")))
	d.onPacket(4, ip4UDP(client4, server4, []byte("d")))
	if len(s.opened) != 3 || d.open() != 3 {
		t.Fatalf("opened %v open %d", s.opened, d.open())
	}
}

// What is not a whole UDP datagram is dropped and opens no flow.
func TestUDPDivertNotUDP(t *testing.T) {
	d, q, s, _ := newTestDiverter()
	d.onPacket(1, []byte{0x45, 0, 0})
	want(t, q.got(), []string{"1:drop"})
	if len(s.opened) != 0 || d.stats.notUDP.Load() != 1 {
		t.Fatal("a flow for a packet that is not UDP")
	}
}

// A flow holds a bounded number of datagrams; the rest are dropped and the
// capture does not get them.
func TestUDPDivertHoldLimit(t *testing.T) {
	d, q, s, _ := newTestDiverter()
	for i := range udpMaxHeld + 2 {
		d.onPacket(uint32(i%9+1), ip4UDP(client4, server4, []byte("x")))
	}
	if len(s.datagrams) != udpMaxHeld {
		t.Fatalf("capture got %d datagrams", len(s.datagrams))
	}
	if got := q.got(); len(got) != 2 || got[0][2:] != "drop" || got[1][2:] != "drop" {
		t.Fatalf("verdicts %v", got)
	}
}

// A datagram nobody gave a verdict for is dropped when its time ends, so it
// does not stay in the kernel's queue.
func TestUDPDivertHoldExpires(t *testing.T) {
	d, q, s, now := newTestDiverter()
	d.onPacket(1, ip4UDP(client4, server4, []byte("a")))
	*now = now.Add(udpHoldMax - time.Millisecond)
	d.onPacket(2, ip4UDP(client4, server4, []byte("b")))
	d.sweep()
	want(t, q.got(), nil)
	*now = now.Add(2 * time.Millisecond)
	d.sweep()
	want(t, q.got(), []string{"1:drop"})
	if d.stats.expired.Load() != 1 {
		t.Fatal("not counted")
	}
	// The capture hands back the oldest it still expects; that is now 2.
	_ = s.ctl[1].Send(nil)
	want(t, q.got(), []string{"1:drop", "2:release"})
}

// A flow with no datagram for udpIdle ends: the capture is told, and the
// next datagram of the same addresses opens a new flow.
func TestUDPDivertIdleEnds(t *testing.T) {
	d, q, s, now := newTestDiverter()
	d.onPacket(1, ip4UDP(client4, server4, []byte("a")))
	_ = s.ctl[1].Release()
	*now = now.Add(udpIdle - time.Second)
	d.onPacket(2, ip4UDP(client4, server4, []byte("b"))) // still in use
	*now = now.Add(udpIdle - time.Second)
	d.sweep()
	if len(s.closed) != 0 {
		t.Fatal("a flow in use ended")
	}
	*now = now.Add(2 * time.Second)
	d.sweep()
	if !slices.Equal(s.closed, []uint64{1}) || d.open() != 0 {
		t.Fatalf("closed %v open %d", s.closed, d.open())
	}
	d.onPacket(3, ip4UDP(client4, server4, []byte("c")))
	if !slices.Equal(s.opened, []uint64{1, 2}) {
		t.Fatalf("opened %v", s.opened)
	}
	want(t, q.got(), []string{"1:release", "2:release"}) // 3 is held for the new flow
	// The old flow's control does nothing to the new one.
	_ = s.ctl[1].Block()
	want(t, q.got(), []string{"1:release", "2:release"})
}

// Above the flow limit, a new flow's datagrams are dropped (fail closed:
// the client uses TCP); flows that exist continue.
func TestUDPDivertFlowLimit(t *testing.T) {
	d, q, s, _ := newTestDiverter()
	for i := range udpMaxFlows {
		d.onPacket(1, ip4UDP(netip.AddrPortFrom(client4.Addr(), uint16(1024+i)), server4, nil))
	}
	q.mu.Lock()
	q.verdicts = nil
	q.mu.Unlock()
	d.onPacket(2, ip4UDP(netip.AddrPortFrom(client4.Addr(), 100), server4, nil))
	want(t, q.got(), []string{"2:drop"})
	if len(s.opened) != udpMaxFlows || d.stats.refused.Load() != 1 {
		t.Fatalf("opened %d refused %d", len(s.opened), d.stats.refused.Load())
	}
	d.onPacket(3, ip4UDP(netip.AddrPortFrom(client4.Addr(), 1024), server4, nil))
	want(t, q.got(), []string{"2:drop"}) // held: an existing flow
}

// stop ends every flow, accepts what is held, and accepts what comes after.
func TestUDPDivertStop(t *testing.T) {
	d, q, s, _ := newTestDiverter()
	d.onPacket(1, ip4UDP(client4, server4, []byte("a")))
	d.stop()
	d.onPacket(2, ip4UDP(client4, server4, []byte("b")))
	want(t, q.got(), []string{"1:accept", "2:accept"})
	if !slices.Equal(s.closed, []uint64{1}) || len(s.opened) != 1 {
		t.Fatalf("closed %v opened %v", s.closed, s.opened)
	}
}

type fakeSender struct {
	mu     sync.Mutex
	sent   []string
	closed int
}

func (f *fakeSender) Send(to netip.AddrPort, p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, to.String()+" "+string(p))
	return nil
}

func (f *fakeSender) Close() { f.mu.Lock(); f.closed++; f.mu.Unlock() }

// Replies go to the client from a sender for the flow's server; it is
// opened at the first reply and given back when the flow ends.
func TestUDPDivertReply(t *testing.T) {
	d, _, s, now := newTestDiverter()
	sender := &fakeSender{}
	var servers []netip.AddrPort
	d.replier = func(server netip.AddrPort) (replySender, error) {
		servers = append(servers, server)
		return sender, nil
	}
	d.onPacket(1, ip4UDP(client4, server4, []byte("a")))
	if len(servers) != 0 {
		t.Fatal("a reply socket before a reply")
	}
	if err := s.reply[1]([]byte("r1")); err != nil {
		t.Fatal(err)
	}
	_ = s.reply[1]([]byte("r2"))
	if !slices.Equal(servers, []netip.AddrPort{server4}) || !slices.Equal(sender.sent, []string{client4.String() + " r1", client4.String() + " r2"}) {
		t.Fatalf("servers %v sent %v", servers, sender.sent)
	}
	*now = now.Add(udpIdle + time.Second)
	d.sweep()
	if sender.closed != 1 {
		t.Fatalf("sender closed %d times", sender.closed)
	}
	if err := s.reply[1]([]byte("late")); !errors.Is(err, errFlowClosed) {
		t.Fatalf("reply after the end: %v", err)
	}
}

func TestUDPDivertReplyUnavailable(t *testing.T) {
	d, _, s, _ := newTestDiverter()
	d.onPacket(1, ip4UDP(client4, server4, []byte("a")))
	if err := s.reply[1]([]byte("r")); !errors.Is(err, errNoReplies) {
		t.Fatalf("no replier: %v", err)
	}
	d.replier = func(netip.AddrPort) (replySender, error) { return nil, errors.New("bind refused") }
	if err := s.reply[1]([]byte("r")); err == nil {
		t.Fatal("a failed socket gave no error")
	}
}

// The owner lookup goes to the capture as the flow's hint, with the flow's
// addresses.
func TestUDPDivertLookupHint(t *testing.T) {
	d, _, s, _ := newTestDiverter()
	var gotSrc, gotDst netip.AddrPort
	d.lookup = func(src, dst netip.AddrPort) (attribution.Result, bool) {
		gotSrc, gotDst = src, dst
		return attribution.Result{PID: 42}, true
	}
	d.onPacket(1, ip4UDP(client4, server4, nil))
	h := s.hints[1]
	if h.OwnerKnown || h.Lookup == nil {
		t.Fatalf("hint %+v", h)
	}
	if res, ok := h.Lookup(); !ok || res.PID != 42 || gotSrc != client4 || gotDst != server4 {
		t.Fatalf("lookup %+v %v %v -> %v", res, ok, gotSrc, gotDst)
	}
}

// A verdict the kernel refuses is counted; the flow goes on.
func TestUDPDivertVerdictError(t *testing.T) {
	d, q, s, _ := newTestDiverter()
	d.onPacket(1, ip4UDP(client4, server4, []byte("a")))
	q.mu.Lock()
	q.err = errors.New("netlink down")
	q.mu.Unlock()
	if err := s.ctl[1].Send(nil); err == nil {
		t.Fatal("the capture must learn that the send failed (it relays then)")
	}
	s.ctl[1].(core.UDPTaker).Take()
	d.onPacket(2, ip4UDP(client4, server4, []byte("b")))
	if d.stats.verdictErrs.Load() == 0 {
		t.Fatal("not counted")
	}
}

// Datagrams from the queue's loop and verdicts from the capture's
// goroutines at the same time (run with -race).
func TestUDPDivertConcurrent(t *testing.T) {
	d, _, s, _ := newTestDiverter()
	d.now = time.Now
	var wg sync.WaitGroup
	s.onData = func(_ uint64, ctl core.UDPControl) {
		wg.Add(1)
		go func() { defer wg.Done(); _ = ctl.Send(nil) }()
	}
	for i := range 2000 {
		d.onPacket(uint32(i), ip4UDP(netip.AddrPortFrom(client4.Addr(), uint16(2000+i%50)), server4, []byte("x")))
		if i%100 == 0 {
			d.sweep()
		}
	}
	wg.Wait()
	d.stop()
}
