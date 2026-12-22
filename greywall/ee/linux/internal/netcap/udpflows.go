package netcap

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/attribution"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/logx"
	core "github.com/GreyhavenHQ/greywatch/greywall/internal/ee/netcap"
)

// UDP diversion (QUIC), the part that does not depend on the kernel: the
// table of diverted flows and what happens to each queued datagram. The
// kernel holds a queued datagram until it gets a verdict, so the capture's
// UDPControl maps onto verdicts:
//
//   - Send (the capture hands a datagram back): the oldest held datagram of
//     the flow is accepted with the release mark. It continues from the
//     client's own socket, and the kernel stops queuing the flow.
//   - Release: the datagrams still held continue the same way.
//   - Block: the held datagrams are rejected, and the later ones too.
//   - Take (a relay from the daemon's socket): the held
//     datagrams and the later ones are dropped here, because the capture
//     sends their content itself.
//
// Linux gives no event when a client's UDP socket closes. A flow ends when
// no datagram of it came through the queue for udpIdle. A released flow
// that is still in use sends one each time its entry in the kernel's set
// ends (UDPReleasedTimeout).

const (
	// udpMaxFlows bounds the table. Above it a new flow's datagrams are
	// dropped (the client uses TCP, which is captured), so a process cannot
	// send QUIC that is not seen by filling the table.
	udpMaxFlows = 8192
	// udpMaxHeld bounds the datagrams one flow holds in the queue while the
	// capture decides (the capture keeps the same number).
	udpMaxHeld = 64
	// udpHoldMax bounds how long a datagram waits for a verdict. The capture
	// decides in about its identity wait (250 ms); a datagram still held
	// after this has no flow that will give it a verdict.
	udpHoldMax = 3 * time.Second
	// udpIdle ends a flow. Longer than UDPReleasedTimeout: see above.
	udpIdle = 150 * time.Second
	// udpSweepEvery is how often held datagrams and idle flows are checked.
	udpSweepEvery = time.Second
)

// packetQueue gives the kernel the verdict on a queued packet.
type packetQueue interface {
	// Accept lets the packet continue; mark, when not 0, is set on it for
	// the udp_verdict chain.
	Accept(id uint32, mark uint32) error
	// Drop discards the packet.
	Drop(id uint32) error
}

// udpSink is the capture (core.Capture).
type udpSink interface {
	OpenUDP(key uint64, src, dst netip.AddrPort, h core.Hint, reply core.UDPReply, ctl core.UDPControl)
	UDPDatagram(key uint64, data []byte)
	CloseUDP(key uint64)
}

// replySender sends datagrams to clients with one server's address as the
// source. Close gives it back.
type replySender interface {
	Send(to netip.AddrPort, payload []byte) error
	Close()
}

type udpTuple struct{ src, dst netip.AddrPort }

type udpState uint8

const (
	udpHolding udpState = iota
	udpReleased
	udpBlocked
	udpTaken
)

type heldPacket struct {
	id uint32
	at time.Time
}

// udpStats counts what the diverter did (status and logs).
type udpStats struct {
	queued, notUDP, refused, expired, verdictErrs atomic.Uint64
}

// udpDiverter owns the diverted flows.
type udpDiverter struct {
	q    packetQueue
	sink udpSink
	// lookup finds the owner of a flow (nil: flows are not attributed).
	lookup func(src, dst netip.AddrPort) (attribution.Result, bool)
	// replier opens the sender for one server address (nil: no replies).
	replier func(server netip.AddrPort) (replySender, error)
	now     func() time.Time

	mu      sync.Mutex
	flows   map[udpTuple]*udpEntry
	nextKey uint64
	stopped bool

	stats       udpStats
	lastRefused time.Time
}

func newUDPDiverter(q packetQueue, sink udpSink) *udpDiverter {
	return &udpDiverter{q: q, sink: sink, now: time.Now, flows: map[udpTuple]*udpEntry{}}
}

// udpEntry is one diverted flow. It is the capture's UDPControl (and
// UDPTaker) for the flow.
type udpEntry struct {
	d     *udpDiverter
	key   uint64
	tuple udpTuple

	mu       sync.Mutex
	state    udpState
	held     []heldPacket
	lastSeen time.Time
	closed   bool
	sender   replySender
}

// onPacket handles one queued packet (the queue's read loop calls it; it
// does not block on the network).
func (d *udpDiverter) onPacket(id uint32, pkt []byte) {
	d.stats.queued.Add(1)
	src, dst, payload, ok := parseUDPPacket(pkt)
	if !ok {
		// Not a whole UDP datagram that this code can read. The rules queue
		// only UDP to the diverted ports, so it is not let through unseen.
		d.stats.notUDP.Add(1)
		d.verdict(d.q.Drop(id))
		return
	}
	now := d.now()
	t := udpTuple{src, dst}
	d.mu.Lock()
	if d.stopped {
		d.mu.Unlock()
		d.verdict(d.q.Accept(id, 0))
		return
	}
	e, known := d.flows[t]
	if !known {
		if len(d.flows) >= udpMaxFlows {
			warn := now.Sub(d.lastRefused) > time.Minute
			if warn {
				d.lastRefused = now
			}
			d.mu.Unlock()
			d.stats.refused.Add(1)
			if warn {
				logx.Logf(logx.Core, "udp diversion: %d flows open; datagrams of new flows are dropped (clients use TCP)", udpMaxFlows)
			}
			d.verdict(d.q.Drop(id))
			return
		}
		d.nextKey++
		e = &udpEntry{d: d, key: d.nextKey, tuple: t, lastSeen: now}
		d.flows[t] = e
	}
	d.mu.Unlock()
	if !known {
		var h core.Hint
		if d.lookup != nil {
			h.Lookup = func() (attribution.Result, bool) { return d.lookup(src, dst) }
		}
		d.sink.OpenUDP(e.key, src, dst, h, e.reply, e)
	}

	e.mu.Lock()
	e.lastSeen = now
	switch {
	case e.closed:
		// The sweep ended the flow between the lookup and here: the client
		// sends the datagram again, and that one opens a new flow.
		e.mu.Unlock()
		d.verdict(d.q.Drop(id))
	case e.state == udpReleased:
		// Its entry in the kernel's set ended (or the table was installed
		// again): put it back.
		e.mu.Unlock()
		d.verdict(d.q.Accept(id, MarkUDPRelease))
	case e.state == udpBlocked:
		e.mu.Unlock()
		d.verdict(d.q.Accept(id, MarkUDPBlock))
	case e.state == udpTaken:
		e.mu.Unlock()
		d.verdict(d.q.Drop(id))
		d.sink.UDPDatagram(e.key, payload)
	case len(e.held) >= udpMaxHeld:
		e.mu.Unlock()
		d.verdict(d.q.Drop(id))
	default:
		// Held before the capture sees it: the capture can hand it back
		// (Send) from inside UDPDatagram.
		e.held = append(e.held, heldPacket{id: id, at: now})
		e.mu.Unlock()
		d.sink.UDPDatagram(e.key, payload)
	}
}

func (d *udpDiverter) verdict(err error) {
	if err != nil {
		if d.stats.verdictErrs.Add(1) == 1 {
			logx.Logf(logx.Core, "udp diversion: verdict: %v", err)
		}
	}
}

// Send implements core.UDPControl: the capture hands back the oldest
// datagram it got. The datagram the kernel holds is that same datagram, so
// it continues as it is and payload is not used. With nothing held (its
// time ended), there is nothing to do: the client sends it again.
func (e *udpEntry) Send([]byte) error {
	e.mu.Lock()
	if len(e.held) == 0 {
		e.mu.Unlock()
		return nil
	}
	h := e.held[0]
	e.held = e.held[1:]
	e.mu.Unlock()
	return e.d.q.Accept(h.id, MarkUDPRelease)
}

// Release implements core.UDPControl.
func (e *udpEntry) Release() error {
	return e.settle(udpReleased, func(id uint32) error { return e.d.q.Accept(id, MarkUDPRelease) })
}

// Block implements core.UDPControl. Each held datagram is rejected, so the
// client gets the error for the datagram it has already sent.
func (e *udpEntry) Block() error {
	return e.settle(udpBlocked, func(id uint32) error { return e.d.q.Accept(id, MarkUDPBlock) })
}

// Take implements core.UDPTaker.
func (e *udpEntry) Take() {
	e.d.verdict(e.settle(udpTaken, e.d.q.Drop))
}

// settle sets the flow's state and gives every held datagram its verdict.
func (e *udpEntry) settle(s udpState, verdict func(id uint32) error) error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.state = s
	held := e.held
	e.held = nil
	e.mu.Unlock()
	var first error
	for _, h := range held {
		if err := verdict(h.id); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// reply is the flow's core.UDPReply: a datagram to the client that comes
// from the server's address.
func (e *udpEntry) reply(payload []byte) error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return errFlowClosed
	}
	s := e.sender
	if s == nil {
		if e.d.replier == nil {
			e.mu.Unlock()
			return errNoReplies
		}
		var err error
		if s, err = e.d.replier(e.tuple.dst); err != nil {
			e.mu.Unlock()
			return err
		}
		e.sender = s
	}
	e.mu.Unlock()
	return s.Send(e.tuple.src, payload)
}

// sweep drops datagrams held too long and ends flows that are idle.
func (d *udpDiverter) sweep() {
	now := d.now()
	d.mu.Lock()
	entries := make([]*udpEntry, 0, len(d.flows))
	for _, e := range d.flows {
		entries = append(entries, e)
	}
	d.mu.Unlock()
	for _, e := range entries {
		e.mu.Lock()
		var expired []heldPacket
		for len(e.held) > 0 && now.Sub(e.held[0].at) > udpHoldMax {
			expired = append(expired, e.held[0])
			e.held = e.held[1:]
		}
		idle := now.Sub(e.lastSeen) > udpIdle
		e.mu.Unlock()
		for _, h := range expired {
			d.stats.expired.Add(1)
			d.verdict(d.q.Drop(h.id))
		}
		if idle {
			d.end(e, false)
		}
	}
}

// end closes one flow: the capture is told, what the kernel still holds
// gets its verdict (accept: the daemon stops, so traffic goes directly;
// else drop), the reply sender is given back.
func (d *udpDiverter) end(e *udpEntry, accept bool) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	held, sender := e.held, e.sender
	e.held, e.sender = nil, nil
	e.mu.Unlock()
	d.mu.Lock()
	if d.flows[e.tuple] == e {
		delete(d.flows, e.tuple)
	}
	d.mu.Unlock()
	for _, h := range held {
		if accept {
			d.verdict(d.q.Accept(h.id, 0))
		} else {
			d.verdict(d.q.Drop(h.id))
		}
	}
	if sender != nil {
		sender.Close()
	}
	d.sink.CloseUDP(e.key)
}

// stop ends every flow. Packets that come after it are accepted.
func (d *udpDiverter) stop() {
	d.mu.Lock()
	d.stopped = true
	entries := make([]*udpEntry, 0, len(d.flows))
	for _, e := range d.flows {
		entries = append(entries, e)
	}
	d.mu.Unlock()
	for _, e := range entries {
		d.end(e, true)
	}
}

func (d *udpDiverter) open() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.flows)
}

type udpError string

func (e udpError) Error() string { return string(e) }

const (
	errFlowClosed udpError = "udp flow closed"
	errNoReplies  udpError = "udp replies unavailable"
)
