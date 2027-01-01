package netcap

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

func (c *Capture) snapshotFlows() []*flow {
	c.flowsMu.Lock()
	defer c.flowsMu.Unlock()
	out := make([]*flow, 0, len(c.flows))
	for _, f := range c.flows {
		out = append(out, f)
	}
	return out
}

// A connection's net events. A connection that closes before the first
// heartbeat gives one frame, at its close. One that stays open gives an
// "open" frame at the first heartbeat, "update" frames while its bytes
// move, and the "close" frame. All frames of a connection share its
// conn_id and carry its running byte totals, so the store can show an open
// connection and does not wait for the close.

// heartbeatInterval is how often the heartbeat looks at the open flows, and
// a connection's first gap between two frames. Each frame doubles the gap
// of its connection up to heartbeatMaxInterval, and a connection whose
// bytes did not move gives no frame.
const (
	heartbeatInterval    = 10 * time.Second
	heartbeatMaxInterval = time.Minute
)

// connID is the conn_id of a flow of this Capture: kind is "t" (TCP) or
// "u" (UDP). The run tells the flows of this Capture from those of an
// earlier one, whose ids started at 1 too.
func (c *Capture) connID(kind string, id uint64) string {
	return fmt.Sprintf("%s%x-%d", kind, c.run, id)
}

// beat is a flow's heartbeat state. Only the heartbeat goroutine (and the
// tests' direct ticks) touch it, so it has no lock.
type beat struct {
	sent      bool // the "open" frame went out
	lastBytes int64
	lastEmit  time.Time
	interval  time.Duration
}

// due is the phase of the frame to send now for a flow with bytes in total,
// "" for none: "open" the first time, then "update" when the bytes moved
// and the flow's gap is over.
func (b *beat) due(now time.Time, bytes int64) string {
	if !b.sent {
		return "open"
	}
	if bytes == b.lastBytes || now.Sub(b.lastEmit) < b.interval {
		return ""
	}
	return "update"
}

// emitted records a frame sent at now.
func (b *beat) emitted(now time.Time, bytes int64) {
	b.sent, b.lastBytes, b.lastEmit = true, bytes, now
	b.interval = min(max(b.interval*2, heartbeatInterval), heartbeatMaxInterval)
}

// heartbeatLoop sends the frames of the open flows until Stop.
func (c *Capture) heartbeatLoop() {
	t := time.NewTicker(heartbeatInterval)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case now := <-t.C:
			c.heartbeatTick(now)
		}
	}
}

// heartbeatTick sends the due frame of each open flow, TCP and UDP. A flow
// can close between the copy of the flows and its frame: heartbeat checks
// that, and a frame that still comes after the close is harmless, the store
// keeps a connection's largest totals.
func (c *Capture) heartbeatTick(now time.Time) {
	for _, f := range c.snapshotFlows() {
		f.heartbeat(now)
	}
	for _, f := range c.snapshotUDPFlows() {
		f.heartbeat(now)
	}
}

// heartbeat sends the flow's due frame, unless the flow is closing or was
// refused. A flow with no frame yet (no owner, or the local layer did not
// match it) is tried again at the next tick.
func (f *flow) heartbeat(now time.Time) {
	if f.closing.Load() || f.overLimit.Load() {
		return
	}
	bytes := f.bytesIn.Load() + f.bytesOut.Load()
	if phase := f.beat.due(now, bytes); phase != "" && f.emitNetEvent(phase) {
		f.beat.emitted(now, bytes)
	}
}

// heartbeat is flow.heartbeat for a UDP flow.
func (f *udpFlow) heartbeat(now time.Time) {
	if f.closing.Load() {
		return
	}
	bytes := f.bytesIn.Load() + f.bytesOut.Load()
	if phase := f.beat.due(now, bytes); phase != "" && f.emitNetEvent(phase) {
		f.beat.emitted(now, bytes)
	}
}

// emitNetEvent hands a net event of the flow to the sink and reports
// whether it did: phase is "close" when the flow closes (once), and "open"
// or "update" from the heartbeat.
func (f *flow) emitNetEvent(phase string) bool {
	host, _ := f.getSniffed()
	f.mu.Lock()
	sessionID := f.sessionID
	f.mu.Unlock()
	ld, uid := f.getLocal()
	return f.c.emitNet(netEvent{
		proto: "tcp", dst: f.dst, host: host,
		identity: f.getIdentity(), sessionID: sessionID,
		connID: f.c.connID("t", f.id), phase: phase,
		bytesIn: f.bytesIn.Load(), bytesOut: f.bytesOut.Load(), openedAt: f.openedAt,
		local: ld, uid: uid, tls: f.tlsInfo(),
	})
}

// netEvent is one flow's state for a net event, TCP or UDP.
type netEvent struct {
	proto             string
	connID, phase     string
	dst               netip.AddrPort
	host              string
	identity          engine.Identity
	sessionID         string
	bytesIn, bytesOut int64
	openedAt          time.Time
	// The owner's local verdict and uid (zero: none).
	local profile.FlowDecision
	uid   uint32
	// tls is the connection's key exchange, nil when unknown.
	tls *endpointwire.TLSInfo
}

// emitNet sends a net event for a flow the owner's local layer matched; any
// other flow (no owner, no layer, or no profile for the program) produces
// nothing, and emitNet reports false. The local verdict rides in the tag;
// the frame's own result is always observe.
func (c *Capture) emitNet(ev netEvent) bool {
	local := netLocalTag(ev.local, ev.identity, ev.uid)
	if local == nil {
		return false
	}
	local.TLS = ev.tls // device-only, like the rest of the tag
	c.sink.NetEvent(endpointwire.NetEventFrame{
		TS:        time.Now().UnixMilli(),
		Kind:      endpointwire.NetEventKind,
		SessionID: ev.sessionID,
		ConnID:    ev.connID,
		Local:     local,
		Payload: endpointwire.NetEventPayload{
			DestIP:     ev.dst.Addr().String(),
			DestPort:   int(ev.dst.Port()),
			Domain:     ev.host,
			Protocol:   ev.proto,
			BytesIn:    ev.bytesIn,
			BytesOut:   ev.bytesOut,
			DurationMs: time.Since(ev.openedAt).Milliseconds(),
			Result:     engine.ResultObserve,
			Phase:      ev.phase,
		},
	})
	return true
}
