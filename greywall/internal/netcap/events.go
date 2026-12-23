package netcap

import (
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

// emitNetEvent hands the flow's net event to the sink (once, when the flow
// closes).
func (f *flow) emitNetEvent() {
	host, _ := f.getSniffed()
	f.mu.Lock()
	sessionID := f.sessionID
	f.mu.Unlock()
	ld, uid := f.getLocal()
	f.c.emitNet(netEvent{
		proto: "tcp", dst: f.dst, host: host,
		identity: f.getIdentity(), sessionID: sessionID,
		bytesIn: f.bytesIn.Load(), bytesOut: f.bytesOut.Load(), openedAt: f.openedAt,
		local: ld, uid: uid, tls: f.tlsInfo(),
	})
}

// netEvent is one flow's state for a net event, TCP or UDP.
type netEvent struct {
	proto             string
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
// nothing. The local verdict rides in the tag; the frame's own result is
// always observe.
func (c *Capture) emitNet(ev netEvent) {
	local := netLocalTag(ev.local, ev.identity, ev.uid)
	if local == nil {
		return
	}
	local.TLS = ev.tls // device-only, like the rest of the tag
	c.sink.NetEvent(endpointwire.NetEventFrame{
		TS:        time.Now().UnixMilli(),
		Kind:      endpointwire.NetEventKind,
		SessionID: ev.sessionID,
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
		},
	})
}
