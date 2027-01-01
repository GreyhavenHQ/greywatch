package main

import (
	"fmt"
	"time"
)

// A connection's net events. A connection that closes before the first
// heartbeat gives one frame, at its close. One that stays open gives an
// "open" frame at the first heartbeat, "update" frames while its bytes
// move, and the "close" frame. All frames of a connection share its
// conn_id and carry its running byte totals, so the store can show an open
// connection and does not wait for the close.

// netHeartbeatInterval is how often the ticker looks at the open flows, and
// a connection's first gap between two frames. Each frame doubles the gap
// of its connection up to netHeartbeatMaxInterval, and a connection whose
// bytes did not move gives no frame.
const (
	netHeartbeatInterval    = 10 * time.Second
	netHeartbeatMaxInterval = time.Minute
)

// coreRun tells the connections of this run of the extension from those of
// an earlier run: the flow ids start again with each run.
var coreRun = time.Now().Unix()

// netConnID is the conn_id of a flow: kind is "t" (TCP) or "u" (UDP), the
// two have their own flow ids.
func netConnID(kind string, flowID uint64) string {
	return fmt.Sprintf("%s%x-%d", kind, coreRun, flowID)
}

// netBeat is a flow's heartbeat state. Only the ticker goroutine (and the
// tests' direct ticks) touch it, so it has no lock.
type netBeat struct {
	sent      bool // the "open" frame went out
	lastBytes int64
	lastEmit  time.Time
	interval  time.Duration
}

// due is the phase of the frame to send now for a flow with bytes in total,
// "" for none: "open" the first time, then "update" when the bytes moved
// and the flow's gap is over.
func (b *netBeat) due(now time.Time, bytes int64) string {
	if !b.sent {
		return "open"
	}
	if bytes == b.lastBytes || now.Sub(b.lastEmit) < b.interval {
		return ""
	}
	return "update"
}

// emitted records a frame sent at now.
func (b *netBeat) emitted(now time.Time, bytes int64) {
	b.sent, b.lastBytes, b.lastEmit = true, bytes, now
	b.interval = min(max(b.interval*2, netHeartbeatInterval), netHeartbeatMaxInterval)
}

// startNetHeartbeat starts the one ticker (at gw_init) for all flows.
func startNetHeartbeat() {
	go func() {
		t := time.NewTicker(netHeartbeatInterval)
		defer t.Stop()
		for now := range t.C {
			netHeartbeatTick(now)
		}
	}()
}

// netHeartbeatTick sends the due frame of each open flow, TCP and UDP. The
// flows are copied under their locks and the frames are made outside them.
// A flow can close between the copy and its frame: heartbeat checks that,
// and a frame that still comes after the close is harmless, the store keeps
// a connection's largest totals.
func netHeartbeatTick(now time.Time) {
	flowsMu.Lock()
	tcp := make([]*flowState, 0, len(flows))
	for _, fs := range flows {
		tcp = append(tcp, fs)
	}
	flowsMu.Unlock()
	for _, fs := range tcp {
		fs.heartbeat(now)
	}
	udpFlowsMu.Lock()
	udp := make([]*udpFlow, 0, len(udpFlows))
	for _, fs := range udpFlows {
		udp = append(udp, fs)
	}
	udpFlowsMu.Unlock()
	for _, fs := range udp {
		fs.heartbeat(now)
	}
}

// heartbeat sends the flow's due frame, unless the flow is closed. A flow
// with no frame yet (the local layer did not match it, or its identity is
// not known) is tried again at the next tick.
func (fs *flowState) heartbeat(now time.Time) {
	select {
	case <-fs.done:
		return
	default:
	}
	bytes := fs.bytesIn.Load() + fs.bytesOut.Load()
	if phase := fs.beat.due(now, bytes); phase != "" && fs.emitNetEvent(phase) {
		fs.beat.emitted(now, bytes)
	}
}

// heartbeat is flowState.heartbeat for a UDP flow.
func (fs *udpFlow) heartbeat(now time.Time) {
	select {
	case <-fs.done:
		return
	default:
	}
	bytes := fs.bytesIn.Load() + fs.bytesOut.Load()
	if phase := fs.beat.due(now, bytes); phase != "" && fs.emitNetEvent(phase) {
		fs.beat.emitted(now, bytes)
	}
}
