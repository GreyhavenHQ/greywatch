package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

// Per-connection net events buffer in memory until the app drains them over the
// provider-message channel (gw_drain_net_events), exactly like discovered
// profiles: a root system extension can't write the user's app-group container,
// so it can't own the on-disk store or the durable seq. The app drains these
// seq-less frames, stamps the durable seq, and stores them.
//
// Bounded: on overflow the oldest are dropped and the count is reported on the
// next drain. V0 is at-most-once across this hop — a dropped poll reply loses
// the frames it carried, which the wire contract allows ("gaps are allowed").
//
// TODO(pre-enforcement): once result widens past "observe" (Phase 6), a lost
// event is no longer harmless — add an IPC ack + per-record id and app-side
// dedup so the extension only clears frames the app confirmed ingesting.
const netEventBufMax = 8192

var (
	netEventBufMu    sync.Mutex
	netEventBuf      []endpointwire.NetEventFrame
	netEventBufDrops int
)

// appendNetEvent buffers a seq-less net-event frame for the next drain and
// reports whether it did. A frame of a connection that is still open ("open"
// or "update") is not buffered when the buffer is half full: while the app
// does not drain, those frames must not push out the close frames, which
// are the connections' events. A later frame of the connection has the
// same totals and more.
func appendNetEvent(f endpointwire.NetEventFrame) bool {
	netEventBufMu.Lock()
	defer netEventBufMu.Unlock()
	if p := f.Payload.Phase; (p == "open" || p == "update") && len(netEventBuf) >= netEventBufMax/2 {
		return false
	}
	if len(netEventBuf) >= netEventBufMax {
		netEventBuf = netEventBuf[1:] // drop oldest
		netEventBufDrops++
	}
	netEventBuf = append(netEventBuf, f)
	return true
}

// drainNetEvents returns the buffered frames as NDJSON and clears the buffer.
// Returns nil when empty. The frames carry seq 0; the app stamps the durable
// seq at ingest.
func drainNetEvents() []byte {
	netEventBufMu.Lock()
	frames := netEventBuf
	drops := netEventBufDrops
	netEventBuf = nil
	netEventBufDrops = 0
	netEventBufMu.Unlock()

	if drops > 0 {
		logf(catFlow, "net-event buffer overflowed; dropped %d frame(s) before drain", drops)
	}
	if len(frames) == 0 {
		return nil
	}
	var buf bytes.Buffer
	for _, f := range frames {
		b, err := json.Marshal(f)
		if err != nil {
			continue
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// gw_drain_net_events returns the buffered per-connection net events as NDJSON
// (one seq-less frame per line) and clears the buffer. The app polls this over
// the provider-message channel, stamps the durable seq on each frame, and
// stores them. Returns NULL when empty. Free the result with gw_free.
//
//export gw_drain_net_events
func gw_drain_net_events() *C.char {
	b := drainNetEvents()
	if len(b) == 0 {
		return nil
	}
	return C.CString(string(b))
}

// sessionID is the source-process tag the wire contract requires, formatted
// boot_session_uuid:pid:pidversion. The boot-UUID prefix is what prevents
// cross-reboot pid collisions; readers treat the whole value as opaque.
func sessionID(pid int, pidVersion uint32) string {
	return fmt.Sprintf("%s:%d:%d", bootSessionUUID(), pid, pidVersion)
}
