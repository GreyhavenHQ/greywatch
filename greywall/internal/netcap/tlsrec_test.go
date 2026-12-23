package netcap

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/keylog"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// recHarness records flows of one capture into a real collector through a
// sink that can be made to refuse (a full queue).
type recHarness struct {
	c    *Capture
	col  *keylog.Collector
	full atomic.Bool
	next uint64
}

func newRecHarness(uids ...uint32) *recHarness {
	h := &recHarness{c: &Capture{}}
	h.col = keylog.NewCollector("/nonexistent/keylog.txt", nil, nil)
	h.col.Gone = h.c.RecordingGone
	h.c.SetLocalKeylog(LocalKeylog{
		On: func(uint32) bool { return true },
		Sink: func(_ uint32, f endpointwire.TLSChunkFrame) bool {
			if h.full.Load() {
				return false
			}
			h.col.Ingest(f)
			return true
		},
	})
	return h
}

func (h *recHarness) start(uid uint32) *tlsRecorder {
	h.next++
	f := &flow{c: h.c, id: h.next, uid: uid, uidKnown: true, sessionID: "s"}
	return f.startRecording(engine.Identity{Path: "/usr/bin/app"}, "example.com", "tls",
		profile.FlowDecision{Matched: true, CaptureBodies: true})
}

func (h *recHarness) slots(uid uint32) int {
	h.c.recording.mu.Lock()
	defer h.c.recording.mu.Unlock()
	return h.c.recording.n[uid]
}

// A flow whose end frame is refused (full queue)
// keeps its slot while the collector still holds the connection, so the
// collector holds at most recUserMax connections of a user, and the slots
// come back when the collector lets the connections go.
func TestRecordingSlotHeldUntilCollectorLetsGo(t *testing.T) {
	h := newRecHarness()
	started := 0
	for range 3 * recUserMax {
		h.full.Store(false)
		r := h.start(1000)
		if r == nil {
			continue
		}
		started++
		r.add(0, []byte{0x16, 0x03, 0x01}) // taken: the collector holds the connection
		h.full.Store(true)
		r.end() // end frame refused
	}
	if started != recUserMax || h.col.Len() != recUserMax || h.slots(1000) != recUserMax {
		t.Fatalf("started %d, collector holds %d, slots %d; want %d each", started, h.col.Len(), h.slots(1000), recUserMax)
	}
	// The idle sweep lets them go: the slots are free again.
	h.col.Idle, h.col.IdleOpen = time.Nanosecond, time.Nanosecond
	time.Sleep(time.Millisecond)
	h.col.Sweep()
	if h.col.Len() != 0 || h.slots(1000) != 0 {
		t.Fatalf("after sweep: collector holds %d, slots %d", h.col.Len(), h.slots(1000))
	}
	h.full.Store(false)
	if r := h.start(1000); r == nil {
		t.Fatal("no slot after the sweep")
	}
}

// An end frame the collector takes frees the slot at once.
func TestRecordingSlotFreedByEndFrame(t *testing.T) {
	h := newRecHarness()
	for range 3 * recUserMax {
		r := h.start(1000)
		if r == nil {
			t.Fatal("slot not freed by the end frame")
		}
		r.add(0, []byte{0x16, 0x03, 0x01})
		r.end()
	}
	if h.col.Len() != 0 || h.slots(1000) != 0 {
		t.Fatalf("collector holds %d, slots %d", h.col.Len(), h.slots(1000))
	}
}

// A flow none of whose frames the collector took frees its slot when it
// ends: the collector holds nothing of it.
func TestRecordingSlotFreedWhenNothingTaken(t *testing.T) {
	h := newRecHarness()
	h.full.Store(true)
	for range 3 * recUserMax {
		r := h.start(1000)
		if r == nil {
			t.Fatal("slot of a flow never taken was not freed")
		}
		r.add(0, []byte{0x16, 0x03, 0x01}) // refused: recording stops
		r.end()
	}
	if h.slots(1000) != 0 {
		t.Fatalf("slots %d", h.slots(1000))
	}
}

// RecordingsGone frees all of one user's slots, and no other user's; a
// second or unknown release changes nothing.
func TestRecordingsGone(t *testing.T) {
	h := newRecHarness()
	var a, b []*tlsRecorder
	for range 3 {
		a = append(a, h.start(1000))
		b = append(b, h.start(1001))
	}
	for _, r := range append(append([]*tlsRecorder{}, a...), b...) {
		r.add(0, []byte{0x16, 0x03, 0x01})
	}
	h.c.RecordingsGone(1000)
	if h.slots(1000) != 0 || h.slots(1001) != 3 {
		t.Fatalf("slots 1000=%d 1001=%d", h.slots(1000), h.slots(1001))
	}
	// The stopped collector's connections, gone afterwards: no effect.
	for _, r := range a {
		h.c.RecordingGone(r.head.ConnID)
		r.end()
	}
	h.c.RecordingGone("unknown")
	if h.slots(1000) != 0 || h.slots(1001) != 3 {
		t.Fatalf("after late releases: slots 1000=%d 1001=%d", h.slots(1000), h.slots(1001))
	}
	h.c.RecordingGone(b[0].head.ConnID)
	h.c.RecordingGone(b[0].head.ConnID)
	if h.slots(1001) != 2 {
		t.Fatalf("double release: slots 1001=%d", h.slots(1001))
	}
}

// A connection the collector let go while the flow is still open (idle
// sweep) stops the recorder: a later frame (the other direction's first,
// Seq 0) must not open a connection the collector holds outside any slot.
func TestRecordingStopsWhenCollectorLetsGo(t *testing.T) {
	h := newRecHarness()
	r := h.start(1000)
	r.add(0, []byte{0x16, 0x03, 0x01})
	h.col.Idle, h.col.IdleOpen = time.Nanosecond, time.Nanosecond
	time.Sleep(time.Millisecond)
	h.col.Sweep()
	if h.col.Len() != 0 || h.slots(1000) != 0 {
		t.Fatalf("after sweep: collector holds %d, slots %d", h.col.Len(), h.slots(1000))
	}
	h.col.Idle, h.col.IdleOpen = time.Hour, time.Hour
	r.add(1, []byte{0x16, 0x03, 0x03})
	if h.col.Len() != 0 {
		t.Fatalf("a frame after the sweep opened %d connections", h.col.Len())
	}
	r.end()
	if h.col.Len() != 0 || h.slots(1000) != 0 {
		t.Fatalf("after end: collector holds %d, slots %d", h.col.Len(), h.slots(1000))
	}
}
