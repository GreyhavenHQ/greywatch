package audit

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestBufferBoundAndDrain(t *testing.T) {
	b := Buffer{Max: 3}
	for i := 0; i < 5; i++ {
		b.Add(Event{Reason: BypassStatic, Host: "h"})
	}
	b.Add(Event{Reason: "bogus"})
	out := b.Drain()
	lines := bytes.Split(bytes.TrimSpace(out), []byte("\n"))
	if len(lines) != 4 {
		t.Fatalf("lines = %d, want 3 kept + 1 audit_dropped", len(lines))
	}
	var last Event
	if err := json.Unmarshal(lines[3], &last); err != nil || last.Reason != AuditDropped || last.Count != 2 {
		t.Fatalf("last = %+v, %v", last, err)
	}
	if b.Drain() != nil {
		t.Fatal("second drain not empty")
	}
}

func TestCounterDelta(t *testing.T) {
	var c Counter
	if c.Delta(ESDropped, 0) != 0 || c.Delta(ESDropped, 5) != 5 || c.Delta(ESDropped, 5) != 0 || c.Delta(ESDropped, 9) != 4 {
		t.Fatal("delta")
	}
}

// Low: a source that restarts (counter back near 0) keeps its new counts.
func TestCounterDeltaAfterRestart(t *testing.T) {
	var c Counter
	if c.Delta(ESDropped, 10) != 10 || c.Delta(ESDropped, 3) != 3 || c.Delta(ESDropped, 5) != 2 || c.Delta(ESDropped, 0) != 0 {
		t.Fatal("delta across a restart")
	}
}
