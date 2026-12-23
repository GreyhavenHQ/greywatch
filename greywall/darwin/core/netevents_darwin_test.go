package main

import (
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

func resetNetEventBuf() {
	netEventBufMu.Lock()
	netEventBuf = nil
	netEventBufDrops = 0
	netEventBufMu.Unlock()
}

func drainNetFrames(t *testing.T) []endpointwire.NetEventFrame {
	t.Helper()
	b := drainNetEvents()
	if b == nil {
		return nil
	}
	var out []endpointwire.NetEventFrame
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var f endpointwire.NetEventFrame
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			t.Fatalf("bad frame line %q: %v", line, err)
		}
		out = append(out, f)
	}
	return out
}

// auditTokenIDs reads pid from val[5] and pidversion from val[7] of an
// audit_token_t; a short token yields zeros.
func TestAuditTokenIDs(t *testing.T) {
	tok := make([]byte, 32)
	binary.LittleEndian.PutUint32(tok[20:24], 4321) // val[5] = pid
	binary.LittleEndian.PutUint32(tok[28:32], 9)    // val[7] = pidversion
	if pid, ver := auditTokenIDs(tok); pid != 4321 || ver != 9 {
		t.Fatalf("auditTokenIDs = (%d, %d), want (4321, 9)", pid, ver)
	}
	if pid, ver := auditTokenIDs(make([]byte, 8)); pid != 0 || ver != 0 {
		t.Fatalf("short token = (%d, %d), want (0, 0)", pid, ver)
	}
}

func TestSessionIDFormat(t *testing.T) {
	if got := sessionID(1234, 7); !strings.HasSuffix(got, ":1234:7") {
		t.Fatalf("sessionID = %q, want suffix :1234:7", got)
	}
}

// A flow the local layer matched emits exactly one frame with the contract
// fields; seq is left to the app (0 here), result is "observe", protocol
// "tcp", and the tag names the profile and the owner.
func TestEmitNetEventMatched(t *testing.T) {
	withLocalEngine(t)
	withLocalLayer(t)
	resetNetEventBuf()

	fs := localTestFlow("com.x")
	fs.dstIP, fs.dstPort = "104.18.32.7", 443
	fs.pid, fs.pidVersion = 1234, 7
	fs.openedAt = time.Now().Add(-50 * time.Millisecond)
	fs.bytesIn.Store(48211)
	fs.bytesOut.Store(3122)
	fs.setSniffed("api.anthropic.com", "tls")
	fs.resolveLocal("api.anthropic.com")
	defer releaseSession(sessionID(fs.pid, fs.pidVersion))

	fs.emitNetEvent()

	frames := drainNetFrames(t)
	if len(frames) != 1 {
		t.Fatalf("got %d frames, want 1", len(frames))
	}
	f := frames[0]
	if f.Seq != 0 {
		t.Errorf("seq = %d, want 0 (app stamps it)", f.Seq)
	}
	// One frame per connection: no conn_id, no phase.
	if f.ConnID != "" || f.Payload.Phase != "" {
		t.Errorf("frame carried conn_id=%q phase=%q, want empty", f.ConnID, f.Payload.Phase)
	}
	if f.Kind != "net" {
		t.Errorf("kind = %q, want net", f.Kind)
	}
	if f.Local == nil || f.Local.Profile != profile.DefaultID || f.Local.UID != localUID || f.Local.Exe != "com.x" {
		t.Errorf("local tag = %+v", f.Local)
	}
	if !strings.HasSuffix(f.SessionID, ":1234:7") {
		t.Errorf("session_id = %q, want suffix :1234:7", f.SessionID)
	}
	if f.Payload.DestIP != "104.18.32.7" || f.Payload.DestPort != 443 {
		t.Errorf("dest = %s:%d", f.Payload.DestIP, f.Payload.DestPort)
	}
	if f.Payload.Domain != "api.anthropic.com" || f.Payload.Protocol != "tcp" {
		t.Errorf("domain/proto = %q/%q", f.Payload.Domain, f.Payload.Protocol)
	}
	if f.Payload.BytesIn != 48211 || f.Payload.BytesOut != 3122 {
		t.Errorf("bytes in/out = %d/%d", f.Payload.BytesIn, f.Payload.BytesOut)
	}
	if f.Payload.DurationMs < 1 {
		t.Errorf("duration_ms = %d, want >= 1", f.Payload.DurationMs)
	}
	if f.Payload.Result != "observe" {
		t.Errorf("result = %q, want observe", f.Payload.Result)
	}
}

// A flow of a user with no local layer emits nothing.
func TestEmitNetEventUnmatched(t *testing.T) {
	withLocalEngine(t)
	resetNetEventBuf()

	fs := newTestFlow(nil)
	fs.openedAt = time.Now()
	fs.emitNetEvent()

	if frames := drainNetFrames(t); len(frames) != 0 {
		t.Fatalf("unmatched flow emitted %d frames, want 0", len(frames))
	}
}

func TestDrainNetEventsBounded(t *testing.T) {
	resetNetEventBuf()
	for i := 0; i < netEventBufMax+10; i++ {
		appendNetEvent(endpointwire.NetEventFrame{Kind: "net"})
	}
	if frames := drainNetFrames(t); len(frames) != netEventBufMax {
		t.Fatalf("buffer not bounded: got %d, want %d", len(frames), netEventBufMax)
	}
	if frames := drainNetFrames(t); frames != nil {
		t.Fatalf("buffer not cleared after drain: got %d frames", len(frames))
	}
}
