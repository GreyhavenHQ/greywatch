package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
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
	fs.connID = netConnID("t", 7)
	fs.openedAt = time.Now().Add(-50 * time.Millisecond)
	fs.bytesIn.Store(48211)
	fs.bytesOut.Store(3122)
	fs.setSniffed("api.anthropic.com", "tls")
	fs.resolveLocal("api.anthropic.com")
	defer releaseSession(sessionID(fs.pid, fs.pidVersion))

	fs.emitNetEvent("close")

	frames := drainNetFrames(t)
	if len(frames) != 1 {
		t.Fatalf("got %d frames, want 1", len(frames))
	}
	f := frames[0]
	if f.Seq != 0 {
		t.Errorf("seq = %d, want 0 (app stamps it)", f.Seq)
	}
	// The close frame names its connection.
	if f.ConnID != fs.connID || f.ConnID == "" || f.Payload.Phase != "close" {
		t.Errorf("frame carried conn_id=%q phase=%q, want %q and close", f.ConnID, f.Payload.Phase, fs.connID)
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
	fs.emitNetEvent("close")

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

// A connection that stays open: an "open" frame at the first tick, an
// "update" only when its bytes moved and its gap is over, and the "close"
// frame at the end, all with one conn_id and the running totals. No frame
// after the close.
func TestNetHeartbeat(t *testing.T) {
	withLocalEngine(t)
	withLocalLayer(t)
	resetNetEventBuf()

	fs := localTestFlow("com.x")
	fs.pid, fs.pidVersion = 1234, 7
	fs.connID = netConnID("t", 7)
	fs.openedAt = time.Now()
	fs.setSniffed("api.anthropic.com", "tls")
	fs.resolveLocal("api.anthropic.com")
	defer releaseSession(sessionID(fs.pid, fs.pidVersion))
	flowsMu.Lock()
	flows[fs.id] = fs
	flowsMu.Unlock()

	t0 := time.Now()
	phases := func() (out []string) {
		for _, f := range drainNetFrames(t) {
			if f.ConnID != fs.connID {
				t.Errorf("conn_id %q, want %q", f.ConnID, fs.connID)
			}
			out = append(out, fmt.Sprintf("%s:%d", f.Payload.Phase, f.Payload.BytesOut))
		}
		return out
	}
	step := func(after time.Duration, bytesOut int64, want ...string) {
		t.Helper()
		fs.bytesOut.Store(bytesOut)
		netHeartbeatTick(t0.Add(after))
		if got := phases(); !slices.Equal(got, want) {
			t.Fatalf("at %v with %d bytes: frames %v, want %v", after, bytesOut, got, want)
		}
	}
	step(0, 0, "open:0")
	step(10*time.Second, 0)                 // no bytes moved
	step(15*time.Second, 100, "update:100") // the first gap is 10 s from the open
	step(20*time.Second, 200)               // the gap is now 20 s
	step(35*time.Second, 300, "update:300")
	step(70*time.Second, 400)               // the gap is now 40 s
	step(75*time.Second, 400, "update:400") // the bytes moved since the last frame
	step(200*time.Second, 400)              // idle

	fs.bytesOut.Store(500)
	fs.close()
	if got := phases(); !slices.Equal(got, []string{"close:500"}) {
		t.Fatalf("close: frames %v", got)
	}
	fs.bytesOut.Store(600)
	fs.heartbeat(t0.Add(time.Hour))
	if got := phases(); len(got) != 0 {
		t.Fatalf("after the close: frames %v", got)
	}
}

// A flow that the local layer did not match gives no frame, and the
// heartbeat tries it again.
func TestNetHeartbeatUnmatched(t *testing.T) {
	withLocalEngine(t)
	resetNetEventBuf()

	fs := newTestFlow(nil)
	fs.openedAt = time.Now()
	fs.heartbeat(time.Now())
	if frames := drainNetFrames(t); len(frames) != 0 || fs.beat.sent {
		t.Fatalf("unmatched flow: %d frames, sent %v", len(frames), fs.beat.sent)
	}
}

// The gap of a connection doubles with each frame up to the limit.
func TestNetBeatBackoff(t *testing.T) {
	var b netBeat
	now := time.Now()
	var got []time.Duration
	for i := range 6 {
		b.emitted(now, int64(i))
		got = append(got, b.interval)
	}
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute, time.Minute}
	if !slices.Equal(got, want) {
		t.Fatalf("gaps %v, want %v", got, want)
	}
}

// While the app does not drain, the frames of open connections stop at half
// of the buffer, so they cannot push out close frames.
func TestNetEventBufKeepsRoomForCloseFrames(t *testing.T) {
	resetNetEventBuf()
	defer resetNetEventBuf()
	frame := func(phase string) endpointwire.NetEventFrame {
		return endpointwire.NetEventFrame{Kind: "net", Payload: endpointwire.NetEventPayload{Phase: phase}}
	}
	for range netEventBufMax/2 - 1 {
		if !appendNetEvent(frame("close")) {
			t.Fatal("close frame refused")
		}
	}
	if !appendNetEvent(frame("update")) {
		t.Fatal("update frame refused below half")
	}
	if appendNetEvent(frame("update")) || appendNetEvent(frame("open")) {
		t.Fatal("open or update frame taken at half")
	}
	if !appendNetEvent(frame("close")) || !appendNetEvent(frame("")) {
		t.Fatal("close frame refused at half")
	}
}
