package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

func resetHTTPTxnBuf() {
	httpTxnBufMu.Lock()
	httpTxnBuf = nil
	httpTxnBufBytes = 0
	httpTxnBufDrops = 0
	httpTxnBufMu.Unlock()
}

func drainHTTPFrames(t *testing.T) []endpointwire.HTTPTxnFrame {
	t.Helper()
	b := drainHTTPTxns()
	if b == nil {
		return nil
	}
	var out []endpointwire.HTTPTxnFrame
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var f endpointwire.HTTPTxnFrame
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			t.Fatalf("bad ndjson line: %v", err)
		}
		out = append(out, f)
	}
	return out
}

// frameSize counts the response body too, so a large captured response is
// charged against the buffer's byte budget (not just the request body).
func TestFrameSizeCountsResponseBody(t *testing.T) {
	base := endpointwire.HTTPTxnFrame{Payload: endpointwire.HTTPTxnPayload{
		URI: "/x", Host: "h", RequestBody: []byte("req"),
	}}
	withResp := base
	withResp.Payload.ResponseBody = make([]byte, 4096)
	if got := frameSize(withResp) - frameSize(base); got != 4096 {
		t.Fatalf("response body added %d bytes to frameSize, want 4096", got)
	}
}

// The http-txn buffer is bounded by BYTES (not frame count): with big bodies it
// evicts the oldest frames to stay under httpTxnBufMaxBytes, always keeping the
// newest. This is the guard against a large-body burst OOM-killing the sysext.
func TestDrainHTTPTxnsByteBounded(t *testing.T) {
	resetHTTPTxnBuf()

	// Shrink the budget so the test exercises eviction without moving tens of
	// MiB (which is slow under -race). The logic is size-agnostic.
	orig := httpTxnBufMaxBytes
	httpTxnBufMaxBytes = 512 << 10 // 512 KiB
	t.Cleanup(func() { httpTxnBufMaxBytes = orig })

	const bodyBytes = 16 << 10 // 16 KiB per frame
	body := make([]byte, bodyBytes)
	// Enough frames that the total exceeds the budget.
	n := (httpTxnBufMaxBytes / bodyBytes) + 12
	for i := 0; i < n; i++ {
		appendHTTPTxn(endpointwire.HTTPTxnFrame{
			Kind: endpointwire.HTTPTxnKind,
			Payload: endpointwire.HTTPTxnPayload{
				RequestID:   fmt.Sprintf("r%d", i),
				URI:         fmt.Sprintf("/r%d", i),
				RequestBody: body,
			},
		})
	}

	frames := drainHTTPFrames(t)

	// Bounded: fewer than we appended (drops happened) and within the budget.
	if len(frames) >= n {
		t.Fatalf("buffer not bounded: kept all %d frames", len(frames))
	}
	total := 0
	for _, f := range frames {
		total += frameSize(f)
	}
	if total > httpTxnBufMaxBytes {
		t.Fatalf("retained %d bytes, over budget %d", total, httpTxnBufMaxBytes)
	}
	// Drop-oldest keeps the newest: the last-appended frame survives, the first
	// does not, and the kept frames are a contiguous newest-suffix.
	if got := frames[len(frames)-1].Payload.RequestID; got != fmt.Sprintf("r%d", n-1) {
		t.Fatalf("newest frame evicted: last RequestID = %q", got)
	}
	if got := frames[0].Payload.RequestID; got == "r0" {
		t.Fatalf("oldest frame not evicted despite overflow")
	}

	// Drain cleared the buffer (and its byte counter): a fresh small append is
	// the only thing returned next time.
	if leftover := drainHTTPFrames(t); leftover != nil {
		t.Fatalf("buffer not cleared after drain: got %d frames", len(leftover))
	}
	appendHTTPTxn(endpointwire.HTTPTxnFrame{Kind: endpointwire.HTTPTxnKind, Payload: endpointwire.HTTPTxnPayload{RequestID: "fresh"}})
	if again := drainHTTPFrames(t); len(again) != 1 || again[0].Payload.RequestID != "fresh" {
		t.Fatalf("byte counter not reset on drain: got %d frames", len(again))
	}
}

// frameSize must count the tail. The eviction budget is the sysext's only
// defence against a large-body burst, and it is enforced against frameSize —
// so a payload field frameSize does not see is memory the budget cannot bound.
// At the default budget an over-cap-request burst would retain roughly 1.5x the
// intended bytes, all of it invisible.
func TestFrameSizeCountsRequestBodyTail(t *testing.T) {
	base := endpointwire.HTTPTxnFrame{
		Kind:    endpointwire.HTTPTxnKind,
		Payload: endpointwire.HTTPTxnPayload{RequestID: "r", URI: "/r", RequestBody: make([]byte, 1024)},
	}
	withTail := base
	withTail.Payload.RequestBodyTail = make([]byte, 4096)

	if got := frameSize(withTail) - frameSize(base); got != 4096 {
		t.Fatalf("request body tail added %d bytes to frameSize, want 4096", got)
	}
}

// The property that actually matters: with tails attached, what the buffer
// REPORTS retaining must match what it is really holding. Before counting the
// tail, the two diverged by the tail bytes of every retained frame — the
// reviewer's reproducer, generalized so it fails for any undercount rather than
// at one budget.
func TestDrainHTTPTxnsByteBoundedWithTails(t *testing.T) {
	resetHTTPTxnBuf()

	orig := httpTxnBufMaxBytes
	httpTxnBufMaxBytes = 513 << 10 // 513 KiB: room for two head+tail frames, not three
	t.Cleanup(func() { httpTxnBufMaxBytes = orig })

	const headBytes, tailBytes = 256 << 10, 128 << 10
	for i := 0; i < 3; i++ {
		appendHTTPTxn(endpointwire.HTTPTxnFrame{
			Kind: endpointwire.HTTPTxnKind,
			Payload: endpointwire.HTTPTxnPayload{
				RequestID:            fmt.Sprintf("r%d", i),
				URI:                  fmt.Sprintf("/r%d", i),
				RequestBody:          make([]byte, headBytes),
				RequestBodyTruncated: true,
				RequestBodyTail:      make([]byte, tailBytes),
			},
		})
	}

	frames := drainHTTPFrames(t)

	// Actual resident body bytes, counted independently of frameSize so this
	// cannot agree with a wrong frameSize by construction.
	actual := 0
	for _, f := range frames {
		actual += len(f.Payload.RequestBody) + len(f.Payload.RequestBodyTail)
	}
	if actual > httpTxnBufMaxBytes {
		t.Errorf("retained %d bytes of bodies against a %d budget: %d frames survived, "+
			"so the tail bytes are not being counted", actual, httpTxnBufMaxBytes, len(frames))
	}
	if len(frames) == 0 {
		t.Fatal("the newest frame must always survive")
	}
	if got := frames[len(frames)-1].Payload.RequestID; got != "r2" {
		t.Errorf("newest frame evicted: last RequestID = %q", got)
	}
}

// frameSize must count the dissected delta for the same reason it counts the
// tail: the eviction budget is the only defence the extension has against a
// large-body burst, and it is enforced against frameSize, so any payload field
// frameSize cannot see is memory the budget cannot bound. A delta is usually
// small, but a turn carrying a Write tool's whole file payload is not.
func TestFrameSizeCountsDissectedTurns(t *testing.T) {
	base := endpointwire.HTTPTxnFrame{
		Kind:    endpointwire.HTTPTxnKind,
		Payload: endpointwire.HTTPTxnPayload{RequestID: "r", URI: "/r", RequestBody: make([]byte, 1024)},
	}
	withDelta := base
	withDelta.Payload.Dissected = &endpointwire.Dissected{Turns: make([]byte, 4096)}

	if got := frameSize(withDelta) - frameSize(base); got != 4096 {
		t.Fatalf("dissected turns added %d bytes to frameSize, want 4096", got)
	}
}

// dissectedFrame is the engine→wire hand-off. A round-trip no dissector claimed
// must produce no object at all rather than an empty one: the field's presence
// means "this endpoint dissected", and an empty object would claim a
// conversation that was never parsed.
func TestDissectedFrame_NilWhenNothingDissected(t *testing.T) {
	if got := dissectedFrame(nil); got != nil {
		t.Fatalf("dissectedFrame(nil) = %+v, want nil", got)
	}
}
