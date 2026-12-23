package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/convo"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

func withFrameBudget(t *testing.T, n int) {
	t.Helper()
	prev := frameBudget
	frameBudget = n
	t.Cleanup(func() { frameBudget = prev })
}

func turnsJSON(t *testing.T, turns ...convo.Turn) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(turns)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func bigFrame(req, tail, resp int, turns json.RawMessage) endpointwire.HTTPTxnFrame {
	f := endpointwire.HTTPTxnFrame{
		Kind: endpointwire.HTTPTxnKind, SessionID: "s:1:0",
		Payload: endpointwire.HTTPTxnPayload{
			RequestID: "r1", Method: "POST", Host: "api.anthropic.com", URI: "/v1/messages", StatusCode: 200,
			RequestBody: []byte(strings.Repeat("q", req)), RequestBodyTail: []byte(strings.Repeat("t", tail) + "END"),
			ResponseBody: []byte(strings.Repeat("r", resp)),
		},
	}
	if turns != nil {
		f.Payload.Dissected = &endpointwire.Dissected{Provider: "anthropic", Turns: turns}
	}
	return f
}

// The common case — capped bodies, a modest delta — must pass untouched.
func TestFitFrame_LeavesAFittingFrameAlone(t *testing.T) {
	f := bigFrame(256<<10, 128<<10, 256<<10, turnsJSON(t, convo.Turn{Role: "user", Text: "hi"}))
	before, _ := json.Marshal(f)
	if fitFrame(&f) {
		t.Fatal("a frame under the limit was cut")
	}
	after, _ := json.Marshal(f)
	if string(before) != string(after) {
		t.Fatal("frame changed")
	}
}

// A dissected call's delta is its transcript: bodies give way first, tail
// before response before request, and the delta survives whole when they can
// make the room.
func TestFitFrame_DissectedCutsBodiesBeforeTheDelta(t *testing.T) {
	withFrameBudget(t, 64<<10)
	turn := convo.Turn{Role: "user", Text: strings.Repeat("p", 20<<10)}
	f := bigFrame(20<<10, 20<<10, 20<<10, turnsJSON(t, turn))
	if !fitFrame(&f) {
		t.Fatal("over-budget frame not cut")
	}
	if got := shippedSize(&f); got > frameBudget {
		t.Fatalf("shipped size %d over budget %d", got, frameBudget)
	}
	if len(f.Payload.RequestBodyTail) != 0 {
		t.Error("the tail should go first for a dissected call")
	}
	var turns []convo.Turn
	if err := json.Unmarshal(f.Payload.Dissected.Turns, &turns); err != nil || turns[0].Text != turn.Text {
		t.Error("the delta should survive whole when the bodies can make room")
	}
	if len(f.Payload.RequestBody) < 20<<10 && !f.Payload.RequestBodyTruncated {
		t.Error("a cut request body must be marked truncated")
	}
	if len(f.Payload.ResponseBody) < 20<<10 && !f.Payload.ResponseBodyTruncated {
		t.Error("a cut response body must be marked truncated")
	}
}

// With no delta, the tail carries the threading metadata a reader salvages, so
// it is the last thing cut — and when it is, its END survives.
func TestFitFrame_UndissectedKeepsTheTailLongest(t *testing.T) {
	withFrameBudget(t, 64<<10)
	f := bigFrame(30<<10, 10<<10, 30<<10, nil)
	fitFrame(&f)
	if got := shippedSize(&f); got > frameBudget {
		t.Fatalf("shipped size %d over budget %d", got, frameBudget)
	}
	if !strings.HasSuffix(string(f.Payload.RequestBodyTail), "END") || len(f.Payload.RequestBodyTail) != 10<<10+3 {
		t.Errorf("tail cut (%d bytes) while bodies could make room", len(f.Payload.RequestBodyTail))
	}
	if !f.Payload.ResponseBodyTruncated {
		t.Error("the response should give way first")
	}
}

// A delta too large on its own — a turn carrying a whole file — is cut, marked,
// and still valid JSON, rather than losing the call.
func TestFitFrame_CutsAnOversizedDeltaAsALastResort(t *testing.T) {
	withFrameBudget(t, 64<<10)
	f := bigFrame(0, 0, 0, turnsJSON(t,
		convo.Turn{Role: "user", Text: "read this file"},
		convo.Turn{Role: "assistant", Text: "ok", Tools: []convo.ToolCall{{Name: "Read", Result: strings.Repeat("ф", 200<<10)}}},
	))
	if !fitFrame(&f) {
		t.Fatal("not cut")
	}
	if got := shippedSize(&f); got > frameBudget {
		t.Fatalf("shipped size %d over budget %d", got, frameBudget)
	}
	var turns []convo.Turn
	if err := json.Unmarshal(f.Payload.Dissected.Turns, &turns); err != nil {
		t.Fatalf("cut delta is not valid JSON: %v", err)
	}
	if turns[0].Text != "read this file" {
		t.Errorf("a short turn was cut: %q", turns[0].Text)
	}
	if r := turns[1].Tools[0].Result; !strings.HasSuffix(r, frameCutMarker) || !json.Valid([]byte(`"`+strings.TrimSuffix(r, frameCutMarker)+`"`)) {
		t.Errorf("cut result not marked or split mid-rune")
	}
}

// The system prompt is scaffolding: it gives way before any of the delta does.
func TestFitFrame_DropsTheSystemPromptBeforeTheDelta(t *testing.T) {
	withFrameBudget(t, 64<<10)
	turn := convo.Turn{Role: "user", Text: strings.Repeat("p", 40<<10)}
	f := bigFrame(0, 0, 0, turnsJSON(t, turn))
	f.Payload.Dissected.SystemText = strings.Repeat("s", 8<<10)
	if !fitFrame(&f) {
		t.Fatal("not cut")
	}
	if f.Payload.Dissected.SystemText != "" {
		t.Error("system prompt kept while the frame was over budget")
	}
	var turns []convo.Turn
	if err := json.Unmarshal(f.Payload.Dissected.Turns, &turns); err != nil || turns[0].Text != turn.Text {
		t.Error("the delta was cut although dropping the system prompt made room")
	}
}

// The largest body limit (profile.LimitMaxBodyBytes): both bodies, the tail
// and a long conversation fit one frame whole.
func TestFitFrame_LargestBodyLimitFits(t *testing.T) {
	const n = profile.LimitMaxBodyBytes
	f := bigFrame(n, 128<<10, n, turnsJSON(t, convo.Turn{Role: "user", Text: strings.Repeat("a", 1<<20)}))
	if fitFrame(&f) {
		t.Fatal("a frame with bodies at the largest limit was cut")
	}
	if b, _ := json.Marshal(f); len(b) > endpointwire.MaxFrameBytes {
		t.Fatalf("frame is %d bytes, limit %d", len(b), endpointwire.MaxFrameBytes)
	}
}
