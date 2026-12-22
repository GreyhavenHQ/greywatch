package engine

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// anthropicSSE is a minimal streamed reply the dissector will parse.
func anthropicSSE(text string) string {
	return "event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"` + text + `"}}` + "\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
}

// anthropicBody renders a full-history request body, padding the OLD turns so
// the whole request comfortably exceeds a small capture cap while the newest
// turn still sits past that cap.
func anthropicBody(padding int, roleText ...string) string {
	pad := strings.Repeat("x", padding)
	msgs := make([]string, 0, len(roleText)/2)
	for i := 0; i+1 < len(roleText); i += 2 {
		text := roleText[i+1]
		if i == 0 {
			text += " " + pad // bloat the FIRST turn, so later ones fall past the cap
		}
		msgs = append(msgs, `{"role":"`+roleText[i]+`","content":[{"type":"text","text":"`+text+`"}]}`)
	}
	return `{"model":"claude-fable-5","messages":[` + strings.Join(msgs, ",") + `],` +
		`"metadata":{"user_id":"{\"session_id\":\"conv-engine-1\"}"},"stream":true}`
}

func anthropicRequest(body string) string {
	return "POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\n" +
		"Content-Type: application/json\r\nContent-Length: " + fmt.Sprint(len(body)) +
		"\r\nConnection: close\r\n\r\n" + body
}

// The reason dissection moved to the device: it parses the RECORDED body, while
// what ships is cut to the capture cap. Here the newest turn and the session id
// both sit past a 1 KiB cap — the capped body has neither — and the attached
// extraction has both.
func TestDissectHook_ParsesBeyondTheCaptureCap(t *testing.T) {
	body := anthropicBody(4096, "user", "the oldest turn", "assistant", "an old reply", "user", "the newest prompt")
	sse := anthropicSSE("the streamed answer")

	tx := captureRoundTripCfg(t,
		MITMCaptureConfig{Headers: true, Bodies: true, MaxBodyBytes: 1024},
		anthropicRequest(body),
		func(t *testing.T, leaf tls.Certificate) (string, int) {
			return upstreamTLSRespondBody(t, leaf, "text/event-stream", sse)
		},
		func(c *Config) { c.DissectLLM = true },
	)

	// What ships is still cut — this change does not widen the capture rails.
	if !tx.RequestBodyTruncated || len(tx.RequestBody) != 1024 {
		t.Fatalf("request body should still be capped at 1024: truncated=%v len=%d", tx.RequestBodyTruncated, len(tx.RequestBody))
	}
	if strings.Contains(string(tx.RequestBody), "the newest prompt") {
		t.Fatal("fixture is wrong: the newest prompt must fall past the cap for this test to mean anything")
	}

	d := tx.Dissected
	if d == nil {
		t.Fatal("no extraction attached")
	}
	if d.Provider != "anthropic" || d.ConversationID != "conv-engine-1" {
		t.Errorf("provider/conversation = %q/%q, want anthropic/conv-engine-1", d.Provider, d.ConversationID)
	}
	if d.Model != "claude-fable-5" {
		t.Errorf("model = %q", d.Model)
	}

	// The delta is the newest turn plus this call's reply — not the resent
	// history, and not only what fit under the cap.
	texts := make([]string, 0, len(d.Turns))
	for _, turn := range d.Turns {
		texts = append(texts, turn.Text)
	}
	want := []string{"the newest prompt", "the streamed answer"}
	if fmt.Sprint(texts) != fmt.Sprint(want) {
		t.Errorf("delta = %v, want %v", texts, want)
	}
}

// Most monitored traffic is not an LLM call, and a hook that attached something
// to all of it would put a parse on every request.
func TestDissectHook_IgnoresNonLLMTraffic(t *testing.T) {
	body := `{"telemetry":"beacon"}`
	tx := captureRoundTripCfg(t,
		MITMCaptureConfig{Headers: true, Bodies: true},
		"POST /beacon HTTP/1.1\r\nHost: telemetry.example\r\nContent-Type: application/json\r\nContent-Length: "+
			fmt.Sprint(len(body))+"\r\nConnection: close\r\n\r\n"+body,
		upstreamTLSEcho,
		func(c *Config) { c.DissectLLM = true },
	)
	if tx.Dissected != nil {
		t.Errorf("non-LLM request must attach nothing, got %+v", tx.Dissected)
	}
}

// Off by default: an endpoint that has not opted in must behave exactly as
// before, so rolling the feature out is a config change and not a rebuild.
func TestDissectHook_OffByDefault(t *testing.T) {
	body := anthropicBody(0, "user", "hello")
	tx := captureRoundTripUp(t,
		MITMCaptureConfig{Headers: true, Bodies: true},
		anthropicRequest(body),
		func(t *testing.T, leaf tls.Certificate) (string, int) {
			return upstreamTLSRespondBody(t, leaf, "text/event-stream", anthropicSSE("hi"))
		},
	)
	if tx.Dissected != nil {
		t.Error("DissectLLM defaults off; nothing should be attached")
	}
	if len(tx.RequestBody) == 0 {
		t.Error("capture itself must be unaffected")
	}
}

// An identity-encoded body is handed to the dissectors WITHOUT copying, which
// is what makes a large non-LLM request nearly free. That is only safe if no
// extraction retains a reference to the recorder's buffer, which
// mitm.DissectInput says must not outlive the call.
//
// Proved by overwriting the buffer after extracting: anything that aliased it
// would change underneath us.
func TestDissectRoundTrip_DoesNotRetainTheInputBuffer(t *testing.T) {
	e, err := New(Config{DissectLLM: true})
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(anthropicBody(0, "user", "the newest prompt"))
	sse := []byte(anthropicSSE("the streamed answer"))

	d := e.DissectRoundTrip(RoundTrip{
		URL: "https://api.anthropic.com/v1/messages", Method: "POST", Host: "api.anthropic.com",
		RequestHeaders:  http.Header{"Content-Type": []string{"application/json"}},
		ResponseHeaders: http.Header{"Content-Type": []string{"text/event-stream"}},
		RequestBody:     body,
		ResponseBody:    sse,
	})
	if d == nil {
		t.Fatal("expected an extraction")
	}
	before := fmt.Sprint(d.Turns) + "|" + d.Model + "|" + d.ConversationID

	// The recorder reuses its buffers after the hook returns.
	for i := range body {
		body[i] = 'Z'
	}
	for i := range sse {
		sse[i] = 'Z'
	}

	if after := fmt.Sprint(d.Turns) + "|" + d.Model + "|" + d.ConversationID; after != before {
		t.Fatalf("the extraction aliases the input buffer:\n before %q\n after  %q", before, after)
	}
}

// A body between the dissect cap (512 KiB) and the recorder's head budget
// (2 MiB) arrives with no recorder tail at all — the ring only fills past the
// head. Cutting it to the cap without synthesising a tail lost the newest
// prompt and the session id, which sit at the END of a Claude Code body.
func TestDissectRoundTrip_MidSizeBodyKeepsItsEnding(t *testing.T) {
	// The tail regex needs a real UUID, as Claude Code sends.
	const sid = "0f8b6a52-3c1d-4e2f-9a7b-5d6c8e9f0a1b"
	body := strings.Replace(anthropicBody(900*1024, "user", "the oldest turn", "assistant", "an old reply", "user", "the newest prompt"),
		"conv-engine-1", sid, 1)
	e := &Engine{}
	d := e.DissectRoundTrip(RoundTrip{
		URL: "https://api.anthropic.com/v1/messages", Method: "POST", Host: "api.anthropic.com",
		RequestHeaders:  http.Header{"Content-Type": {"application/json"}},
		ResponseHeaders: http.Header{"Content-Type": {"text/event-stream"}},
		RequestBody:     []byte(body),
		ResponseBody:    []byte(anthropicSSE("the streamed answer")),
	})
	if d == nil {
		t.Fatal("no extraction")
	}
	if d.ConversationID != sid {
		t.Errorf("conversation = %q, want %s", d.ConversationID, sid)
	}
	var texts []string
	for _, turn := range d.Turns {
		texts = append(texts, turn.Text)
	}
	if !strings.Contains(strings.Join(texts, "|"), "the newest prompt") {
		t.Errorf("delta %v lost the newest prompt", texts)
	}
}

// Past the recorder's head budget the ring can be far shorter than the tail
// budget (a body of head+1 yields a one-byte ring); the tail must be topped up
// from the end of the head, or the ending is lost at exactly that boundary.
func TestDissectTail_TopsUpAnUnderfilledRing(t *testing.T) {
	head := []byte(strings.Repeat("h", 4096) + "END-OF-HEAD")
	if got := string(dissectTail(head, []byte("R"), "", 1024, 16)); got != "hhhhEND-OF-HEADR" {
		t.Errorf("tail = %q, want the final 16 bytes of head+ring", got)
	}
	if got := string(dissectTail(head, nil, "", 1024, 16)); got != "hhhhhEND-OF-HEAD" {
		t.Errorf("no-ring tail = %q, want the final 16 bytes of the head", got)
	}
	if got := dissectTail(head, nil, "", len(head), 16); got != nil {
		t.Errorf("a body within the dissect cap needs no tail, got %q", got)
	}
	if got := dissectTail(head, []byte("R"), "gzip", 1024, 16); got != nil {
		t.Errorf("a compressed body has no usable tail, got %q", got)
	}
}
