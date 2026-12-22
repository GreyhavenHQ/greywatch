package engine

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func benchEngine(b *testing.B) *Engine {
	b.Helper()
	e, err := New(Config{DissectLLM: true})
	if err != nil {
		b.Fatal(err)
	}
	return e
}

// The common case by volume: monitored traffic that is not an LLM call at all.
// It must cost approximately nothing, because it runs on every request a
// captured app makes, inside a jetsam-capped network extension.
func BenchmarkDissectRoundTrip_NonLLM(b *testing.B) {
	e := benchEngine(b)
	in := RoundTrip{
		URL: "https://telemetry.example/beacon", Method: "POST", Host: "telemetry.example",
		RequestHeaders:  http.Header{"Content-Type": []string{"application/json"}},
		ResponseHeaders: http.Header{},
		RequestBody:     []byte(`{"event":"heartbeat","n":1}`),
	}
	b.ReportAllocs()
	for b.Loop() {
		if d := e.DissectRoundTrip(in); d != nil {
			b.Fatal("should not claim")
		}
	}
}

// The case that motivated passing identity-encoded bodies through instead of
// decoding them up front: a captured app POSTing something big that is not an
// LLM call. Decoding before routing copied the whole body just to discover that
// nothing claimed it.
func BenchmarkDissectRoundTrip_NonLLMLargeBody(b *testing.B) {
	e := benchEngine(b)
	body := []byte(`{"upload":"` + strings.Repeat("x", 256<<10) + `"}`)
	in := RoundTrip{
		URL: "https://storage.example/v1/objects", Method: "PUT", Host: "storage.example",
		RequestHeaders:  http.Header{"Content-Type": []string{"application/json"}},
		ResponseHeaders: http.Header{},
		RequestBody:     body,
	}
	b.ReportAllocs()
	for b.Loop() {
		if d := e.DissectRoundTrip(in); d != nil {
			b.Fatal("should not claim")
		}
	}
}

// A POST, unlike the PUT above, reaches the wire-format sniffers, which is where
// a large structured non-LLM body used to cost milliseconds: each sniffer
// tokenised the body again with encoding/json.
func BenchmarkDissectRoundTrip_NonLLMLargePost(b *testing.B) {
	e := benchEngine(b)
	items := make([]string, 0, 4096)
	for i := 0; len(strings.Join(items, ",")) < 256<<10; i++ {
		items = append(items, `{"id":`+strconv.Itoa(i)+`,"name":"item","tags":["a","b"],"ok":true}`)
	}
	body := []byte(`{"batch":[` + strings.Join(items, ",") + `],"source":"sync"}`)
	in := RoundTrip{
		URL: "https://sync.example/v1/batch", Method: "POST", Host: "sync.example",
		RequestHeaders:  http.Header{"Content-Type": []string{"application/json"}},
		ResponseHeaders: http.Header{},
		RequestBody:     body,
	}
	b.ReportAllocs()
	for b.Loop() {
		if d := e.DissectRoundTrip(in); d != nil {
			b.Fatal("should not claim")
		}
	}
}

// A realistic Claude Code call: a long resent transcript, which is the shape
// that actually costs something.
func BenchmarkDissectRoundTrip_Anthropic(b *testing.B) {
	e := benchEngine(b)
	msgs := make([]string, 0, 64)
	for i := range 32 {
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		msgs = append(msgs, `{"role":"`+role+`","content":[{"type":"text","text":"`+strings.Repeat("turn text ", 40)+`"}]}`)
	}
	body := `{"model":"claude-fable-5","messages":[` + strings.Join(msgs, ",") + `],` +
		`"metadata":{"user_id":"{\"session_id\":\"conv-bench\"}"},"stream":true}`
	sse := "event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"the reply"}}` + "\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"

	in := RoundTrip{
		URL: "https://api.anthropic.com/v1/messages", Method: "POST", Host: "api.anthropic.com",
		RequestHeaders:  http.Header{"Content-Type": []string{"application/json"}},
		ResponseHeaders: http.Header{"Content-Type": []string{"text/event-stream"}},
		RequestBody:     []byte(body),
		ResponseBody:    []byte(sse),
	}
	b.Logf("request body: %d KiB", len(body)/1024)
	b.ReportAllocs()
	for b.Loop() {
		if d := e.DissectRoundTrip(in); d == nil {
			b.Fatal("should claim")
		}
	}
}
