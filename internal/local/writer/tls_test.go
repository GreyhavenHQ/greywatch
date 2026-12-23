package writer

import (
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// An HTTP frame's key exchange (its connection's) is stored
// with the row; a plain HTTP row keeps none even if a tag carried one.
func TestHTTPKeyExchange(t *testing.T) {
	st, w := setup(t, Options{NoDissect: true})
	stop := run(w)
	tls := &endpointwire.TLSInfo{Posture: "classical", Leg: "mitm", Version: 0x0304, Group: 0x001d}
	tag := func() *endpointwire.LocalTag { return &endpointwire.LocalTag{Profile: "default", TLS: tls} }
	w.HTTP(endpointwire.HTTPTxnFrame{TS: t0.UnixMilli(), SessionID: "b:1:1", Local: tag(), Payload: endpointwire.HTTPTxnPayload{
		Method: "POST", Host: "api.anthropic.com", URI: "/v1/messages", Proto: "HTTP/2.0", StatusCode: 200,
	}})
	w.HTTP(endpointwire.HTTPTxnFrame{TS: t0.UnixMilli() + 1, SessionID: "b:1:1", Local: tag(), Payload: endpointwire.HTTPTxnPayload{
		Method: "GET", Host: "plain.example", URI: "/", Proto: "HTTP/1.1", StatusCode: 200, Plain: true,
	}})
	stop()
	evs, _, err := st.HTTP(store.Query{})
	if err != nil || len(evs) != 2 {
		t.Fatalf("%+v %v", evs, err)
	}
	for _, e := range evs {
		want := "classical"
		if e.Plain {
			want = ""
		}
		if e.KeyExchange != want {
			t.Fatalf("%s: %q, want %q", e.Host, e.KeyExchange, want)
		}
	}
}

// A dissected frame from the extension carries the prompt-cache split on its
// local tag (Dissected has no field for it); the row keeps it.
func TestCachedTokensFromTag(t *testing.T) {
	st, w := setup(t, Options{NoDissect: true})
	stop := run(w)
	w.HTTP(endpointwire.HTTPTxnFrame{
		TS: t0.UnixMilli(), SessionID: "b:1:1",
		Local: &endpointwire.LocalTag{Profile: "default", Cache: endpointwire.CacheOf(12933, 588)},
		Payload: endpointwire.HTTPTxnPayload{
			Method: "POST", Host: "api.anthropic.com", URI: "/v1/messages", Proto: "HTTP/2.0", StatusCode: 200,
			Dissected: &endpointwire.Dissected{Provider: "anthropic", ConversationID: "c1", InputTokens: 13816, OutputTokens: 22},
		},
	})
	stop()
	convs, err := st.Conversations(store.Query{})
	if err != nil || len(convs) != 1 || convs[0].CacheReadTokens != 12933 || convs[0].CacheWriteTokens != 588 {
		t.Fatalf("%+v %v", convs, err)
	}
	if endpointwire.CacheOf(0, 0) != nil {
		t.Fatal("no counts: no field")
	}
}

// A frame the writer dissects itself (Linux, the key-log tier):
// an Anthropic Messages call in the form of a Claude Code request (input 295
// + cache write 588 + cache read 12933, output 22) stores its cache split.
// The bodies are made for this test.
func TestCachedTokensDissected(t *testing.T) {
	var fx struct{ RequestBody, ResponseBody string }
	fx.RequestBody = `{"model":"claude-test-1","max_tokens":1024,"stream":true,` +
		`"metadata":{"user_id":"user_0000000000000000000000000000000000000000000000000000000000000000_account_00000000-0000-4000-8000-000000000000_session_11111111-1111-4111-8111-111111111111"},` +
		`"system":[{"type":"text","text":"You are a test assistant."}],` +
		`"messages":[{"role":"user","content":[{"type":"text","text":"Say hello."}]}]}`
	fx.ResponseBody = "event: message_start\n" +
		`data: {"type":"message_start","message":{"id":"msg_test","type":"message","role":"assistant","model":"claude-test-1","content":[],"stop_reason":null,"usage":{"input_tokens":295,"cache_creation_input_tokens":588,"cache_read_input_tokens":12933,"output_tokens":1}}}` + "\n\n" +
		"event: content_block_start\n" +
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}` + "\n\n" +
		"event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello."}}` + "\n\n" +
		"event: content_block_stop\n" +
		`data: {"type":"content_block_stop","index":0}` + "\n\n" +
		"event: message_delta\n" +
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":22}}` + "\n\n" +
		"event: message_stop\n" +
		`data: {"type":"message_stop"}` + "\n\n"
	st, w := setup(t, Options{})
	stop := run(w)
	w.HTTP(endpointwire.HTTPTxnFrame{
		TS: t0.UnixMilli(), SessionID: "b:1:1", Local: &endpointwire.LocalTag{Profile: "default"},
		Payload: endpointwire.HTTPTxnPayload{
			Method: "POST", Host: "api.anthropic.com", URI: "/v1/messages?beta=true", Proto: "HTTP/2.0", StatusCode: 200,
			RequestHeaders:  map[string][]string{"Content-Type": {"application/json"}},
			ResponseHeaders: map[string][]string{"Content-Type": {"text/event-stream; charset=utf-8"}},
			RequestBody:     []byte(fx.RequestBody), ResponseBody: []byte(fx.ResponseBody),
		},
	})
	stop()
	convs, err := st.Conversations(store.Query{})
	if err != nil || len(convs) != 1 {
		t.Fatalf("%+v %v", convs, err)
	}
	if c := convs[0]; c.InputTokens != 13816 || c.OutputTokens != 22 || c.CacheReadTokens != 12933 || c.CacheWriteTokens != 588 {
		t.Fatalf("conversation %+v", c)
	}
}
