package dissector

import (
	"net/http"
	"reflect"
	"sort"
	"testing"
)

const relayURL = "https://relay.example/proxy/anthropic/tk_abc123/v1/messages?beta=true"
const relayHost = "relay.example"

// A transparent relay forwards the client's request byte-for-byte under its
// own host and path prefix; the Anthropic dissector must claim it from the
// wire format since no exact endpoint matches.
func TestAnthropicSniff(t *testing.T) {
	d := &AnthropicDissector{}
	anthropicBody := []byte(`{"model":"claude-opus-4-6","messages":[{"role":"user","content":"hi"}],"system":[{"type":"text","text":"be brief"}],"max_tokens":1024,"stream":true}`)
	openaiChatBody := []byte(`{"model":"gpt-5","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"hi"}]}`)
	responsesBody := []byte(`{"model":"gpt-5","input":[{"role":"user","content":"hi"}]}`)

	tests := []struct {
		name string
		in   RouteInput
		want bool
	}{
		{"header alone, foreign host+path", RouteInput{URL: "https://relay.example/x/y", Method: "POST", Host: "relay.example",
			RequestHeaders: http.Header{"anthropic-version": {"2023-06-01"}}}, true},
		{"header is case-insensitive", RouteInput{URL: "https://relay.example/x/y", Method: "POST", Host: "relay.example",
			RequestHeaders: http.Header{"Anthropic-Version": {"2023-06-01"}}}, true},
		{"relay path suffix + messages key, no header", RouteInput{URL: relayURL, Method: "POST", Host: relayHost, RequestBody: anthropicBody}, true},
		{"relay path suffix, truncated body", RouteInput{URL: relayURL, Method: "POST", Host: relayHost, RequestBody: anthropicBody[:60]}, true},
		{"top-level system on an unknown path", RouteInput{URL: "https://relay.example/proxy", Method: "POST", Host: "relay.example", RequestBody: anthropicBody}, true},
		{"openai chat body on /v1/chat/completions", RouteInput{URL: "https://litellm.local/v1/chat/completions", Method: "POST", Host: "litellm.local", RequestBody: openaiChatBody}, false},
		{"openai chat body on unknown path", RouteInput{URL: "https://relay.example/proxy", Method: "POST", Host: "relay.example", RequestBody: openaiChatBody}, false},
		{"responses body on relay-shaped /v1/messages path", RouteInput{URL: relayURL, Method: "POST", Host: relayHost, RequestBody: responsesBody}, false},
		{"GET never", RouteInput{URL: relayURL, Method: "GET", Host: relayHost, RequestBody: anthropicBody,
			RequestHeaders: http.Header{"anthropic-version": {"2023-06-01"}}}, false},
		{"empty body, no header", RouteInput{URL: relayURL, Method: "POST", Host: relayHost}, false},
		{"empty header value", RouteInput{URL: "https://relay.example/x", Method: "POST", Host: "relay.example",
			RequestHeaders: http.Header{"anthropic-version": {""}}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := d.Sniff(tt.in); got != tt.want {
				t.Errorf("Sniff = %v, want %v", got, tt.want)
			}
		})
	}
}

// Route: exact-endpoint match first, sniff second, so a claude.ai completion
// (same body shape, its own dissector) is never stolen by the Anthropic sniff,
// while the relayed request lands on anthropic.
func TestRoute_ExactEndpointBeatsSniff(t *testing.T) {
	hdr := http.Header{"anthropic-version": {"2023-06-01"}}
	body := []byte(`{"model":"claude-opus-4-6","messages":[],"system":[]}`)

	d := Route(RouteInput{URL: relayURL, Method: "POST", Host: relayHost, RequestHeaders: hdr, RequestBody: body})
	if d == nil || d.Name() != "anthropic" {
		t.Fatalf("relayed request routed to %v, want anthropic", d)
	}

	d = Route(RouteInput{URL: "https://claude.ai/api/organizations/o/chat_conversations/c/completion", Method: "POST", Host: "claude.ai",
		RequestHeaders: hdr, RequestBody: body})
	if d == nil || d.Name() != "claude-ai" {
		t.Fatalf("claude.ai request routed to %v, want claude-ai (exact endpoint must win)", d)
	}

	d = Route(RouteInput{URL: "https://api.anthropic.com/v1/messages", Method: "POST", Host: "api.anthropic.com"})
	if d == nil || d.Name() != "anthropic" {
		t.Fatalf("api.anthropic.com routed to %v, want anthropic", d)
	}

	if d := Route(RouteInput{URL: "https://example.com/health", Method: "POST", Host: "example.com", RequestBody: []byte(`{"ok":true}`)}); d != nil {
		t.Fatalf("unrelated POST routed to %q, want nil", d.Name())
	}
}

func TestTopLevelKeys(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{"flat", `{"a":1,"b":"x"}`, []string{"a", "b"}},
		{"nested keys are not top-level", `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}],"system":[{"type":"text"}],"max_tokens":5}`,
			[]string{"max_tokens", "messages", "model", "system"}},
		{"truncated mid-array keeps keys seen so far", `{"model":"m","messages":[{"role":"user","content":"hi"},{"role":"assis`, []string{"messages", "model"}},
		{"truncated mid-key", `{"model":"m","mess`, []string{"model"}},
		{"brackets and quotes inside strings", `{"a":"}]\\\"{","b":{"c":"]}"},"d":["{",1],"e":2}`, []string{"a", "b", "d", "e"}},
		{"escaped key", `{"x\"y":1,"z":null}`, []string{"x\"y", "z"}},
		{"whitespace and scalars", " {\n \"a\" : true ,\t\"b\":-1.5e3 , \"c\":null}", []string{"a", "b", "c"}},
		{"truncated inside a nested string", `{"model":"m","messages":[{"content":"abc`, []string{"messages", "model"}},
		{"array body", `[{"a":1}]`, nil},
		{"garbage", `not json`, nil},
		{"empty", ``, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for k := range topLevelKeys([]byte(tt.body)) {
				got = append(got, k)
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("topLevelKeys = %v, want %v", got, tt.want)
			}
		})
	}
}

// The scan window must not defeat routing when the body's front matter is
// small and the message array is huge.
func TestTopLevelKeys_BoundedScanSeesFrontKeys(t *testing.T) {
	big := make([]byte, 0, 2*maxSniffBytes)
	big = append(big, `{"model":"m","messages":[`...)
	for len(big) < 2*maxSniffBytes {
		big = append(big, `{"role":"user","content":"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"},`...)
	}
	big = append(big, `{"role":"user","content":"end"}],"system":[]}`...)
	keys := topLevelKeys(big)
	if !keys["model"] || !keys["messages"] {
		t.Errorf("front keys missed: %v", keys)
	}
	if keys["system"] {
		t.Errorf("key past the scan window unexpectedly seen (window = %d bytes)", maxSniffBytes)
	}
}

// Every dissector that implements Sniffer must be in sniffOrder, or its sniff
// silently never runs.
func TestSniffOrderCoversEverySniffer(t *testing.T) {
	listed := map[string]bool{}
	for _, n := range sniffOrder {
		listed[n] = true
		if FindDissectorByName(n) == nil {
			t.Errorf("sniffOrder names unregistered dissector %q", n)
		}
	}
	for _, d := range registry {
		if _, ok := d.(Sniffer); ok && !listed[d.Name()] {
			t.Errorf("%q implements Sniffer but is missing from sniffOrder", d.Name())
		}
	}
}

// The same relay in front of every provider: each wire format lands on its own
// dissector, and the overlapping shapes (model+messages everywhere) resolve by
// sniffOrder rather than by luck.
func TestSniff_RoutesEachFormatOnRelayHost(t *testing.T) {
	const host = "relay.example"
	post := func(path string, body string, hdr http.Header) RouteInput {
		return RouteInput{URL: "https://" + host + path, Method: "POST", Host: host, RequestHeaders: hdr, RequestBody: []byte(body)}
	}
	anthropic := `{"model":"claude-opus-4-6","messages":[{"role":"user","content":"hi"}],"system":[{"type":"text","text":"s"}],"max_tokens":8}`
	anthropicNoSystem := `{"model":"claude-opus-4-6","messages":[{"role":"user","content":"hi"}],"max_tokens":8}`
	chat := `{"model":"gpt-5","messages":[{"role":"system","content":"s"},{"role":"user","content":"hi"}]}`
	responses := `{"model":"gpt-5","input":[{"role":"user","content":"hi"}],"prompt_cache_key":"k"}`
	responsesStr := `{"model":"gpt-5","input":"hi"}`
	gemini := `{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"systemInstruction":{"parts":[{"text":"s"}]}}`

	tests := []struct {
		name string
		in   RouteInput
		want string // "" = nil
	}{
		{"anthropic under relay prefix", post("/transparent/anthropic/k/v1/messages", anthropic, nil), "anthropic"},
		{"anthropic, no system, path suffix", post("/transparent/anthropic/k/v1/messages", anthropicNoSystem, nil), "anthropic"},
		{"anthropic, system, opaque path", post("/proxy", anthropic, nil), "anthropic"},
		{"chat completions under relay prefix", post("/transparent/openai/k/v1/chat/completions", chat, nil), "openai-chat"},
		{"chat completions on opaque path (model+messages, no system)", post("/proxy", chat, nil), "openai-chat"},
		{"chat completions path suffix, no model", post("/x/chat/completions", `{"messages":[{"role":"user","content":"hi"}]}`, nil), "openai-chat"},
		{"responses under relay prefix", post("/transparent/openai/k/v1/responses", responses, nil), "openai"},
		{"responses on opaque path", post("/proxy", responses, nil), "openai"},
		{"responses with string input", post("/proxy", responsesStr, nil), "openai"},
		{"responses path suffix, no model", post("/x/responses", `{"input":[]}`, nil), "openai"},
		{"gemini under relay prefix", post("/transparent/google/k/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse", gemini, nil), "google-ai"},
		{"gemini on opaque path by contents", post("/proxy", gemini, nil), "google-ai"},
		{"gemini headers alone are not a signal", post("/proxy", "", http.Header{"x-goog-api-key": {"AIza"}, "X-Goog-Api-Client": {"gl-node"}}), ""},
		{"gemini countTokens is not a turn", post("/transparent/google/k/v1beta/models/gemini-2.5-pro:countTokens", gemini, nil), ""},
		{"code assist body (contents nested under request) is not claimed", post("/v1internal:streamGenerateContent", `{"model":"gemini-2.5-pro","project":"p","request":{"contents":[]}}`, nil), ""},
		{"anthropic count_tokens via relay is not a turn", post("/transparent/anthropic/k/v1/messages/count_tokens", anthropic, http.Header{"anthropic-version": {"2023-06-01"}}), ""},
		{"anthropic header beats chat-shaped body", post("/proxy", chat, http.Header{"anthropic-version": {"2023-06-01"}}), "anthropic"},
		{"unrelated JSON POST", post("/api/telemetry", `{"model":"x","events":[]}`, nil), ""},
		{"messages without model or known path", post("/proxy", `{"messages":[]}`, nil), ""},
		{"non-JSON body", post("/proxy", "hello=world", nil), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			if d := Sniff(tt.in); d != nil {
				got = d.Name()
			}
			if got != tt.want {
				t.Errorf("Sniff → %q, want %q", got, tt.want)
			}
		})
	}
}

// Sniffs never override an exact endpoint: OpenRouter chat traffic keeps its
// "openrouter" provider label via the openai-chat exact match, api.openai.com
// Responses stay on openai, and Gemini on its own host stays google-ai.
func TestRoute_ExactEndpointsUnchangedForKnownHosts(t *testing.T) {
	cases := []struct {
		url, host, body, want string
	}{
		{"https://api.openai.com/v1/responses", "api.openai.com", `{"model":"gpt-5","input":[]}`, "openai"},
		{"https://api.openai.com/v1/chat/completions", "api.openai.com", `{"model":"gpt-5","messages":[]}`, "openai-chat"},
		{"https://openrouter.ai/api/v1/chat/completions", "openrouter.ai", `{"model":"m","messages":[]}`, "openai-chat"},
		{"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent", "generativelanguage.googleapis.com", `{"contents":[]}`, "google-ai"},
		{"https://cli-chat-proxy.grok.com/v1/responses", "cli-chat-proxy.grok.com", `{"model":"grok","input":[]}`, "xai"},
		{"https://chatgpt.com/backend-api/codex/responses", "chatgpt.com", `{"model":"gpt-5","input":[]}`, "openai-codex"},
	}
	for _, c := range cases {
		d := Route(RouteInput{URL: c.url, Method: "POST", Host: c.host, RequestBody: []byte(c.body)})
		if d == nil || d.Name() != c.want {
			t.Errorf("%s → %v, want %s", c.url, d, c.want)
		}
	}
}

// A provider's own host is never sniffed: whatever its exact-endpoint
// dissector declined there is a non-conversation call, and guessing a format
// for it would surface token-counting, OAuth, and Code Assist traffic as empty
// conversation cards that did not exist before sniffing.
func TestSniff_ProviderHostsExempt(t *testing.T) {
	hdrA := http.Header{"anthropic-version": {"2023-06-01"}}
	body := `{"model":"claude-opus-4-6","messages":[{"role":"user","content":"hi"}],"system":[]}`
	cases := []RouteInput{
		{URL: "https://api.anthropic.com/v1/messages/count_tokens", Method: "POST", Host: "api.anthropic.com", RequestHeaders: hdrA, RequestBody: []byte(body)},
		{URL: "https://api.anthropic.com/v1/messages/batches", Method: "POST", Host: "api.anthropic.com:443", RequestHeaders: hdrA, RequestBody: []byte(body)},
		{URL: "https://claude.ai/api/organizations/o/some_other_endpoint", Method: "POST", Host: "claude.ai", RequestHeaders: hdrA, RequestBody: []byte(body)},
		{URL: "https://api.openai.com/v1/embeddings", Method: "POST", Host: "api.openai.com", RequestBody: []byte(`{"model":"e","input":["x"]}`)},
		{URL: "https://cloudcode-pa.googleapis.com/v1internal:streamGenerateContent", Method: "POST", Host: "cloudcode-pa.googleapis.com", RequestBody: []byte(`{"model":"g","request":{"contents":[]}}`)},
	}
	for _, in := range cases {
		if d := Route(in); d != nil {
			t.Errorf("%s %s routed to %q, want nil", in.Host, in.URL, d.Name())
		}
	}
	if !sniffExemptHost("Sub.Claude.AI:443") || sniffExemptHost("relay.example") || sniffExemptHost("notclaude.ai") {
		t.Error("sniffExemptHost: subdomain/port handling wrong")
	}
}
