package dissector

import (
	"strings"
	"testing"
)

func TestOpenAIWebCanHandle(t *testing.T) {
	d := &OpenAIWebDissector{}

	tests := []struct {
		name              string
		url, method, host string
		want              bool
	}{
		{"send message", "https://chatgpt.com/backend-api/f/conversation", "POST", "chatgpt.com", true},
		{"legacy path", "https://chatgpt.com/backend-api/conversation", "POST", "chatgpt.com", true},
		{"with query", "https://chatgpt.com/backend-api/f/conversation?foo=bar", "POST", "chatgpt.com", true},
		{"prepare is not a turn", "https://chatgpt.com/backend-api/f/conversation/prepare", "POST", "chatgpt.com", false},
		{"history reload is a GET", "https://chatgpt.com/backend-api/conversation/abc-123", "GET", "chatgpt.com", false},
		{"history reload even as POST is a different path", "https://chatgpt.com/backend-api/conversation/abc-123", "POST", "chatgpt.com", false},
		{"codex path is codex.go's", "https://chatgpt.com/backend-api/codex/responses", "POST", "chatgpt.com", false},
		{"wrong method", "https://chatgpt.com/backend-api/f/conversation", "GET", "chatgpt.com", false},
		{"api.openai.com is not the web app", "https://api.openai.com/backend-api/f/conversation", "POST", "api.openai.com", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := d.CanHandle(tt.url, tt.method, tt.host); got != tt.want {
				t.Errorf("CanHandle(%q, %q, %q) = %v, want %v", tt.url, tt.method, tt.host, got, tt.want)
			}
		})
	}
}

// The web dissector keeps a distinct registry name so it doesn't shadow the
// api.openai.com dissector, which also serves the "openai" provider.
func TestOpenAIWebRegistered(t *testing.T) {
	if FindDissectorByName("openai-web") == nil {
		t.Fatal("openai-web dissector not registered")
	}
	// CanHandle routing must pick the web dissector for chatgpt.com/conversation,
	// not the api.openai.com one.
	if d := FindDissector("https://chatgpt.com/backend-api/f/conversation", "POST", "chatgpt.com"); d == nil || d.Name() != "openai-web" {
		t.Fatalf("FindDissector routed to %v, want openai-web", d)
	}
}

// TestOpenAIWebExtract checks a first turn of a new conversation (Chrome →
// chatgpt.com/backend-api/f/conversation). The sample is made up: it has the
// frame types of a real stream (message add, direct append, bare-v
// continuation, patch array with metadata ops, typed title frame) and no
// captured content.
func TestOpenAIWebExtract(t *testing.T) {
	d := &OpenAIWebDissector{}
	f := loadFixture(t, "openai_web_first_turn")

	result, err := d.Extract(ExtractionInput{
		TransactionID: int64(f.ID),
		URL:           f.URL,
		Method:        f.Method,
		Host:          f.DestinationHost,
		RequestBody:   []byte(f.RequestBody),
		ResponseBody:  []byte(f.ResponseBody),
		RequestCT:     f.RequestContentType,
		ResponseCT:    f.ResponseContentType,
		ContainerName: f.ContainerName,
		DurationMs:    f.DurationMs,
	})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}

	if result.Provider != "openai" {
		t.Errorf("Provider = %q, want openai", result.Provider)
	}
	// The request model is "auto"; the SSE reply resolves it — prefer the resolved slug.
	if result.Model != "gpt-5-6" {
		t.Errorf("Model = %q, want gpt-5-6 (resolved from SSE)", result.Model)
	}
	// First turn: request conversation_id is null; the id comes from the stream.
	if result.SessionID != "00000000-0000-4000-8000-00000000c0de" {
		t.Errorf("SessionID = %q, want the SSE-assigned conversation id", result.SessionID)
	}
	if !result.PerTurn {
		t.Error("PerTurn must be true — the web app sends only the current turn")
	}
	if result.MessageCount != 1 || len(result.Messages) != 1 {
		t.Fatalf("MessageCount = %d / len = %d, want 1", result.MessageCount, len(result.Messages))
	}
	if got := result.Messages[0].RawContent; got != "what is in the example project?" {
		t.Errorf("user message = %q, want the prompt", got)
	}
	if result.SSEResponse == nil {
		t.Fatal("SSEResponse is nil — assistant text not reconstructed")
	}
	// The text must reassemble across the delta cursor, the bare-v
	// continuations and the patch arrays, and must NOT absorb the values of
	// the metadata ops between them.
	const want = "Sure. The **example project** has two parts: a library and a command line tool. Tell me which one you want to see."
	if got := result.SSEResponse.Text; got != want {
		t.Errorf("assistant text = %q, want %q", got, want)
	}
}

// A follow-up turn carries conversation_id in the request; extraction must use
// it directly (not depend on the SSE assigning one).
func TestOpenAIWebExtract_FollowupTurnUsesRequestConvID(t *testing.T) {
	d := &OpenAIWebDissector{}
	req := `{"action":"next","model":"gpt-5","conversation_id":"conv-followup-123",` +
		`"messages":[{"author":{"role":"user"},"content":{"content_type":"text","parts":["and the second one?"]}}]}`

	result, err := d.Extract(ExtractionInput{
		URL:          "https://chatgpt.com/backend-api/f/conversation",
		Method:       "POST",
		Host:         "chatgpt.com",
		RequestBody:  []byte(req),
		ResponseBody: nil, // reply not needed to thread a follow-up
	})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if result.SessionID != "conv-followup-123" {
		t.Errorf("SessionID = %q, want the request conversation_id", result.SessionID)
	}
	if result.Model != "gpt-5" {
		t.Errorf("Model = %q, want gpt-5 (no SSE to resolve)", result.Model)
	}
	if result.MessageCount != 1 || result.Messages[0].RawContent != "and the second one?" {
		t.Errorf("user message not extracted: %+v", result.Messages)
	}
}

// A malformed request body must not panic or drop the frame — the provider row
// still records, model degrades to "unknown".
func TestOpenAIWebExtract_MalformedBody(t *testing.T) {
	d := &OpenAIWebDissector{}
	result, err := d.Extract(ExtractionInput{
		URL:         "https://chatgpt.com/backend-api/f/conversation",
		Method:      "POST",
		Host:        "chatgpt.com",
		RequestBody: []byte(`{not json`),
	})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if result.Provider != "openai" {
		t.Errorf("Provider = %q, want openai even on bad body", result.Provider)
	}
	if result.Model != "unknown" {
		t.Errorf("Model = %q, want unknown", result.Model)
	}
	if result.MessageCount != 0 {
		t.Errorf("MessageCount = %d, want 0", result.MessageCount)
	}
}

// TestOpenAIWebExtract_WebSearchPatchArrays is the regression for the reply
// being truncated to its first fragment: a web-search response streams the
// bulk of the answer via compound patch ops ({"o":"patch","v":[…append subops]}
// and bare {"v":[…]}), not plain string appends. The parser must walk those, and
// strip ChatGPT's inline citation/UI markers (U+E200…U+E201). The sample is
// made up: it has the frame types of a real web-search stream and no captured
// content.
func TestOpenAIWebExtract_WebSearchPatchArrays(t *testing.T) {
	d := &OpenAIWebDissector{}
	f := loadFixture(t, "openai_web_websearch")

	result, err := d.Extract(ExtractionInput{
		URL: f.URL, Method: f.Method, Host: f.DestinationHost,
		RequestBody: []byte(f.RequestBody), ResponseBody: []byte(f.ResponseBody),
		ResponseCT: f.ResponseContentType,
	})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if result.SSEResponse == nil {
		t.Fatal("SSEResponse is nil — assistant reply not reconstructed")
	}
	txt := result.SSEResponse.Text

	// Before the fix only the first fragment ("Sure. For **Lakeville")
	// survived. Require the full body, with the marker spans removed (one of
	// them goes across two frames).
	const want = "Sure. For **Lakeville** this weekend:\n\n\n\n" +
		"- **Friday, Aug. 14:** cloudy with showers in the afternoon, high near 21 C. \n" +
		"- **Saturday, Aug. 15:** mostly sunny and dry, high near 25 C, light wind. \n\n" +
		"Saturday looks more reliable for plans outdoors. " +
		"If you go out on Friday, take a rain jacket and plan an indoor option for the afternoon."
	if txt != want {
		t.Errorf("reply = %q\nwant    %q", txt, want)
	}
	// Inline citation/UI markers must be stripped: no private-use chars, and the
	// leftover "genui"/"cite…search…" widget tokens must be gone.
	for _, r := range txt {
		if r >= '\ue200' && r <= '\ue20f' {
			t.Errorf("reply still contains a ChatGPT PUA marker rune %U", r)
			break
		}
	}
	if strings.Contains(txt, "genui") || strings.Contains(txt, "cite") {
		t.Errorf("reply still contains inline widget/citation tokens:\n%q", txt)
	}
}

func firstN(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
