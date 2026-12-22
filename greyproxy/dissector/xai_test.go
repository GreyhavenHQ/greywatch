package dissector

import (
	"net/http"
	"testing"
)

func TestXAICanHandle(t *testing.T) {
	d := &XAIDissector{}
	tests := []struct {
		name              string
		url, method, host string
		want              bool
	}{
		{"grok responses", "https://cli-chat-proxy.grok.com/v1/responses", "POST", "cli-chat-proxy.grok.com", true},
		{"with query", "https://cli-chat-proxy.grok.com/v1/responses?x=1", "POST", "cli-chat-proxy.grok.com", true},
		{"wrong method", "https://cli-chat-proxy.grok.com/v1/responses", "GET", "cli-chat-proxy.grok.com", false},
		{"wrong path", "https://cli-chat-proxy.grok.com/v1/models", "POST", "cli-chat-proxy.grok.com", false},
		{"public openai api not ours", "https://api.openai.com/v1/responses", "POST", "api.openai.com", false},
		{"unrelated host", "https://example.com/v1/responses", "POST", "example.com", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := d.CanHandle(tt.url, tt.method, tt.host); got != tt.want {
				t.Errorf("CanHandle(%q,%q,%q) = %v, want %v", tt.url, tt.method, tt.host, got, tt.want)
			}
		})
	}
}

// TestXAIRegistered ensures the dissector resolves by the name the built-in
// endpoint rule routes to.
func TestXAIRegistered(t *testing.T) {
	if d := FindDissectorByName("xai"); d == nil {
		t.Fatal("xai dissector not registered")
	}
}

// TestXAIExtract mirrors a real Grok CLI capture: Responses-format request
// (model grok-4.5, developer + user input items, one function tool), the
// conversation id in the X-Grok-Conv-Id header (no prompt_cache_key in body),
// and an SSE reply with NO Content-Type (as chatgpt.com/grok both send).
func TestXAIExtract(t *testing.T) {
	// Real Grok shape: system prompt is role "system" (not OpenAI's "developer")
	// as a type:message item with string content; user messages likewise carry
	// string content rather than input_text blocks.
	reqBody := `{
		"include":["reasoning.encrypted_content"],
		"input":[
			{"type":"message","role":"system","content":"You are Grok 4.5 released by xAI."},
			{"type":"message","role":"user","content":"hello grok"}
		],
		"model":"grok-4.5",
		"stream":true,
		"tools":[{"type":"function","name":"bash","description":"Run a bash command."}]
	}`
	// SSE reply, no Content-Type — must still parse.
	respBody := "event: response.created\n" +
		"data: {\"type\":\"response.created\",\"response\":{\"model\":\"grok-4.5\"}}\n\n" +
		"event: response.output_text.delta\n" +
		"data: {\"type\":\"response.output_text.delta\",\"delta\":\"Hello\"}\n\n" +
		"event: response.output_text.delta\n" +
		"data: {\"type\":\"response.output_text.delta\",\"delta\":\" there\"}\n\n" +
		"event: response.completed\n" +
		"data: {\"type\":\"response.completed\"}\n\n"

	hdr := http.Header{}
	hdr.Set("X-Grok-Conv-Id", "019f5cb7-c543-7023-9090-333f6062c63a")

	d := &XAIDissector{}
	result, err := d.Extract(ExtractionInput{
		URL:            "https://cli-chat-proxy.grok.com/v1/responses",
		Method:         "POST",
		Host:           "cli-chat-proxy.grok.com",
		RequestBody:    []byte(reqBody),
		ResponseBody:   []byte(respBody),
		ResponseCT:     "", // grok sends no Content-Type on the SSE reply
		RequestHeaders: hdr,
	})
	if err != nil {
		t.Fatalf("Extract error: %v", err)
	}

	if result.Provider != "xai" {
		t.Errorf("Provider = %q, want xai", result.Provider)
	}
	if result.Model != "grok-4.5" {
		t.Errorf("Model = %q, want grok-4.5", result.Model)
	}
	if result.SessionID != "019f5cb7-c543-7023-9090-333f6062c63a" {
		t.Errorf("SessionID = %q, want the X-Grok-Conv-Id value", result.SessionID)
	}
	if result.ClientHint != "grok" {
		t.Errorf("ClientHint = %q, want grok", result.ClientHint)
	}
	if len(result.SystemBlocks) != 1 || result.SystemBlocks[0].Text != "You are Grok 4.5 released by xAI." {
		t.Errorf("SystemBlocks = %+v, want the developer prompt", result.SystemBlocks)
	}
	if len(result.Tools) != 1 || result.Tools[0].Name != "bash" {
		t.Errorf("Tools = %+v, want [bash]", result.Tools)
	}
	if len(result.Messages) != 1 || result.Messages[0].Role != "user" {
		t.Fatalf("Messages = %+v, want one user message", result.Messages)
	}
	// The SSE reply must be parsed despite the empty Content-Type.
	if result.SSEResponse == nil || result.SSEResponse.Text != "Hello there" {
		t.Errorf("SSEResponse = %+v, want text %q", result.SSEResponse, "Hello there")
	}
}

// TestXAIExtractNoConvHeader confirms a utility call with no X-Grok-Conv-Id
// (e.g. a build/title call) still extracts without a session id, rather than
// erroring.
func TestXAIExtractNoConvHeader(t *testing.T) {
	d := &XAIDissector{}
	result, err := d.Extract(ExtractionInput{
		URL:         "https://cli-chat-proxy.grok.com/v1/responses",
		Method:      "POST",
		Host:        "cli-chat-proxy.grok.com",
		RequestBody: []byte(`{"model":"grok-4.5","input":[{"role":"user","content":"hi"}]}`),
	})
	if err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if result.SessionID != "" {
		t.Errorf("SessionID = %q, want empty", result.SessionID)
	}
	if result.Model != "grok-4.5" {
		t.Errorf("Model = %q, want grok-4.5", result.Model)
	}
}
