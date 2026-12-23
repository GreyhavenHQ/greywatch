package dissector

import "testing"

func TestClaudeAICanHandle(t *testing.T) {
	d := &ClaudeAIDissector{}
	cases := []struct {
		url, method, host string
		want              bool
	}{
		{"https://claude.ai/api/organizations/org-1/chat_conversations/conv-9/completion", "POST", "claude.ai", true},
		{"https://claude.ai/api/organizations/org-1/chat_conversations/conv-9/completion?x=1", "POST", "claude.ai", true},
		{"https://claude.ai/api/organizations/org-1/chat_conversations/conv-9/title", "POST", "claude.ai", false},
		{"https://claude.ai/api/organizations/org-1/chat_conversations/conv-9/completion", "GET", "claude.ai", false},
		{"https://api.anthropic.com/v1/messages", "POST", "api.anthropic.com", false},
		{"https://claude.ai/api/bootstrap/org-1/current_user_access", "GET", "claude.ai", false},
	}
	for _, tc := range cases {
		if got := d.CanHandle(tc.url, tc.method, tc.host); got != tc.want {
			t.Errorf("CanHandle(%q,%q,%q)=%v want %v", tc.url, tc.method, tc.host, got, tc.want)
		}
	}
}

func TestClaudeAIExtract(t *testing.T) {
	d := &ClaudeAIDissector{}
	// Synthetic — the request schema claude.ai actually sends, plus a minimal
	// Anthropic-format SSE reply (no real conversation content in the repo).
	req := `{"prompt":"list the files","parent_message_uuid":"abc","model":"claude-opus-4-8",` +
		`"tools":[{"name":"show_widget","description":"render html"}]}`
	sse := "event: message_start\n" +
		`data: {"type":"message_start","message":{"model":"claude-opus-4-8","content":[]}}` + "\n\n" +
		"event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Here"}}` + "\n\n" +
		"event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":" you go"}}` + "\n\n" +
		"event: message_stop\n" +
		`data: {"type":"message_stop"}` + "\n\n"

	res, err := d.Extract(ExtractionInput{
		URL:          "https://claude.ai/api/organizations/org-1/chat_conversations/conv-42/completion",
		Method:       "POST",
		Host:         "claude.ai",
		RequestBody:  []byte(req),
		ResponseBody: []byte(sse),
		ResponseCT:   "text/event-stream; charset=utf-8",
	})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if res.Provider != "claude-ai" {
		t.Errorf("provider = %q, want claude-ai", res.Provider)
	}
	if res.SessionID != "conv-42" {
		t.Errorf("session (conversation id) = %q, want conv-42", res.SessionID)
	}
	if res.Model != "claude-opus-4-8" {
		t.Errorf("model = %q, want claude-opus-4-8", res.Model)
	}
	if res.MessageCount != 1 || len(res.Messages) != 1 || res.Messages[0].Role != "user" {
		t.Fatalf("expected one user message, got %d: %+v", res.MessageCount, res.Messages)
	}
	if res.Messages[0].Content[0].Text != "list the files" {
		t.Errorf("prompt = %q, want %q", res.Messages[0].Content[0].Text, "list the files")
	}
	if len(res.Tools) != 1 || res.Tools[0].Name != "show_widget" {
		t.Errorf("tools = %+v, want [show_widget]", res.Tools)
	}
	if res.SSEResponse == nil || res.SSEResponse.Text != "Here you go" {
		t.Errorf("SSE reply = %+v, want text %q", res.SSEResponse, "Here you go")
	}
}

// The dissector is registered, so FindDissector routes claude.ai completions to
// it.
func TestClaudeAIRegistered(t *testing.T) {
	d := FindDissector("https://claude.ai/api/organizations/o/chat_conversations/c/completion", "POST", "claude.ai")
	if d == nil || d.Name() != "claude-ai" {
		t.Fatalf("FindDissector did not resolve the claude-ai dissector, got %v", d)
	}
}
