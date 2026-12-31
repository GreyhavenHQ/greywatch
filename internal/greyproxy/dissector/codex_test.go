package dissector

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCodexCanHandle(t *testing.T) {
	d := &CodexDissector{}

	tests := []struct {
		name              string
		url, method, host string
		want              bool
	}{
		{"post fallback", "https://chatgpt.com/backend-api/codex/responses", "POST", "chatgpt.com", true},
		{"ws request", "wss://chatgpt.com/backend-api/codex/responses", "WS_REQ", "chatgpt.com", true},
		{"ws response", "wss://chatgpt.com/backend-api/codex/responses", "WS_RESP", "chatgpt.com", true},
		{"with query", "https://chatgpt.com/backend-api/codex/responses?x=1", "POST", "chatgpt.com", true},
		{"wrong method", "https://chatgpt.com/backend-api/codex/responses", "GET", "chatgpt.com", false},
		{"wrong path", "https://chatgpt.com/backend-api/ps/mcp", "POST", "chatgpt.com", false},
		{"public openai api not ours", "https://api.openai.com/v1/responses", "POST", "api.openai.com", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := d.CanHandle(tt.url, tt.method, tt.host); got != tt.want {
				t.Errorf("CanHandle(%q, %q, %q) = %v, want %v", tt.url, tt.method, tt.host, got, tt.want)
			}
		})
	}
}

// TestCodexRegistered ensures the dissector is resolvable by the name the
// built-in endpoint rules route to.
func TestCodexRegistered(t *testing.T) {
	if d := FindDissectorByName("openai-codex"); d == nil {
		t.Fatal("openai-codex dissector not registered")
	}
}

// TestCodexExtract validates request-side extraction against a real capture
// (codex_exec/0.142.5 → chatgpt.com/backend-api/codex/responses, gpt-5.5).
func TestCodexExtract(t *testing.T) {
	d := &CodexDissector{}
	f := loadFixture(t, "codex_desktop_1148")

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
		t.Fatalf("Extract error: %v", err)
	}

	if result.Provider != "openai" {
		t.Errorf("Provider = %q, want openai", result.Provider)
	}
	if result.Model != "gpt-5.5" {
		t.Errorf("Model = %q, want gpt-5.5", result.Model)
	}
	// prompt_cache_key threads the conversation and equals the Session/Thread-Id.
	if want := "00000000-0000-7000-8000-0000000000a1"; result.SessionID != want {
		t.Errorf("SessionID = %q, want %q", result.SessionID, want)
	}
	// Codex turn metadata rides client_metadata → client hint.
	if result.ClientHint != "codex" {
		t.Errorf("ClientHint = %q, want codex", result.ClientHint)
	}

	// Top-level instructions (Codex system prompt) + the developer message from
	// the input array both become system blocks.
	if len(result.SystemBlocks) < 2 {
		t.Fatalf("SystemBlocks = %d, want >= 2 (instructions + developer)", len(result.SystemBlocks))
	}
	if got := result.SystemBlocks[0].Text; !strings.Contains(got, "You are Codex") {
		t.Errorf("first system block should be the Codex instructions, got %.40q", got)
	}

	// The turn's user prompt is the last input message.
	var lastUser string
	for _, m := range result.Messages {
		if m.Role == "user" {
			for _, c := range m.Content {
				if c.Type == "text" {
					lastUser = c.Text
				}
			}
		}
	}
	if !strings.Contains(lastUser, "Reply with exactly one word: pong") {
		t.Errorf("expected the captured user prompt, got %q", lastUser)
	}

	// 14 named function tools + 3 built-in typed tools (name-less, keyed by type).
	if len(result.Tools) != 17 {
		t.Errorf("Tools = %d, want 17", len(result.Tools))
	}
	names := map[string]bool{}
	for _, tl := range result.Tools {
		if tl.Name == "" {
			t.Errorf("tool with empty name recorded: %+v", tl)
		}
		names[tl.Name] = true
	}
	for _, want := range []string{"exec_command", "apply_patch", "update_plan", "web_search", "image_generation", "tool_search"} {
		if !names[want] {
			t.Errorf("expected tool %q in %v", want, names)
		}
	}
}

// TestCodexExtract_MalformedBody ensures a non-JSON body degrades gracefully.
func TestCodexExtract_MalformedBody(t *testing.T) {
	d := &CodexDissector{}
	result, err := d.Extract(ExtractionInput{
		Method:      "POST",
		Host:        "chatgpt.com",
		URL:         "https://chatgpt.com/backend-api/codex/responses",
		RequestBody: []byte(`{not json`),
	})
	if err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if result.Model != "unknown" {
		t.Errorf("Model = %q, want unknown", result.Model)
	}
}

// TestCodexExtract_WSDelegation confirms WebSocket frames are parsed via the
// shared Responses WS logic (a response.create frame yields the request turn).
func TestCodexExtract_WSDelegation(t *testing.T) {
	d := &CodexDissector{}
	frame := map[string]any{
		"type":             "response.create",
		"model":            "gpt-5.5",
		"instructions":     "You are Codex, a coding agent.",
		"prompt_cache_key": "00000000-0000-7000-8000-0000000000a1",
		"client_metadata":  map[string]any{"x-codex-turn-metadata": "{\"turn_id\":\"t1\"}"},
		"input": []any{
			map[string]any{
				"role":    "user",
				"content": []any{map[string]any{"type": "input_text", "text": "hi"}},
			},
		},
	}
	raw, _ := json.Marshal(frame)

	result, err := d.Extract(ExtractionInput{
		Method:      "WS_REQ",
		Host:        "chatgpt.com",
		URL:         "wss://chatgpt.com/backend-api/codex/responses",
		RequestBody: raw,
	})
	if err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if result == nil {
		t.Fatal("expected a result for a response.create frame")
	}
	if result.Model != "gpt-5.5" {
		t.Errorf("Model = %q, want gpt-5.5", result.Model)
	}
	if result.ClientHint != "codex" {
		t.Errorf("ClientHint = %q, want codex", result.ClientHint)
	}
	if result.SessionID != "00000000-0000-7000-8000-0000000000a1" {
		t.Errorf("SessionID = %q", result.SessionID)
	}
}

// TestCodexExtract_SSEReplyNoContentType guards the display path: chatgpt.com's
// codex endpoint streams the SSE reply with NO Content-Type header, so the reply
// must still parse (the conversation view renders result.SSEResponse). Gating on
// ResponseCT here would leave the assistant turn blank.
func TestCodexExtract_SSEReplyNoContentType(t *testing.T) {
	d := &CodexDissector{}
	reqBody := `{"model":"gpt-5.5","prompt_cache_key":"sess-1","input":[{"role":"user","content":[{"type":"input_text","text":"say pong"}]}]}`
	sse := "event: response.output_text.delta\n" +
		"data: {\"delta\":\"pong\"}\n\n" +
		"event: response.completed\n" +
		"data: {}\n\n"

	result, err := d.Extract(ExtractionInput{
		Method:       "POST",
		Host:         "chatgpt.com",
		URL:          "https://chatgpt.com/backend-api/codex/responses",
		RequestBody:  []byte(reqBody),
		ResponseBody: []byte(sse),
		ResponseCT:   "", // codex responses carry no Content-Type
	})
	if err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if result.SSEResponse == nil {
		t.Fatal("SSEResponse is nil — reply dropped despite empty Content-Type")
	}
	if result.SSEResponse.Text != "pong" {
		t.Errorf("SSEResponse.Text = %q, want %q", result.SSEResponse.Text, "pong")
	}
}

// TestCodexExtract_GuardianGrouping guards the conversation grouping: Codex's
// action reviewer (codex-auto-review) keys its calls as "guardian:<parent id>".
// The dissector must strip that prefix so the reviewer groups with its parent
// conversation (not a separate card), and tag Subthread so the view can render
// it as an aside. A normal turn must keep its id untouched and no Subthread.
func TestCodexExtract_GuardianGrouping(t *testing.T) {
	d := &CodexDissector{}
	const parent = "019f48fe-59e2-7030-88d5-bd25c6e7d3f1"

	guardian, err := d.Extract(ExtractionInput{
		Method: "POST", Host: "chatgpt.com",
		URL:         "https://chatgpt.com/backend-api/codex/responses",
		RequestBody: []byte(`{"model":"codex-auto-review","prompt_cache_key":"guardian:` + parent + `","input":[]}`),
	})
	if err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if guardian.SessionID != parent {
		t.Errorf("guardian SessionID = %q, want %q (prefix stripped so it groups with parent)", guardian.SessionID, parent)
	}
	if guardian.Subthread != "guardian" {
		t.Errorf("guardian Subthread = %q, want %q", guardian.Subthread, "guardian")
	}

	main, err := d.Extract(ExtractionInput{
		Method: "POST", Host: "chatgpt.com",
		URL:         "https://chatgpt.com/backend-api/codex/responses",
		RequestBody: []byte(`{"model":"gpt-5.5","prompt_cache_key":"` + parent + `","input":[]}`),
	})
	if err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if main.SessionID != parent {
		t.Errorf("main SessionID = %q, want %q (unchanged)", main.SessionID, parent)
	}
	if main.Subthread != "" {
		t.Errorf("main Subthread = %q, want empty", main.Subthread)
	}
}

// TestCodexExtract_TitleGenEphemeral guards the archive filter. Codex fires a
// throwaway title-generation call at task start; the reliable signal is its
// output schema (text.format json_schema requiring "title"), NOT the shared
// system prompt or schema name. It must be flagged Ephemeral, while the guardian
// reviewer (schema requires "outcome") and a free-form chat turn (no text.format)
// must not.
func TestCodexExtract_TitleGenEphemeral(t *testing.T) {
	d := &CodexDissector{}
	body := func(model, textFormat string) []byte {
		return []byte(`{"model":"` + model + `","prompt_cache_key":"k","instructions":"You are Codex, a coding agent.","input":[]` + textFormat + `}`)
	}
	titleFmt := `,"text":{"format":{"type":"json_schema","name":"codex_output_schema","schema":{"type":"object","properties":{"title":{"type":"string","maxLength":36}},"required":["title"]}}}`
	guardianFmt := `,"text":{"format":{"type":"json_schema","name":"codex_output_schema","schema":{"type":"object","properties":{"outcome":{"type":"string"}},"required":["outcome"]}}}`

	summaryFmt := `,"text":{"format":{"type":"json_schema","name":"report","schema":{"type":"object","properties":{"title":{"type":"string"},"summary":{"type":"string"}},"required":["title","summary"]}}}`

	cases := []struct {
		name       string
		model, fmt string
		want       bool
	}{
		{"title generator", "gpt-5.4-mini", titleFmt, true},
		{"title and one more required field", "gpt-5.5", summaryFmt, false},
		{"title and one more field that is not required", "gpt-5.5", strings.Replace(summaryFmt, `"required":["title","summary"]`, `"required":["title"]`, 1), false},
		{"guardian reviewer", "codex-auto-review", guardianFmt, false},
		{"free-form chat turn", "gpt-5.5", `,"text":{"verbosity":"low"}`, false},
		{"no text field", "gpt-5.5", ``, false},
	}
	for _, c := range cases {
		res, err := d.Extract(ExtractionInput{
			Method: "POST", Host: "chatgpt.com",
			URL:         "https://chatgpt.com/backend-api/codex/responses",
			RequestBody: body(c.model, c.fmt),
		})
		if err != nil {
			t.Fatalf("%s: Extract error: %v", c.name, err)
		}
		if res.Ephemeral != c.want {
			t.Errorf("%s: Ephemeral = %v, want %v", c.name, res.Ephemeral, c.want)
		}
	}
}
