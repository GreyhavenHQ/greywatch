package convo

import (
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/dissector"
)

func TestTruncate(t *testing.T) {
	if got := truncate("hello", 100); got != "hello" {
		t.Errorf("under cap = %q, want unchanged", got)
	}
	got := truncate(strings.Repeat("x", 50), 10)
	if !strings.HasPrefix(got, "xxxxxxxxxx") || !strings.Contains(got, "truncated") {
		t.Errorf("over cap = %q, want cut + marker", got)
	}
	// Multibyte: cutting must not split a rune.
	if got := truncate(strings.Repeat("é", 20), 5); !strings.Contains(got, "truncated") || !isValidCut(got) {
		t.Errorf("multibyte cut invalid: %q", got)
	}
}

func isValidCut(s string) bool {
	return strings.ToValidUTF8(s, "�") == s
}

func TestMessageToTurn_CollapsesScaffolding(t *testing.T) {
	env := messageToTurn(dissector.Message{
		Role: "user",
		Content: []dissector.ContentBlock{{
			Type: "text",
			Text: "<environment_context>\n  <cwd>/x</cwd>\n</environment_context>",
		}},
	})
	if !env.Collapsed {
		t.Error("environment_context turn should be Collapsed")
	}
	if env.Label != "environment context" {
		t.Errorf("Label = %q, want %q", env.Label, "environment context")
	}
	// Injected context is relabeled to system, not shown as a user prompt.
	if env.Role != "system" {
		t.Errorf("Role = %q, want system", env.Role)
	}

	real := messageToTurn(dissector.Message{
		Role:    "user",
		Content: []dissector.ContentBlock{{Type: "text", Text: "fix the login bug"}},
	})
	if real.Collapsed {
		t.Error("a real user prompt must not be collapsed")
	}
	if real.Role != "user" {
		t.Errorf("real prompt Role = %q, want user", real.Role)
	}
}

func TestMessageToTurn_FoldsSystemReminder(t *testing.T) {
	cases := []struct{ name, text, wantLabel string }{
		{"system-reminder", "<system-reminder>\nAvailable skills: …\n</system-reminder>", "system reminder"},
		{"leading-whitespace", "\n\n<system-reminder>\nMCP server connected\n</system-reminder>", "system reminder"},
		{"user-info", "<user_info>\nOS Version: macos\n</user_info>", "user info"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			turn := messageToTurn(dissector.Message{
				Role:    "user",
				Content: []dissector.ContentBlock{{Type: "text", Text: c.text}},
			})
			if turn.Role != "system" {
				t.Errorf("Role = %q, want system", turn.Role)
			}
			if !turn.Collapsed {
				t.Error("reminder turn should be Collapsed")
			}
			if turn.Label != c.wantLabel {
				t.Errorf("Label = %q, want %q", turn.Label, c.wantLabel)
			}
		})
	}

	// The real user query (also wrapped by Grok) is NOT scaffolding and stays a
	// visible user turn.
	q := messageToTurn(dissector.Message{
		Role:    "user",
		Content: []dissector.ContentBlock{{Type: "text", Text: "<user_query>\nhow is weather today\n</user_query>"}},
	})
	if q.Collapsed || q.Role != "user" {
		t.Errorf("user_query should stay a visible user turn, got role=%q collapsed=%v", q.Role, q.Collapsed)
	}
}

func TestSnapshot_TagsSubthread(t *testing.T) {
	guardian := Snapshot(&dissector.ExtractionResult{
		Subthread: "guardian",
		Messages: []dissector.Message{
			{Role: "user", Content: []dissector.ContentBlock{{Type: "text", Text: "review: rm -rf /tmp/x"}}},
		},
		SSEResponse: &dissector.SSEResponseData{Text: `{"outcome":"allow"}`},
	})
	if len(guardian) != 2 {
		t.Fatalf("got %d turns, want 2 (review input + outcome)", len(guardian))
	}
	for i, turn := range guardian {
		if !turn.Collapsed {
			t.Errorf("turn %d: guardian turns must be Collapsed", i)
		}
		if turn.Label != "guardian" {
			t.Errorf("turn %d: Label = %q, want %q", i, turn.Label, "guardian")
		}
	}

	normal := Snapshot(&dissector.ExtractionResult{
		Messages: []dissector.Message{
			{Role: "user", Content: []dissector.ContentBlock{{Type: "text", Text: "fix the login bug"}}},
		},
	})
	if normal[0].Collapsed {
		t.Error("a non-subthread turn must not be collapsed")
	}
}

func TestSnapshot_SkipsDuplicateSSEReply(t *testing.T) {
	r := &dissector.ExtractionResult{
		Provider: "cursor",
		PerTurn:  true,
		Messages: []dissector.Message{
			{Role: "user", Content: []dissector.ContentBlock{{Type: "text", Text: "how is traffic now"}}},
			{Role: "assistant", Content: []dissector.ContentBlock{{Type: "text", Text: "the full traffic answer"}}},
		},
		SSEResponse: &dissector.SSEResponseData{Text: "the full traffic answer"},
	}
	turns := Snapshot(r)
	if len(turns) != 2 {
		t.Fatalf("got %d turns, want 2 (reply not double-rendered): %+v", len(turns), turns)
	}
	if turns[1].Role != "assistant" || turns[1].Text != "the full traffic answer" {
		t.Errorf("last turn = %+v, want single assistant answer", turns[1])
	}
}

func TestSnapshot_KeepsDistinctSSEReply(t *testing.T) {
	r := &dissector.ExtractionResult{
		Provider: "openai",
		Messages: []dissector.Message{
			{Role: "user", Content: []dissector.ContentBlock{{Type: "text", Text: "hello"}}},
		},
		SSEResponse: &dissector.SSEResponseData{Text: "hi there, the reply"},
	}
	turns := Snapshot(r)
	if len(turns) != 2 || turns[1].Role != "assistant" || turns[1].Text != "hi there, the reply" {
		t.Fatalf("got %+v, want user + distinct assistant SSE turn", turns)
	}
}

func TestTruncateKeep(t *testing.T) {
	shown, full := truncateKeep("hello", 100)
	if shown != "hello" || full != "" {
		t.Errorf("under cap = (%q, %q), want the text and no carrier", shown, full)
	}
	src := strings.Repeat("x", 50)
	shown, full = truncateKeep(src, 10)
	if !strings.Contains(shown, "truncated") || full != src {
		t.Errorf("over cap = (%q, %q), want cut display + uncut carrier", shown, full)
	}
}

func TestMessageToTurn_CarriesUncutSources(t *testing.T) {
	longText := strings.Repeat("a", maxTurnChars+500)
	longResult := strings.Repeat("r", maxTurnChars+500)
	longInput := strings.Repeat("i", dissector.MaxToolInput+500)

	turn := messageToTurn(dissector.Message{Role: "user", Content: []dissector.ContentBlock{
		{Type: "text", Text: longText},
		{Type: "tool_use", Name: "Bash", Input: longInput},
		{Type: "tool_result", Content: longResult},
	}})

	if turn.TextFull != longText {
		t.Errorf("TextFull = %d bytes, want the uncut %d", len(turn.TextFull), len(longText))
	}
	if len(turn.Tools) != 2 {
		t.Fatalf("want tool_use + tool_result, got %d", len(turn.Tools))
	}
	if turn.Tools[0].InputFull != longInput || turn.Tools[0].SummaryFull != longInput {
		t.Errorf("tool_use carriers not set: input %d, summary %d", len(turn.Tools[0].InputFull), len(turn.Tools[0].SummaryFull))
	}
	if turn.Tools[1].ResultFull != longResult {
		t.Errorf("tool_result carrier = %d bytes, want the uncut %d", len(turn.Tools[1].ResultFull), len(longResult))
	}

	// A short turn carries nothing — the common case must stay allocation-free.
	short := messageToTurn(dissector.Message{Role: "user", Content: []dissector.ContentBlock{
		{Type: "text", Text: "hi"},
		{Type: "tool_result", Content: "ok"},
	}})
	if short.TextFull != "" || short.Tools[0].ResultFull != "" {
		t.Errorf("uncut content must not be duplicated: %q / %q", short.TextFull, short.Tools[0].ResultFull)
	}
}
