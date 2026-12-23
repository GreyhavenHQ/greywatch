package convo

import (
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/dissector"
)

// TestContentText_PerTurnKeepsUserPrompt: for a per-turn provider whose
// Messages hold [user, assistant] for one completed turn (e.g. Cursor), the
// user's prompt must land in content_text — the "trailing user after the last
// assistant" scan would otherwise drop it.
func TestContentText_PerTurnKeepsUserPrompt(t *testing.T) {
	res := &dissector.ExtractionResult{
		Provider: "cursor",
		PerTurn:  true,
		Messages: []dissector.Message{
			{Role: "user", Content: []dissector.ContentBlock{{Type: "text", Text: "reset my social security number field"}}},
			{Role: "assistant", Content: []dissector.ContentBlock{{Type: "text", Text: "sure, done"}}},
		},
		SSEResponse: &dissector.SSEResponseData{Text: "sure, done"},
	}
	got := ContentText(Delta(res))
	if !strings.Contains(got, "social security") {
		t.Errorf("per-turn content_text must include the user prompt; got %q", got)
	}
	if !strings.Contains(got, "sure, done") {
		t.Errorf("content_text should include the assistant reply; got %q", got)
	}

	// Full-history provider: only the NEWEST user turn (after the last assistant),
	// not the resent history.
	full := &dissector.ExtractionResult{
		Provider: "anthropic",
		Messages: []dissector.Message{
			{Role: "user", Content: []dissector.ContentBlock{{Type: "text", Text: "old turn about weather"}}},
			{Role: "assistant", Content: []dissector.ContentBlock{{Type: "text", Text: "old reply"}}},
			{Role: "user", Content: []dissector.ContentBlock{{Type: "text", Text: "new turn about pasta"}}},
		},
		SSEResponse: &dissector.SSEResponseData{Text: "here's a recipe"},
	}
	got = ContentText(Delta(full))
	if !strings.Contains(got, "pasta") || strings.Contains(got, "weather") {
		t.Errorf("full-history content_text should hold only the newest user turn; got %q", got)
	}
}

// TestContentText_IncludesToolResultAndToolUse is the regression for
// the agentic-loop blind spot: in a Claude Code thread the trailing user message
// is a tool_result block and the assistant turn is pure tool_use, so a call whose
// only content is "ran `git show <sha>`, got this diff back" indexed to the empty
// string. Measured on a real endpoint: 27 of one conversation's 32 calls had an
// empty content_text, and a SHA present in 41 request bodies matched 0 rows.
//
// Tool CALLS and RESULTS are conversation content and must be searchable. The
// tool CATALOG stays excluded — that's the over-match guarded by
// TestContentText_ExcludesToolCatalog, and the two must both hold.
func TestContentText_IncludesToolResultAndToolUse(t *testing.T) {
	const sha = "ed5c733b991eb47bfc89f1eacaab2056e674eb89"
	res := &dissector.ExtractionResult{
		Provider: "anthropic",
		Messages: []dissector.Message{
			{Role: "user", Content: []dissector.ContentBlock{{Type: "text", Text: "what is the head sha of PR 41?"}}},
			{Role: "assistant", Content: []dissector.ContentBlock{
				{Type: "tool_use", Name: "Bash", Input: `{"command":"gh pr view 41 --json head"}`},
			}},
			// The newest turn carries no text at all — only the tool's output.
			{Role: "user", Content: []dissector.ContentBlock{
				{Type: "tool_result", ToolUseID: "toolu_1", Content: `{"head":{"sha":"` + sha + `"}}`},
			}},
		},
		// The assistant answered with another tool call, not prose.
		SSEResponse: &dissector.SSEResponseData{
			ToolCalls: []dissector.ToolCall{{Tool: "Bash", InputPreview: `{"command":"git show ` + sha + `"}`}},
		},
	}

	got := ContentText(Delta(res))

	if !strings.Contains(got, sha) {
		t.Errorf("tool_result content must be searchable; content_text = %q", got)
	}
	if !strings.Contains(got, "git show") {
		t.Errorf("the assistant's tool_use input must be searchable; content_text = %q", got)
	}
}
