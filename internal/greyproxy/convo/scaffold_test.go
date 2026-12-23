package convo

import (
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/dissector"
)

// Claude Code (claude-cli) sends the client-injected <system-reminder> and the
// human's actual prompt as two separate text blocks of ONE user message. The
// renderer must fold only the scaffolding, not the whole turn — otherwise the
// real prompt is hidden and the conversation shows no user input.
func TestMessageToTurn_KeepsRealPromptAfterScaffoldingBlock(t *testing.T) {
	m := dissector.Message{
		Role: "user",
		Content: []dissector.ContentBlock{
			{Type: "text", Text: "<system-reminder>\nbe concise\n</system-reminder>"},
			{Type: "text", Text: "how is weather today"},
		},
	}
	turn := messageToTurn(m)

	if turn.Role != "user" {
		t.Errorf("role = %q, want user (a message with a real prompt must not fold to system)", turn.Role)
	}
	if turn.Collapsed {
		t.Error("turn should not be collapsed; it carries a real user prompt")
	}
	if !strings.Contains(turn.Text, "how is weather today") {
		t.Errorf("turn text = %q, want it to contain the real prompt", turn.Text)
	}
}

// A user message that is ENTIRELY scaffolding (no real prompt) must still fold
// to a collapsed system turn, as before.
func TestMessageToTurn_FoldsPureScaffolding(t *testing.T) {
	m := dissector.Message{
		Role: "user",
		Content: []dissector.ContentBlock{
			{Type: "text", Text: "<system-reminder>\njust context\n</system-reminder>"},
		},
	}
	turn := messageToTurn(m)

	if turn.Role != "system" || !turn.Collapsed {
		t.Errorf("pure-scaffolding turn should fold to a collapsed system turn; got role=%q collapsed=%v", turn.Role, turn.Collapsed)
	}
	if turn.Label == "" {
		t.Error("folded scaffolding turn should carry a label")
	}
}
