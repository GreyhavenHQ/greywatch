package convo

import (
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/dissector"
)

// Delta returns what is NEW in one call: the trailing user messages after the
// last assistant message, plus this call's streamed reply. Everything earlier in
// the message array was already sent by previous calls, so a conversation is the
// concatenation of its calls' deltas with nothing counted twice.
//
// This is the single definition of "what this call added". It used to exist
// twice — once to pick the transcript turns to stitch, once to pick the text to
// index for search — with a comment in each saying they had to agree. They are
// now the same function, so a turn the index can find is a turn the transcript
// shows, by construction rather than by maintenance.
//
// PerTurn providers (Cursor, ChatGPT web) send only the current turn in every
// request and carry no history at all, so for them the whole result IS the
// delta and Delta degenerates to Snapshot.
func Delta(r *dissector.ExtractionResult) []Turn {
	if r == nil {
		return nil
	}
	start := 0
	if !r.PerTurn {
		for i := len(r.Messages) - 1; i >= 0; i-- {
			if r.Messages[i].Role == "assistant" {
				start = i + 1
				break
			}
		}
	}
	return turnsFrom(r, start)
}

// Snapshot renders one extraction's WHOLE message array plus its streamed reply.
// For a full-history provider that is a complete transcript as of this call's
// own moment — the base a conversation is stitched onto.
func Snapshot(r *dissector.ExtractionResult) []Turn {
	if r == nil {
		return nil
	}
	return turnsFrom(r, 0)
}

// turnsFrom renders r.Messages[start:] plus the streamed reply as display turns.
func turnsFrom(r *dissector.ExtractionResult, start int) []Turn {
	if start < 0 || start > len(r.Messages) {
		return nil
	}
	turns := make([]Turn, 0, len(r.Messages)-start+1)
	for _, m := range r.Messages[start:] {
		turns = append(turns, messageToTurn(m))
	}
	if final, ok := sseToTurn(r.SSEResponse); ok {
		// Full-history APIs don't echo the just-streamed reply into the request's
		// message array, so the SSE turn is a distinct, final turn. Per-turn APIs
		// (Cursor) DO carry the reply as a message, and also surface it as
		// SSEResponse — appending it again duplicates the assistant's answer in
		// the transcript. Skip the SSE turn when it merely repeats the last turn.
		if n := len(turns); n == 0 || turns[n-1].Role != "assistant" || turns[n-1].Text != final.Text {
			turns = append(turns, final)
		}
	}
	// A sub-agent aside (e.g. Codex's guardian / codex-auto-review action
	// reviewer) is folded into the parent conversation by SessionID. Collapse its
	// turns and label them so they read as the aside they are, not the user's own
	// chat. Keep any per-turn label already set (e.g. scaffolding).
	if r.Subthread != "" {
		for i := range turns {
			turns[i].Collapsed = true
			if turns[i].Label == "" {
				turns[i].Label = r.Subthread
			}
		}
	}
	return turns
}

// SystemText joins a result's system prompt blocks, capped for display.
func SystemText(blocks []dissector.SystemBlock) string {
	var b strings.Builder
	for _, s := range blocks {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString(s.Text)
	}
	return truncate(b.String(), maxTurnChars)
}

// ToolNames lists a result's offered tool names (the catalog, not what ran).
func ToolNames(tools []dissector.Tool) []string {
	if len(tools) == 0 {
		return nil
	}
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		names = append(names, t.Name)
	}
	return names
}

// scaffoldingTags marks client-injected context turns (transmitted as user
// messages on the wire, but not human input) so the view can collapse them.
// Kept local to the renderer rather than importing the parent greyproxy
// package's scaffolding config, which would create an import cycle. The tags
// here mirror codexScaffolding's prefix patterns.
var scaffoldingTags = []struct{ prefix, label string }{
	{"<environment_context>", "environment context"},
	{"<permissions>", "permissions"},
	// Grok CLI (and other Claude-Code-style clients) inject these as user-role
	// messages ahead of the real <user_query>; they are system context, not human
	// input, so they fold as system turns rather than showing as user prompts.
	{"<system-reminder>", "system reminder"},
	{"<user_info>", "user info"},
}

// scaffoldingLabel reports whether a user turn's text is client-injected
// scaffolding and, if so, a short label for the collapsed summary.
func scaffoldingLabel(text string) (string, bool) {
	t := strings.TrimSpace(text)
	for _, s := range scaffoldingTags {
		if strings.HasPrefix(t, s.prefix) {
			return s.label, true
		}
	}
	return "", false
}

// messageToTurn flattens a dissector Message (role + content blocks) into a
// display turn: text blocks concatenate, tool_use/tool_result blocks become
// tool entries, thinking blocks surface separately.
func messageToTurn(m dissector.Message) Turn {
	turn := Turn{ID: m.ID, Role: m.Role}

	// Separate the human's real text from client-injected scaffolding. Claude Code
	// sends the <system-reminder> and the human's prompt as SEPARATE text blocks of
	// ONE user message, so scaffolding must be judged per block, not on the whole
	// concatenated turn — otherwise a leading reminder block would fold the real
	// prompt out of view. Scaffolding only applies to user messages.
	var realText, scaffoldText strings.Builder
	scaffoldLabel := ""
	addText := func(s string) {
		if m.Role == "user" {
			if label, ok := scaffoldingLabel(s); ok {
				if scaffoldLabel == "" {
					scaffoldLabel = label
				}
				if scaffoldText.Len() > 0 {
					scaffoldText.WriteString("\n")
				}
				scaffoldText.WriteString(s)
				return
			}
		}
		if realText.Len() > 0 {
			realText.WriteString("\n")
		}
		realText.WriteString(s)
	}

	if len(m.Content) == 0 && m.RawContent != "" {
		addText(m.RawContent)
	} else {
		for _, b := range m.Content {
			switch b.Type {
			case "text":
				addText(b.Text)
			case "thinking":
				turn.Thinking = truncate(b.Thinking, maxTurnChars)
			case "tool_use":
				summary, summaryFull := b.ToolSummary, ""
				if summary == "" {
					summary, summaryFull = truncateKeep(b.Input, maxTurnChars)
				}
				// Render the tool input at the dissector's cap (not maxTurnChars),
				// so the full command survives — the dissector already bounds it.
				input, inputFull := truncateKeep(b.Input, dissector.MaxToolInput)
				turn.Tools = append(turn.Tools, ToolCall{
					Name: b.Name, Summary: summary, SummaryFull: summaryFull,
					Input: input, InputFull: inputFull,
				})
			case "tool_result":
				result, resultFull := truncateKeep(b.Content, maxTurnChars)
				turn.Tools = append(turn.Tools, ToolCall{
					Result: result, ResultFull: resultFull,
					IsError: b.IsError,
				})
			}
		}
	}

	// Fold the turn only when it is ENTIRELY client-injected scaffolding — no real
	// prompt text and no tool activity. Its raw XML context isn't shown as if the
	// human typed it: relabel to "system" and collapse it (this is why a Grok
	// <system-reminder>-only message renders as a folded system turn). A message
	// that mixes a reminder with a real prompt keeps showing as the user's turn,
	// with only the real text.
	if m.Role == "user" && scaffoldLabel != "" && realText.Len() == 0 && len(turn.Tools) == 0 {
		turn.Role = "system"
		turn.Collapsed = true
		turn.Label = scaffoldLabel
		turn.Text, turn.TextFull = truncateKeep(scaffoldText.String(), maxTurnChars)
	} else {
		turn.Text, turn.TextFull = truncateKeep(realText.String(), maxTurnChars)
	}
	return turn
}

// sseToTurn renders a parsed streaming assistant response as the final turn.
func sseToTurn(sse *dissector.SSEResponseData) (Turn, bool) {
	if sse == nil {
		return Turn{}, false
	}
	turn := Turn{Role: "assistant", Thinking: truncate(sse.Thinking, maxTurnChars)}
	turn.Text, turn.TextFull = truncateKeep(sse.Text, maxTurnChars)
	for _, tc := range sse.ToolCalls {
		summary, summaryFull := tc.ToolSummary, ""
		if summary == "" {
			summary, summaryFull = truncateKeep(tc.InputPreview, maxTurnChars)
		}
		input, inputFull := truncateKeep(tc.InputPreview, dissector.MaxToolInput)
		result, resultFull := truncateKeep(tc.ResultPreview, maxTurnChars)
		turn.Tools = append(turn.Tools, ToolCall{
			Name:        tc.Tool,
			Summary:     summary,
			SummaryFull: summaryFull,
			Input:       input,
			InputFull:   inputFull,
			Result:      result,
			ResultFull:  resultFull,
			IsError:     tc.IsError,
		})
	}
	if turn.Text == "" && turn.Thinking == "" && len(turn.Tools) == 0 {
		return Turn{}, false
	}
	return turn, true
}

// truncate cuts s to max bytes on a rune boundary, appending an ellipsis marker
// when cut. Display-only; the raw transaction view keeps the full content.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !isRuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + " … (truncated)"
}

// truncateKeep is truncate plus the uncut source, returned ONLY when the cut
// actually happened — the *Full fields on Turn/ToolCall. full is "" when shown
// already holds everything, so nothing is retained in the common case.
func truncateKeep(s string, max int) (shown, full string) {
	if len(s) <= max {
		return s, ""
	}
	return truncate(s, max), s
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }

// full returns the uncut source of a displayed string: the *Full field when the
// display copy was cut, else the display copy itself.
func full(shown, uncut string) string {
	if uncut != "" {
		return uncut
	}
	return shown
}
