package runner

// follow-up runs (the app's Ask chat). A chat is a thread
// of runs; a follow-up gets the earlier turns the app shows as prior
// user/assistant messages, before the new question.

import (
	"fmt"

	"github.com/GreyhavenHQ/greywatch/internal/local/ai/provider"
)

// Turn is one earlier question and answer of the chat.
type Turn struct {
	Prompt string
	// Answer is the earlier run's summary (and finding titles), as text.
	Answer string
	// Sealed: the turn came from a run with content access. Its text can
	// hold content, so a run without content access never gets it.
	Sealed bool
}

// History budgets: the newest turns that fit are sent.
const (
	MaxHistoryTurns  = 10
	MaxHistoryBytes  = 24 << 10
	maxHistoryPrompt = 4 << 10
	maxHistoryAnswer = 8 << 10
)

// historyMessages returns the turns to send, as user/assistant message
// pairs oldest first, the number of turns sent, and the number of sealed
// turns left out (the run has no content access).
func historyMessages(spec Spec) (msgs []provider.Message, sent, sealedOut int) {
	var keep []Turn
	size := 0
	for i := len(spec.History) - 1; i >= 0 && len(keep) < MaxHistoryTurns; i-- {
		t := spec.History[i]
		if t.Sealed && !spec.AllowContent {
			sealedOut++
			continue
		}
		t.Prompt, t.Answer = clip(t.Prompt, maxHistoryPrompt), clip(t.Answer, maxHistoryAnswer)
		if t.Answer == "" {
			t.Answer = "(no answer)"
		}
		n := len(t.Prompt) + len(t.Answer)
		if size+n > MaxHistoryBytes {
			break
		}
		size += n
		keep = append(keep, t)
	}
	for i := len(keep) - 1; i >= 0; i-- {
		msgs = append(msgs,
			provider.Message{Role: "user", Content: keep[i].Prompt},
			provider.Message{Role: "assistant", Content: keep[i].Answer})
	}
	return msgs, len(keep), sealedOut
}

// followUp is the start of a follow-up question, after the current time.
const followUp = "This question follows the earlier questions and answers of this chat (above). " +
	"Earlier answers can be out of date: get data with the tools, and finish with submit_result.\n\n"

// historyNote is the status step that says what history the run got.
func historyNote(sent, sealedOut int) string {
	s := fmt.Sprintf("earlier turns of the chat sent: %d", sent)
	if sealedOut > 0 {
		s += fmt.Sprintf("; %d with content left out (this run has no content access)", sealedOut)
	}
	return s
}
