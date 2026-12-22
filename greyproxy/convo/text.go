package convo

import (
	"strings"
	"unicode/utf8"
)

// MaxContentTextBytes caps the per-call searchable text so a single huge prompt
// or reply can't bloat the projection. It bounds BOTH flag matching and content
// search (and the rescan, which re-flags over the stored content_text) — all three
// evaluate this same text, so they agree. Set generously (64 KiB) so a large paste
// carrying e.g. a compliance keyword still gets flagged/found; only the tail of an
// unusually long single turn is excluded. (Flag matching deliberately uses the
// stored, capped text rather than the full turn so a rescan can never disagree
// with ingest by re-flagging a shorter stored copy.)
const MaxContentTextBytes = 64 * 1024

// ContentText builds the human-meaningful text of one call's DELTA, for content
// search and flag matching: what this turn said and what its tools did.
//
// It reads the same turns the transcript renders — that is the point. The rule
// for "what is new in this call" lives once, in Delta; this only flattens the
// result. Previously the transcript and the index derived that rule separately
// and were kept in step by comment.
//
// Because only the delta is flattened, a provider that resends the whole history
// on every call (Anthropic, OpenAI) still stores each turn exactly once — in the
// call where it was new — so the union across a conversation's calls covers the
// conversation without redundancy.
//
// What it EXCLUDES, and why. The tool/widget CATALOG (result.Tools) and the
// system prompt never reach a Turn, so they are structurally out: claude.ai
// ships a "weather_fetch" widget definition in every request, and matching raw
// bodies made a search for "weather" hit every conversation. Thinking blocks are
// dropped too — chain-of-thought is not conversation content and would dominate
// the byte budget for a reasoning model.
//
// What it INCLUDES. Tool CALLS and RESULTS are content, not catalog: the
// distinction is between what the model was OFFERED (every request, identical,
// over-matches) and what it actually RAN and got back (specific to this turn).
// Excluding them left a hole exactly the size of an agentic loop — a Claude Code
// turn is typically an assistant message of pure tool_use answered by a user
// message of pure tool_result, with no text block on either side, so it indexed
// to "". Measured on a real endpoint, 27 of one conversation's 32 calls stored an
// empty content_text and a SHA present in 41 request bodies was unfindable.
//
// Every field is read at its UNCUT length (the *Full sources behind the display
// budget), so the index is not shortened to what the transcript happens to show.
func ContentText(turns []Turn) string {
	parts := make([]string, 0, len(turns)*2)
	add := func(s string) {
		if s != "" {
			parts = append(parts, s)
		}
	}
	for _, t := range turns {
		add(full(t.Text, t.TextFull))
		for _, tc := range t.Tools {
			// What the agent ASKED a tool to do — often the most
			// security-interesting thing in the call — and what the tool handed
			// BACK: a file's contents, a command's output, an API response.
			add(full(tc.Input, tc.InputFull))
			add(full(tc.Result, tc.ResultFull))
		}
	}
	return capContentText(strings.Join(parts, "\n"))
}

// capContentText bounds s to MaxContentTextBytes, trimming a trailing partial
// UTF-8 sequence so a multi-byte char isn't split. DecodeLastRuneInString looks
// back at most 4 bytes, so this is O(1) (≤3 iterations), not a whole-string
// re-validation. A valid U+FFFD decodes with size>1, so it's kept; only
// genuinely-incomplete bytes (RuneError, size 1) are dropped.
func capContentText(s string) string {
	if len(s) <= MaxContentTextBytes {
		return s
	}
	s = s[:MaxContentTextBytes]
	for len(s) > 0 {
		if r, size := utf8.DecodeLastRuneInString(s); r != utf8.RuneError || size > 1 {
			break
		}
		s = s[:len(s)-1]
	}
	return s
}
