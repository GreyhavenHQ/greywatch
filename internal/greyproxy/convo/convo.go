// Package convo turns one dissected LLM API call into the conversation data
// everything downstream renders, indexes and flags: the display turns, the
// per-call delta, the searchable content text, and the per-call scalars.
//
// It is public (not internal/) because the endpoint does this work. The
// device dissects at the MITM boundary, where it holds the recorded body rather
// than a size-capped copy, and emits the per-call delta. The endpoint is a
// separate module, so anything it must run has to live outside internal/. The
// package is deliberately dependency-free beyond the dissectors: no database,
// no net/http server types.
package convo

import "time"

// Conversation is the shared, text-only transcript reconstructed from captured
// HTTP.
type Conversation struct {
	EndpointID string      `json:"endpoint_id"`
	Provider   string      `json:"provider"`
	SessionID  string      `json:"key"`
	Model      string      `json:"model"`
	APICalls   int         `json:"api_calls"`
	LastActive time.Time   `json:"last_active"`
	Tools      []string    `json:"tools"`
	SystemText string      `json:"system_text"`
	Turns      []Turn      `json:"turns"`
	CallTimes  []time.Time `json:"-"`
}

// Turn is one rendered message in a transcript.
type Turn struct {
	// ID is the provider's message id (dissector.Message.ID), when stable
	// across calls; turns with the same ID are one message (MergeByID).
	ID        string     `json:"id,omitempty"`
	Role      string     `json:"role"`
	Text      string     `json:"text"`
	Thinking  string     `json:"thinking"`
	Tools     []ToolCall `json:"tools"`
	Collapsed bool       `json:"collapsed"`
	Label     string     `json:"label"`
	// TextFull is the UNCUT source of Text, carried only when Text was actually
	// truncated for the display budget (empty otherwise, so the common case costs
	// nothing). Content search indexes far more than the transcript shows — a
	// turn's whole text, versus maxTurnChars here — so a hit can legitimately sit
	// past the cut; a renderer with the search term re-windows this around the
	// match instead of showing a head that contains nothing.
	//
	// It is also what ContentText reads, so the endpoint's wire representation
	// has to carry the uncut text some way — once the device is the only party
	// that ever saw it, dropping it would silently shorten the search index.
	// That is a wire concern, not this one: here it stays unserialized, because
	// the display type is also a dashboard API response and doubling every
	// transcript in it buys nothing a renderer uses.
	TextFull string `json:"-"`
}

// ToolCall is one tool invocation rendered inside a Turn.
type ToolCall struct {
	Name    string `json:"name"`
	Summary string `json:"summary"`
	Input   string `json:"input"`
	Result  string `json:"result"`
	IsError bool   `json:"is_error"`
	// SummaryFull/InputFull/ResultFull are the uncut sources of the three
	// displayed strings, on the same terms as Turn.TextFull above.
	SummaryFull string `json:"-"`
	InputFull   string `json:"-"`
	ResultFull  string `json:"-"`
}

// maxTurnChars bounds each displayed string in a Turn / ToolCall. The uncut
// source is kept in the matching *Full field when this cuts.
const maxTurnChars = 4000
