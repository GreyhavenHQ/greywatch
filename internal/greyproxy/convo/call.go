package convo

import "github.com/GreyhavenHQ/greywatch/internal/greyproxy/dissector"

// Call is one LLM API call's extraction, split the way the wire splits it: the
// scalars travel cleartext, Turns is the content.
//
// The split lets a store seal Turns and keep the scalars (provider, model,
// tokens, message counts, conversation threading) readable.
type Call struct {
	Provider string `json:"provider,omitempty"`
	// ConversationID is the provider's threaded conversation id (Claude Code's
	// session header, claude.ai's URL id, an OpenAI prompt_cache_key). Empty for
	// providers that thread nothing (google-ai, cursor), where the caller falls
	// back to the process tag.
	ConversationID string `json:"conversation_id,omitempty"`
	Model          string `json:"model,omitempty"`
	ClientHint     string `json:"client_hint,omitempty"`
	// Subthread non-empty folds this call into the parent conversation as a
	// sub-agent aside (e.g. "guardian", Codex's action reviewer).
	Subthread string `json:"subthread,omitempty"`
	// Ephemeral marks a non-conversational side-call (e.g. Codex's task-title
	// generator); the conversation archive omits it entirely.
	Ephemeral bool `json:"ephemeral,omitempty"`
	// PerTurn marks a provider whose request carries only this turn rather than
	// the whole history: Turns is then already the complete content of the
	// call rather than a delta off a resent history.
	PerTurn      bool     `json:"per_turn,omitempty"`
	MessageCount int      `json:"message_count,omitempty"`
	ToolNames    []string `json:"tool_names,omitempty"`
	HasError     bool     `json:"has_error,omitempty"`
	// InputTokens/OutputTokens are the provider-reported usage for THIS call
	// (0 when the provider reports none).
	InputTokens  uint32 `json:"input_tokens,omitempty"`
	OutputTokens uint32 `json:"output_tokens,omitempty"`
	// CacheReadTokens/CacheWriteTokens are the part of
	// InputTokens the provider served from, and wrote to, its prompt cache.
	// The device keeps them on the frame's local tag
	// (endpointwire.LocalTag.Cache).
	CacheReadTokens  uint32 `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens uint32 `json:"cache_write_tokens,omitempty"`
	// SystemText is the call's system prompt, joined and capped at the display
	// budget — what a transcript shows, not an index input: content search and
	// flagging read Turns only, since a system prompt is the client's scaffolding
	// and a rule matching it would flag every conversation from that client.
	// Content all the same, so it is sealed with Turns.
	SystemText string `json:"system_text,omitempty"`
	// Turns is the DELTA — what this call added to the conversation, never the
	// history it resent. Omitted on the wire when sealed: the content then rides
	// inside the sealed container instead.
	Turns []Turn `json:"turns,omitempty"`
}

// Summarize splits one dissected call into its cleartext scalars and its delta.
func Summarize(r *dissector.ExtractionResult) Call {
	if r == nil {
		return Call{}
	}
	msgs := r.MessageCount
	if msgs < 0 {
		msgs = 0
	}
	return Call{
		Provider:         r.Provider,
		ConversationID:   r.SessionID,
		Model:            r.Model,
		ClientHint:       r.ClientHint,
		Subthread:        r.Subthread,
		Ephemeral:        r.Ephemeral,
		PerTurn:          r.PerTurn,
		MessageCount:     msgs,
		ToolNames:        ToolNames(r.Tools),
		HasError:         sseHasError(r.SSEResponse),
		InputTokens:      sseTokens(r.SSEResponse, true),
		OutputTokens:     sseTokens(r.SSEResponse, false),
		CacheReadTokens:  sseCache(r.SSEResponse, true),
		CacheWriteTokens: sseCache(r.SSEResponse, false),
		SystemText:       SystemText(r.SystemBlocks),
		Turns:            Delta(r),
	}
}

// ContentText is the searchable text of this call's delta.
func (c Call) ContentText() string { return ContentText(c.Turns) }

// sseTokens reads the provider-reported usage off the dissected response — 0
// when absent (no SSE, or a provider that reports none). input=true returns
// input tokens, false returns output tokens.
func sseTokens(sse *dissector.SSEResponseData, input bool) uint32 {
	if sse == nil {
		return 0
	}
	if input {
		return sse.InputTokens
	}
	return sse.OutputTokens
}

// sseCache reads the provider-reported prompt-cache split:
// read=true the tokens served from the cache, false those written to it.
func sseCache(sse *dissector.SSEResponseData, read bool) uint32 {
	if sse == nil {
		return 0
	}
	if read {
		return sse.CacheReadTokens
	}
	return sse.CacheWriteTokens
}

// sseHasError reports whether the streamed reply carried an errored tool_result.
func sseHasError(sse *dissector.SSEResponseData) bool {
	if sse == nil {
		return false
	}
	for _, tc := range sse.ToolCalls {
		if tc.IsError {
			return true
		}
	}
	return false
}
