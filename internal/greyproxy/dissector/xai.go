package dissector

// xAI Grok CLI Responses API dissector.
//
// The Grok CLI (app `xai-grok-pager`, a native xAI binary) talks to the xAI
// chat backend, not api.openai.com:
//
//   POST https://cli-chat-proxy.grok.com/v1/responses   (SSE reply)
//
// This mirrors CodexDissector (the ChatGPT backend behind Codex) versus
// OpenAIDissector (the public api.openai.com): the wire format is the **OpenAI
// Responses API**, so the shared input-item, tool, and SSE helpers parse the
// bodies unchanged. Only the host, provider label, and session-id source differ.
//
// Grok specifics observed 2026-07 (Grok 4.5, grok CLI 0.2.99):
//   - request body carries top-level `model` (e.g. "grok-4.5"), `input`, `tools`
//     in the standard Responses shape; there is NO `prompt_cache_key`
//   - the conversation-grouping id rides the `X-Grok-Conv-Id` request header
//     (mirrored by `X-Grok-Session-Id`), not the body
//   - like the Codex backend (and unlike api.openai.com), the SSE reply carries
//     NO Content-Type header, so the reply must be parsed unconditionally rather
//     than gated on ResponseCT (which would drop it)

import (
	"encoding/json"
	"strings"
)

// XAIDissector parses xAI Grok CLI Responses-API transactions.
type XAIDissector struct{}

// grokResponsesPath is the xAI chat-backend Responses endpoint.
const grokResponsesPath = "/v1/responses"

// grokConvIDHeader is the request header carrying the conversation id that
// threads a multi-turn Grok conversation (mirrored by X-Grok-Session-Id).
const grokConvIDHeader = "X-Grok-Conv-Id"

func (d *XAIDissector) Name() string { return "xai" }
func (d *XAIDissector) Description() string {
	return "xAI Grok CLI Responses API (cli-chat-proxy.grok.com/v1/responses)"
}

func (d *XAIDissector) CanHandle(url, method, host string) bool {
	if method != "POST" {
		return false
	}
	if host != "cli-chat-proxy.grok.com" && !strings.HasSuffix(host, ".grok.com") {
		return false
	}
	return strings.Contains(url, grokResponsesPath)
}

func (d *XAIDissector) Extract(input ExtractionInput) (*ExtractionResult, error) {
	result := &ExtractionResult{Provider: d.Name(), ClientHint: "grok"}

	var body struct {
		Model string            `json:"model"`
		Input []json.RawMessage `json:"input"`
		Tools []json.RawMessage `json:"tools"`
	}

	if len(input.RequestBody) == 0 {
		return result, nil
	}
	if err := json.Unmarshal(input.RequestBody, &body); err != nil {
		// Malformed body: still salvage the model via regex, keep the frame.
		result.Model = extractModelFromRaw(string(input.RequestBody))
		if result.Model == "" {
			result.Model = "unknown"
		}
		return result, nil
	}

	// The conversation id lives in the X-Grok-Conv-Id header (the body has no
	// prompt_cache_key), so multi-turn grouping depends on the header being
	// present — which it is for real turns and absent for utility calls.
	if input.RequestHeaders != nil {
		result.SessionID = input.RequestHeaders.Get(grokConvIDHeader)
	}

	result.Model = body.Model
	if result.Model == "" {
		result.Model = "unknown"
	}

	result.Tools = parseResponsesTools(body.Tools)

	for _, raw := range body.Input {
		applyResponsesInputItem(raw, result)
	}

	// Assistant reply — Responses-format SSE with NO Content-Type (like the Codex
	// backend). ParseSSE self-gates on the "event:"/"data:" prefix and returns nil
	// for non-SSE bodies, so it's safe to attempt whenever a body is present.
	if len(input.ResponseBody) > 0 {
		events := ParseSSE(string(input.ResponseBody))
		result.SSEResponse = extractOpenAIResponseFromSSE(events)
	}

	return result, nil
}

func init() {
	Register(&XAIDissector{})
}
