package dissector

// Codex desktop / ChatGPT backend Responses API dissector.
//
// The Codex desktop app and the `codex` CLI, when signed in with a ChatGPT
// account (rather than an api.openai.com API key), talk to the ChatGPT backend
// instead of api.openai.com:
//
//   Primary:  wss://chatgpt.com/backend-api/codex/responses       (WebSocket)
//   Fallback: POST https://chatgpt.com/backend-api/codex/responses (SSE reply)
//
// This mirrors ClaudeAIDissector (the claude.ai backend behind Claude Desktop
// and the web app) versus AnthropicDissector (the public api.anthropic.com):
// same provider, different backend host + path.
//
// The wire format is the OpenAI Responses API — the same one OpenAIDissector
// (/v1/responses POST) and OpenAIWSDissector (the WebSocket variant) handle —
// so the shared input-item, SSE, and response-frame helpers parse the bodies
// unchanged. The Codex specifics captured here are:
//   - top-level "instructions" carries the main Codex system prompt (the
//     per-turn developer/user messages still ride the "input" array)
//   - client_metadata["x-codex-turn-metadata"] marks the client as Codex
//     (also surfaced as the Originator: codex_exec request header)
//   - prompt_cache_key is the session/thread id (a UUID, mirrored in the
//     Session-Id / Thread-Id request headers)
//   - built-in tools (tool_search, web_search, image_generation) are typed
//     entries with no "name"; their "type" is used as the tool identifier
//
// Observed 2026-07 from codex_exec/0.142.5 (model gpt-5.5) captured via
// greywall. Note: the WebSocket transport runs its own interception check and
// refuses a MITM'd connection ("Attack attempt detected"), falling back to the
// HTTPS POST above — both transports are routed here.

import (
	"encoding/json"
	"strings"
)

// codexResponsesPath is the ChatGPT-backend Codex endpoint, shared by the
// HTTPS POST and the WebSocket (wss://) transport.
const codexResponsesPath = "/backend-api/codex/responses"

// guardianPrefix marks Codex's action-reviewer (codex-auto-review) calls. Codex
// keys them as "guardian:<parent thread id>", so stripping the prefix recovers
// the parent conversation id they belong to.
const guardianPrefix = "guardian:"

// titleSchemaField is the required output-schema field that identifies Codex's
// task-title generator — a throwaway call (its own prompt_cache_key) fired at
// task start purely to produce the short UI label. It's not part of the user's
// conversation, so we flag it Ephemeral and drop it from the archive.
//
// The reliable signal is structural, not prose: the request pins
// text.format = json_schema whose `required` and `properties` are exactly this
// field. Model names
// (gpt-*-mini) and the schema name (codex_output_schema, shared with the guardian
// reviewer, which requires "outcome") are NOT distinctive; the required field is.
// A normal conversational turn sets no text.format at all.
const titleSchemaField = "title"

// CodexDissector parses Codex desktop / ChatGPT-backend Responses transactions.
type CodexDissector struct{}

func (d *CodexDissector) Name() string { return "openai-codex" }
func (d *CodexDissector) Description() string {
	return "Codex desktop / ChatGPT backend Responses API (chatgpt.com/backend-api/codex/responses)"
}

func (d *CodexDissector) CanHandle(url, method, host string) bool {
	switch method {
	case "POST", "WS_REQ", "WS_RESP":
	default:
		return false
	}
	if host != "chatgpt.com" && !strings.HasSuffix(host, ".chatgpt.com") {
		return false
	}
	return strings.Contains(url, codexResponsesPath)
}

func (d *CodexDissector) Extract(input ExtractionInput) (*ExtractionResult, error) {
	// The WebSocket frames are byte-for-byte the OpenAI Responses WS protocol
	// (response.create request frames, response.completed reply frames), so
	// delegate to the shared WS dissector rather than duplicate it.
	switch input.Method {
	case "WS_REQ", "WS_RESP":
		return (&OpenAIWSDissector{}).Extract(input)
	default:
		return d.extractPost(input)
	}
}

// extractPost parses the HTTPS POST fallback: a Responses API request body with
// a top-level instructions field and an SSE (text/event-stream) reply.
func (d *CodexDissector) extractPost(input ExtractionInput) (*ExtractionResult, error) {
	result := &ExtractionResult{Provider: "openai"}

	var body struct {
		Model          string            `json:"model"`
		Instructions   string            `json:"instructions"`
		Input          []json.RawMessage `json:"input"`
		Tools          []json.RawMessage `json:"tools"`
		PromptCacheKey string            `json:"prompt_cache_key"`
		ClientMetadata struct {
			CodexTurnMeta string `json:"x-codex-turn-metadata"`
		} `json:"client_metadata"`
		// Text carries the structured-output contract. A conversational turn
		// leaves format empty (free-form text); Codex's machinery side-calls pin a
		// json_schema. The schema's required fields identify which side-call: the
		// task-title generator requires "title", the guardian reviewer "outcome".
		Text struct {
			Format struct {
				Type   string `json:"type"`
				Schema struct {
					Required   []string                   `json:"required"`
					Properties map[string]json.RawMessage `json:"properties"`
				} `json:"schema"`
			} `json:"format"`
		} `json:"text"`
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

	// prompt_cache_key threads the multi-turn conversation (== Session/Thread-Id).
	// Codex's action reviewer runs as a separate codex-auto-review model call that
	// reuses the parent thread's id with a "guardian:" prefix; it fires when the
	// agent asks to run an action. Strip the prefix so the reviewer groups with
	// its parent conversation instead of splitting into its own card, and tag it
	// so the view renders its turns as an auto-review aside, not the user's chat.
	sid := body.PromptCacheKey
	if rest, ok := strings.CutPrefix(sid, guardianPrefix); ok {
		sid = rest
		result.Subthread = "guardian"
	}
	result.SessionID = sid
	result.Model = body.Model
	if result.Model == "" {
		result.Model = "unknown"
	}

	// Codex turn metadata marks the client even for WS frames that carry no
	// request headers; here it lets client detection stay consistent.
	if body.ClientMetadata.CodexTurnMeta != "" {
		result.ClientHint = "codex"
	}

	// Top-level instructions holds the main Codex system prompt.
	if body.Instructions != "" {
		result.SystemBlocks = append(result.SystemBlocks, SystemBlock{
			Type: "text",
			Text: body.Instructions,
		})
	}

	// Built-in tools (tool_search, web_search, image_generation) have no name;
	// parseResponsesTools falls back to their type so they're still recorded.
	result.Tools = parseResponsesTools(body.Tools)

	// Per-turn developer/user messages, tool calls, and results ride the input
	// array in the shared Responses format.
	for _, raw := range body.Input {
		applyResponsesInputItem(raw, result)
	}

	// Flag the task-title generator so the conversation archive drops it: a
	// structured-output call whose schema requires only the title field.
	// A schema with one more field, required or not, is another request:
	// its call stays in its conversation.
	if s := body.Text.Format.Schema; body.Text.Format.Type == "json_schema" &&
		len(s.Required) == 1 && s.Required[0] == titleSchemaField && len(s.Properties) == 1 && s.Properties[titleSchemaField] != nil {
		result.Ephemeral = true
	}

	// Assistant reply — Responses-format SSE. Unlike api.openai.com, chatgpt.com's
	// codex endpoint streams the reply with NO Content-Type header, so gating on
	// ResponseCT (as OpenAIDissector does) would drop it. ParseSSE self-gates on
	// the "event:"/"data:" prefix and returns nil for non-SSE bodies, so it's safe
	// to attempt whenever a body is present.
	if len(input.ResponseBody) > 0 {
		events := ParseSSE(string(input.ResponseBody))
		result.SSEResponse = extractOpenAIResponseFromSSE(events)
	}

	return result, nil
}

func init() {
	Register(&CodexDissector{})
}
