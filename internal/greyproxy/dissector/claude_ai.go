package dissector

// claude.ai chat API (as observed 2026-07):
//
// Endpoint: POST https://claude.ai/api/organizations/{org}/chat_conversations/{id}/completion
//   This is the backend Claude Desktop and the claude.ai web app use — distinct
//   from the public Anthropic Messages API (api.anthropic.com/v1/messages, see
//   AnthropicDissector).
//
// Request JSON:
//   {"prompt": "...", "parent_message_uuid": "...", "model": "claude-...",
//    "effort": "...", "thinking_mode": "...", "tools": [{"name","description"}]}
//   Server-side history: only the NEW prompt rides each request (not the full
//   message array as the public API does), so one completion = one user turn.
//   The conversation id in the path threads the turns.
//
// Response: SSE (Content-Type: text/event-stream), Anthropic-format
//   (message_start / content_block_start / content_block_delta / message_stop),
//   so the shared ParseSSE + ExtractResponseFromSSE handle it unchanged.

import (
	"encoding/json"
	"regexp"
	"strings"
)

// claudeAICompletionPath matches the completion endpoint, capturing the
// conversation id (used as the conversation/session key).
var claudeAICompletionPath = regexp.MustCompile(`/api/organizations/[^/]+/chat_conversations/([^/?]+)/completion`)

// ClaudeAIDissector parses claude.ai chat completion transactions.
type ClaudeAIDissector struct{}

func (d *ClaudeAIDissector) Name() string { return "claude-ai" }
func (d *ClaudeAIDissector) Description() string {
	return "Claude.ai chat (Claude Desktop / web): /chat_conversations/{id}/completion, and the Connect-RPC ConversationService/StreamTimeline"
}

func (d *ClaudeAIDissector) CanHandle(url, method, host string) bool {
	if method != "POST" {
		return false
	}
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	if host != "claude.ai" && !strings.HasSuffix(host, ".claude.ai") {
		return false
	}
	return claudeAICompletionPath.MatchString(url) || isClaudeAIStreamTimeline(url)
}

func (d *ClaudeAIDissector) Extract(input ExtractionInput) (*ExtractionResult, error) {
	if isClaudeAIStreamTimeline(input.URL) {
		return extractClaudeAITimeline(d.Name(), input) // claude_ai_rpc.go
	}
	result := &ExtractionResult{Provider: d.Name()}

	// Conversation id from the path threads a multi-turn chat across requests.
	if m := claudeAICompletionPath.FindStringSubmatch(input.URL); len(m) > 1 {
		result.SessionID = m[1]
	}

	var body struct {
		Prompt string `json:"prompt"`
		Model  string `json:"model"`
		Tools  []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		} `json:"tools"`
	}
	if len(input.RequestBody) > 0 {
		if err := json.Unmarshal(input.RequestBody, &body); err != nil {
			// Malformed body: still salvage the model via regex, keep the frame.
			result.Model = extractModelFromRaw(string(input.RequestBody))
		} else {
			result.Model = body.Model
		}
	}
	if result.Model == "" {
		result.Model = "unknown"
	}

	// The new prompt is the single user turn this request carries; server-side
	// history holds the rest (threaded by the conversation id above).
	if body.Prompt != "" {
		result.Messages = append(result.Messages, Message{
			Role:       "user",
			RawContent: body.Prompt,
			Content:    []ContentBlock{{Type: "text", Text: body.Prompt}},
		})
		result.MessageCount = len(result.Messages)
	}

	for _, t := range body.Tools {
		result.Tools = append(result.Tools, Tool{Name: t.Name, Description: t.Description})
	}

	// Assistant reply — Anthropic-format SSE, parsed by the shared helpers.
	if strings.Contains(input.ResponseCT, "text/event-stream") && len(input.ResponseBody) > 0 {
		events := ParseSSE(string(input.ResponseBody))
		result.SSEResponse = ExtractResponseFromSSE(events)
	}

	return result, nil
}

func init() {
	Register(&ClaudeAIDissector{})
}
