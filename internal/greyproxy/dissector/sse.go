package dissector

import (
	"encoding/json"
	"strings"
)

// SSEEvent represents a single Server-Sent Event.
type SSEEvent struct {
	Event string `json:"event"`
	Data  string `json:"data"`
}

// ParseSSE parses Server-Sent Events from a response body string.
// Handles both event-prefixed format (Anthropic, OpenAI Responses) and
// data-only format (OpenAI Chat Completions, Google AI).
func ParseSSE(body string) []SSEEvent {
	body = strings.TrimSpace(body)
	if !strings.HasPrefix(body, "event:") && !strings.HasPrefix(body, "data:") {
		return nil
	}

	var events []SSEEvent
	var current SSEEvent
	hasData := false

	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			if hasData {
				events = append(events, current)
				current = SSEEvent{}
				hasData = false
			}
			continue
		}
		if strings.HasPrefix(line, "event: ") {
			current.Event = line[7:]
			hasData = true
		} else if strings.HasPrefix(line, "data: ") {
			data := line[6:]
			if data == "[DONE]" {
				continue
			}
			current.Data = data
			hasData = true
		}
	}
	if hasData {
		events = append(events, current)
	}
	return events
}

// ParseSSEDataOnly parses SSE streams that use only "data:" lines without
// "event:" prefixes. Used by OpenAI Chat Completions and Google AI.
// Returns the raw data strings (excluding [DONE] sentinel).
func ParseSSEDataOnly(body string) []string {
	body = strings.TrimSpace(body)
	var results []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimRight(line, "\r")
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		data := line[6:]
		if data == "[DONE]" {
			break
		}
		if data != "" {
			results = append(results, data)
		}
	}
	return results
}

// ExtractResponseFromSSE builds an SSEResponseData from SSE events.
// Handles Anthropic-style content_block_start / content_block_delta events.
func ExtractResponseFromSSE(events []SSEEvent) *SSEResponseData {
	if len(events) == 0 {
		return nil
	}

	var textParts []string
	var toolCalls []ToolCall
	var thinkingParts []string
	var inputTokens, outputTokens, cacheRead, cacheWrite uint32
	// Streamed tool calls carry their input as incremental input_json_delta
	// chunks; accumulate them per content-block index so a tool-only reply has a
	// visible input/summary instead of an empty, invisible assistant turn.
	toolInputByIndex := map[int]*strings.Builder{}
	toolPosByIndex := map[int]int{}

	for _, evt := range events {
		var data map[string]any
		if json.Unmarshal([]byte(evt.Data), &data) != nil {
			continue
		}

		switch evt.Event {
		case "message_start":
			// Usage arrives on message_start: input_tokens plus cache tokens
			// (cache reads/creations are input the model still processed). The
			// output_tokens here is a small preview; the final value rides the
			// last message_delta below.
			if msg, ok := data["message"].(map[string]any); ok {
				if u, ok := msg["usage"].(map[string]any); ok {
					inputTokens = anthropicInputTokens(u)
					outputTokens = jsonUint32(u["output_tokens"])
					// The cache split of that input.
					cacheRead = jsonUint32(u["cache_read_input_tokens"])
					cacheWrite = jsonUint32(u["cache_creation_input_tokens"])
				}
			}
		case "message_delta":
			// output_tokens on message_delta is cumulative; keep the latest.
			if u, ok := data["usage"].(map[string]any); ok {
				if ot := jsonUint32(u["output_tokens"]); ot > 0 {
					outputTokens = ot
				}
			}
		case "content_block_delta":
			delta, ok := data["delta"].(map[string]any)
			if !ok {
				continue
			}
			dt, _ := delta["type"].(string)
			switch dt {
			case "text_delta":
				if text, ok := delta["text"].(string); ok {
					textParts = append(textParts, text)
				}
			case "thinking_delta":
				if thinking, ok := delta["thinking"].(string); ok {
					thinkingParts = append(thinkingParts, thinking)
				}
			case "input_json_delta":
				if pj, ok := delta["partial_json"].(string); ok && pj != "" {
					idx := jsonInt(data["index"])
					b := toolInputByIndex[idx]
					if b == nil {
						b = &strings.Builder{}
						toolInputByIndex[idx] = b
					}
					b.WriteString(pj)
				}
			}
		case "content_block_start":
			cb, ok := data["content_block"].(map[string]any)
			if !ok {
				continue
			}
			cbType, _ := cb["type"].(string)
			if cbType == "tool_use" {
				name, _ := cb["name"].(string)
				id, _ := cb["id"].(string)
				if name == "" {
					name = "unknown"
				}
				tc := ToolCall{Tool: name, ToolUseID: id}
				// Some streams carry the full input inline on the start event; keep it
				// as a baseline (input_json_delta chunks, if any, refine it below).
				if inp, ok := cb["input"].(map[string]any); ok && len(inp) > 0 {
					tc.ToolSummary = ExtractToolSummary(name, inp)
					tc.InputPreview = marshalPreview(inp)
				}
				toolCalls = append(toolCalls, tc)
				toolPosByIndex[jsonInt(data["index"])] = len(toolCalls) - 1
			}
		}
	}

	// Attach accumulated streamed tool inputs to their tool calls.
	for idx, b := range toolInputByIndex {
		pos, ok := toolPosByIndex[idx]
		if !ok {
			continue
		}
		raw := b.String()
		if raw == "" {
			continue
		}
		var inputMap map[string]any
		if json.Unmarshal([]byte(raw), &inputMap) == nil {
			toolCalls[pos].ToolSummary = ExtractToolSummary(toolCalls[pos].Tool, inputMap)
		}
		toolCalls[pos].InputPreview = capToolInput(raw)
	}

	if len(textParts) == 0 && len(toolCalls) == 0 && len(thinkingParts) == 0 {
		return nil
	}

	result := &SSEResponseData{InputTokens: inputTokens, OutputTokens: outputTokens, CacheReadTokens: cacheRead, CacheWriteTokens: cacheWrite}
	if len(textParts) > 0 {
		result.Text = strings.Join(textParts, "")
	}
	if len(toolCalls) > 0 {
		result.ToolCalls = toolCalls
	}
	if len(thinkingParts) > 0 {
		thinking := strings.Join(thinkingParts, "")
		if len(thinking) > 500 {
			thinking = thinking[:500] + "..."
		}
		result.Thinking = thinking
	}
	return result
}

// anthropicInputTokens sums the Anthropic usage fields that count as input the
// model processed: fresh input plus cache creations and cache reads.
func anthropicInputTokens(u map[string]any) uint32 {
	return jsonUint32(u["input_tokens"]) +
		jsonUint32(u["cache_creation_input_tokens"]) +
		jsonUint32(u["cache_read_input_tokens"])
}

// jsonUint32 coerces a JSON-decoded number (float64) to uint32, clamping
// negatives to 0. Non-numbers yield 0.
func jsonUint32(v any) uint32 {
	f, ok := v.(float64)
	if !ok || f < 0 {
		return 0
	}
	return uint32(f)
}

// jsonInt coerces a JSON-decoded number (float64) to int. Non-numbers yield 0.
func jsonInt(v any) int {
	f, ok := v.(float64)
	if !ok {
		return 0
	}
	return int(f)
}

// marshalPreview renders a tool input map as a JSON string, capped at 300 bytes.
func marshalPreview(m map[string]any) string {
	b, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	return capToolInput(string(b))
}
