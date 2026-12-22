package dissector

// ChatGPT web-app dissector (chatgpt.com/backend-api/[f/]conversation).
//
// The consumer web app, NOT the API (api.openai.com) or the Codex backend
// (chatgpt.com/backend-api/codex/responses, handled by codex.go). One POST is
// one user turn:
//
//   POST https://chatgpt.com/backend-api/f/conversation      (send a message)
//   POST https://chatgpt.com/backend-api/conversation        (older path variant)
//
// Request body:
//   - model: string ("auto", "gpt-5", …) — the user's model selector
//   - action: "next" | "variant" | …
//   - conversation_id: string | null   (null on the first turn — the server
//     assigns it and streams it back)
//   - messages[]: {author:{role}, content:{content_type, parts[]}}  — this
//     turn's user message(s); the web app does NOT resend prior turns
//
// Response: an SSE stream in ChatGPT's "delta_encoding: v1" format — a stateful
// JSON-pointer patch protocol, not a plain token stream:
//   - event: delta_encoding / data: "v1"                     — declares v1
//   - data: {"v":{"message":{…}}, "c":N}                     — add a message to
//     channel N (system, user, assistant, tool)
//   - data: {"p":"/message/content/parts/0","o":"append","v":"txt"}
//                                                            — set the cursor and
//     append; op may also be "add" | "patch"
//   - data: {"v":"txt"}                                      — bare op: continue
//     the CURRENT cursor (path+op) — this is how streamed text arrives
//   - data: {"type":"title_generation", "conversation_id":"…"}  and other typed
//     control frames carry the assigned conversation id
//
// The assistant's visible reply is the text appended to a message whose
// author.role is "assistant" and content_type is "text"; the cursor moving to
// an "o":"patch" op (metadata) must stop text accumulation.

import (
	"encoding/json"
	"strings"
)

// OpenAIWebDissector parses ChatGPT web-app conversation turns.
type OpenAIWebDissector struct{}

// Distinct registry name so it doesn't shadow OpenAIDissector (api.openai.com),
// which also serves the "openai" provider — same pattern as CodexDissector
// ("openai-codex"). Provider stays "openai" so the UI groups all OpenAI traffic.
func (d *OpenAIWebDissector) Name() string { return "openai-web" }

func (d *OpenAIWebDissector) Description() string {
	return "ChatGPT web app (chatgpt.com/backend-api/conversation)"
}

// openAIWebProvider is the UI-facing provider, distinct from the registry Name.
const openAIWebProvider = "openai"

// openAIWebPaths are the exact send-a-message paths. Matched exactly (after
// stripping the query) so sibling endpoints — /conversation/prepare,
// GET /conversation/{id} (history reload), /f/conversation/prepare — do not
// masquerade as a turn.
var openAIWebPaths = map[string]bool{
	"/backend-api/conversation":   true,
	"/backend-api/f/conversation": true,
}

func (d *OpenAIWebDissector) CanHandle(url, method, host string) bool {
	if method != "POST" {
		return false
	}
	if host != "chatgpt.com" && !strings.HasSuffix(host, ".chatgpt.com") {
		return false
	}
	return openAIWebPaths[pathOnly(url)]
}

// pathOnly extracts the path from a request target that may be a full URL
// (https://host/path?q) or an absolute path (/path?q): drop the scheme+host,
// then the query/fragment — so the exact-path match works for both and isn't
// defeated by trailing ?params.
func pathOnly(url string) string {
	if i := strings.Index(url, "://"); i >= 0 {
		rest := url[i+3:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			url = rest[slash:]
		} else {
			url = "/"
		}
	}
	if i := strings.IndexAny(url, "?#"); i >= 0 {
		url = url[:i]
	}
	return url
}

// webAuthor / webMessage / webContent model just the fields the dissector reads
// from a ChatGPT message object (request messages[] and SSE message adds).
type webContent struct {
	ContentType string   `json:"content_type"`
	Parts       []string `json:"parts"`
}

type webMessage struct {
	Author struct {
		Role string `json:"role"`
	} `json:"author"`
	Content  webContent `json:"content"`
	Metadata struct {
		ResolvedModelSlug string `json:"resolved_model_slug"`
	} `json:"metadata"`
}

func (d *OpenAIWebDissector) Extract(input ExtractionInput) (*ExtractionResult, error) {
	result := &ExtractionResult{Provider: openAIWebProvider}

	var req struct {
		Model          string            `json:"model"`
		ConversationID string            `json:"conversation_id"`
		Messages       []json.RawMessage `json:"messages"`
	}
	if len(input.RequestBody) > 0 {
		// A decode failure shouldn't drop the frame: keep the provider row.
		_ = json.Unmarshal(input.RequestBody, &req)
	}

	result.Model = req.Model
	result.SessionID = req.ConversationID

	// This turn's user message(s). The web app sends only the current turn, so
	// mark PerTurn: the assembler accumulates turns across the thread rather
	// than rendering one richest transaction.
	for _, raw := range req.Messages {
		var m webMessage
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		if m.Content.ContentType != "text" {
			continue
		}
		text := strings.TrimSpace(strings.Join(m.Content.Parts, "\n"))
		if text == "" {
			continue
		}
		role := m.Author.Role
		if role == "" {
			role = "user"
		}
		result.Messages = append(result.Messages, Message{
			Role:       role,
			Content:    []ContentBlock{{Type: "text", Text: text}},
			RawContent: text,
		})
	}
	result.MessageCount = len(result.Messages)
	result.PerTurn = true

	// Parse the delta-v1 reply: assistant text + the assigned conversation id
	// and resolved model, both of which the first-turn request lacks.
	if len(input.ResponseBody) > 0 {
		if text, convID, model := parseOpenAIWebSSE(ParseSSE(string(input.ResponseBody))); text != "" || convID != "" || model != "" {
			if result.SessionID == "" {
				result.SessionID = convID
			}
			// Prefer the model the server actually resolved ("auto" → gpt-5-…).
			if model != "" {
				result.Model = model
			}
			if text != "" {
				result.SSEResponse = &SSEResponseData{Text: text}
			}
		}
	}

	if result.Model == "" {
		result.Model = "unknown"
	}
	return result, nil
}

const openAIWebAssistantPartsPath = "/message/content/parts/0"

// parseOpenAIWebSSE replays the delta-v1 stream and returns the assistant's
// visible text, the assigned conversation id, and the resolved model slug.
//
// State machine: an "add" of a message whose author is "assistant" and
// content_type "text" binds the assistant text stream. From then on, the reply
// is every append to /message/content/parts/0, which arrives THREE ways:
//   - a direct op {"p":".../parts/0","o":"append","v":"str"}
//   - a bare {"v":"str"} continuing that direct append
//   - a compound patch — {"o":"patch","v":[subops]} or a bare {"v":[subops]} —
//     whose array elements are themselves {"p":".../parts/0","o":"append",…}
//     sub-ops. The bulk of a real reply (especially after web-search/tool use)
//     streams via these patch arrays, so they MUST be walked; treating "patch"
//     as an end-of-text signal (as an earlier version did) truncates the reply
//     to its first fragment.
//
// Typed control frames (title_generation, message_marker, …) surface the
// conversation id. ChatGPT wraps inline citation/UI widgets in private-use-area
// markers (U+E200…U+E201); those are stripped from the returned text.
func parseOpenAIWebSSE(events []SSEEvent) (text, convID, model string) {
	var sb strings.Builder
	assistantBound := false
	// cursorOnAssistant tracks whether a bare {"v":"str"} continues an append to
	// the assistant text (set by the last direct op that carried a path).
	cursorOnAssistant := false

	for _, evt := range events {
		if evt.Data == "" {
			continue
		}
		var op struct {
			P              *string         `json:"p"`
			O              string          `json:"o"`
			V              json.RawMessage `json:"v"`
			Type           string          `json:"type"`
			ConversationID string          `json:"conversation_id"`
		}
		if json.Unmarshal([]byte(evt.Data), &op) != nil {
			continue
		}
		if convID == "" && op.ConversationID != "" {
			convID = op.ConversationID
		}

		// A message "add": v is an object carrying a "message". Bind the assistant
		// text stream and capture the resolved model + embedded conversation id.
		if looksLikeMessageAdd(op.V) {
			var vw struct {
				Message        webMessage `json:"message"`
				ConversationID string     `json:"conversation_id"`
			}
			if json.Unmarshal(op.V, &vw) == nil {
				if convID == "" && vw.ConversationID != "" {
					convID = vw.ConversationID
				}
				if model == "" && vw.Message.Metadata.ResolvedModelSlug != "" {
					model = vw.Message.Metadata.ResolvedModelSlug
				}
				if vw.Message.Author.Role == "assistant" && vw.Message.Content.ContentType == "text" {
					assistantBound = true
					for _, p := range vw.Message.Content.Parts {
						sb.WriteString(p)
					}
				}
			}
			cursorOnAssistant = false
			continue
		}

		// Compound patch: v is an array of sub-ops (self-describing — each carries
		// its own path). Walk them regardless of the string cursor.
		if isJSONArray(op.V) {
			if assistantBound {
				applyPatchArray(&sb, op.V)
			}
			cursorOnAssistant = false
			continue
		}

		// Direct op with an explicit path (string value).
		if op.P != nil {
			cursorOnAssistant = assistantBound && *op.P == openAIWebAssistantPartsPath && op.O == "append"
			if cursorOnAssistant {
				appendJSONString(&sb, op.V)
			}
			continue
		}

		// Bare {"v":"str"}: continue the current string append.
		if cursorOnAssistant {
			appendJSONString(&sb, op.V)
		}
	}
	return stripChatGPTMarkers(sb.String()), convID, model
}

// applyPatchArray walks a compound-patch value ([]subop) and appends every
// sub-op that appends a string to the assistant parts path.
func applyPatchArray(sb *strings.Builder, v json.RawMessage) {
	var subops []struct {
		P string          `json:"p"`
		O string          `json:"o"`
		V json.RawMessage `json:"v"`
	}
	if json.Unmarshal(v, &subops) != nil {
		return
	}
	for _, so := range subops {
		if so.P == openAIWebAssistantPartsPath && so.O == "append" {
			appendJSONString(sb, so.V)
		}
	}
}

// looksLikeMessageAdd reports whether a delta value is a message-carrying
// object (starts with '{' and contains a "message" key) rather than a string
// or array patch value.
func looksLikeMessageAdd(v json.RawMessage) bool {
	t := strings.TrimSpace(string(v))
	if !strings.HasPrefix(t, "{") {
		return false
	}
	var probe struct {
		Message json.RawMessage `json:"message"`
	}
	return json.Unmarshal(v, &probe) == nil && len(probe.Message) > 0
}

// isJSONArray reports whether a raw value is a JSON array (a compound patch).
func isJSONArray(v json.RawMessage) bool {
	t := strings.TrimSpace(string(v))
	return len(t) > 0 && t[0] == '['
}

// appendJSONString appends v to sb only when v is a JSON string; object/array
// values are ignored (handled elsewhere or not text).
func appendJSONString(sb *strings.Builder, v json.RawMessage) {
	if len(v) == 0 || v[0] != '"' {
		return
	}
	var s string
	if json.Unmarshal(v, &s) == nil {
		sb.WriteString(s)
	}
}

// ChatGPT wraps inline citation/UI widgets ("genui" refs, "cite…search…"
// citation tokens) in private-use-area markers: U+E200 opens a span, U+E201
// closes it, U+E202 separates fields within. They render specially in the web
// app but are noise in a plain transcript.
const (
	chatGPTMarkerStart = '\ue200'
	chatGPTMarkerEnd   = '\ue201'
	chatGPTMarkerSep   = '\ue202'
)

// stripChatGPTMarkers removes the inline citation/UI marker spans (delimiters
// and everything between) plus the stray separator char, leaving clean
// transcript text. Returns s unchanged when no marker is present.
func stripChatGPTMarkers(s string) string {
	if !strings.ContainsRune(s, chatGPTMarkerStart) && !strings.ContainsRune(s, chatGPTMarkerEnd) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	inSpan := false
	for _, r := range s {
		switch {
		case r == chatGPTMarkerStart:
			inSpan = true
		case r == chatGPTMarkerEnd:
			inSpan = false
		case r == chatGPTMarkerSep:
			// separator inside a (possibly unterminated) widget: drop the char
		case !inSpan:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func init() {
	Register(&OpenAIWebDissector{})
}
