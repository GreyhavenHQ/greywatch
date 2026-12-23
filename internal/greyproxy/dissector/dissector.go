// Package dissector parses a captured LLM API round-trip into provider-neutral
// conversation data. Inspired by Wireshark's protocol dissectors: each
// implementation knows one provider's wire format, and Route picks the right one
// by endpoint and then, failing that, by sniffing the request's shape.
//
// It is public rather than internal/ because the endpoint dissects: the
// device parses at the MITM boundary, where it still holds the recorded body
// rather than a size-capped copy. The endpoint is a separate module, so this
// has to be importable from outside greyproxy. Keep it dependency-free
// (stdlib only).
package dissector

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

// Dissector extracts structured LLM conversation data from HTTP transactions.
// Inspired by Wireshark's protocol dissector concept: each implementation
// knows how to parse a specific provider's API format.
type Dissector interface {
	// Name returns the provider name (e.g. "anthropic").
	Name() string

	// Description returns a short human-readable description of what API
	// format this dissector handles, shown in the UI.
	Description() string

	// CanHandle returns true if this dissector can parse the given HTTP transaction.
	CanHandle(url, method, host string) bool

	// Extract parses request/response bodies and returns structured data.
	Extract(input ExtractionInput) (*ExtractionResult, error)
}

// Version identifies the extraction BEHAVIOUR of this build's dissectors.
//
// Bump it whenever a change alters what Extract produces for input it already
// handled — a parsing fix, a new field, a changed cap. Adding a dissector for a
// provider nobody was parsing does not need a bump: no existing extraction
// changes.
//
// What it is for: an endpoint stamps it on every extraction it emits, so a
// reader can tell an extraction made before a fix from one made after it.
//
// Same idea as AssemblerVersion in the standalone assembler, which forces a
// rebuild when assembly logic changes.
const Version = 1

// ExtractionInput contains the raw HTTP transaction data to parse.
type ExtractionInput struct {
	TransactionID int64
	URL           string
	Method        string
	Host          string
	RequestBody   []byte
	// RequestBodyTail is the final bytes of an over-cap request body (empty when
	// the body fit the cap or the endpoint predates tail capture). May overlap
	// RequestBody's end for bodies just over the cap. See events_http.request_body_tail.
	RequestBodyTail []byte
	ResponseBody    []byte
	RequestCT       string // Content-Type of request
	ResponseCT      string // Content-Type of response
	RequestHeaders  http.Header
	Timestamp       time.Time
	ContainerName   string
	DurationMs      int64
}

// ExtractionResult contains structured data extracted from an HTTP transaction.
type ExtractionResult struct {
	Provider     string // dissector name that produced this result (e.g. "anthropic", "openai")
	SessionID    string
	Model        string
	Messages     []Message
	SystemBlocks []SystemBlock
	Tools        []Tool
	SSEResponse  *SSEResponseData
	MessageCount int
	ClientHint   string // optional hint for client detection (e.g. "codex" from WS metadata)
	Subthread    string // non-empty folds this txn into the parent conversation as a sub-agent aside (e.g. "guardian" = Codex's codex-auto-review action reviewer)
	Ephemeral    bool   // true marks a non-conversational side-call (e.g. Codex's task-title generator); the conversation archive omits it entirely
	// PerTurn marks a result whose Messages are just THIS request's turn, not the
	// full conversation history. Most providers (OpenAI/Anthropic/Codex) send the
	// whole history in every request, so the assembler renders the single richest
	// transaction. Cursor sends one turn per request (neither request nor response
	// carries prior turns), so the assembler must accumulate turns across the
	// thread's transactions instead — this flag switches it to that mode.
	PerTurn bool
}

// Message represents a single message in a conversation.
type Message struct {
	Role    string         `json:"role"`
	Content []ContentBlock `json:"content"`
	// ID is the provider's own message id when it has one that is stable
	// across calls (claude.ai's timeline). A message whose content arrives in
	// more than one call (a resumed stream) is merged by it; see convo.MergeByID.
	ID string `json:"id,omitempty"`
	// RawContent holds the original content field when it's a plain string.
	RawContent string `json:"-"`
}

// MaxToolInput bounds a captured tool input / argument preview (ContentBlock.Input
// and ToolCall.InputPreview). It is generous enough to carry a full shell command
// or a normal tool call untruncated, while still guarding against a pathological
// input — a Write/Edit tool embeds the whole file content in its arguments, so an
// unbounded capture would dump an entire file into the transcript. Raised from the
// original 200/300-char preview so the actual command an agent ran is visible.
const MaxToolInput = 8192

// MaxToolResult bounds a captured tool RESULT (ContentBlock.Content) — what a
// tool handed back, which content search and flag matching both read. It gets
// its own budget rather than borrowing MaxToolInput because the two have
// different shapes: an input is usually a short command (with the occasional
// whole-file Write payload), while a result is a file read or command output
// that is routinely a few KB.
//
// 4096 is the measured knee. Over 218 tool results from 25 real Claude Code
// calls: 500 B kept 44% of results whole, 2048 B kept 67%, 4096 B kept 89%, and
// 8192 B kept 90.4% — i.e. doubling past 4 KB buys 1.4 points of completeness
// for 56% more indexed bytes (content_text 2527 B/call vs 3941 B/call, with flag
// matching linear in that size). The old 500 B was set before results were
// searchable at all; it left a hit 600 bytes into a file read nonexistent for
// both search and flagging.
const MaxToolResult = 4096

// capToolInput bounds s to MaxToolInput bytes on a UTF-8 rune boundary (so a
// multibyte character is never split), appending an ellipsis when it cuts.
func capToolInput(s string) string { return capBytes(s, MaxToolInput) }

// capToolResult is capToolInput for tool results — see MaxToolResult.
func capToolResult(s string) string { return capBytes(s, MaxToolResult) }

func capBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// ContentBlock represents a block within a message's content array.
type ContentBlock struct {
	Type        string `json:"type"`
	Text        string `json:"text,omitempty"`
	Name        string `json:"name,omitempty"`         // tool_use: tool name
	ID          string `json:"id,omitempty"`           // tool_use: tool_use_id
	Input       string `json:"input,omitempty"`        // tool_use: JSON input (stringified)
	ToolSummary string `json:"tool_summary,omitempty"` // tool_use: short human-readable summary
	ToolUseID   string `json:"tool_use_id,omitempty"`  // tool_result
	Content     string `json:"content,omitempty"`      // tool_result content preview
	IsError     bool   `json:"is_error,omitempty"`     // tool_result
	Thinking    string `json:"thinking,omitempty"`     // thinking block
}

// SystemBlock represents a system prompt block.
type SystemBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Tool represents a tool definition from the request.
type Tool struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// SSEResponseData holds parsed assistant response from SSE stream.
type SSEResponseData struct {
	Text      string     `json:"text,omitempty"`
	ToolCalls []ToolCall `json:"tool_calls,omitempty"`
	Thinking  string     `json:"thinking,omitempty"`
	// InputTokens/OutputTokens are the provider-reported usage for THIS call
	// (0 when the provider reports none — e.g. the ChatGPT web app, or Cursor's
	// protobuf). Input is the whole prompt/history processed; output is the
	// generated reply. Normalized per provider: Anthropic input =
	// input_tokens + cache_creation + cache_read; OpenAI Chat prompt/completion;
	// OpenAI Responses input/output; Gemini prompt/candidates token counts.
	InputTokens  uint32 `json:"input_tokens,omitempty"`
	OutputTokens uint32 `json:"output_tokens,omitempty"`
	// CacheReadTokens/CacheWriteTokens are the part of
	// InputTokens the provider served from its prompt cache, and the part it
	// wrote to it (Anthropic only). 0 when the provider reports none.
	// Anthropic cache_read_input_tokens / cache_creation_input_tokens; OpenAI
	// Chat prompt_tokens_details.cached_tokens; OpenAI Responses
	// input_tokens_details.cached_tokens; Gemini cachedContentTokenCount.
	CacheReadTokens  uint32 `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens uint32 `json:"cache_write_tokens,omitempty"`
}

// ToolCall represents a tool invocation from an assistant response.
type ToolCall struct {
	Tool                 string `json:"tool"`
	InputPreview         string `json:"input_preview,omitempty"`
	ToolSummary          string `json:"tool_summary,omitempty"`
	ToolUseID            string `json:"tool_use_id,omitempty"`
	ResultPreview        string `json:"result_preview,omitempty"`
	IsError              bool   `json:"is_error,omitempty"`
	LinkedConversationID string `json:"linked_conversation_id,omitempty"`
}

// --- Registry ---

var registry []Dissector

// Register adds a dissector to the global registry.
func Register(d Dissector) {
	registry = append(registry, d)
}

// FindDissector returns the first dissector that can handle the given request.
// This uses the CanHandle() method on each dissector, which is the fallback
// when no EndpointRegistry is available. Prefer FindDissectorByName() with
// registry-based routing for production use.
func FindDissector(url, method, host string) Dissector {
	for _, d := range registry {
		if d.CanHandle(url, method, host) {
			return d
		}
	}
	return nil
}

// FindDissectorByName returns the dissector with the given name, or nil.
// Used by the EndpointRegistry to resolve decoder names to actual dissectors.
func FindDissectorByName(name string) Dissector {
	for _, d := range registry {
		if d.Name() == name {
			return d
		}
	}
	return nil
}

// DissectorInfo holds metadata about a registered dissector.
type DissectorInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// RegisteredDissectors returns info about all registered dissectors.
func RegisteredDissectors() []DissectorInfo {
	infos := make([]DissectorInfo, len(registry))
	for i, d := range registry {
		infos[i] = DissectorInfo{Name: d.Name(), Description: d.Description()}
	}
	return infos
}

func init() {
	Register(&AnthropicDissector{})
	Register(&OpenAIDissector{})
}

// --- Wire-format routing ---

// RouteInput is what routing gets to look at when deciding which dissector
// owns a transaction. URL/Method/Host drive the cheap exact-endpoint match;
// RequestHeaders and RequestBody let a dissector recognise its wire format
// when the endpoint is NOT the provider's own — a transparent relay such as
// https://relay.example/proxy/anthropic/<key>/v1/messages carries a
// byte-identical Anthropic request under a host and path that match nothing.
type RouteInput struct {
	URL, Method, Host string
	RequestHeaders    http.Header
	RequestBody       []byte

	// keys caches topLevelKeys(RequestBody) across the sniffers of one Sniff
	// pass, which would otherwise each scan the same window.
	keys map[string]bool
}

// bodyKeys returns the request body's top-level JSON keys, scanning at most once
// per Sniff pass.
func (in RouteInput) bodyKeys() map[string]bool {
	if in.keys != nil {
		return in.keys
	}
	return topLevelKeys(in.RequestBody)
}

// Sniffer is the optional second stage of routing: a dissector implementing it
// can claim a transaction from the wire format alone (headers + body shape)
// after every CanHandle has declined. It runs second so an exact-endpoint
// match always wins over a format guess — claude.ai and api.anthropic.com
// both speak Messages-API-shaped JSON, and only the endpoint tells them apart.
type Sniffer interface {
	Sniff(in RouteInput) bool
}

// Route resolves a dissector for a transaction: exact endpoint (CanHandle)
// first, wire-format sniff (Sniff) second. nil when neither claims it.
func Route(in RouteInput) Dissector {
	if d := FindDissector(in.URL, in.Method, in.Host); d != nil {
		return d
	}
	return Sniff(in)
}

// sniffOrder fixes the order the wire-format sniffs run in. The formats
// overlap — every JSON chat body has top-level "model", Anthropic and OpenAI
// chat both have "messages" — so the more specific shapes must be asked first
// and the loosest (OpenAI chat: "messages" without an Anthropic "system") last.
// Registration order is file order and says nothing about specificity, so it is
// not used. TestSniffOrderCoversEverySniffer keeps this list complete.
var sniffOrder = []string{"anthropic", "google-ai", "openai", "openai-chat"}

// Sniff runs only the wire-format stage of Route, in sniffOrder. Exposed so
// the endpoint registry can persist a rule for the sniffed host/path (the local
// assembler gates its transaction load on registry patterns, so a sniff alone
// would route the first scan and lose the rest).
func Sniff(in RouteInput) Dissector {
	if sniffExemptHost(in.Host) {
		return nil
	}
	if in.Method == "POST" && len(in.RequestBody) > 0 {
		in.keys = topLevelKeys(in.RequestBody)
	}
	for _, name := range sniffOrder {
		d := FindDissectorByName(name)
		if d == nil {
			continue
		}
		if s, ok := d.(Sniffer); ok && s.Sniff(in) {
			return d
		}
	}
	return nil
}

// providerHosts are the hosts an exact-endpoint dissector already owns. On
// these the CanHandle stage is authoritative: a POST it declined is a
// non-conversation call (Anthropic's /v1/messages/count_tokens carries the
// same body AND the anthropic-version header; Gemini CLI's Code Assist and
// OAuth calls carry x-goog-* headers), so no format guess is attempted there.
// Sniffing exists for hosts nothing knows — relays and gateways — only.
var providerHosts = []string{
	"api.anthropic.com", "claude.ai",
	"api.openai.com", "chatgpt.com", "openrouter.ai",
	"generativelanguage.googleapis.com",
	"cli-chat-proxy.grok.com", "cursor.sh",
}

// sniffExemptHost reports whether host (optionally with a port) is one of
// providerHosts or a subdomain of one.
func sniffExemptHost(host string) bool {
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	host = strings.ToLower(host)
	for _, h := range providerHosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}

// headerPresent is a case-insensitive header lookup that does not rely on the
// map keys being canonical: the local assembler stores headers as captured
// (HTTP/2 lowercases them) and hands the map straight back, so http.Header.Get
// — which canonicalises only the lookup key — would miss "anthropic-version".
// headerValue is headerPresent's sibling: the first value of name, matched
// case-insensitively. http.Header.Get canonicalises the LOOKUP key and then
// indexes the map directly, so it silently misses whenever the map was built
// without canonicalising — which is exactly what conversation_assembler's
// parseHeadersJSON does when it casts the decoded JSON straight to
// http.Header. Callers reading a stored header must go through this.
func headerValue(h http.Header, name string) string {
	for k, vs := range h {
		if strings.EqualFold(k, name) && len(vs) > 0 {
			return vs[0]
		}
	}
	return ""
}

func headerPresent(h http.Header, name string) bool {
	for k, vs := range h {
		if strings.EqualFold(k, name) && len(vs) > 0 && vs[0] != "" {
			return true
		}
	}
	return false
}

// maxSniffBytes bounds how far into a request body a Sniff scans. Sniffing
// runs only for transactions no exact endpoint claimed, but a full Claude Code
// body can be megabytes of history; the top-level keys a sniff needs ("model",
// "messages") sit at the very front, so a window this size sees them without
// walking the whole message array.
const maxSniffBytes = 64 * 1024

// topLevelKeys returns the top-level object keys found in a JSON body prefix.
// It scans rather than unmarshals so a body TRUNCATED at capture (the normal
// case for an over-cap Claude Code request) still yields the keys that were
// reached before the cut. Non-object bodies yield an empty set.
//
// It is hand-rolled because it runs on every monitored POST no exact endpoint
// claimed — once per sniffer — and encoding/json's Decoder.Token allocated for
// every token in the window, nested ones included: a 256 KiB structured JSON
// POST to an unrelated host cost ~11 ms and ~5 MB inside the network extension.
// Here nested values are skipped without decoding, and only the top-level key
// strings are allocated.
func topLevelKeys(body []byte) map[string]bool {
	keys := map[string]bool{}
	if len(body) > maxSniffBytes {
		body = body[:maxSniffBytes]
	}
	i := skipJSONSpace(body, 0)
	if i >= len(body) || body[i] != '{' {
		return keys
	}
	i++
	for {
		i = skipJSONSpace(body, i)
		if i >= len(body) || body[i] != '"' {
			return keys // '}' (done), truncation, or not JSON
		}
		end := skipJSONString(body, i)
		if end < 0 {
			return keys
		}
		keyText := end - 1 // before the closing quote
		if raw := body[i+1 : keyText]; bytes.IndexByte(raw, '\\') < 0 {
			keys[string(raw)] = true
		} else {
			var k string
			if json.Unmarshal(body[i:end], &k) == nil {
				keys[k] = true
			}
		}
		i = skipJSONSpace(body, end)
		if i >= len(body) || body[i] != ':' {
			return keys
		}
		if i = skipJSONValue(body, i+1); i < 0 {
			return keys
		}
		i = skipJSONSpace(body, i)
		if i >= len(body) || body[i] != ',' {
			return keys
		}
		i++
	}
}

// skipJSONString returns the index just past the string starting at b[i] (a
// '"'), or -1 when it does not close within b.
func skipJSONString(b []byte, i int) int {
	for i++; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return -1
}

// skipJSONValue returns the index just past the value starting at or after b[i],
// or -1 when it does not end within b. It checks structure only as far as
// matching brackets outside strings; the sniffers need keys, not validation.
func skipJSONValue(b []byte, i int) int {
	i = skipJSONSpace(b, i)
	if i >= len(b) {
		return -1
	}
	switch b[i] {
	case '"':
		return skipJSONString(b, i)
	case '{', '[':
		depth := 0
		for ; i < len(b); i++ {
			switch b[i] {
			case '"':
				if i = skipJSONString(b, i); i < 0 {
					return -1
				}
				i-- // the loop's i++ lands just past the string
			case '{', '[':
				depth++
			case '}', ']':
				if depth--; depth == 0 {
					return i + 1
				}
			}
		}
		return -1
	}
	for ; i < len(b); i++ {
		switch b[i] {
		case ',', '}', ']', ' ', '\t', '\n', '\r':
			return i
		}
	}
	return -1
}
