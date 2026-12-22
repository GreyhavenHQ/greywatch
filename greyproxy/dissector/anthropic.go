package dissector

// Anthropic API behavior (as of 2026-03-13):
//
// Endpoint: POST https://api.anthropic.com/v1/messages (with optional ?beta=true)
//
// Request: JSON body with fields:
//   - model: string (e.g. "claude-opus-4-6")
//   - messages: array of {role, content} objects
//   - system: array of {type: "text", text: "..."} blocks
//   - tools: array of tool definitions
//   - metadata: {user_id: "user_HASH_account_UUID_session_UUID"}
//   - max_tokens, thinking, output_config, stream: various options
//
// Response: SSE stream (Content-Type: text/event-stream)
//   - content_block_start: signals new content block (text, tool_use, thinking)
//   - content_block_delta: incremental content (text_delta, thinking_delta)
//   - message_stop: end of response
//
// Session ID extraction:
//   metadata.user_id contains "session_UUID" where UUID is a 36-char hex UUID.
//   Pattern: user_HASH_account_UUID_session_UUID
//
// Thread classification (by system prompt length):
//   - >10K chars: main conversation (Claude Code primary)
//   - >1K chars: subagent invocation
//   - >100 chars, <=2 tools: MCP-style utility (discarded)
//   - <=100 chars: utility (discarded)

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

// The session id is read out of a raw, unparseable (truncated) body by regex, so
// these patterns are matched against a string that contains the conversation's
// own CONTENT as well as its metadata. They are ordered by how hard each is to
// forge from content, most-anchored first — see sessionIDFromBodyEnd.
//
// sessionIDLegacyPattern is the weakest: it is the documented legacy
// `user_HASH_account_UUID_session_UUID` shape, but only its tail is distinctive,
// so any prose containing "session_" + 36 hex/dash characters matches it. It is
// the last resort, never the first try.
var sessionIDJSONPattern = regexp.MustCompile(`"session_id"\s*:\s*"([a-f0-9-]{36})"`)
var sessionIDEscapedJSONPattern = regexp.MustCompile(`\\?"session_id\\?"\s*:\\?\s*\\?"([a-f0-9-]{36})\\?"`)
var sessionIDLegacyPattern = regexp.MustCompile(`session_([a-f0-9-]{36})`)

// sessionIDHeader is Claude Code's own declaration of the conversation a
// request continues, and it is tried BEFORE any of the patterns above.
//
// It is strictly better evidence than the body. The id lives in metadata at
// the very end of the request, which on this client is routinely megabytes
// long: measured on one real conversation, 881 of 981 calls were truncated at
// the capture cap, so the body-derived id survives only because the tail is
// captured too, and it disappears entirely for any client or transport that
// loses the tail. The header survives all of that — it was present on 981 of
// 981 of those same calls — and a relay forwards it byte-for-byte, so the
// sniffed-route case gets it as well.
//
// It also means the inference below runs only when there is nothing better.
// sessionIDFromBodyEnd's last resort is a bare `session_<uuid>` within the
// trailing window — deliberately confined there, since that is where metadata
// belongs, and deliberately absent from the truncated-head path for the same
// reason. Sound, but still a guess from bytes that also carry the
// conversation's own text; with a header present it is never reached.
//
// The value is shape-checked against a real UUID layout, not merely 36 legal
// characters: a header is client-supplied and becomes a grouping key, so a
// malformed one must fall through to the body rather than mint a conversation
// of its own.
const sessionIDHeader = "X-Claude-Code-Session-Id"

var sessionIDHeaderValue = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// sessionIDFromHeaders returns the client-declared conversation id, or "" when
// the header is absent or not a UUID. The lookup is case-insensitive
// (headerValue, not Header.Get) because a stored header map does not always
// arrive canonicalised — see headerValue.
func sessionIDFromHeaders(h http.Header) string {
	v := strings.TrimSpace(headerValue(h, sessionIDHeader))
	if sessionIDHeaderValue.MatchString(v) {
		return v
	}
	return ""
}

// AnthropicDissector parses Anthropic Messages API transactions.
type AnthropicDissector struct{}

func (d *AnthropicDissector) Name() string        { return "anthropic" }
func (d *AnthropicDissector) Description() string { return "Anthropic Messages API (/v1/messages)" }

// CanHandle is the exact-endpoint match: the public API host only. Traffic
// relayed through another host is claimed by Sniff instead.
func (d *AnthropicDissector) CanHandle(url, method, host string) bool {
	if method != "POST" {
		return false
	}
	// Match https://api.anthropic.com/v1/messages with optional query params
	return strings.HasPrefix(url, "https://api.anthropic.com/") && pathOnly(url) == "/v1/messages"
}

// Sniff claims a Messages API request from its wire format, for endpoints
// CanHandle does not know — a transparent relay such as
// relay.example/proxy/anthropic/<key>/v1/messages forwards the
// client's request byte-for-byte under its own host and path prefix. Signals,
// strongest first:
//   - the anthropic-version request header: every Anthropic SDK sends it and
//     a relay forwards it; nothing else does.
//   - a path ending in /v1/messages whose body has a top-level "messages" key:
//     the Messages API route under any prefix.
//   - top-level "messages" AND "system": OpenAI-shaped chat bodies carry the
//     system prompt INSIDE messages, so a top-level system is Anthropic-only.
//
// Keys come from a bounded token scan (see topLevelKeys), so a request body
// truncated at capture still routes. Exact-endpoint dissectors have already
// declined by the time this runs (see Route) and their own hosts are exempt
// from sniffing (see providerHosts), so claude.ai — same body shape, its own
// dissector — and api.anthropic.com's non-completion calls never reach here.
func (d *AnthropicDissector) Sniff(in RouteInput) bool {
	if in.Method != "POST" {
		return false
	}
	path := pathOnly(in.URL)
	if strings.Contains(path, "/v1/messages/") {
		// A sub-resource (count_tokens, batches) — same body shape and header
		// as a completion, but not a conversation turn.
		return false
	}
	if headerPresent(in.RequestHeaders, "anthropic-version") {
		return true
	}
	if len(in.RequestBody) == 0 {
		return false
	}
	keys := in.bodyKeys()
	if !keys["messages"] {
		return false
	}
	return strings.HasSuffix(path, "/v1/messages") || keys["system"]
}

func (d *AnthropicDissector) Extract(input ExtractionInput) (*ExtractionResult, error) {
	result := &ExtractionResult{Provider: d.Name()}

	// Parse request body
	var body struct {
		Model    string            `json:"model"`
		Messages []wireMessage     `json:"messages"`
		System   []json.RawMessage `json:"system"`
		Tools    []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		} `json:"tools"`
		Metadata struct {
			UserID json.RawMessage `json:"user_id"`
		} `json:"metadata"`
	}

	// The client's own declaration wins over anything dug out of the body; both
	// branches below only fill in what it leaves empty. See sessionIDHeader.
	result.SessionID = sessionIDFromHeaders(input.RequestHeaders)

	bodyParsed := false
	if len(input.RequestBody) > 0 {
		if err := json.Unmarshal(input.RequestBody, &body); err != nil {
			// The request body is unparseable — almost always TRUNCATED at
			// capture: Claude Code resends the whole conversation history (+ the
			// system prompt and tool catalog) on every call, so large requests
			// overflow the capture cap and get cut off mid-JSON. Salvage the
			// session id + model from the raw prefix, then fall THROUGH to the
			// response parse below — the assistant's reply is usually intact even
			// when the request was truncated, so we can still surface it (instead
			// of returning an empty result, which left these conversations with no
			// transcript, no content_text, and no token counts).
			// The TAIL is consulted FIRST and the head only as a fallback: the id
			// lives in metadata at the very END of the body — exactly what the
			// tail preserves and what the head cap cut off. A match in the head of
			// a truncated body is, by construction, not the metadata (that byte
			// range is messages), so it is the weaker evidence and must not
			// pre-empt the tail.
			if result.SessionID == "" && len(input.RequestBodyTail) > 0 {
				result.SessionID = sessionIDFromBodyEnd(string(input.RequestBodyTail))
			}
			if result.SessionID == "" {
				result.SessionID = sessionIDFromFragment(string(input.RequestBody))
			}
			result.Model = extractModelFromRaw(string(input.RequestBody))
			if msgs := salvageTailMessages(input.RequestBodyTail); len(msgs) > 0 {
				// Lower bound only — the tail window holds just the newest turns.
				// The parsed under-cap calls still carry the conversation history;
				// conversation_assembler.go's bestEntry picks the LAST entry with
				// MessageCount>0, so tails aren't fed into that selection today
				// and must not be without revisiting bestEntry first.
				result.Messages = msgs
				result.MessageCount = len(msgs)
			}
		} else {
			bodyParsed = true
		}
	}

	if bodyParsed {
		// Session ID - user_id can be a string or a JSON object with session_id field
		if result.SessionID == "" {
			result.SessionID = extractSessionIDFromUserID(body.Metadata.UserID)
		}
		if result.SessionID == "" {
			// The body PARSED, so this string ends where the body ends and the
			// positional rule applies.
			result.SessionID = sessionIDFromBodyEnd(string(input.RequestBody))
		}

		result.Model = body.Model

		// Messages
		result.MessageCount = len(body.Messages)
		for _, msg := range body.Messages {
			result.Messages = append(result.Messages, convertWireMessage(msg))
		}

		// System blocks
		for _, raw := range body.System {
			var sb SystemBlock
			if json.Unmarshal(raw, &sb) == nil && sb.Text != "" {
				result.SystemBlocks = append(result.SystemBlocks, sb)
			}
		}

		// Tools
		for _, t := range body.Tools {
			result.Tools = append(result.Tools, Tool{Name: t.Name, Description: t.Description})
		}
	}

	if result.Model == "" {
		result.Model = "unknown"
	}

	// Parse SSE response — ALWAYS, even when the request was truncated or absent,
	// so a truncated Claude Code turn still surfaces the assistant's reply.
	if strings.Contains(input.ResponseCT, "text/event-stream") && len(input.ResponseBody) > 0 {
		events := ParseSSE(string(input.ResponseBody))
		result.SSEResponse = ExtractResponseFromSSE(events)
	}

	return result, nil
}

// wireMessage is one element of the request's messages array.
type wireMessage struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

// convertWireMessage maps a decoded request message to the dissector Message,
// splitting content into typed blocks (shared by the parsed path and the
// truncated-tail salvage so both render identically).
func convertWireMessage(msg wireMessage) Message {
	m := Message{Role: msg.Role}
	switch content := msg.Content.(type) {
	case string:
		m.RawContent = content
		m.Content = []ContentBlock{{Type: "text", Text: content}}
	case []any:
		for _, block := range content {
			bmap, ok := block.(map[string]any)
			if !ok {
				continue
			}
			m.Content = append(m.Content, parseContentBlock(bmap))
		}
	}
	return m
}

// salvageTailMessages recovers complete message objects from the TAIL slice of
// a truncated request body. The tail starts mid-JSON (usually mid-string inside
// an older message), so it scans for `{"role":"` candidates and tries decoding
// a `,`-separated chain of role-typed objects from each: a real chain must
// terminate at a ']'. Inside a valid JSON string every quote is escaped, so the
// raw byte sequence `{"role":"` cannot occur within message TEXT — but it CAN
// occur as the start of a look-alike object nested inside a tool_use input
// (e.g. an "input" field that itself contains a "messages" array), and that
// nested array closes with its own ']', so a naive first-match-wins scan can
// be fooled into returning a decoy and dropping the real newest turn.
//
// To stay correct AND linear on untrusted input, this scans the WHOLE tail
// once and treats every successful chain as a candidate. Scanning stays linear
// because decodeMessageChain always reports how far it got: after a successful
// chain the scan resumes past that chain's terminating ']' (never re-entering
// bytes it already validated), and after a failed chain the scan resumes past
// whatever prefix was consumed before the failure (never just start+1, which
// would re-decode long failing chains once per byte).
//
// The winner is chosen by STRUCTURAL DEPTH, not by position. "Rightmost ']'
// wins" is wrong whenever anything message-shaped appears after the real
// messages array — and something routinely does, because `tools` is serialized
// after `messages` and a tool's input_schema may carry a message-shaped
// `default` or `example`. That decoy closes last, so rightmost-wins returns
// tool-definition text as the newest turn: the real prompt is dropped and
// schema data flows into content search and content-flag matching.
//
// Depth separates them without needing the (truncated-away) enclosing context.
// The tail ends at the end of the body, i.e. just past the request object's
// closing '}', so depth measured relative to the end of the tail is ABSOLUTE.
// The real messages array is a direct member of the request object, so the
// position just past its ']' sits at depth 1; a schema default nested under
// tools[].input_schema.properties.messages sits several levels deeper.
//
// So the winner is chosen by absolute depth wherever that is meaningful:
//
//  1. When the tail ends a complete document (tailClosesDocument) the depths
//     are absolute, and the winner MUST close at depth 1. If nothing does, this
//     tail holds no messages array at all — only look-alikes — and salvage
//     returns nothing rather than publishing one as a real turn.
//  2. Otherwise — a body cut off mid-flight, or trailing garbage — the depths
//     are comparable but not absolute, so take the shallowest candidate.
//     Relative depth still separates a top-level array from one buried in a
//     tool schema, and a truncated body must not also cost us its newest turn.
//
// Step 1 has to be a filter rather than a preference to do any work at all: the
// shallowest candidate already IS the depth-1 one whenever any exists, since
// both orderings are computed from the same scan origin. What the absolute
// reading uniquely buys is the ability to conclude "none of these is the real
// array" — precisely the case a tools block larger than the tail budget
// produces, and precisely where the old rule published schema text as the
// user's newest prompt.
//
// Ties break rightmost-then-earliest (betterSibling): equal depth means
// genuinely sibling arrays, where "last one in the body" and "maximal recovery"
// remain the right answers. Two arrays BOTH at depth 1 would be
// indistinguishable here — the Anthropic request schema has no second top-level
// message-shaped field today, so that case does not arise.
// maxSalvageAttempts and maxSalvageDecodedBytes bound the total work this
// function can do on one tail. Both scenarios below stay LINEAR in scan
// position but not in decode cost: a crafted tail such as a 128 KiB run of
// repeated `{"role":"user","content":[` never closes its arrays, so
// json.Decoder scans every remaining byte before failing at EOF — and it
// stays just under Go's 10k decoder-depth guard, so that guard never cuts
// the attempt short. Because a failed attempt reports consumed=0, the scan
// resumes only one byte later and re-triggers on the next `{"role":"`
// occurrence (~every 27 bytes), so every one of the ~4700 candidates pays
// the full O(remaining length) decode cost: O(n^2) over bytes an attacker
// fully controls. This runs on the capture path, so unbounded CPU here
// holds back every captured flow, not just a slow request.
// Legitimate tails succeed in one chain plus at most a handful of failures
// (measured in microseconds), so both budgets sit far above that: once
// either is exhausted, return the best chain found so far (or nil).
const (
	maxSalvageAttempts     = 256
	maxSalvageDecodedBytes = 1 << 20 // 1 MiB
)

// salvageChain is one successfully decoded candidate: the offsets of its first
// message object and of the byte just past its terminating ']'. Only offsets
// are kept — the winner is re-decoded once at the end, so a crafted tail cannot
// make this hold maxSalvageAttempts worth of decoded messages in memory.
type salvageChain struct{ start, end int }

func salvageTailMessages(tail []byte) []Message {
	var cands []salvageChain
	base := 0
	attempts := 0
	decodedBudget := 0
	for base < len(tail) {
		j := bytes.Index(tail[base:], []byte(`{"role":"`))
		if j < 0 {
			break
		}
		start := base + j

		attempts++
		decodedBudget += len(tail) - start
		if attempts > maxSalvageAttempts || decodedBudget > maxSalvageDecodedBytes {
			break
		}

		_, ok, consumed := decodeMessageChain(tail[start:])
		if ok {
			end := start + consumed // one past the chain's terminating ']'
			cands = append(cands, salvageChain{start: start, end: end})
			base = end
			continue
		}
		if consumed < 1 {
			consumed = 1
		}
		base = start + consumed
	}
	if len(cands) == 0 {
		return nil
	}

	// Depths are computed even for a single candidate: "is this the real
	// messages array?" is a question about one chain, not a comparison between
	// several. A lone look-alike is the common shape of the tools-block case
	// below, so short-circuiting on len(cands)==1 would skip exactly the check
	// that case needs.
	win := cands[0]
	{
		// Candidate ends are strictly increasing (the scan resumes past each
		// success), which is what salvageDepths needs of its marks.
		marks := make([]int, len(cands))
		for i, c := range cands {
			marks[i] = c.end
		}
		depths, endDepth := salvageDepths(tail, cands[0].start, marks)

		bi := -1
		if tailClosesDocument(tail) {
			// The depths are absolute here, so require the winner to close at
			// depth 1 — structurally "a direct member of the request object",
			// which the real messages array is and no nested look-alike can be.
			// This is a FILTER, not a preference: merely preferring depth 1
			// decides nothing, because the shallowest candidate already IS the
			// depth-1 one whenever any exists (both orderings come from the same
			// scan origin). What only a filter can do is reject a tail whose
			// candidates are ALL look-alikes.
			for i := range cands {
				if depths[i]-endDepth != topLevelDepth {
					continue
				}
				if bi < 0 || betterSibling(cands[i], cands[bi]) {
					bi = i
				}
			}
			if bi < 0 {
				// No messages array closes in this tail — every candidate is a
				// look-alike. Happens when the real array closed before the tail
				// window began, e.g. a tools block larger than the tail budget.
				// Recovering nothing is the correct answer: the alternative is
				// publishing tool-schema text as the user's newest turn, into
				// the transcript AND the content-search index AND content-flag
				// matching. Threading does not depend on this path — the session
				// id is recovered separately by sessionIDFromBodyEnd — so the
				// cost of this rejection is one turn, not a split conversation.
				return nil
			}
		} else {
			// Truncated body or trailing garbage: endDepth is meaningless, so
			// the depths are comparable but not absolute and the filter above
			// cannot be applied. Fall back to the shallowest candidate, which
			// still separates a top-level array from one buried in a tool
			// schema. Best-effort by design — a body that was cut off mid-flight
			// must not also cost us its newest turn.
			bi = 0
			for i := range cands {
				if depths[i] < depths[bi] || (depths[i] == depths[bi] && betterSibling(cands[i], cands[bi])) {
					bi = i
				}
			}
		}
		win = cands[bi]
	}

	msgs, ok, _ := decodeMessageChain(tail[win.start:])
	if !ok {
		return nil
	}
	return msgs
}

// topLevelDepth is the absolute nesting depth of a direct member of the request
// object: inside the root '{', inside nothing else. The real messages array
// closes there; every nested look-alike closes deeper.
const topLevelDepth = 1

// betterSibling breaks a depth tie between two chains that are structurally
// indistinguishable. Rightmost wins (it is the later array in the body), and
// among chains closing at the same place the earliest start recovers the most
// messages.
func betterSibling(a, b salvageChain) bool {
	return a.end > b.end || (a.end == b.end && a.start < b.start)
}

// tailClosesDocument reports whether the tail ends where a complete JSON
// document ends — the request object's '}', modulo trailing whitespace. That is
// the condition under which salvageDepths' end depth corresponds to "outside the
// root object", which in turn is what lets a relative depth be read as absolute.
// A body cut off mid-flight, or one whose tail carries trailing garbage, fails
// this and falls back to comparing candidates against each other.
func tailClosesDocument(tail []byte) bool {
	for i := len(tail) - 1; i >= 0; i-- {
		switch tail[i] {
		case ' ', '\t', '\r', '\n':
			continue
		case '}':
			return true
		default:
			return false
		}
	}
	return false
}

// salvageDepths walks tail once from origin, tracking JSON structural nesting
// (string- and escape-aware), and reports the depth at each position in marks
// plus the depth reached at the end of the tail. marks must be ascending.
//
// Depth starts at 0 at origin, so the reported values are relative. Subtracting
// the returned end depth makes them ABSOLUTE whenever the tail ends a complete
// document (see tailClosesDocument): the end of such a tail is one byte past the
// root object's '}', i.e. true depth 0, so depth-minus-endDepth is the real
// nesting level. The walk therefore continues past the last mark — the end depth
// is only knowable at the end.
//
// origin must be a structural position: the caller passes the start of a chain
// that already decoded as JSON, so the walk never begins inside a string and
// the quote tracking below stays in phase with the document.
func salvageDepths(tail []byte, origin int, marks []int) (depths []int, endDepth int) {
	depths = make([]int, len(marks))
	d, mi := 0, 0
	inStr, esc := false, false
	for i := origin; i < len(tail); i++ {
		for mi < len(marks) && marks[mi] == i {
			depths[mi] = d
			mi++
		}
		c := tail[i]
		switch {
		case esc:
			esc = false
		case inStr && c == '\\':
			esc = true
		case c == '"':
			inStr = !inStr
		case inStr:
			// Structural bytes inside a string are text, not nesting.
		case c == '{' || c == '[':
			d++
		case c == '}' || c == ']':
			d--
		}
	}
	for ; mi < len(marks); mi++ { // marks at or past the end of the tail
		depths[mi] = d
	}
	return depths, d
}

// decodeMessageChain decodes consecutive `,`-separated message objects starting
// at buf[0], succeeding only when at least one decoded and the chain ends at
// the array's closing ']'. consumed always reports how many bytes from buf[0]
// were validated, so callers can resume scanning past them instead of
// re-decoding the same prefix one byte at a time: on success, the offset just
// past the terminating ']'; on failure, the offset just past the last
// syntactically-valid JSON object decoded (0 if even the first object's JSON
// was malformed, since there's no reliable offset to skip past then).
func decodeMessageChain(buf []byte) (msgs []Message, ok bool, consumed int) {
	var out []Message
	pos := 0
	for {
		dec := json.NewDecoder(bytes.NewReader(buf[pos:]))
		var m wireMessage
		err := dec.Decode(&m)
		if err != nil {
			// Malformed JSON at pos: no reliable offset to skip past.
			return nil, false, pos
		}
		objEnd := pos + int(dec.InputOffset())
		if !isSalvageableRole(m.Role) || !isSalvageableContent(m.Content) {
			// Syntactically valid JSON object, just not a message: safe to
			// report the whole object as consumed so the caller skips past
			// it instead of re-trying every byte inside it.
			return nil, false, objEnd
		}
		pos = objEnd
		out = append(out, convertWireMessage(m))
		pos = skipJSONSpace(buf, pos)
		if pos >= len(buf) {
			return nil, false, pos
		}
		switch buf[pos] {
		case ']':
			return out, true, pos + 1
		case ',':
			pos = skipJSONSpace(buf, pos+1)
		default:
			return nil, false, pos
		}
	}
}

// isSalvageableRole is the set of roles that actually appear in this wire
// format's messages array. "system" belongs here even though the API documents
// only user and assistant: Claude Code injects its own system-reminder messages
// inline, several per turn, and the full-body parse passes every role through
// untouched. Rejecting it here broke the salvage completely rather than
// partially — the chain decoder stops at the first member it will not take, so
// ONE inline system message a few turns into the tail aborted the whole chain
// and the call recovered nothing. Measured on a real capture: 248 over-cap
// calls, 34 message objects sitting in the tail, 0 recovered, so every user
// prompt after the conversation outgrew the cap was missing from the
// transcript while the assistant's replies (parsed from the response) kept
// appearing.
//
// It stays an allowlist rather than "any non-empty role": the salvage decodes
// ambiguous bytes, and the depth filter is the only other thing standing
// between a tool-schema look-alike and the transcript.
func isSalvageableRole(role string) bool {
	switch role {
	case "user", "assistant", "system":
		return true
	default:
		return false
	}
}

// isSalvageableContent restricts salvaged messages to the two content shapes
// the real wire format uses (a plain string, or an array of content blocks) —
// rejecting `content: 5`, `content: {}`, or an absent field, all of which
// json.Decoder would otherwise happily accept into wireMessage.Content and
// which would inflate MessageCount with junk that renders no content blocks.
func isSalvageableContent(content any) bool {
	switch content.(type) {
	case string, []any:
		return true
	default:
		return false
	}
}

// skipJSONSpace advances pos past any run of JSON whitespace (RFC 8259 ' ',
// '\t', '\r', '\n').
func skipJSONSpace(buf []byte, pos int) int {
	for pos < len(buf) {
		switch buf[pos] {
		case ' ', '\t', '\r', '\n':
			pos++
		default:
			return pos
		}
	}
	return pos
}

func parseContentBlock(bmap map[string]any) ContentBlock {
	cb := ContentBlock{}
	cb.Type, _ = bmap["type"].(string)

	switch cb.Type {
	case "text":
		cb.Text, _ = bmap["text"].(string)
	case "tool_use":
		cb.Name, _ = bmap["name"].(string)
		cb.ID, _ = bmap["id"].(string)
		if input, ok := bmap["input"]; ok {
			// Extract summary from full input before truncation
			if inputMap, ok := input.(map[string]any); ok {
				cb.ToolSummary = ExtractToolSummary(cb.Name, inputMap)
			}
			if b, err := json.Marshal(input); err == nil {
				cb.Input = capToolInput(string(b))
			}
		}
	case "tool_result":
		cb.ToolUseID, _ = bmap["tool_use_id"].(string)
		cb.IsError, _ = bmap["is_error"].(bool)
		// Bounded at MaxToolResult (its own measured budget — see the constant)
		// rather than the 500 bytes this used to keep. Once tool results became
		// SEARCHABLE (dissectedContentText indexes them — in an agentic loop the
		// result is the whole substance of a turn), a 500-byte window meant a grep
		// hit 600 bytes into a file read simply did not exist for search OR for
		// flag matching. capToolResult also cuts on a rune boundary; the old raw
		// slice could split a multi-byte character and store invalid UTF-8.
		switch rc := bmap["content"].(type) {
		case string:
			cb.Content = capToolResult(rc)
		case []any:
			var parts []string
			for _, item := range rc {
				if m, ok := item.(map[string]any); ok {
					if t, _ := m["type"].(string); t == "text" {
						if text, ok := m["text"].(string); ok {
							parts = append(parts, text)
						}
					}
				}
			}
			cb.Content = capToolResult(strings.Join(parts, "\n"))
		}
	case "thinking":
		cb.Thinking, _ = bmap["thinking"].(string)
	}
	return cb
}

// extractSessionIDFromUserID handles both the legacy string format
// ("user_HASH_account_UUID_session_UUID") and the new JSON object format
// ({"session_id": "UUID", ...}).
func extractSessionIDFromUserID(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}

	// Try as string first (legacy format or JSON-encoded object)
	var s string
	if json.Unmarshal(raw, &s) == nil && s != "" {
		// Legacy format: "user_HASH_account_UUID_session_UUID". Unlike the raw-body
		// path, this string IS the metadata.user_id field, so the bare pattern is
		// already anchored by the field it came from — content cannot reach here.
		if m := sessionIDLegacyPattern.FindStringSubmatch(s); len(m) > 1 {
			return m[1]
		}
		// New format: user_id is a JSON string containing a JSON object
		// e.g. "{\"session_id\":\"UUID\",\"device_id\":\"...\"}"
		var inner struct {
			SessionID string `json:"session_id"`
		}
		if json.Unmarshal([]byte(s), &inner) == nil && inner.SessionID != "" {
			return inner.SessionID
		}
	}

	// Try as object with session_id field (direct JSON object, not string-encoded)
	var obj struct {
		SessionID string `json:"session_id"`
	}
	if json.Unmarshal(raw, &obj) == nil && obj.SessionID != "" {
		return obj.SessionID
	}

	return ""
}

// sessionIDEndWindow is how far back from a body's END the session id is looked
// for. Metadata is the last thing an Anthropic client writes — after the
// messages it describes — so its distance from the end is small and stable:
// measured over 372 captured bodies, the rightmost `\"session_id\"` token sat
// between 46 and 294 bytes from the end, with p50 == p95 == p99 == max == 294.
// 8 KiB is a ~27x margin over that, while still excluding content: the forged
// matches that motivated this sat ~126 KiB from the end, deep inside the
// messages array.
const sessionIDEndWindow = 8192

// sessionIDFromBodyEnd recovers the conversation's session id from a string
// whose last byte is the body's last byte — a captured tail, or a complete body
// whose metadata field did not parse.
//
// The string holds the conversation's own CONTENT as well as its metadata, and
// once the JSON is truncated there is no structure left to ask "which field is
// this?" — only bytes. Three rules keep content from impersonating identity:
//
//  1. POSITION. Look in the last sessionIDEndWindow bytes first. Content lives
//     in `messages`, which the client writes BEFORE `metadata`, so a forger
//     would have to make their text the last thing in the request — which they
//     do not control. This turns "looks like metadata" into "is where metadata
//     goes", and it is the only rule here a determined forger cannot satisfy.
//
//  2. ANCHORING. A key-anchored `"session_id":"…"` (plain, or escaped — Claude
//     Code sends metadata.user_id as a JSON-ENCODED STRING, so the escaped form
//     is what actually arrives) requires syntax ordinary prose does not produce.
//     The bare legacy `session_<uuid>` matches any prose containing "session_"
//     plus 36 hex/dash characters, so it is accepted ONLY inside the window —
//     outside it, a bare match is indistinguishable from a sentence.
//
//  3. RIGHTMOST match, not leftmost, for the same reason as (1) — and the same
//     reasoning that makes salvageTailMessages prefer the rightmost chain.
//
// Observed, not hypothetical: a test fixture containing the literal text
// `…_session_22222222-2222-2222-2222-222222222222` was sent as ordinary
// conversation content, and 42 calls across three fabricated ids were keyed to
// the fixture instead of to the real session — whose token was present in the
// very same tail, 126 KiB later. Forged keys do not merely split a conversation:
// conversation_key is treated as globally unique by the thread keyset, so two
// unrelated conversations carrying the same string would MERGE into one
// transcript.
//
// The whole-string fallback below exists for clients not represented in that
// measurement, whose metadata may sit further back. It admits only the anchored
// forms, so widening the search never re-admits the cheap prose forgery.
func sessionIDFromBodyEnd(body string) string {
	window := body
	if len(window) > sessionIDEndWindow {
		window = window[len(window)-sessionIDEndWindow:]
	}
	if id := lastOf(window, sessionIDJSONPattern, sessionIDEscapedJSONPattern, sessionIDLegacyPattern); id != "" {
		return id
	}
	// Nothing where metadata belongs — fall back to the harder-to-forge forms
	// over the whole string. The bare pattern is deliberately absent here.
	return lastOf(body, sessionIDJSONPattern, sessionIDEscapedJSONPattern)
}

// sessionIDFromFragment recovers the session id from a string that is NOT the
// body's end — the truncated HEAD, whose final bytes are an arbitrary cut point
// in the middle of a message. No positional evidence exists there (the metadata
// this body carried was cut away with everything after the cap), so only the
// anchored forms are admitted; a bare `session_<uuid>` in the head is far more
// likely to be something a user typed than the id.
func sessionIDFromFragment(body string) string {
	return lastOf(body, sessionIDJSONPattern, sessionIDEscapedJSONPattern)
}

// lastOf returns the capture of the RIGHTMOST match of the first pattern that
// matches s, trying patterns in the given (most-anchored-first) order.
func lastOf(s string, pats ...*regexp.Regexp) string {
	for _, re := range pats {
		if id := lastSubmatch(re, s); id != "" {
			return id
		}
	}
	return ""
}

// lastSubmatch returns the capture group of re's RIGHTMOST match in s, or "".
// FindAllStringSubmatch is bounded by the caller's input (a capped body or a
// 128 KiB tail) and the patterns are literal-anchored, so the scan is linear.
func lastSubmatch(re *regexp.Regexp, s string) string {
	ms := re.FindAllStringSubmatch(s, -1)
	if len(ms) == 0 || len(ms[len(ms)-1]) < 2 {
		return ""
	}
	return ms[len(ms)-1][1]
}

var modelPattern = regexp.MustCompile(`"model":"([^"]+)"`)

func extractModelFromRaw(body string) string {
	if m := modelPattern.FindStringSubmatch(body); len(m) > 1 {
		return m[1]
	}
	return "unknown"
}

// SystemPromptLength returns the total length of system prompt text blocks.
func SystemPromptLength(blocks []SystemBlock) int {
	total := 0
	for _, b := range blocks {
		total += len(b.Text)
	}
	return total
}

// ClassifyThread determines if a request represents a main conversation,
// subagent, MCP utility, or plain utility based on provider, system prompt
// size, and tool list.
func ClassifyThread(provider string, systemBlocks []SystemBlock, tools []Tool) string {
	sysLen := SystemPromptLength(systemBlocks)
	toolCount := len(tools)

	switch provider {
	case "openai":
		return classifyOpenAIThread(sysLen, tools)
	default:
		// Anthropic / generic heuristic
		if sysLen > 10000 {
			return "main"
		}
		if sysLen > 1000 {
			return "subagent"
		}
		if sysLen > 100 && toolCount <= 2 {
			return "mcp"
		}
		return "utility"
	}
}

// classifyOpenAIThread uses OpenCode-specific heuristics.
// OpenCode main conversations and subagents share the same system prompt length
// (~7700 chars), so we distinguish by tool list: the main conversation has
// management tools (task, question, todowrite) that subagents lack.
func classifyOpenAIThread(sysLen int, tools []Tool) string {
	toolCount := len(tools)

	if toolCount == 0 {
		return "utility"
	}

	// Check for management tools that only the main conversation has
	for _, t := range tools {
		switch t.Name {
		case "task", "question", "todowrite":
			return "main"
		}
	}

	if toolCount > 0 {
		return "subagent"
	}
	return "utility"
}
