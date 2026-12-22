package dissector

// Cursor desktop agent dissector (foundation).
//
// Cursor's chat runs over Connect-RPC on agentn.api5.cursor.sh, path
// /agent.v1.AgentService/Run — a long-lived HTTP/2 stream (captured via the
// engine's streaming capture; see StreamCaptureInterval). Unlike the JSON
// providers (OpenAI/Anthropic/xAI), the wire format is **Connect-RPC framing
// wrapping gzipped protobuf**, so there is no shared JSON helper to reuse.
//
// Wire format:
//   - Connect envelope: [1 byte flags][4 byte big-endian length][message].
//     flags bit 0 (0x01) => the message is gzip-compressed. A body is a series
//     of envelopes (client- and server-streaming both multiplex several).
//   - Each decompressed message is protobuf. The schema (agent.v1) is not
//     public; observed field paths carry the system prompt, tool/MCP/subagent
//     definitions, rules/skills, and the conversation (with a "user_message" /
//     "root_prompt_message" category and the assistant's streamed reply).
//
// Extraction: rather than map brittle numeric protobuf field paths, this relies
// on the fact that Cursor embeds standard JSON message objects
// ({"role":"user"|"assistant","content":[{"type":"text","text":...}]}) inside
// the protobuf — the request carries the conversation history + current user
// turn, the response echoes the thread + the assistant reply. We walk the
// protobuf to recover strings, then parse those JSON role-objects into turns.
// (Verified with a sentinel-prompt capture: user turn and assistant reply land
// in exactly these objects.) See project_cursor_desktop_capture memory.

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"
)

// CursorDissector parses Cursor desktop agent (Connect-RPC/protobuf) traffic.
type CursorDissector struct{}

func (d *CursorDissector) Name() string { return "cursor" }
func (d *CursorDissector) Description() string {
	return "Cursor desktop agent, Connect-RPC/protobuf (agentn.api5.cursor.sh /agent.v1.AgentService/*)"
}

func (d *CursorDissector) CanHandle(url, method, host string) bool {
	if method != "POST" {
		return false
	}
	// Host can carry a port — HTTP/2 records the :authority, so the stored host is
	// e.g. "agentn.api5.cursor.sh:443". Match on the hostname alone.
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	if !strings.HasSuffix(host, ".cursor.sh") {
		return false
	}
	// The agent service carries the chat; other cursor.sh RPCs (telemetry, auth)
	// are not conversation traffic.
	return strings.Contains(url, "/agent.v1.")
}

func (d *CursorDissector) Extract(input ExtractionInput) (*ExtractionResult, error) {
	// Each Run carries a single turn (the request has the current user text; the
	// response echoes that turn + the assistant reply — neither carries prior
	// turns), so the assembler must accumulate turns across the thread.
	result := &ExtractionResult{Provider: d.Name(), ClientHint: "cursor", PerTurn: true}
	result.Model = "unknown"

	// Cursor embeds standard JSON message objects
	// ({"role":"user"|"assistant","content":[{"type":"text","text":...}]}) inside
	// the protobuf — the request carries the conversation history + current user
	// turn, the response echoes the thread + the assistant's reply. Extract those
	// (far more robust than numeric protobuf field paths). Both bodies are scanned
	// and turns deduped by (role, text) since they overlap.
	texts := append(decodeCursorText(input.RequestBody), decodeCursorText(input.ResponseBody)...)

	result.Messages = cursorMessages(texts)
	result.MessageCount = len(result.Messages)

	// The assistant's reply for this turn is the last assistant message.
	for i := len(result.Messages) - 1; i >= 0; i-- {
		if result.Messages[i].Role == "assistant" && len(result.Messages[i].Content) > 0 {
			result.SSEResponse = &SSEResponseData{Text: result.Messages[i].Content[0].Text}
			break
		}
	}

	if m := detectCursorModel(texts); m != "" {
		result.Model = m
	}
	return result, nil
}

// cursorJSONMessage is the embedded message shape Cursor carries in the protobuf.
type cursorJSONMessage struct {
	Role    string `json:"role"`
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
}

// cursorMessages parses the embedded JSON role-objects out of the decoded
// strings into conversation turns, in encounter order, deduped by (role, text).
// Only user/assistant text turns are kept; the user turn is unwrapped from its
// <user_query> envelope.
func cursorMessages(texts []string) []Message {
	var msgs []Message
	seen := map[string]bool{}
	for _, s := range texts {
		t := strings.TrimSpace(s)
		if len(t) < 2 || t[0] != '{' || !strings.Contains(t, `"role"`) {
			continue
		}
		var m cursorJSONMessage
		if json.Unmarshal([]byte(t), &m) != nil {
			continue
		}
		if m.Role != "user" && m.Role != "assistant" {
			continue
		}
		var b strings.Builder
		for _, c := range m.Content {
			if c.Type == "text" {
				b.WriteString(c.Text)
			}
		}
		body := strings.TrimSpace(b.String())
		if m.Role == "user" {
			body = unwrapUserQuery(body)
		}
		if body == "" {
			continue
		}
		key := m.Role + "\x00" + body
		if seen[key] {
			continue
		}
		seen[key] = true
		msgs = append(msgs, Message{Role: m.Role, Content: []ContentBlock{{Type: "text", Text: body}}})
	}
	return coalesceAdjacent(msgs)
}

// coalesceAdjacent merges consecutive same-role messages into one. Cursor emits a
// turn's assistant reply as several role-objects — short status/preamble lines
// ("Pulling a fresh update…") followed by the actual answer — which would
// otherwise render as separate bubbles. Joining them (blank-line separated)
// folds the preamble into a single answer bubble per turn.
func coalesceAdjacent(msgs []Message) []Message {
	var out []Message
	for _, m := range msgs {
		if n := len(out); n > 0 && out[n-1].Role == m.Role {
			prev := &out[n-1]
			sep := "\n\n"
			if len(prev.Content) == 0 || len(m.Content) == 0 {
				sep = ""
			}
			if len(prev.Content) == 0 {
				prev.Content = []ContentBlock{{Type: "text"}}
			}
			for _, c := range m.Content {
				prev.Content[0].Text += sep + c.Text
				sep = "\n\n"
			}
			continue
		}
		out = append(out, m)
	}
	return out
}

// unwrapUserQuery pulls the user's actual text out of Cursor's
// "<timestamp>…</timestamp>\n<user_query>\n…\n</user_query>" wrapper. Returns
// the input unchanged when the wrapper isn't present.
func unwrapUserQuery(s string) string {
	const open, close = "<user_query>", "</user_query>"
	if i := strings.Index(s, open); i >= 0 {
		rest := s[i+len(open):]
		if j := strings.Index(rest, close); j >= 0 {
			return strings.TrimSpace(rest[:j])
		}
	}
	return s
}

// --- Connect-RPC transport ---

// cursorEnvelope is one Connect-RPC frame: a flags byte + the (already
// decompressed) protobuf message payload.
type cursorEnvelope struct {
	flags byte
	msg   []byte
}

// splitConnectEnvelopes parses the Connect-RPC framing: repeated
// [1 byte flags][4 byte big-endian length][message]. Messages with the
// compressed flag (bit 0) are gunzipped. Malformed/truncated tails are
// ignored (streaming capture may cap a body mid-message).
//
// The decoded size of all envelopes of one body is capped
// (maxConnectDecodedTotal), not only each one. Many small gzip bombs in one
// capped body (512 KiB → 32 × 16 MiB) otherwise all stay in memory. When the
// budget runs out, the last message is cut and the rest of the body is
// dropped, as for a body cut by the capture cap.
func splitConnectEnvelopes(body []byte) []cursorEnvelope {
	var out []cursorEnvelope
	budget := maxConnectDecodedTotal
	for i := 0; i+5 <= len(body) && budget > 0; {
		flags := body[i]
		ln := int(binary.BigEndian.Uint32(body[i+1 : i+5]))
		i += 5
		if ln < 0 || i+ln > len(body) {
			break // truncated (e.g. body cap) — stop cleanly
		}
		msg := body[i : i+ln]
		i += ln
		if flags&0x01 != 0 {
			if dec, err := gunzipLimit(msg, min(budget, maxCursorDecompressed)); err == nil {
				msg = dec
			} else {
				continue // can't decompress → skip this frame
			}
		}
		budget -= len(msg)
		out = append(out, cursorEnvelope{flags: flags, msg: msg})
	}
	return out
}

// maxCursorDecompressed bounds gunzip output. The stored body is already capped
// (MaxBodyBytes), but a high gzip ratio (or a crafted bomb) could still expand
// to far more; cap it so decoding a Cursor body can't exhaust memory. Truncated
// output is fine — the dissector recovers what text it can.
const maxCursorDecompressed = 16 << 20 // 16 MiB

// maxConnectDecodedTotal bounds the decoded bytes of all envelopes of one
// body. Uncompressed envelopes count too; they only slice
// the body, but a body is never larger than the capture cap.
const maxConnectDecodedTotal = 16 << 20 // 16 MiB

func gunzip(b []byte) ([]byte, error) {
	return gunzipLimit(b, maxCursorDecompressed)
}

// gunzipLimit decompresses b and keeps at most limit bytes.
func gunzipLimit(b []byte, limit int) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	return io.ReadAll(io.LimitReader(zr, int64(limit)))
}

// --- protobuf text extraction ---

// decodeCursorText decodes every Connect envelope in body and walks the
// protobuf, returning the readable UTF-8 strings it finds (in encounter order).
func decodeCursorText(body []byte) []string {
	if len(body) == 0 {
		return nil
	}
	var texts []string
	for _, env := range splitConnectEnvelopes(body) {
		walkProtoStrings(env.msg, &texts)
	}
	return texts
}

// walkProtoStrings walks a protobuf message, recursing into length-delimited
// fields that parse cleanly as nested messages and collecting the rest that are
// valid, printable UTF-8. Best-effort: unknown schema, so it can't type fields —
// it just recovers text. Depth-bounded to avoid pathological nesting.
func walkProtoStrings(b []byte, out *[]string) {
	walkProtoStringsDepth(b, out, 0)
}

func walkProtoStringsDepth(b []byte, out *[]string, depth int) {
	if depth > 24 {
		return
	}
	for i := 0; i < len(b); {
		tag, n := readVarint(b, i)
		if n <= 0 {
			return
		}
		i += n
		field := tag >> 3
		wire := tag & 7
		if field == 0 {
			return
		}
		switch wire {
		case 0: // varint
			_, n := readVarint(b, i)
			if n <= 0 {
				return
			}
			i += n
		case 1: // 64-bit
			i += 8
		case 5: // 32-bit
			i += 4
		case 2: // length-delimited
			ln, n := readVarint(b, i)
			// ln is uint64; reject a length larger than the buffer (also guards
			// the int(ln) conversion below from overflowing negative).
			if n <= 0 || ln > uint64(len(b)) {
				return
			}
			i += n
			if i+int(ln) > len(b) {
				return
			}
			val := b[i : i+int(ln)]
			i += int(ln)
			if looksLikeNestedMessage(val) {
				walkProtoStringsDepth(val, out, depth+1)
			} else if isPrintableUTF8(val) && len(val) >= 2 {
				*out = append(*out, string(val))
			}
		default: // 3,4 (groups, deprecated) / 6,7 (invalid)
			return
		}
	}
}

// readVarint decodes a base-128 varint at b[i:], returning the value and the
// number of bytes consumed (0 on malformed/overflow).
func readVarint(b []byte, i int) (uint64, int) {
	var v uint64
	var shift uint
	for n := 0; i < len(b) && n < 10; n++ {
		c := b[i]
		i++
		v |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			return v, n + 1
		}
		shift += 7
	}
	return 0, 0
}

// looksLikeNestedMessage reports whether val parses as a run of valid protobuf
// fields that exactly consumes it — the heuristic for recursing vs treating it
// as a leaf string.
func looksLikeNestedMessage(val []byte) bool {
	if len(val) < 2 {
		return false
	}
	i := 0
	fields := 0
	for i < len(val) {
		tag, n := readVarint(val, i)
		if n <= 0 {
			return false
		}
		i += n
		field := tag >> 3
		wire := tag & 7
		if field == 0 || wire == 3 || wire == 4 || wire == 6 || wire == 7 {
			return false
		}
		switch wire {
		case 0:
			_, n := readVarint(val, i)
			if n <= 0 {
				return false
			}
			i += n
		case 1:
			i += 8
		case 5:
			i += 4
		case 2:
			ln, n := readVarint(val, i)
			// ln is uint64; reject a length larger than the buffer (also guards
			// the int(ln) conversion below from overflowing negative).
			if n <= 0 || ln > uint64(len(val)) {
				return false
			}
			i += n + int(ln)
		}
		fields++
		if i > len(val) {
			return false
		}
	}
	return fields >= 1 && i == len(val)
}

// isPrintableUTF8 reports whether b is valid UTF-8 that's predominantly
// printable (allowing whitespace) — filters out binary blobs that happen to be
// valid UTF-8 by chance.
func isPrintableUTF8(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	printable := 0
	total := 0
	for _, r := range string(b) {
		total++
		if r == '\n' || r == '\t' || r == ' ' || (r >= 0x20 && r != 0x7f) {
			printable++
		}
	}
	return total > 0 && printable*100 >= total*85
}

// --- v1 heuristics (to be refined with the agent.v1 field map) ---

// detectCursorModel returns the first recognized model name found in the
// decoded text (Cursor routes to Claude/GPT/Gemini/its own models).
func detectCursorModel(texts ...[]string) string {
	// Real model families only. NOT "cursor-*" — that prefix hits feature/tool
	// names like "cursor-app-control" in the decoded text (false positive).
	prefixes := []string{"claude-", "gpt-", "gemini-", "grok-", "o1-", "o3-"}
	for _, list := range texts {
		for _, s := range list {
			t := strings.TrimSpace(s)
			if len(t) > 60 || strings.ContainsAny(t, " \n\t") {
				continue // model ids are short, single-token
			}
			for _, p := range prefixes {
				if strings.HasPrefix(t, p) {
					return t
				}
			}
		}
	}
	return ""
}

func init() {
	Register(&CursorDissector{})
}
