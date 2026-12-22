package dissector

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"strings"
	"testing"
)

// --- synthetic protobuf / Connect-RPC builders (no real captured data) ---

func pbUvarint(n int) []byte {
	var out []byte
	u := uint64(n)
	for {
		b := byte(u & 0x7f)
		u >>= 7
		if u != 0 {
			b |= 0x80
		}
		out = append(out, b)
		if u == 0 {
			return out
		}
	}
}

// pbLenField encodes a length-delimited protobuf field (wire type 2).
func pbLenField(field int, val []byte) []byte {
	tag := pbUvarint(field<<3 | 2)
	return append(append(tag, pbUvarint(len(val))...), val...)
}

func pbString(field int, s string) []byte { return pbLenField(field, []byte(s)) }

func gzBytes(b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

// connectFrame wraps a protobuf message in a Connect-RPC envelope; compressed
// gzips the payload and sets the flag.
func connectFrame(compressed bool, msg []byte) []byte {
	payload := msg
	var flags byte
	if compressed {
		payload = gzBytes(msg)
		flags = 0x01
	}
	hdr := make([]byte, 5)
	hdr[0] = flags
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	return append(hdr, payload...)
}

func TestCursorCanHandle(t *testing.T) {
	d := &CursorDissector{}
	cases := []struct {
		url, method, host string
		want              bool
	}{
		{"https://agentn.api5.cursor.sh/agent.v1.AgentService/Run", "POST", "agentn.api5.cursor.sh", true},
		// HTTP/2 :authority includes the port — must still match.
		{"https://agentn.api5.cursor.sh:443/agent.v1.AgentService/Run", "POST", "agentn.api5.cursor.sh:443", true},
		{"https://api5.cursor.sh/agent.v1.AgentService/StreamUnifiedChat", "POST", "api5.cursor.sh", true},
		{"https://agentn.api5.cursor.sh/agent.v1.AgentService/Run", "GET", "agentn.api5.cursor.sh", false},
		{"https://api2.cursor.sh/aiserver.v1.DashboardService/GetTeamCommands", "POST", "api2.cursor.sh", false}, // not agent.v1
		{"https://api3.cursor.sh/tev1/v1/rgstr", "POST", "api3.cursor.sh", false},                                // telemetry
		{"https://example.com/agent.v1.AgentService/Run", "POST", "example.com", false},                          // wrong host
	}
	for _, c := range cases {
		if got := d.CanHandle(c.url, c.method, c.host); got != c.want {
			t.Errorf("CanHandle(%q,%q,%q)=%v want %v", c.url, c.method, c.host, got, c.want)
		}
	}
}

func TestCursorRegistered(t *testing.T) {
	if FindDissectorByName("cursor") == nil {
		t.Fatal("cursor dissector not registered")
	}
}

// TestCursorTransportDecode covers the full path against the REAL wire shape:
// Connect envelopes (compressed + uncompressed) → gunzip → protobuf walk →
// embedded JSON role-objects → clean turns. The user turn is wrapped in
// <user_query> (as Cursor sends it) and nested in a submessage + compressed; the
// assistant reply rides a separate streaming frame.
func TestCursorTransportDecode(t *testing.T) {
	userJSON := `{"role":"user","content":[{"type":"text","text":"<timestamp>now</timestamp>\n<user_query>\nplease refactor the parser\n</user_query>"}]}`
	asstJSON := `{"role":"assistant","content":[{"type":"text","text":"Sure — here is the refactored parser."}],"id":"1"}`

	// Request: user message nested in a submessage, plus a bare model token; gzipped.
	reqMsg := append(pbLenField(1, pbString(2, userJSON)), pbString(9, "claude-sonnet-4.5")...)
	reqBody := connectFrame(true, reqMsg)

	// Response: an uncompressed control frame, then the compressed assistant turn.
	respBody := append(
		connectFrame(false, pbString(1, "ok")),
		connectFrame(true, pbString(3, asstJSON))...,
	)

	d := &CursorDissector{}
	r, err := d.Extract(ExtractionInput{
		URL: "https://agentn.api5.cursor.sh/agent.v1.AgentService/Run", Method: "POST",
		Host: "agentn.api5.cursor.sh", RequestBody: reqBody, ResponseBody: respBody,
	})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if r.Provider != "cursor" {
		t.Errorf("Provider=%q want cursor", r.Provider)
	}
	if r.Model != "claude-sonnet-4.5" {
		t.Errorf("Model=%q want claude-sonnet-4.5", r.Model)
	}
	if len(r.Messages) != 2 {
		t.Fatalf("want 2 turns (user+assistant), got %d: %+v", len(r.Messages), r.Messages)
	}
	if r.Messages[0].Role != "user" || r.Messages[0].Content[0].Text != "please refactor the parser" {
		t.Errorf("user turn not unwrapped from <user_query>: %q", r.Messages[0].Content[0].Text)
	}
	if r.Messages[1].Role != "assistant" || !strings.Contains(r.Messages[1].Content[0].Text, "refactored parser") {
		t.Errorf("assistant turn wrong: %+v", r.Messages[1])
	}
	if r.SSEResponse == nil || !strings.Contains(r.SSEResponse.Text, "refactored parser") {
		t.Errorf("assistant reply not set from last assistant turn: %+v", r.SSEResponse)
	}
}

// TestCursorDedupsThreadAcrossReqResp: the same turn appearing in both the
// request (history) and response (echo) collapses to one.
func TestCursorDedupsThreadAcrossReqResp(t *testing.T) {
	userJSON := `{"role":"user","content":[{"type":"text","text":"<user_query>hi there</user_query>"}]}`
	// user turn present in BOTH bodies; assistant only in response.
	reqBody := connectFrame(true, pbString(1, userJSON))
	respBody := append(
		connectFrame(true, pbString(1, userJSON)),
		connectFrame(false, pbString(2, `{"role":"assistant","content":[{"type":"text","text":"hello!"}]}`))...,
	)
	d := &CursorDissector{}
	r, _ := d.Extract(ExtractionInput{
		URL: "https://agentn.api5.cursor.sh/agent.v1.AgentService/Run", Method: "POST",
		Host: "agentn.api5.cursor.sh", RequestBody: reqBody, ResponseBody: respBody,
	})
	if len(r.Messages) != 2 {
		t.Fatalf("want 2 deduped turns, got %d: %+v", len(r.Messages), r.Messages)
	}
	if r.Messages[0].Content[0].Text != "hi there" || r.Messages[1].Content[0].Text != "hello!" {
		t.Errorf("wrong turns: %+v", r.Messages)
	}
}

// TestCursorCoalescesAssistantPreamble: Cursor streams a turn's assistant reply
// as several role-objects (a short status/preamble line, then the answer). They
// must fold into ONE assistant bubble, blank-line separated — not render as
// separate turns.
func TestCursorCoalescesAssistantPreamble(t *testing.T) {
	preamble := `{"role":"assistant","content":[{"type":"text","text":"Pulling a fresh update."}]}`
	answer := `{"role":"assistant","content":[{"type":"text","text":"## Result\n\nHere it is."}]}`
	reqBody := connectFrame(true, pbString(1, `{"role":"user","content":[{"type":"text","text":"<user_query>go</user_query>"}]}`))
	respBody := append(
		connectFrame(true, pbString(1, preamble)),
		connectFrame(false, pbString(2, answer))...,
	)
	d := &CursorDissector{}
	r, _ := d.Extract(ExtractionInput{
		URL: "https://agentn.api5.cursor.sh/agent.v1.AgentService/Run", Method: "POST",
		Host: "agentn.api5.cursor.sh", RequestBody: reqBody, ResponseBody: respBody,
	})
	if len(r.Messages) != 2 {
		t.Fatalf("want 2 messages (user + one folded assistant), got %d: %+v", len(r.Messages), r.Messages)
	}
	got := r.Messages[1].Content[0].Text
	want := "Pulling a fresh update.\n\n## Result\n\nHere it is."
	if r.Messages[1].Role != "assistant" || got != want {
		t.Errorf("folded assistant = %q, want %q", got, want)
	}
	// SSEResponse must be the folded text so it dedups against the last message.
	if r.SSEResponse == nil || r.SSEResponse.Text != want {
		t.Errorf("SSEResponse = %+v, want folded text", r.SSEResponse)
	}
}

// TestCursorTruncatedBodyNoPanic: a body cut mid-frame (the 512KB cap) must
// decode what it can without panicking.
func TestCursorTruncatedBodyNoPanic(t *testing.T) {
	full := connectFrame(true, pbString(1, "a decent amount of streamed text here"))
	for n := 0; n <= len(full); n++ {
		envs := splitConnectEnvelopes(full[:n]) // must never panic on any prefix
		_ = envs
	}
}

// TestCursorGunzipBounded: a body that decompresses far beyond the cap is
// truncated, not read unbounded (gzip-bomb / OOM guard).
func TestCursorGunzipBounded(t *testing.T) {
	big := gzBytes(bytes.Repeat([]byte("A"), maxCursorDecompressed+5<<20)) // ~21 MiB inflated
	out, err := gunzip(big)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	if len(out) > maxCursorDecompressed {
		t.Errorf("decompressed %d bytes, want <= cap %d", len(out), maxCursorDecompressed)
	}
}

// TestConnectEnvelopesTotalBounded: many small gzip bombs in one body are
// capped in total, not only per envelope. Before the total cap,
// 3 bombs decoded to 3 × 16 MiB; a 512 KiB body held ~32 of them.
func TestConnectEnvelopesTotalBounded(t *testing.T) {
	bomb := connectFrame(true, bytes.Repeat([]byte{0}, maxCursorDecompressed))
	var body []byte
	for range 3 {
		body = append(body, bomb...)
	}
	if len(body) > 64<<10 {
		t.Fatalf("test body %d bytes, want a small bomb", len(body))
	}
	total := 0
	for _, env := range splitConnectEnvelopes(body) {
		total += len(env.msg)
	}
	if total > maxConnectDecodedTotal {
		t.Errorf("decoded %d bytes in total, want <= %d", total, maxConnectDecodedTotal)
	}
	// The stream dissectors must still run on it without error.
	if _, err := extractClaudeAITimeline("claude_ai", ExtractionInput{ResponseBody: body}); err != nil {
		t.Errorf("extractClaudeAITimeline: %v", err)
	}
}

// TestCursorUnwrapUserQuery: the <timestamp>…<user_query>…</user_query> wrapper
// is stripped to the user's actual text; plain text passes through.
func TestCursorUnwrapUserQuery(t *testing.T) {
	got := unwrapUserQuery("<timestamp>x</timestamp>\n<user_query>\nwhat is a mutex?\n</user_query>")
	if got != "what is a mutex?" {
		t.Errorf("unwrapUserQuery = %q, want %q", got, "what is a mutex?")
	}
	if got := unwrapUserQuery("no wrapper here"); got != "no wrapper here" {
		t.Errorf("unwrapUserQuery(plain) = %q, want unchanged", got)
	}
}
