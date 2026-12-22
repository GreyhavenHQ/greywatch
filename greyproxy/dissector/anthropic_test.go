package dissector

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

type testFixture struct {
	ID                  int    `json:"id"`
	ContainerName       string `json:"container_name"`
	URL                 string `json:"url"`
	Method              string `json:"method"`
	DestinationHost     string `json:"destination_host"`
	RequestHeaders      string `json:"request_headers"`
	RequestBody         string `json:"request_body"`
	RequestBodySize     int    `json:"request_body_size"`
	RequestContentType  string `json:"request_content_type"`
	ResponseBody        string `json:"response_body"`
	ResponseContentType string `json:"response_content_type"`
	DurationMs          int64  `json:"duration_ms"`
}

func loadFixture(t *testing.T, id string) testFixture {
	t.Helper()
	data, err := os.ReadFile("testdata/" + id + ".json")
	if err != nil {
		t.Fatalf("load fixture %s: %v", id, err)
	}
	var f testFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("parse fixture %s: %v", id, err)
	}
	return f
}

// fixtureHeaders parses the request_headers JSON string from a fixture
// into an http.Header. Returns nil if empty or unparseable.
func fixtureHeaders(f testFixture) http.Header {
	if f.RequestHeaders == "" {
		return nil
	}
	var multi map[string][]string
	if json.Unmarshal([]byte(f.RequestHeaders), &multi) == nil && len(multi) > 0 {
		return http.Header(multi)
	}
	return nil
}

// extractFromFixture is a convenience helper that runs a dissector on a fixture.
func extractFromFixture(t *testing.T, d Dissector, f testFixture) *ExtractionResult {
	t.Helper()
	result, err := d.Extract(ExtractionInput{
		TransactionID:  int64(f.ID),
		URL:            f.URL,
		Method:         f.Method,
		Host:           f.DestinationHost,
		RequestBody:    []byte(f.RequestBody),
		ResponseBody:   []byte(f.ResponseBody),
		RequestCT:      f.RequestContentType,
		ResponseCT:     f.ResponseContentType,
		RequestHeaders: fixtureHeaders(f),
		ContainerName:  f.ContainerName,
		DurationMs:     f.DurationMs,
	})
	if err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	return result
}

func TestAnthropicCanHandle(t *testing.T) {
	d := &AnthropicDissector{}

	tests := []struct {
		url, method, host string
		want              bool
	}{
		{"https://api.anthropic.com/v1/messages", "POST", "api.anthropic.com", true},
		{"https://api.anthropic.com/v1/messages?beta=true", "POST", "api.anthropic.com", true},
		{"https://api.anthropic.com/v1/messages", "GET", "api.anthropic.com", false},
		{"https://api.openai.com/v1/chat/completions", "POST", "api.openai.com", false},
		{"https://api.anthropic.com/v1/complete", "POST", "api.anthropic.com", false},
		// A transparent relay is NOT an exact-endpoint match; Sniff owns it.
		{"https://relay.example/proxy/anthropic/tk_1/v1/messages?beta=true", "POST", "relay.example", false},
	}

	for _, tt := range tests {
		got := d.CanHandle(tt.url, tt.method, tt.host)
		if got != tt.want {
			t.Errorf("CanHandle(%q, %q, %q) = %v, want %v", tt.url, tt.method, tt.host, got, tt.want)
		}
	}
}

func TestExtractSessionIDFromUserID(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{
			"legacy string format",
			`"user_abc123_account_5a3241c6-4cbe-47e2-a7d3-981f6bf69be8_session_9d4a2584-4176-4653-be44-7d5f270feb21"`,
			"9d4a2584-4176-4653-be44-7d5f270feb21",
		},
		{
			"json object format",
			`{"device_id":"d8c2852a","account_uuid":"5a3241c6-4cbe-47e2-a7d3-981f6bf69be8","session_id":"9d4a2584-4176-4653-be44-7d5f270feb21"}`,
			"9d4a2584-4176-4653-be44-7d5f270feb21",
		},
		{
			"string-encoded json object",
			`"{\"device_id\":\"d8c2852a\",\"account_uuid\":\"5a3241c6-4cbe-47e2-a7d3-981f6bf69be8\",\"session_id\":\"9d4a2584-4176-4653-be44-7d5f270feb21\"}"`,
			"9d4a2584-4176-4653-be44-7d5f270feb21",
		},
		{
			"empty",
			`""`,
			"",
		},
		{
			"null",
			`null`,
			"",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractSessionIDFromUserID(json.RawMessage(tt.raw))
			if got != tt.want {
				t.Errorf("extractSessionIDFromUserID(%s) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

func TestFindDissector(t *testing.T) {
	d := FindDissector("https://api.anthropic.com/v1/messages?beta=true", "POST", "api.anthropic.com")
	if d == nil {
		t.Fatal("expected to find Anthropic dissector")
	}
	if d.Name() != "anthropic" {
		t.Errorf("expected dissector name 'anthropic', got %q", d.Name())
	}

	d = FindDissector("https://example.com/api", "GET", "example.com")
	if d != nil {
		t.Error("expected no dissector for non-matching URL")
	}
}

func TestSSEParser(t *testing.T) {
	body := "event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello\"}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\" world\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"

	events := ParseSSE(body)
	if len(events) != 5 {
		t.Fatalf("expected 5 events, got %d", len(events))
	}

	resp := ExtractResponseFromSSE(events)
	if resp == nil {
		t.Fatal("expected non-nil response")
	}
	if resp.Text != "Hello world" {
		t.Errorf("expected text 'Hello world', got %q", resp.Text)
	}
}

// A truncated request body (Claude Code overflows the capture cap, cutting off
// the JSON mid-stream) must NOT discard the intact response — the assistant
// reply is still surfaced so the conversation has a transcript / content_text.
func TestAnthropicExtract_TruncatedRequestSalvagesResponse(t *testing.T) {
	d := &AnthropicDissector{}
	truncated := `{"model":"claude-opus-4-8","messages":[{"role":"user","content":[{"type":"text","text":"help me edit http.go and add`
	sse := "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Sure — here is the diff\"}}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	result, err := d.Extract(ExtractionInput{
		URL: "https://api.anthropic.com/v1/messages", Method: "POST", Host: "api.anthropic.com",
		RequestBody: []byte(truncated), ResponseBody: []byte(sse),
		RequestCT: "application/json", ResponseCT: "text/event-stream; charset=utf-8",
	})
	if err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if len(result.Messages) != 0 {
		t.Errorf("truncated request should yield no messages, got %d", len(result.Messages))
	}
	if result.SSEResponse == nil || result.SSEResponse.Text == "" {
		t.Fatalf("expected the intact response to be salvaged; SSEResponse=%+v", result.SSEResponse)
	}
	if !strings.Contains(result.SSEResponse.Text, "here is the diff") {
		t.Errorf("reply text = %q, want the assistant reply", result.SSEResponse.Text)
	}
}

func TestAnthropicTruncatedBody_SessionIDFromTail(t *testing.T) {
	d := &AnthropicDissector{}
	// Truncated head: valid JSON prefix cut mid-messages — unparseable, no session id.
	head := `{"model":"claude-fable-5","messages":[{"role":"user","content":[{"type":"text","text":"the start of a very long conversa`
	// Tail: end of the real body — metadata carries the session id.
	tail := `rest of history"}]}],"metadata":{"user_id":"{\"session_id\":\"a0734688-4c4c-44c8-8310-df2579382eda\"}"},"max_tokens":64000,"stream":true}`
	res, err := d.Extract(ExtractionInput{
		URL:             "https://api.anthropic.com/v1/messages?beta=true",
		Method:          "POST",
		Host:            "api.anthropic.com",
		RequestBody:     []byte(head),
		RequestBodyTail: []byte(tail),
	})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if want := "a0734688-4c4c-44c8-8310-df2579382eda"; res.SessionID != want {
		t.Errorf("SessionID = %q, want %q (from tail)", res.SessionID, want)
	}
	if res.Model != "claude-fable-5" {
		t.Errorf("Model = %q, want claude-fable-5 (from head)", res.Model)
	}
}

func TestSalvageTailMessages_RecoversTrailingTurns(t *testing.T) {
	// Tail starts mid-string inside an older message, then two complete
	// messages close the array, followed by the constant suffix.
	tail := []byte(`ory text","cache_control":{"type":"ephemeral"}}]},` +
		`{"role":"assistant","content":[{"type":"text","text":"done with that"}]},` +
		`{"role":"user","content":[{"type":"text","text":"now fix the bug"}]}],` +
		`"system":[{"type":"text","text":"You are..."}],"tools":[{"name":"Bash"}],` +
		`"metadata":{"user_id":"{\"session_id\":\"a0734688-4c4c-44c8-8310-df2579382eda\"}"},"stream":true}`)
	msgs := salvageTailMessages(tail)
	if len(msgs) != 2 {
		t.Fatalf("salvaged %d messages, want 2", len(msgs))
	}
	if msgs[0].Role != "assistant" || msgs[1].Role != "user" {
		t.Errorf("roles = %s,%s want assistant,user", msgs[0].Role, msgs[1].Role)
	}
	if len(msgs[1].Content) != 1 || msgs[1].Content[0].Text != "now fix the bug" {
		t.Errorf("newest user turn not recovered: %+v", msgs[1].Content)
	}
}

func TestSalvageTailMessages_RejectsNestedDecoy(t *testing.T) {
	// A {"role":"user"...} shaped object nested inside a tool_use input must not
	// be taken for a message: its chain doesn't terminate at the array's ']'.
	tail := []byte(`{"role":"user","content":"decoy"},"query":"x"}}]},` +
		`{"role":"user","content":[{"type":"text","text":"real turn"}]}],"tools":[]}`)
	msgs := salvageTailMessages(tail)
	if len(msgs) == 0 {
		t.Fatal("salvaged nothing")
	}
	last := msgs[len(msgs)-1]
	if got := last.Content[0].Text; got != "real turn" {
		t.Errorf("last salvaged message text = %q, want %q", got, "real turn")
	}
}

func TestSalvageTailMessages_EmptyAndGarbage(t *testing.T) {
	if got := salvageTailMessages(nil); got != nil {
		t.Errorf("nil tail must salvage nil")
	}
	if got := salvageTailMessages([]byte(`"no message boundary here"`)); got != nil {
		t.Errorf("boundary-free tail must salvage nil, got %d", len(got))
	}
}

func TestSalvageTailMessages_RejectsNestedArrayDecoy(t *testing.T) {
	// The tail starts mid-JSON, right at a `{"role":"user"...}` object nested
	// inside a tool_use "input" that itself contains a "messages" array (e.g.
	// a Task tool call whose input embeds a sub-conversation). That nested
	// object forms a complete, syntactically valid `,`-chain of ITS OWN that
	// terminates at the nested array's ']' — a false positive that a
	// first-match-wins scan would return, dropping the real newest turn that
	// follows. The real message's chain terminates further right, at the
	// actual top-level messages array close, and must win.
	tail := []byte(`{"role":"user","content":"decoy nested inside tool input"}]}}]},` +
		`{"role":"user","content":[{"type":"text","text":"real newest turn"}]}],"tools":[]}`)
	msgs := salvageTailMessages(tail)
	if len(msgs) != 1 {
		t.Fatalf("salvaged %d messages, want 1", len(msgs))
	}
	if got := msgs[0].Content[0].Text; got != "real newest turn" {
		t.Errorf("salvaged text = %q, want %q (decoy must be dropped)", got, "real newest turn")
	}
	for _, m := range msgs {
		for _, cb := range m.Content {
			if strings.Contains(cb.Text, "decoy") {
				t.Errorf("decoy content leaked into salvaged messages: %+v", m)
			}
		}
	}
}

func TestSalvageTailMessages_LinearOnLongNonTerminatingChain(t *testing.T) {
	// Regression guard for the O(n^2) rescan: a long run of valid
	// `,`-separated message objects with NO closing ']' (as if the tail
	// window cut off before the array ever closes). The old implementation
	// re-decoded the whole remaining chain from every failed starting byte,
	// which measured 6+ seconds on a 128 KiB tail. This must complete in
	// well under a second.
	var b strings.Builder
	for b.Len() < 128*1024 {
		b.WriteString(`{"role":"user","content":"x"},`)
	}
	tail := []byte(b.String())

	start := time.Now()
	msgs := salvageTailMessages(tail)
	elapsed := time.Since(start)

	if msgs != nil {
		t.Errorf("chain never closes with ']': want nil, got %d messages", len(msgs))
	}
	if elapsed > 1*time.Second {
		t.Fatalf("salvageTailMessages took %s on a 128 KiB non-terminating chain, want well under 1s (linear scan)", elapsed)
	}
}

func TestSalvageTailMessages_BudgetedOnDeepNonTerminatingNest(t *testing.T) {
	// Regression guard for the O(n^2) CPU budget blowout: a long run of
	// repeated `{"role":"user","content":[` never closes its arrays, so
	// json.Decoder scans to EOF (an O(remaining-length) failure) on every
	// candidate attempt, and candidates recur every ~27 bytes. The nesting
	// stays just under Go's 10k decoder-depth guard, so the guard never
	// short-circuits the attempt. Unbudgeted, this measured 1.11s on a
	// 128 KiB tail. This must complete in well under a second and, since no
	// chain ever terminates with ']', must return nil.
	var b strings.Builder
	for b.Len() < 128*1024 {
		b.WriteString(`{"role":"user","content":[`)
	}
	tail := []byte(b.String())

	start := time.Now()
	msgs := salvageTailMessages(tail)
	elapsed := time.Since(start)

	if msgs != nil {
		t.Errorf("chain never closes with ']': want nil, got %d messages", len(msgs))
	}
	if elapsed > 1*time.Second {
		t.Fatalf("salvageTailMessages took %s on a 128 KiB deep-nest tail, want well under 1s (budgeted)", elapsed)
	}
}

func TestAnthropicTruncatedBody_TailMessagesInResult(t *testing.T) {
	d := &AnthropicDissector{}
	head := `{"model":"claude-fable-5","messages":[{"role":"user","content":[{"type":"text","text":"cut off her`
	tail := []byte(`istory"}]},{"role":"user","content":[{"type":"text","text":"newest prompt"}]}],` +
		`"metadata":{"user_id":"{\"session_id\":\"a0734688-4c4c-44c8-8310-df2579382eda\"}"},"stream":true}`)
	res, err := d.Extract(ExtractionInput{
		URL: "https://api.anthropic.com/v1/messages", Method: "POST", Host: "api.anthropic.com",
		RequestBody: []byte(head), RequestBodyTail: tail,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Messages) == 0 {
		t.Fatal("no messages salvaged into ExtractionResult")
	}
	if got := res.Messages[len(res.Messages)-1].Content[0].Text; got != "newest prompt" {
		t.Errorf("newest turn = %q, want %q", got, "newest prompt")
	}
	if res.MessageCount != len(res.Messages) {
		t.Errorf("MessageCount = %d, want %d (the salvaged lower bound)", res.MessageCount, len(res.Messages))
	}
}

// Conversation CONTENT must never out-rank metadata as the session identity.
//
// Observed on real traffic, not hypothetical: a Go test fixture containing the
// literal text `…_session_2222…` was sent as ordinary conversation content, and
// because the bare `session_<uuid>` pattern was tried FIRST, 42 calls across
// three fabricated ids were keyed to the fixture — while the real session's
// escaped `\"session_id\"` token sat in the very same tail. Claude Code sends
// metadata.user_id as a JSON-ENCODED STRING, so the escaped form is the one that
// actually arrives.
func TestExtractSessionIDFromRaw_MetadataBeatsContent(t *testing.T) {
	const real = "fb2d8ed9-8d80-430b-b823-be530ff15a27"
	const forged = "22222222-2222-2222-2222-222222222222"

	// The real-world shape: forged-looking text early (in a message), the real id
	// late (in metadata), escaped because user_id is a JSON-encoded string.
	body := `{"messages":[{"role":"user","content":"see fixture user_x_account_y_session_` + forged + ` here"}],` +
		`"metadata":{"user_id":"{\"session_id\":\"` + real + `\"}"},"stream":true}`
	if got := sessionIDFromBodyEnd(body); got != real {
		t.Errorf("content beat metadata: got %q, want the metadata id %q", got, real)
	}

	// Plain (unescaped) metadata form, same precedence.
	body = `{"messages":[{"role":"user","content":"session_` + forged + `"}],"metadata":{"session_id":"` + real + `"}}`
	if got := sessionIDFromBodyEnd(body); got != real {
		t.Errorf("unescaped metadata must win: got %q, want %q", got, real)
	}

	// Legacy bare form is still honored when it is the ONLY thing present — that
	// is the format the pattern exists for.
	if got := sessionIDFromBodyEnd(`{"metadata":{"user_id":"user_h_account_a_session_` + real + `"}}`); got != real {
		t.Errorf("legacy bare form must still resolve: got %q", got)
	}

	// Two bare matches and no anchored one: the RIGHTMOST wins, because metadata
	// trails the messages it describes.
	if got := sessionIDFromBodyEnd(`{"messages":["session_` + forged + `"],"metadata":{"user_id":"user_h_account_a_session_` + real + `"}}`); got != real {
		t.Errorf("rightmost bare match must win: got %q, want %q", got, real)
	}

	if got := sessionIDFromBodyEnd(`{"messages":["nothing here"]}`); got != "" {
		t.Errorf("no id present must yield empty, got %q", got)
	}
}

// Position is the rule a determined forger cannot satisfy: content lives in
// `messages`, which the client writes BEFORE `metadata`, so an imposter cannot
// make itself the last thing in the request. Ordering alone does not cover this
// — when the real token is absent (its bytes fell outside the captured window),
// ordering has nothing to prefer and the imposter would win by default.
func TestSessionIDFromBodyEnd_PositionBeatsForgeryWhenRealIDIsAbsent(t *testing.T) {
	const forged = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	const real = "fb2d8ed9-8d80-430b-b823-be530ff15a27"
	filler := strings.Repeat("x", sessionIDEndWindow*2) // pushes content out of the window

	// A pasted log deep in the messages, no real metadata captured at all. The
	// bare prose form must NOT be honored from outside the window.
	body := `{"messages":["here is a log: user_h_account_a_session_` + forged + `"` + filler + `"]}`
	if got := sessionIDFromBodyEnd(body); got != "" {
		t.Errorf("a bare match far from the end must not be trusted, got %q", got)
	}

	// Same shape, but the real metadata IS where metadata belongs: it wins, and
	// the distance between them is far larger than any ordering tie-break.
	body = `{"messages":["log: session_` + forged + `"` + filler + `"],"metadata":{"user_id":"{\"session_id\":\"` + real + `\"}"}}`
	if got := sessionIDFromBodyEnd(body); got != real {
		t.Errorf("metadata at the end must win over distant content, got %q", got)
	}

	// The anchored form is still honored from outside the window — the fallback
	// for clients whose metadata sits further back than the measured 294 bytes.
	body = `{"metadata":{"session_id":"` + real + `"}` + filler + `}`
	if got := sessionIDFromBodyEnd(body); got != real {
		t.Errorf("anchored form must still resolve outside the window, got %q", got)
	}
}

// The truncated HEAD is not the body's end — its last bytes are an arbitrary cut
// point inside a message — so no positional evidence exists there and the bare
// prose form must not be honored at all.
func TestSessionIDFromFragment_RejectsBareProseForm(t *testing.T) {
	const forged = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	const real = "fb2d8ed9-8d80-430b-b823-be530ff15a27"

	if got := sessionIDFromFragment(`{"messages":["chat about session_` + forged + ` today"`); got != "" {
		t.Errorf("a bare match in a mid-body fragment must not be trusted, got %q", got)
	}
	// An anchored match in the head is still accepted: a client that writes
	// metadata early is the one case where the head legitimately carries it.
	if got := sessionIDFromFragment(`{"metadata":{"session_id":"` + real + `"},"messages":["...`); got != real {
		t.Errorf("anchored form in the head must resolve, got %q", got)
	}
}

// TestSalvageTailMessages_RejectsToolSchemaDecoy is the P2 case the rightmost-']'
// rule gets wrong on its own: the real messages array closes FIRST, and a
// message-shaped `default` inside a tool's input_schema closes LAST. Picking the
// rightmost chain hands back tool-definition data as the newest turn — dropping
// the real prompt and feeding schema text into content search and flag matching.
// The real array is a direct member of the request object; the decoy is nested
// several levels deeper, which is what has to break the tie.
func TestSalvageTailMessages_RejectsToolSchemaDecoy(t *testing.T) {
	tail := []byte(`ory"}]},` +
		`{"role":"user","content":[{"type":"text","text":"real newest prompt"}]}],` +
		`"tools":[{"name":"replay","input_schema":{"type":"object","properties":` +
		`{"messages":{"type":"array","default":` +
		`[{"role":"user","content":"schema default decoy"}]` +
		`}}}}],` +
		`"metadata":{"user_id":"u"},"stream":true}`)
	msgs := salvageTailMessages(tail)
	if len(msgs) == 0 {
		t.Fatal("salvaged nothing")
	}
	last := msgs[len(msgs)-1]
	if got := last.Content[0].Text; got != "real newest prompt" {
		t.Errorf("salvaged newest turn = %q, want %q (tool-schema default must not win)", got, "real newest prompt")
	}
	for _, m := range msgs {
		for _, c := range m.Content {
			if c.Text == "schema default decoy" {
				t.Errorf("tool-schema default leaked into salvaged messages")
			}
		}
	}
}

// A tail that does NOT end a complete document (the body was cut off mid-flight)
// makes the absolute-depth reading meaningless, so the depth-1 preference must
// step aside rather than reject every candidate. The shallowest-candidate
// fallback still has to beat the tool-schema decoy — losing the newest turn
// because the body was truncated would be a worse outcome than the bug this
// whole rule exists to fix.
func TestSalvageTailMessages_TruncatedTailFallsBackToShallowest(t *testing.T) {
	tail := []byte(`ory"}]},` +
		`{"role":"user","content":[{"type":"text","text":"real newest prompt"}]}],` +
		`"tools":[{"name":"replay","input_schema":{"type":"object","properties":` +
		`{"messages":{"type":"array","default":` +
		`[{"role":"user","content":"schema default decoy"}]` +
		`}}}}],` +
		`"metadata":{"user_id":"cut off mid-`) // no closing '}': body ended early
	if tailClosesDocument(tail) {
		t.Fatal("fixture must not close the document, or it tests the wrong branch")
	}
	msgs := salvageTailMessages(tail)
	if len(msgs) == 0 {
		t.Fatal("a truncated tail must still salvage its best chain, not nothing")
	}
	last := msgs[len(msgs)-1]
	if got := last.Content[0].Text; got != "real newest prompt" {
		t.Errorf("fallback salvaged %q, want %q", got, "real newest prompt")
	}
}

// tailClosesDocument gates the absolute reading, so pin its edges: trailing
// whitespace after the root '}' is still a closed document; anything else is not.
func TestTailClosesDocument(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want bool
	}{
		{"plain close", `{"a":1}`, true},
		{"trailing newline", "{\"a\":1}\n", true},
		{"trailing spaces and CRLF", "{\"a\":1}  \r\n", true},
		{"cut mid-string", `{"a":"unfinis`, false},
		{"trailing garbage", `{"a":1}x`, false},
		{"array close", `[1,2]`, false},
		{"empty", "", false},
		{"whitespace only", "   \n", false},
	} {
		if got := tailClosesDocument([]byte(tc.in)); got != tc.want {
			t.Errorf("%s: tailClosesDocument(%q) = %v, want %v", tc.name, tc.in, got, tc.want)
		}
	}
}

// The case only a FILTER can catch: a well-formed tail in which the real
// messages array never closes, because it closed before the tail window began.
// A tools block larger than the tail budget does this. Every candidate is then
// a look-alike, and the old rightmost rule published tool-schema text as the
// user's newest prompt — into the transcript, the content-search index, and
// content-flag matching. Recovering nothing is the correct answer; threading is
// unaffected because the session id comes from sessionIDFromBodyEnd.
func TestSalvageTailMessages_WellFormedTailOfOnlyDecoysRecoversNothing(t *testing.T) {
	tail := []byte(`"type":"object","properties":` +
		`{"messages":{"type":"array","default":` +
		`[{"role":"user","content":"schema default decoy"}]` +
		`}}}}],` +
		`"metadata":{"user_id":"u"},"stream":true}`)
	if !tailClosesDocument(tail) {
		t.Fatal("fixture must close the document, or it tests the wrong branch")
	}
	if msgs := salvageTailMessages(tail); len(msgs) != 0 {
		t.Errorf("salvaged %d message(s) from a tail holding only look-alikes: %+v", len(msgs), msgs)
	}
}

// A tool_result is the substance of an agentic turn and is indexed for content
// search, so it is bounded at MaxToolResult (not the old 500 bytes) and cut on a
// rune boundary — a raw byte slice could store invalid UTF-8.
func TestParseContentBlock_ToolResultBudget(t *testing.T) {
	long := strings.Repeat("r", MaxToolResult+1000)
	cb := parseContentBlock(map[string]any{"type": "tool_result", "content": long})
	if len(cb.Content) <= 500 {
		t.Errorf("tool_result kept %d bytes, want the full MaxToolResult budget", len(cb.Content))
	}
	if len(cb.Content) > MaxToolResult+len("…") {
		t.Errorf("tool_result kept %d bytes, want <= MaxToolResult", len(cb.Content))
	}

	// Multibyte content must not be cut mid-rune.
	cb = parseContentBlock(map[string]any{"type": "tool_result", "content": strings.Repeat("é", MaxToolResult)})
	if !utf8.ValidString(cb.Content) {
		t.Error("tool_result cut produced invalid UTF-8")
	}

	// The array form takes the same budget as the string form.
	blocks := []any{map[string]any{"type": "text", "text": long}}
	cb = parseContentBlock(map[string]any{"type": "tool_result", "content": blocks})
	if len(cb.Content) <= 500 || len(cb.Content) > MaxToolResult+len("…") {
		t.Errorf("array tool_result kept %d bytes, want the same budget as the string form", len(cb.Content))
	}
}

// Claude Code injects its own system-reminder messages INLINE in the messages
// array, several per turn. The chain decoder stops at the first member it will
// not take, so refusing role "system" did not cost one message — it aborted the
// whole chain and the call salvaged nothing. On a real capture that meant 248
// over-cap calls recovering 0 of the 34 message objects sitting in their tails,
// so every user prompt after the conversation outgrew the capture cap was
// missing from the transcript while the assistant's replies, parsed from the
// response, kept appearing. The full-body parse passes every role through, and
// the salvage has to agree with it.
func TestSalvageTailMessages_InlineSystemMessageDoesNotAbortTheChain(t *testing.T) {
	tail := []byte(`ory text"}]},` +
		`{"role":"user","content":[{"type":"text","text":"first prompt"}]},` +
		`{"role":"system","content":"<system-reminder>budget</system-reminder>"},` +
		`{"role":"assistant","content":[{"type":"text","text":"working on it"}]},` +
		`{"role":"system","content":[{"type":"text","text":"<system-reminder>more</system-reminder>"}]},` +
		`{"role":"user","content":[{"type":"text","text":"now fix the bug"}]}],` +
		`"system":[{"type":"text","text":"You are..."}],"tools":[{"name":"Bash"}],` +
		`"metadata":{"user_id":"{\"session_id\":\"a0734688-4c4c-44c8-8310-df2579382eda\"}"},"stream":true}`)
	msgs := salvageTailMessages(tail)
	if len(msgs) != 5 {
		t.Fatalf("salvaged %d messages, want 5 (the reminders included)", len(msgs))
	}
	var roles []string
	for _, m := range msgs {
		roles = append(roles, m.Role)
	}
	want := []string{"user", "system", "assistant", "system", "user"}
	for i := range want {
		if roles[i] != want[i] {
			t.Fatalf("roles = %v, want %v", roles, want)
		}
	}
	// The point of the whole exercise: the newest human turn survives.
	if got := msgs[len(msgs)-1].Content[0].Text; got != "now fix the bug" {
		t.Errorf("newest user turn = %q, want %q", got, "now fix the bug")
	}
	if msgs[1].RawContent != "<system-reminder>budget</system-reminder>" {
		t.Errorf("string-content reminder not carried: %q", msgs[1].RawContent)
	}
}

// The allowlist still is one: a role this wire format never uses breaks the
// chain, because the salvage reads ambiguous bytes and a tool-schema look-alike
// must not walk into the transcript.
func TestSalvageTailMessages_UnknownRoleStillBreaksTheChain(t *testing.T) {
	tail := []byte(`ory text"}]},` +
		`{"role":"tool","content":[{"type":"text","text":"not a message"}]},` +
		`{"role":"user","content":[{"type":"text","text":"real turn"}]}],"tools":[]}`)
	msgs := salvageTailMessages(tail)
	if len(msgs) != 1 || msgs[0].Content[0].Text != "real turn" {
		t.Fatalf("want only the real turn, got %+v", msgs)
	}
}

// hdr is a one-header http.Header, for the session-id header cases below.
func hdr(name, value string) http.Header {
	h := http.Header{}
	h.Set(name, value)
	return h
}

// Claude Code declares the conversation it is continuing in a header, and that
// beats anything dug out of the body. The body-derived id survives only while
// the tail is captured — on one real conversation 881 of 981 calls were
// truncated, and the id lives in metadata at the very end — whereas the header
// was on all 981 and a relay forwards it untouched.
func TestAnthropicSessionID_HeaderPreferredOverBody(t *testing.T) {
	d := &AnthropicDissector{}
	const fromHeader = "abc2a5dd-726b-4afe-8a9e-b8229e0b2652"
	body := `{"model":"claude-fable-5","messages":[{"role":"user","content":"hi"}],` +
		`"metadata":{"user_id":"{\"session_id\":\"a0734688-4c4c-44c8-8310-df2579382eda\"}"},"stream":true}`
	res, err := d.Extract(ExtractionInput{
		URL: "https://api.anthropic.com/v1/messages", Method: "POST", Host: "api.anthropic.com",
		RequestBody: []byte(body), RequestCT: "application/json",
		RequestHeaders: hdr("X-Claude-Code-Session-Id", fromHeader),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.SessionID != fromHeader {
		t.Errorf("SessionID = %q, want the header's %q", res.SessionID, fromHeader)
	}
}

// The case the header exists for: the body was cut at the capture cap AND no
// tail came with it, so metadata is simply gone. Before this, such a call
// threaded by process tag instead and showed up as a separate conversation.
func TestAnthropicSessionID_HeaderSurvivesTruncationWithNoTail(t *testing.T) {
	d := &AnthropicDissector{}
	const fromHeader = "abc2a5dd-726b-4afe-8a9e-b8229e0b2652"
	head := `{"model":"claude-fable-5","messages":[{"role":"user","content":[{"type":"text","text":"a very long conversa`
	res, err := d.Extract(ExtractionInput{
		URL: "https://api.anthropic.com/v1/messages?beta=true", Method: "POST", Host: "api.anthropic.com",
		RequestBody: []byte(head), RequestCT: "application/json",
		RequestHeaders: hdr("X-Claude-Code-Session-Id", fromHeader),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.SessionID != fromHeader {
		t.Errorf("SessionID = %q, want %q", res.SessionID, fromHeader)
	}
}

// Precedence over the weakest body evidence: a bare `session_<uuid>` in the
// trailing window is sessionIDFromBodyEnd's last resort, and it is a guess
// from bytes that also carry the conversation's own text. The header is the
// client saying which conversation this is, so it wins.
func TestAnthropicSessionID_HeaderBeatsTheBareTailPattern(t *testing.T) {
	d := &AnthropicDissector{}
	const fromHeader = "abc2a5dd-726b-4afe-8a9e-b8229e0b2652"
	head := `{"model":"claude-fable-5","messages":[{"role":"user","content":[{"type":"text","text":"a very long conversa`
	tail := `more history"}]}],"max_tokens":64000,"user_id":"user_abc_account_x_session_11111111-2222-3333-4444-555555555555","stream":true}`
	in := ExtractionInput{
		URL: "https://api.anthropic.com/v1/messages?beta=true", Method: "POST", Host: "api.anthropic.com",
		RequestBody: []byte(head), RequestBodyTail: []byte(tail), RequestCT: "application/json",
	}
	// Without a header the bare tail pattern is what there is.
	res, err := d.Extract(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.SessionID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("without a header SessionID = %q, want the tail's legacy match", res.SessionID)
	}
	// With one, it is not consulted.
	in.RequestHeaders = hdr("X-Claude-Code-Session-Id", fromHeader)
	res, err = d.Extract(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.SessionID != fromHeader {
		t.Errorf("SessionID = %q, want the header's %q", res.SessionID, fromHeader)
	}
}

// A header is client-supplied, so a malformed one must fall through to the
// body rather than become a conversation of its own.
func TestAnthropicSessionID_MalformedHeaderFallsThrough(t *testing.T) {
	d := &AnthropicDissector{}
	body := `{"model":"claude-fable-5","messages":[{"role":"user","content":"hi"}],` +
		`"metadata":{"user_id":"{\"session_id\":\"a0734688-4c4c-44c8-8310-df2579382eda\"}"},"stream":true}`
	for _, bad := range []string{"", "not-a-uuid", "  ", "abc2a5dd-726b-4afe-8a9e-b8229e0b2652-extra"} {
		in := ExtractionInput{
			URL: "https://api.anthropic.com/v1/messages", Method: "POST", Host: "api.anthropic.com",
			RequestBody: []byte(body), RequestCT: "application/json",
		}
		if bad != "" {
			in.RequestHeaders = hdr("X-Claude-Code-Session-Id", bad)
		}
		res, err := d.Extract(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.SessionID != "a0734688-4c4c-44c8-8310-df2579382eda" {
			t.Errorf("header %q: SessionID = %q, want the body's id", bad, res.SessionID)
		}
	}
}

// A stored header map does not always arrive canonicalised —
// conversation_assembler's parseHeadersJSON casts the decoded JSON straight to
// http.Header — so http.Header.Get, which canonicalises the lookup key and
// then indexes the map, silently misses. The lookup has to be case-insensitive.
func TestAnthropicSessionID_HeaderLookupIsCaseInsensitive(t *testing.T) {
	d := &AnthropicDissector{}
	const want = "abc2a5dd-726b-4afe-8a9e-b8229e0b2652"
	body := `{"model":"claude-fable-5","messages":[{"role":"user","content":"hi"}],"stream":true}`
	for _, name := range []string{"x-claude-code-session-id", "X-CLAUDE-CODE-SESSION-ID", "X-Claude-Code-Session-Id"} {
		// Built the way the assembler builds it: a raw cast, no canonicalisation.
		raw := http.Header(map[string][]string{name: {want}})
		res, err := d.Extract(ExtractionInput{
			URL: "https://api.anthropic.com/v1/messages", Method: "POST", Host: "api.anthropic.com",
			RequestBody: []byte(body), RequestCT: "application/json", RequestHeaders: raw,
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.SessionID != want {
			t.Errorf("header spelled %q: SessionID = %q, want %q", name, res.SessionID, want)
		}
	}
}

// 36 legal characters is not a UUID. The value becomes a grouping key, so
// anything that is not shaped like one falls through to the body.
func TestAnthropicSessionID_HeaderMustLookLikeAUUID(t *testing.T) {
	d := &AnthropicDissector{}
	body := `{"model":"claude-fable-5","messages":[{"role":"user","content":"hi"}],` +
		`"metadata":{"user_id":"{\"session_id\":\"a0734688-4c4c-44c8-8310-df2579382eda\"}"},"stream":true}`
	for _, bad := range []string{
		"------------------------------------", // 36 dashes
		"abc2a5dd726b4afe8a9eb8229e0b2652aaaa", // 36 hex, no dashes
		"abc2a5dd-726b-4afe-8a9e-b8229e0b265",  // one short
		"zzz2a5dd-726b-4afe-8a9e-b8229e0b2652", // not hex
	} {
		res, err := d.Extract(ExtractionInput{
			URL: "https://api.anthropic.com/v1/messages", Method: "POST", Host: "api.anthropic.com",
			RequestBody: []byte(body), RequestCT: "application/json",
			RequestHeaders: hdr("X-Claude-Code-Session-Id", bad),
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.SessionID != "a0734688-4c4c-44c8-8310-df2579382eda" {
			t.Errorf("header %q: SessionID = %q, want the body's id", bad, res.SessionID)
		}
	}
}
