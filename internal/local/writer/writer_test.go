package writer

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

var t0 = time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)

func setup(t *testing.T, opt Options) (*store.Store, *Writer) {
	t.Helper()
	dir := t.TempDir()
	k, err := seal.LoadOrCreateFileKey(filepath.Join(dir, "k"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "store"), store.Options{Keys: seal.NewKeyring(k), Location: time.UTC})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if opt.Now == nil {
		opt.Now = func() time.Time { return t0 }
	}
	opt.PruneInterval = -1
	opt.OnError = func(err error) { t.Errorf("writer error: %v", err) }
	w, err := New(st, opt)
	if err != nil {
		t.Fatal(err)
	}
	return st, w
}

func run(w *Writer) func() {
	ctx, cancel := context.WithCancel(context.Background())
	go w.Run(ctx)
	return func() { w.Close(); cancel() }
}

func netFrame(i int) endpointwire.NetEventFrame {
	return endpointwire.NetEventFrame{
		TS: t0.UnixMilli() + int64(i), Kind: "net", SessionID: "b:1:1",
		Payload: endpointwire.NetEventPayload{
			DestIP: "1.1.1.1", DestPort: 443, Domain: "api.anthropic.com", Protocol: "tcp",
			BytesIn: 10, BytesOut: 5, Result: "observe", Phase: "close",
		},
	}
}

func TestFramesReachTheStore(t *testing.T) {
	st, w := setup(t, Options{NoDissect: true})
	stop := run(w)
	for i := 0; i < 2500; i++ { // crosses the 1000-row batch size
		w.Net(netFrame(i))
	}
	w.Fs(endpointwire.FsEventFrame{
		TS: t0.UnixMilli(), SessionID: "b:2:1",
		Payload: endpointwire.FsEventPayload{Path: "/Users/me/p/main.go", Op: "write", Result: "observe"},
	})
	stop()
	s := w.Stats()
	if s.Written != 2501 || s.Dropped != 0 || s.Failed != 0 || s.Batches < 3 {
		t.Fatalf("stats = %+v", s)
	}
	net, _, _ := st.Net(store.Query{Limit: 5000})
	fs, _, _ := st.Fs(store.Query{})
	if len(net) != 2500 || len(fs) != 1 || fs[0].Path != "/Users/me/p/main.go" {
		t.Fatalf("net=%d fs=%+v", len(net), fs)
	}
}

func TestQueueFullDrops(t *testing.T) {
	_, w := setup(t, Options{QueueSize: 3, NoDissect: true})
	// Run not started: the queue fills and the rest is dropped, not blocked.
	for i := 0; i < 10; i++ {
		w.Net(netFrame(i))
	}
	if d := w.Stats().Dropped; d != 7 {
		t.Fatalf("dropped = %d, want 7", d)
	}
	stop := run(w)
	stop()
	if s := w.Stats(); s.Written != 3 {
		t.Fatalf("written = %d, want 3", s.Written)
	}
	if w.Net(netFrame(99)) {
		t.Fatal("accepted a frame after Close")
	}
}

func TestHTTPIsRedacted(t *testing.T) {
	st, w := setup(t, Options{NoDissect: true})
	stop := run(w)
	w.HTTP(endpointwire.HTTPTxnFrame{TS: t0.UnixMilli(), SessionID: "b:3:1", Payload: endpointwire.HTTPTxnPayload{
		Method: "GET", Host: "generativelanguage.googleapis.com", URI: "/v1/models?key=AIzaSECRETKEY&alt=json", StatusCode: 200,
		RequestHeaders:  map[string][]string{"X-Api-Key": {"sk-live-123"}, "Accept": {"*/*"}},
		ResponseHeaders: map[string][]string{"Set-Cookie": {"sid=abc"}},
		ResponseBody:    []byte(`{"models":[]}`),
	}})
	stop()
	evs, _, err := st.HTTP(store.Query{})
	if err != nil || len(evs) != 1 {
		t.Fatalf("http = %v, %v", evs, err)
	}
	if strings.Contains(evs[0].URI, "AIzaSECRETKEY") || !strings.Contains(evs[0].URI, "key=[redacted:13]&alt=json") {
		t.Fatalf("URI = %q", evs[0].URI)
	}
	c, err := st.HTTPContent(evs[0].Ref)
	if err != nil {
		t.Fatal(err)
	}
	if c.RequestHeaders["X-Api-Key"][0] != "[redacted:11]" || c.RequestHeaders["Accept"][0] != "*/*" ||
		c.ResponseHeaders["Set-Cookie"][0] != "[redacted:7]" {
		t.Fatalf("headers = %+v / %+v", c.RequestHeaders, c.ResponseHeaders)
	}
	if string(c.ResponseBody) != `{"models":[]}` {
		t.Fatalf("body = %q", c.ResponseBody)
	}
}

func anthropicFrame(text string) endpointwire.HTTPTxnFrame {
	body := `{"model":"claude-fable-5","messages":[{"role":"user","content":[{"type":"text","text":"` + text + `"}]}],` +
		`"metadata":{"user_id":"{\"session_id\":\"conv-w-1\"}"},"stream":true}`
	sse := "event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"on it"}}` + "\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	return endpointwire.HTTPTxnFrame{TS: t0.UnixMilli(), SessionID: "b:4:1", Payload: endpointwire.HTTPTxnPayload{
		Method: "POST", Host: "api.anthropic.com", URI: "/v1/messages", StatusCode: 200,
		RequestHeaders:  map[string][]string{"Content-Type": {"application/json"}, "Anthropic-Version": {"2023-06-01"}},
		ResponseHeaders: map[string][]string{"Content-Type": {"text/event-stream"}},
		RequestBody:     []byte(body), ResponseBody: []byte(sse),
	}}
}

// M13: the queue is bounded by bytes too: large bodies cannot pile up
// tens of GiB within the frame count.
func TestQueueBytesDrops(t *testing.T) {
	_, w := setup(t, Options{QueueBytes: 3 << 20, NoDissect: true})
	big := func() endpointwire.HTTPTxnFrame {
		f := anthropicFrame("x")
		f.Payload.ResponseBody = make([]byte, 1<<20)
		return f
	}
	// Run not started: two 1 MiB frames fit, the rest is dropped.
	for i := 0; i < 5; i++ {
		w.HTTP(big())
	}
	if d := w.Stats().Dropped; d != 3 {
		t.Fatalf("dropped = %d, want 3", d)
	}
	w.Net(netFrame(0)) // small frames still fit
	if d := w.Stats().Dropped; d != 3 {
		t.Fatalf("small frame dropped (%d)", d)
	}
	stop := run(w)
	stop()
	if s := w.Stats(); s.Written != 3 {
		t.Fatalf("written = %d, want 3", s.Written)
	}
	if q := w.queued.Load(); q != 0 {
		t.Fatalf("queued bytes after drain = %d", q)
	}
}

// A clear frame without dissection (older extension) is dissected here.
func TestDissectsClearFrames(t *testing.T) {
	st, w := setup(t, Options{})
	s := st.Settings()
	s.ConversationSearch = true
	if err := st.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	stop := run(w)
	w.HTTP(anthropicFrame("please fix the flaky test"))
	stop()
	convs, err := st.Conversations(store.Query{})
	if err != nil || len(convs) != 1 || convs[0].Provider == "" {
		t.Fatalf("conversations = %+v, %v", convs, err)
	}
	calls, err := st.ConversationCalls(convs[0].ConversationID, store.Query{}, true)
	if err != nil || len(calls) != 1 || !bytes.Contains(calls[0].Turns, []byte("flaky test")) {
		t.Fatalf("calls = %+v, %v", calls, err)
	}
	hits, err := st.Search("flaky", store.Query{})
	if err != nil || len(hits) != 1 {
		t.Fatalf("search = %+v, %v", hits, err)
	}
}

// A frame the extension already dissected keeps that result.
func TestKeepsWireDissection(t *testing.T) {
	st, w := setup(t, Options{})
	turns, _ := json.Marshal([]map[string]string{{"role": "user", "text": "from the wire"}})
	f := anthropicFrame("ignored")
	f.Payload.Dissected = &endpointwire.Dissected{Provider: "anthropic", ConversationID: "wire-conv", Model: "m", Turns: turns}
	stop := run(w)
	w.HTTP(f)
	stop()
	calls, err := st.ConversationCalls("wire-conv", store.Query{}, true)
	if err != nil || len(calls) != 1 || !bytes.Contains(calls[0].Turns, []byte("from the wire")) {
		t.Fatalf("calls = %+v, %v", calls, err)
	}
}

// A side call of the program (Codex's thread title request) is stored as a
// call, but it makes no conversation of its own.
func TestSideCallIsNoConversation(t *testing.T) {
	st, w := setup(t, Options{})
	f := anthropicFrame("ignored")
	f.Payload.Dissected = &endpointwire.Dissected{Provider: "openai", ConversationID: "title-conv", Model: "gpt-5.6-luna", Ephemeral: true, InputTokens: 6000, OutputTokens: 20}
	stop := run(w)
	w.HTTP(f)
	stop()
	convs, err := st.Conversations(store.Query{})
	if err != nil || len(convs) != 0 {
		t.Fatalf("conversations = %+v, %v", convs, err)
	}
	if calls, err := st.ConversationCalls("title-conv", store.Query{}, false); err != nil || len(calls) != 0 {
		t.Fatalf("calls of the title id = %+v, %v", calls, err)
	}
	if conversationOf("c", false) != "c" || conversationOf("c", true) != "" {
		t.Fatal("conversationOf")
	}
}

func TestDayChangeClosesTheOldDay(t *testing.T) {
	var now atomic.Int64
	now.Store(t0.UnixMilli())
	clock := func() time.Time { return time.UnixMilli(now.Load()).UTC() }
	st, w := setup(t, Options{NoDissect: true, FlushInterval: 10 * time.Millisecond, Now: clock})
	stop := run(w)
	w.Net(netFrame(0))
	time.Sleep(50 * time.Millisecond)
	now.Store(t0.Add(24 * time.Hour).UnixMilli())
	f := netFrame(1)
	f.TS = now.Load()
	w.Net(f)
	time.Sleep(50 * time.Millisecond)
	stop()
	days, _ := st.Days()
	if len(days) != 2 {
		t.Fatalf("days = %v", days)
	}
	if got, _, _ := st.Net(store.Query{}); len(got) != 2 {
		t.Fatalf("rows = %d", len(got))
	}
}

// The local outcome from the tag is what the local store keeps.
func TestWithLocal(t *testing.T) {
	if r, rule := withLocal(nil, "observe"); r != "observe" || rule != "" {
		t.Fatalf("no tag: %q %q", r, rule)
	}
	tag := &endpointwire.LocalTag{Profile: "p"}
	if r, rule := withLocal(tag, "observe"); r != "observe" || rule != "" {
		t.Fatalf("no local result: %q %q", r, rule)
	}
	tag.Result, tag.Rule = "deny", "local:p/0"
	if r, rule := withLocal(tag, "observe"); r != "deny" || rule != `{"origin":"local","ref":"local:p/0"}` {
		t.Fatalf("local deny: %q %q", r, rule)
	}
}

// A process identity is stored with its arguments redacted, and joins the
// frames of its session.
func TestProcIsRedacted(t *testing.T) {
	st, w := setup(t, Options{NoDissect: true})
	stop := run(w)
	w.Net(netFrame(0))
	if !w.Proc(procinfo.Info{
		Session: "b:1:1", TS: t0.UnixMilli(), PID: 1, UID: 501, Path: "/usr/bin/gh",
		Args: []string{"gh", "auth", "--with-token", "ghp_0123456789abcdefghijklmnopqrstuvwxyz"}, Started: true,
	}) {
		t.Fatal("dropped")
	}
	stop()
	rows, total, err := st.Processes(store.ListQuery{})
	if err != nil || total != 1 {
		t.Fatal(total, err)
	}
	r := rows[0]
	want := []string{"gh", "auth", "--with-token", "[redacted:40]"}
	if r.Name != "gh" || r.Flows != 1 || strings.Join(r.Args, " ") != strings.Join(want, " ") || r.Signature != procinfo.SigUnknown {
		t.Fatalf("%+v", r)
	}
}
