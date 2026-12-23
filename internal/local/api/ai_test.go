package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// aiEnv serves the handler every platform uses.
type aiEnv struct {
	srv    *Server
	st     *store.Store
	locked atomic.Bool
	now    time.Time
	// tokens are the run tokens of the runs call created: call adds a run's token to its updates.
	tokens map[int64]string
}

func newAIEnv(t *testing.T) *aiEnv {
	t.Helper()
	dir := t.TempDir()
	k, err := seal.LoadOrCreateFileKey(filepath.Join(dir, "k"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "store"), store.Options{Keys: seal.NewKeyring(k)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := &aiEnv{st: st, now: time.Now()}
	e.srv, err = NewServer(Config{
		Store: st,
		Unlock: func(context.Context) error {
			if e.locked.Load() {
				return errors.New("user did not confirm")
			}
			return nil
		},
		Now: func() time.Time { return e.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func agentHeader(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

type reply struct {
	code int
	body string
}

func (r reply) errCode() string {
	var e Error
	_ = json.Unmarshal([]byte(r.body), &e)
	return e.Code
}

// call sends a request; hdr nil = the app, else an AI request with these
// extra headers. As the app and the helper do, it gets an app ticket for a
// run with trigger app (from the app's route), keeps the run token a create
// returns, and sends it with that run's updates. callRaw does none of it.
func (e *aiEnv) call(method, path string, body any, hdr map[string]string) reply {
	if in, ok := body.(AIRunCreate); ok && in.Trigger == "app" && in.AppTicket == "" && hdr != nil {
		var tk AIAppTicket
		if r := e.callRaw("POST", "/v1/ai/app-ticket", nil, nil); r.code == 200 {
			_ = json.Unmarshal([]byte(r.body), &tk)
		}
		in.AppTicket = tk.Ticket
		body = in
	}
	if in, ok := body.(AIRunPatch); ok && in.RunToken == "" && method == "PUT" {
		var id int64
		if _, err := fmt.Sscanf(path, "/v1/ai/runs/%d", &id); err == nil {
			in.RunToken = e.tokens[id]
			body = in
		}
	}
	r := e.callRaw(method, path, body, hdr)
	if method == "POST" && path == "/v1/ai/runs" && r.code == 201 {
		var c AIRunCreated
		if json.Unmarshal([]byte(r.body), &c) == nil {
			if e.tokens == nil {
				e.tokens = map[int64]string{}
			}
			e.tokens[c.ID] = c.RunToken
		}
	}
	return r
}

// callRaw sends a request as it is.
func (e *aiEnv) callRaw(method, path string, body any, hdr map[string]string) reply {
	var s string
	if body != nil {
		b, _ := json.Marshal(body)
		s = string(b)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(s))
	if hdr != nil {
		req.Header.Set(HeaderClient, "ai")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
	}
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	return reply{rec.Code, rec.Body.String()}
}

func (e *aiEnv) setAI(t *testing.T, access, content bool, tokenCap int64) {
	t.Helper()
	st := e.st.Settings()
	st.AIAccess, st.AIContent, st.AIMonthlyTokenCap = access, content, tokenCap
	if err := e.st.SetSettings(st); err != nil {
		t.Fatal(err)
	}
}

func (e *aiEnv) calls(t *testing.T) []store.AICall {
	t.Helper()
	r := e.call("GET", "/v1/ai/calls?limit=1000", nil, nil)
	var p Page[store.AICall]
	if r.code != 200 || json.Unmarshal([]byte(r.body), &p) != nil {
		t.Fatalf("calls: %d %s", r.code, r.body)
	}
	return p.Items
}

// aiHdr marks an AI request with no agent or tool header.
var aiHdr = map[string]string{}

func TestAIGating(t *testing.T) {
	e := newAIEnv(t)
	if err := e.st.Write(&store.Batch{HTTP: []store.HTTPRow{{
		TS: e.now.UnixMilli(), Session: "s", Method: "GET", Host: "h", URI: "/",
		Content: &store.HTTPContent{ResponseBody: []byte("secret")},
	}}}); err != nil {
		t.Fatal(err)
	}
	content := fmt.Sprintf("/v1/http/%s/1/content", e.st.DayOf(e.now.UnixMilli()))
	contentRoutes := []string{content, "/v1/conversations/c1", "/v1/search?q=x"}

	// The app is not affected by the switches.
	if r := e.call("GET", "/v1/status", nil, nil); r.code != 200 {
		t.Fatalf("app status: %d", r.code)
	}

	// ai_access off: every AI request, allowed route or not.
	for _, p := range []string{"/v1/status", "/v1/events/stream", content} {
		if r := e.call("GET", p, nil, aiHdr); r.code != 403 || r.errCode() != "ai_off" {
			t.Fatalf("off %s: %d %s", p, r.code, r.body)
		}
	}
	if r := e.call("POST", "/v1/ai/runs", AIRunCreate{Prompt: "p"}, aiHdr); r.code != 403 || r.errCode() != "ai_off" {
		t.Fatalf("off create run: %d %s", r.code, r.body)
	}

	// Access on: routes outside the allowlist.
	e.setAI(t, true, false, 0)
	for _, mp := range [][2]string{
		{"GET", "/v1/events/stream"},
		{"PUT", "/v1/settings"},
		{"PUT", "/v1/profiles"},
		{"PUT", "/v1/capture"},
		{"POST", "/v1/capture/app"},
		{"POST", "/v1/lock"},
		{"GET", "/v1/audit/export?day=2026-11-23"},
		{"GET", "/v1/ai/calls"},
		{"GET", "/v1/ai/runs"},
		{"POST", "/v1/ai/runs/1/cancel"},
		{"GET", "/v1/ai/threads"},
		{"GET", "/v1/ai/threads/1"},
		{"GET", "/v1/nope"},
		{"DELETE", "/v1/status"},
	} {
		if r := e.call(mp[0], mp[1], nil, aiHdr); r.code != 403 || r.errCode() != "ai_forbidden" {
			t.Fatalf("%s %s: %d %s", mp[0], mp[1], r.code, r.body)
		}
	}
	for _, p := range []string{
		"/v1/status", "/v1/events/net", "/v1/events/fs", "/v1/events/http", "/v1/conversations",
		"/v1/totals/fs", "/v1/totals/net", "/v1/audit/counts", "/v1/audit/samples", "/v1/bypass", "/v1/settings", "/v1/reads?path=/x",
	} {
		if r := e.call("GET", p, nil, aiHdr); r.code != 200 {
			t.Fatalf("allowed %s: %d %s", p, r.code, r.body)
		}
	}

	// Body capture settings: read-only for AI (no layer file here: 404).
	if r := e.call("GET", "/v1/capture", nil, aiHdr); r.code != 404 || r.errCode() != "not_found" {
		t.Fatalf("capture.get: %d %s", r.code, r.body)
	}

	// Content off.
	for _, p := range contentRoutes {
		if r := e.call("GET", p, nil, aiHdr); r.code != 403 || r.errCode() != "ai_content_off" {
			t.Fatalf("content off %s: %d %s", p, r.code, r.body)
		}
	}
	if r := e.call("GET", content, nil, nil); r.code != 200 {
		t.Fatalf("app content: %d", r.code)
	}

	// Content on: the normal unlock path.
	e.setAI(t, true, true, 0)
	e.locked.Store(true)
	if r := e.call("GET", content, nil, aiHdr); r.code != 403 || r.errCode() != "locked" {
		t.Fatalf("content locked: %d %s", r.code, r.body)
	}
	e.locked.Store(false)
	if r := e.call("GET", content, nil, aiHdr); r.code != 200 || !strings.Contains(r.body, base64.StdEncoding.EncodeToString([]byte("secret"))) {
		t.Fatalf("content unlocked: %d %s", r.code, r.body)
	}
	if r := e.call("GET", "/v1/conversations/c1", nil, aiHdr); r.code != 200 {
		t.Fatalf("conversation: %d %s", r.code, r.body)
	}

	// Access off again stops content even while ai_content is stored on.
	e.setAI(t, false, true, 0)
	if r := e.call("GET", content, nil, aiHdr); r.code != 403 || r.errCode() != "ai_off" {
		t.Fatalf("access off, content on: %d %s", r.code, r.body)
	}

	// The agent header: over 4 KiB is refused; undecodable is served.
	e.setAI(t, true, false, 0)
	if r := e.call("GET", "/v1/status", nil, map[string]string{HeaderAgent: strings.Repeat("A", 5000)}); r.code != 400 {
		t.Fatalf("long agent header: %d", r.code)
	}
	if r := e.call("GET", "/v1/status", nil, map[string]string{HeaderAgent: "!!not base64"}); r.code != 200 {
		t.Fatalf("bad agent header: %d", r.code)
	}
}

func TestAICallLog(t *testing.T) {
	e := newAIEnv(t)
	agent := agentHeader(map[string]string{"client": "Claude Code", "model": "opus", "session_id": "s1", "task": "audit", "reason": "why", "run_id": "7"})
	hdr := map[string]string{HeaderAgent: agent, HeaderTool: "list_network_events"}

	e.call("GET", "/v1/events/net?limit=5", nil, hdr) // ai_off, logged
	e.setAI(t, true, false, 0)
	e.call("GET", "/v1/events/net?limit=5", nil, hdr)                                 // 200
	e.call("GET", "/v1/search?q=x", nil, map[string]string{HeaderTool: "search"})     // ai_content_off
	e.call("PUT", "/v1/settings", map[string]any{"ai_content": true}, hdr)            // ai_forbidden
	e.call("GET", "/v1/status", nil, map[string]string{HeaderAgent: "%%%"})           // undecodable agent
	r := e.call("POST", "/v1/ai/runs", AIRunCreate{Prompt: "p", Trigger: "app"}, hdr) // bookkeeping: not logged
	if r.code != 201 {
		t.Fatalf("create: %d %s", r.code, r.body)
	}
	e.call("GET", "/v1/ai/runs/1", nil, hdr)

	calls := e.calls(t)
	if len(calls) != 5 {
		t.Fatalf("%d calls: %+v", len(calls), calls)
	}
	// Newest first.
	want := []struct {
		route  string
		status int
	}{
		{"GET /v1/status", 200},
		{"PUT /v1/settings", 403},
		{"GET /v1/search", 403},
		{"GET /v1/events/net", 200},
		{"GET /v1/events/net", 403},
	}
	for i, w := range want {
		c := calls[i]
		if c.Route != w.route || c.Status != w.status || c.Bytes == 0 || c.DurationMs < 0 {
			t.Fatalf("call %d: %+v, want %+v", i, c, w)
		}
	}
	c := calls[3]
	if c.Client != "Claude Code" || c.Model != "opus" || c.SessionID != "s1" || c.Task != "audit" || c.Reason != "why" ||
		c.Tool != "list_network_events" || c.Query != "limit=5" || c.RunID == nil || *c.RunID != 7 {
		t.Fatalf("logged call: %+v", c)
	}
	if calls[0].Client != "" || calls[0].RunID != nil {
		t.Fatalf("undecodable agent: %+v", calls[0])
	}
	if r := e.call("GET", "/v1/ai/calls?client=Claude+Code", nil, nil); !strings.Contains(r.body, "Claude Code") || strings.Count(r.body, `"route"`) != 3 {
		t.Fatalf("client filter: %s", r.body)
	}
}

func TestAIRunAPI(t *testing.T) {
	e := newAIEnv(t)
	e.setAI(t, true, false, 0)
	hdr := map[string]string{HeaderAgent: agentHeader(map[string]string{"client": "greywatch-run"})}

	if r := e.call("POST", "/v1/ai/runs", AIRunCreate{Prompt: "p"}, nil); r.code != 403 || r.errCode() != "ai_only" {
		t.Fatalf("app create: %d %s", r.code, r.body)
	}
	if r := e.call("POST", "/v1/ai/runs", AIRunCreate{Prompt: "p", AllowContent: true}, hdr); r.code != 403 || r.errCode() != "ai_content_off" {
		t.Fatalf("content run with content off: %d %s", r.code, r.body)
	}
	if r := e.call("POST", "/v1/ai/runs", map[string]any{"prompt": "p", "bogus": 1}, hdr); r.code != 400 {
		t.Fatalf("unknown field: %d", r.code)
	}
	r := e.call("POST", "/v1/ai/runs", AIRunCreate{Prompt: "what ran?", Model: "m1", Trigger: "app"}, hdr)
	var run AIRun
	if r.code != 201 || json.Unmarshal([]byte(r.body), &run) != nil || run.Status != "running" || run.Client != "greywatch-run" ||
		run.Model != "m1" || run.Trigger != "app" || run.Prompt != "what ran?" || run.Sealed || run.Finished != nil {
		t.Fatalf("create: %d %s", r.code, r.body)
	}
	path := fmt.Sprintf("/v1/ai/runs/%d", run.ID)

	if r := e.call("PUT", path, AIRunPatch{Status: "running"}, nil); r.code != 403 || r.errCode() != "ai_only" {
		t.Fatalf("app update: %d %s", r.code, r.body)
	}
	step := AIEvent{Type: "tool_call", Tool: "get_status", Status: 200, Bytes: 10}
	if r := e.call("PUT", path, AIRunPatch{AppendSteps: []AIEvent{step}}, hdr); r.code != 200 || !strings.Contains(r.body, `"status":"running"`) {
		t.Fatalf("append: %d %s", r.code, r.body)
	}
	if r := e.call("PUT", path, AIRunPatch{Status: "weird"}, hdr); r.code != 400 {
		t.Fatalf("bad status: %d", r.code)
	}
	errText := ""
	res := AIResult{Title: "Nothing odd", SummaryMD: "ok", Findings: []AIFinding{{Severity: "info", Title: "f", Evidence: []AIEvidence{{Kind: "http_event", ID: "2026-11-25/3"}}}}}
	if r := e.call("PUT", path, AIRunPatch{
		AppendSteps: []AIEvent{{Type: "text", Text: "done"}}, Status: "succeeded", Result: &res, Error: &errText,
		InputTokens: ptr(int64(100)), OutputTokens: ptr(int64(20)),
	}, hdr); r.code != 200 || !strings.Contains(r.body, `"status":"succeeded"`) {
		t.Fatalf("finish: %d %s", r.code, r.body)
	}
	if r := e.call("PUT", path, AIRunPatch{AppendSteps: []AIEvent{step}}, hdr); r.code != 409 || r.errCode() != "run_finished" {
		t.Fatalf("after finish: %d %s", r.code, r.body)
	}

	// The app reads the whole run; the helper only its state.
	r = e.call("GET", path, nil, nil)
	var got AIRun
	if r.code != 200 || json.Unmarshal([]byte(r.body), &got) != nil || got.Prompt != "what ran?" || len(got.Steps) != 2 ||
		got.Steps[0] != step || got.Result == nil || got.Result.Findings[0].Evidence[0].ID != "2026-11-25/3" ||
		got.Finished == nil || got.InputTokens != 100 || got.OutputTokens != 20 || got.Title != "Nothing odd" {
		t.Fatalf("app get: %d %s", r.code, r.body)
	}
	r = e.call("GET", path, nil, hdr)
	if r.code != 200 || json.Unmarshal([]byte(r.body), &got) != nil || got.Status != "succeeded" || got.Prompt != "" || len(got.Steps) != 0 || got.Result != nil {
		t.Fatalf("helper get: %d %s", r.code, r.body)
	}
	if r := e.call("GET", "/v1/ai/runs/999", nil, nil); r.code != 404 {
		t.Fatalf("missing run: %d", r.code)
	}

	// Cancel from the app: the helper's next update gets 409.
	r = e.call("POST", "/v1/ai/runs", AIRunCreate{Prompt: "second"}, hdr)
	var second AIRun
	_ = json.Unmarshal([]byte(r.body), &second)
	if r := e.call("POST", fmt.Sprintf("/v1/ai/runs/%d/cancel", second.ID), nil, nil); r.code != 200 || !strings.Contains(r.body, `"status":"cancelled"`) {
		t.Fatalf("cancel: %d %s", r.code, r.body)
	}
	if r := e.call("PUT", fmt.Sprintf("/v1/ai/runs/%d", second.ID), AIRunPatch{AppendSteps: []AIEvent{step}}, hdr); r.code != 409 || r.errCode() != "run_finished" {
		t.Fatalf("update after cancel: %d %s", r.code, r.body)
	}
	if r := e.call("POST", "/v1/ai/runs/999/cancel", nil, nil); r.code != 404 {
		t.Fatalf("cancel missing: %d", r.code)
	}

	// List: summaries, newest first, paged with after (or cursor).
	r = e.call("GET", "/v1/ai/runs?limit=1", nil, nil)
	var p Page[store.AIRunSummary]
	if r.code != 200 || json.Unmarshal([]byte(r.body), &p) != nil || len(p.Items) != 1 || p.Items[0].ID != second.ID || p.Next == "" ||
		p.Items[0].Status != "cancelled" {
		t.Fatalf("list 1: %d %s", r.code, r.body)
	}
	if strings.Contains(r.body, "prompt") {
		t.Fatalf("summary carries the prompt: %s", r.body)
	}
	for _, param := range []string{"after", "cursor"} {
		r = e.call("GET", "/v1/ai/runs?limit=1&"+param+"="+p.Next, nil, nil)
		var p2 Page[store.AIRunSummary]
		if json.Unmarshal([]byte(r.body), &p2) != nil || len(p2.Items) != 1 || p2.Items[0].ID != run.ID || p2.Items[0].Title != "Nothing odd" {
			t.Fatalf("list 2 (%s): %s", param, r.body)
		}
	}
}

func ptr[T any](v T) *T { return &v }

// Chats: the helper starts a follow-up with thread_id; the app lists chats
// and reads one whole chat (one unlock for its sealed runs). The AI client
// cannot read chats.
func TestAIThreadAPI(t *testing.T) {
	e := newAIEnv(t)
	e.setAI(t, true, true, 0)
	create := func(in AIRunCreate) AIRun {
		t.Helper()
		r := e.call("POST", "/v1/ai/runs", in, aiHdr)
		var run AIRun
		if r.code != 201 || json.Unmarshal([]byte(r.body), &run) != nil {
			t.Fatalf("create %+v: %d %s", in, r.code, r.body)
		}
		return run
	}
	first := create(AIRunCreate{Prompt: "what ran?", Trigger: "app"})
	if first.ThreadID != first.ID {
		t.Fatalf("new chat: %+v", first)
	}
	res := AIResult{Title: "Plain title", SummaryMD: "s"}
	if r := e.call("PUT", fmt.Sprintf("/v1/ai/runs/%d", first.ID), AIRunPatch{Status: "succeeded", Result: &res}, aiHdr); r.code != 200 {
		t.Fatalf("finish: %d %s", r.code, r.body)
	}
	// The AI client cannot put a run in a chat: not on create, not with
	// the app's route.
	if r := e.call("POST", "/v1/ai/runs", AIRunCreate{Prompt: "p", ThreadID: first.ID}, aiHdr); r.code != 400 || !strings.Contains(r.body, "thread_id") {
		t.Fatalf("AI create with thread_id: %d %s", r.code, r.body)
	}
	follow := create(AIRunCreate{Prompt: "and then?", Trigger: "app", AllowContent: true})
	add := func(chat, run int64, hdr map[string]string) reply {
		return e.call("POST", fmt.Sprintf("/v1/ai/threads/%d/runs", chat), AIThreadAdd{RunID: run}, hdr)
	}
	if r := add(first.ID, follow.ID, aiHdr); r.code != 403 || r.errCode() != "ai_forbidden" {
		t.Fatalf("AI add: %d %s", r.code, r.body)
	}
	if r := add(first.ID, follow.ID, nil); r.code != 200 || !strings.Contains(r.body, fmt.Sprintf(`"thread_id":%d`, first.ID)) {
		t.Fatalf("app add: %d %s", r.code, r.body)
	}
	cliRun := create(AIRunCreate{Prompt: "from a terminal", Trigger: "cli"})
	if r := add(first.ID, cliRun.ID, nil); r.code != 409 || r.errCode() != "not_attachable" {
		t.Fatalf("add a cli run: %d %s", r.code, r.body)
	}
	if r := add(999, follow.ID, nil); r.code != 404 {
		t.Fatalf("add to unknown chat: %d %s", r.code, r.body)
	}
	if r := e.call("POST", fmt.Sprintf("/v1/ai/threads/%d/runs", first.ID), map[string]any{"run_id": 0}, nil); r.code != 400 {
		t.Fatalf("add without run: %d %s", r.code, r.body)
	}
	other := create(AIRunCreate{Prompt: "other chat"})

	// The AI client: no chat list, no chat; its run read has no content,
	// except with answer=1 the prompt and result of a run without content.
	for _, p := range []string{"/v1/ai/threads", fmt.Sprintf("/v1/ai/threads/%d", first.ID)} {
		if r := e.call("GET", p, nil, aiHdr); r.code != 403 || r.errCode() != "ai_forbidden" {
			t.Fatalf("AI %s: %d %s", p, r.code, r.body)
		}
	}
	e.locked.Store(true)
	for _, p := range []string{"/v1/ai/runs/%d", "/v1/ai/runs/%d?answer=1"} {
		if r := e.call("GET", fmt.Sprintf(p, follow.ID), nil, aiHdr); r.code != 200 ||
			!strings.Contains(r.body, fmt.Sprintf(`"thread_id":%d`, first.ID)) || strings.Contains(r.body, "and then?") {
			t.Fatalf("helper read of a sealed run %s: %d %s", p, r.code, r.body)
		}
	}
	e.locked.Store(false)
	if r := e.call("GET", fmt.Sprintf("/v1/ai/runs/%d", first.ID), nil, aiHdr); r.code != 200 || strings.Contains(r.body, "what ran?") {
		t.Fatalf("helper status read: %d %s", r.code, r.body)
	}
	var ans AIRun
	if r := e.call("GET", fmt.Sprintf("/v1/ai/runs/%d?answer=1", first.ID), nil, aiHdr); r.code != 200 ||
		json.Unmarshal([]byte(r.body), &ans) != nil || ans.Prompt != "what ran?" || ans.Result == nil || ans.Result.Title != "Plain title" || len(ans.Steps) != 0 {
		t.Fatalf("helper answer read: %d %s", r.code, r.body)
	}

	// The list: newest chat first, paged.
	r := e.call("GET", "/v1/ai/threads?limit=1", nil, nil)
	var p Page[store.AIThread]
	if r.code != 200 || json.Unmarshal([]byte(r.body), &p) != nil || len(p.Items) != 1 || p.Items[0].ID != other.ID || p.Next == "" {
		t.Fatalf("threads 1: %d %s", r.code, r.body)
	}
	r = e.call("GET", "/v1/ai/threads?limit=1&after="+p.Next, nil, nil)
	if json.Unmarshal([]byte(r.body), &p) != nil || len(p.Items) != 1 || p.Items[0].ID != cliRun.ID {
		t.Fatalf("threads 2: %s", r.body)
	}
	r = e.call("GET", "/v1/ai/threads?limit=1&after="+p.Next, nil, nil)
	if json.Unmarshal([]byte(r.body), &p) != nil || len(p.Items) != 1 || p.Items[0].ID != first.ID || p.Items[0].Runs != 2 ||
		p.Items[0].SealedRuns != 1 || p.Items[0].Title != "Plain title" || p.Items[0].LastRun != follow.ID {
		t.Fatalf("threads 2: %s", r.body)
	}

	// One chat, from any of its runs; locked while a sealed run is in it.
	e.locked.Store(true)
	if r := e.call("GET", fmt.Sprintf("/v1/ai/threads/%d", follow.ID), nil, nil); r.code != 403 || r.errCode() != "locked" {
		t.Fatalf("locked chat: %d %s", r.code, r.body)
	}
	if r := e.call("GET", fmt.Sprintf("/v1/ai/threads/%d", other.ID), nil, nil); r.code != 200 || !strings.Contains(r.body, "other chat") {
		t.Fatalf("plain chat while locked: %d %s", r.code, r.body)
	}
	e.locked.Store(false)
	r = e.call("GET", fmt.Sprintf("/v1/ai/threads/%d", follow.ID), nil, nil)
	var th AIThreadRuns
	if r.code != 200 || json.Unmarshal([]byte(r.body), &th) != nil || th.ID != first.ID || len(th.Runs) != 2 ||
		th.Runs[0].Prompt != "what ran?" || th.Runs[0].Result == nil || th.Runs[1].Prompt != "and then?" {
		t.Fatalf("chat: %d %s", r.code, r.body)
	}
	if r := e.call("GET", "/v1/ai/threads/999", nil, nil); r.code != 404 {
		t.Fatalf("missing chat: %d %s", r.code, r.body)
	}
	if r := e.call("GET", "/v1/ai/threads/x", nil, nil); r.code != 400 {
		t.Fatalf("bad chat id: %d %s", r.code, r.body)
	}
}

func TestAISealedRunNeedsUnlock(t *testing.T) {
	e := newAIEnv(t)
	e.setAI(t, true, true, 0)
	r := e.call("POST", "/v1/ai/runs", AIRunCreate{Prompt: "read my bodies", AllowContent: true}, aiHdr)
	var run AIRun
	if r.code != 201 || json.Unmarshal([]byte(r.body), &run) != nil || !run.Sealed {
		t.Fatalf("create: %d %s", r.code, r.body)
	}
	path := fmt.Sprintf("/v1/ai/runs/%d", run.ID)
	res := AIResult{Title: "secret title", SummaryMD: "s"}
	if r := e.call("PUT", path, AIRunPatch{Status: "succeeded", Result: &res}, aiHdr); r.code != 200 {
		t.Fatalf("finish: %d %s", r.code, r.body)
	}
	e.locked.Store(true)
	if r := e.call("GET", path, nil, nil); r.code != 403 || r.errCode() != "locked" {
		t.Fatalf("locked: %d %s", r.code, r.body)
	}
	// The helper's status poll never needs the unlock.
	if r := e.call("GET", path, nil, aiHdr); r.code != 200 || strings.Contains(r.body, "read my bodies") {
		t.Fatalf("helper poll while locked: %d %s", r.code, r.body)
	}
	if r := e.call("GET", "/v1/ai/runs", nil, nil); r.code != 200 || strings.Contains(r.body, "secret title") {
		t.Fatalf("list shows a sealed title: %s", r.body)
	}
	e.locked.Store(false)
	if r := e.call("GET", path, nil, nil); r.code != 200 || !strings.Contains(r.body, "read my bodies") || !strings.Contains(r.body, "secret title") {
		t.Fatalf("unlocked: %d %s", r.code, r.body)
	}
}

func TestAITokenCap(t *testing.T) {
	e := newAIEnv(t)
	e.setAI(t, true, false, 100)
	r := e.call("POST", "/v1/ai/runs", AIRunCreate{Prompt: "p"}, aiHdr)
	var run AIRun
	_ = json.Unmarshal([]byte(r.body), &run)
	if r.code != 201 {
		t.Fatalf("first run: %d %s", r.code, r.body)
	}
	if r := e.call("PUT", fmt.Sprintf("/v1/ai/runs/%d", run.ID), AIRunPatch{Status: "succeeded", InputTokens: ptr(int64(60)), OutputTokens: ptr(int64(40))}, aiHdr); r.code != 200 {
		t.Fatalf("finish: %d %s", r.code, r.body)
	}
	if r := e.call("POST", "/v1/ai/runs", AIRunCreate{Prompt: "p"}, aiHdr); r.code != 429 || r.errCode() != "ai_token_cap" {
		t.Fatalf("over cap: %d %s", r.code, r.body)
	}
	// Next month the cap starts again.
	e.now = e.now.AddDate(0, 1, 0)
	if r := e.call("POST", "/v1/ai/runs", AIRunCreate{Prompt: "p"}, aiHdr); r.code != 201 {
		t.Fatalf("next month: %d %s", r.code, r.body)
	}
}

// The AI switches need no unlock: the change confirmation
// (Config.Confirm, TestSettingsConfirmAndUnlock) is their check of the
// user. Locked content stays locked; off turns content off too.
func TestAISettingsNoUnlock(t *testing.T) {
	e := newAIEnv(t)
	put := func(access, content bool, tokenCap int64) reply {
		st := e.st.Settings()
		st.AIAccess, st.AIContent, st.AIMonthlyTokenCap = access, content, tokenCap
		return e.call("PUT", "/v1/settings", st, nil)
	}
	e.locked.Store(true)
	if r := put(true, false, 0); r.code != 200 || !e.st.Settings().AIAccess {
		t.Fatalf("access on while locked: %d %s", r.code, r.body)
	}
	if r := put(true, false, 500); r.code != 200 || e.st.Settings().AIMonthlyTokenCap != 500 {
		t.Fatalf("token cap: %d %s", r.code, r.body)
	}
	if r := put(true, false, -1); r.code != 400 {
		t.Fatalf("negative cap: %d", r.code)
	}
	if r := put(true, true, 0); r.code != 200 || !e.st.Settings().AIContent || !e.locked.Load() {
		t.Fatalf("content on while locked: %d %s", r.code, r.body)
	}
	if r := put(false, true, 0); r.code != 200 || e.st.Settings().AIAccess || e.st.Settings().AIContent {
		t.Fatalf("access off: %d %s", r.code, r.body)
	}
}

// The multi-user (Linux) listener serves the same handler, so AI requests
// are gated there too.

func TestAIGateBehindMulti(t *testing.T) {
	var srv *Server
	srv, sock := multiEnv(t, MultiConfig{ForUID: func(uint32) *Server { return srv }})
	req, _ := http.NewRequest("GET", "http://local/v1/status", nil)
	req.Header.Set(HeaderClient, "ai")
	resp, err := multiClient(sock).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var body Error
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	if resp.StatusCode != 403 || body.Code != "ai_off" {
		t.Fatalf("multi AI request: %d %+v", resp.StatusCode, body)
	}
}

// Trigger app needs a ticket from the app, and only
// the helper that created a run updates it.
func TestAIRunTicketAndOwner(t *testing.T) {
	e := newAIEnv(t)
	e.setAI(t, true, false, 0)
	hdr := map[string]string{HeaderAgent: agentHeader(map[string]string{"client": "greywatch-run"})}
	ticket := func() string {
		t.Helper()
		r := e.callRaw("POST", "/v1/ai/app-ticket", nil, nil)
		var tk AIAppTicket
		if r.code != 200 || json.Unmarshal([]byte(r.body), &tk) != nil || len(tk.Ticket) != 64 {
			t.Fatalf("ticket: %d %s", r.code, r.body)
		}
		return tk.Ticket
	}
	create := func(in AIRunCreate) (AIRunCreated, reply) {
		r := e.callRaw("POST", "/v1/ai/runs", in, hdr)
		var c AIRunCreated
		_ = json.Unmarshal([]byte(r.body), &c)
		return c, r
	}

	// The helper (an AI request) cannot get a ticket.
	if r := e.callRaw("POST", "/v1/ai/app-ticket", nil, hdr); r.code != 403 || r.errCode() != "ai_forbidden" {
		t.Fatalf("AI ticket: %d %s", r.code, r.body)
	}
	// No ticket, a made-up one, or a ticket with another trigger.
	for _, in := range []AIRunCreate{
		{Prompt: "p", Trigger: "app"},
		{Prompt: "p", Trigger: "app", AppTicket: strings.Repeat("a", 64)},
	} {
		if _, r := create(in); r.code != 403 || r.errCode() != "not_app" {
			t.Fatalf("app run %+v: %d %s", in, r.code, r.body)
		}
	}
	if _, r := create(AIRunCreate{Prompt: "p", Trigger: "cli", AppTicket: ticket()}); r.code != 400 {
		t.Fatalf("ticket on a cli run: %d %s", r.code, r.body)
	}
	// A fresh ticket works once.
	tk := ticket()
	app, r := create(AIRunCreate{Prompt: "p", Trigger: "app", AppTicket: tk})
	if r.code != 201 || app.Trigger != "app" || len(app.RunToken) != 64 {
		t.Fatalf("app run: %d %s", r.code, r.body)
	}
	if _, r := create(AIRunCreate{Prompt: "p", Trigger: "app", AppTicket: tk}); r.code != 403 || r.errCode() != "not_app" {
		t.Fatalf("ticket used twice: %d %s", r.code, r.body)
	}
	// A ticket expires.
	old := ticket()
	e.now = e.now.Add(appTicketTTL + time.Second)
	if _, r := create(AIRunCreate{Prompt: "p", Trigger: "app", AppTicket: old}); r.code != 403 || r.errCode() != "not_app" {
		t.Fatalf("expired ticket: %d %s", r.code, r.body)
	}

	// Another AI caller cannot update the run: no token, another run's
	// token; the creator can.
	other, r := create(AIRunCreate{Prompt: "q"})
	if r.code != 201 || other.RunToken == "" || other.RunToken == app.RunToken {
		t.Fatalf("second run: %d %s", r.code, r.body)
	}
	path := fmt.Sprintf("/v1/ai/runs/%d", app.ID)
	res := AIResult{Title: "planted"}
	for _, tok := range []string{"", other.RunToken} {
		if r := e.callRaw("PUT", path, AIRunPatch{RunToken: tok, Status: "succeeded", Result: &res}, hdr); r.code != 403 || r.errCode() != "not_run_owner" {
			t.Fatalf("update with token %q: %d %s", tok, r.code, r.body)
		}
	}
	if r := e.callRaw("PUT", path, AIRunPatch{RunToken: app.RunToken, Status: "succeeded"}, hdr); r.code != 200 {
		t.Fatalf("the creator's update: %d %s", r.code, r.body)
	}
	if r := e.callRaw("GET", path, nil, nil); r.code != 200 || strings.Contains(r.body, "planted") {
		t.Fatalf("run after the refused updates: %d %s", r.code, r.body)
	}
	// The token is not stored in clear and not shown.
	if r := e.callRaw("GET", "/v1/ai/runs", nil, nil); strings.Contains(r.body, app.RunToken) || strings.Contains(r.body, "run_token") {
		t.Fatalf("run list shows the token: %s", r.body)
	}
}
