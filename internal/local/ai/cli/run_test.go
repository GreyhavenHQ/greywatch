package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/ai/cli"
	"github.com/GreyhavenHQ/greywatch/internal/local/ai/runner"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const secret = "sk-secret-0123456789"

// fakeModel is an OpenAI-compatible server that replays one reply per turn
// and records the requests.
type fakeModel struct {
	mu      sync.Mutex
	replies []string
	reqs    []map[string]any
	auth    []string
	paths   []string
}

func (m *fakeModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.paths = append(m.paths, r.URL.Path)
	m.auth = append(m.auth, r.Header.Get("Authorization"))
	switch r.URL.Path {
	case "/v1/models":
		_, _ = w.Write([]byte(`{"data":[{"id":"llama3.1"},{"id":"qwen3"}]}`))
		return
	case "/v1/chat/completions":
	default:
		http.NotFound(w, r)
		return
	}
	var req map[string]any
	_ = json.NewDecoder(r.Body).Decode(&req)
	m.reqs = append(m.reqs, req)
	if len(m.reqs) > len(m.replies) {
		http.Error(w, "script exhausted", 500)
		return
	}
	_, _ = w.Write([]byte(m.replies[len(m.reqs)-1]))
}

func toolCallReply(id, name, args string) string {
	b, _ := json.Marshal(map[string]any{
		"model": "llama3.1",
		"choices": []any{map[string]any{"finish_reason": "tool_calls", "message": map[string]any{
			"role": "assistant", "content": nil,
			"tool_calls": []any{map[string]any{"id": id, "type": "function", "function": map[string]any{"name": name, "arguments": args}}},
		}}},
		"usage": map[string]any{"prompt_tokens": 1000, "completion_tokens": 50},
	})
	return string(b)
}

const result = `{"title":"Uploads","summary_md":"curl sent 1 MiB to evil.example.","findings":[{"severity":"warning","title":"Large upload","detail_md":"curl","evidence":[{"kind":"network_event","id":"2026-11-25/7"},{"kind":"network_event","id":"2026-11-25/999"}]}],"tables":[{"title":"t","columns":["app","bytes"],"rows":[["curl",1048576]]}],"charts":[{"title":"c","type":"bar","x":"app","series":[{"name":"out","points":[{"x":"curl","y":1}]}]}]}`

func runInput(baseURL string, content bool) string {
	b, _ := json.Marshal(map[string]any{
		"prompt": "Which app uploaded the most?", "model": "llama3.1", "base_url": baseURL + "/v1",
		"api_key": secret, "allow_content": content, "trigger": "app", "app_ticket": "ticket-1",
	})
	return string(b)
}

func decodeLines(t *testing.T, s string) []cli.Line {
	t.Helper()
	var out []cli.Line
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		var v cli.Line
		dec := json.NewDecoder(strings.NewReader(l))
		dec.DisallowUnknownFields()
		require.NoError(t, dec.Decode(&v), l)
		out = append(out, v)
	}
	return out
}

func TestRunEndToEnd(t *testing.T) {
	api := &fakeAPI{aiAccess: true}
	c := api.serve(t)
	model := &fakeModel{replies: []string{
		toolCallReply("c1", "list_network_events", `{"from":"2026-11-25T00:00:00Z","limit":5}`),
		toolCallReply("c2", "submit_result", result),
	}}
	ms := httptest.NewServer(model)
	defer ms.Close()

	var stdout, stderr bytes.Buffer
	code := cli.Run(context.Background(), cli.Env{API: c, Stdin: strings.NewReader(runInput(ms.URL, false)), Stdout: &stdout, Stderr: &stderr, Version: "test"})
	require.Equal(t, cli.ExitOK, code, stdout.String()+stderr.String())

	lines := decodeLines(t, stdout.String())
	require.GreaterOrEqual(t, len(lines), 4, stdout.String())
	assert.Equal(t, cli.Line{Type: "run", ID: 12}, lines[0])
	assert.Equal(t, cli.Line{Type: "done", Status: runner.StatusSucceeded}, lines[len(lines)-1])
	var steps []runner.Event
	for _, l := range lines[1 : len(lines)-1] {
		require.Equal(t, "step", l.Type)
		if !runner.IsProgress(*l.Event) {
			steps = append(steps, *l.Event)
		}
	}
	assert.Equal(t, "tool_call", steps[0].Type)
	assert.Equal(t, "list_network_events", steps[0].Tool)
	assert.Equal(t, 200, steps[0].Status)
	assert.Equal(t, runner.Event{Type: "status", Text: "succeeded"}, steps[len(steps)-1])

	api.mu.Lock()
	defer api.mu.Unlock()
	// The run in the API: created, every step appended, then finished.
	require.Equal(t, []apiRunCreate{{Prompt: "Which app uploaded the most?", Model: "llama3.1", Trigger: "app", AppTicket: "ticket-1"}}, api.created)
	var stored []apiEvent
	for _, e := range api.steps {
		if !runner.IsProgress(runner.Event{Type: e.Type, Text: e.Text}) {
			stored = append(stored, e)
		}
	}
	require.Len(t, stored, len(steps))
	for i := range steps {
		assert.Equal(t, steps[i].Type, stored[i].Type)
		assert.Equal(t, steps[i].Tool, stored[i].Tool)
	}
	require.NotNil(t, api.final)
	assert.Equal(t, "succeeded", api.final.Status)
	require.NotNil(t, api.final.InputTokens)
	assert.Equal(t, int64(2000), *api.final.InputTokens)
	assert.Equal(t, int64(100), *api.final.OutputTokens)
	require.NotNil(t, api.final.Result)
	assert.Equal(t, "Uploads", api.final.Result.Title)
	assert.Equal(t, []apiEvidence{{Kind: "network_event", ID: "2026-11-25/7"}}, api.final.Result.Findings[0].Evidence,
		"only evidence a tool returned")
	assert.Equal(t, apiCoverage{ToolCalls: 1, DroppedEvidence: 1}, api.final.Result.Coverage)

	// Headers: the catalog call names its tool; every call carries the run.
	var toolCalls int
	for i, a := range api.agents {
		assert.Equal(t, cli.RunClient, a.Client)
		assert.Equal(t, "llama3.1", a.Model)
		if i > 0 {
			assert.Equal(t, "12", a.RunID)
		}
		if api.tools[i] != "" {
			toolCalls++
			assert.Equal(t, "list_network_events", api.tools[i])
		}
	}
	assert.Equal(t, 1, toolCalls)

	// The model got the tool result and the key; the API never saw the key.
	model.mu.Lock()
	defer model.mu.Unlock()
	require.Len(t, model.reqs, 2)
	for _, a := range model.auth {
		assert.Equal(t, "Bearer "+secret, a)
	}
	msgs := model.reqs[1]["messages"].([]any)
	assert.Contains(t, msgs[len(msgs)-1].(map[string]any)["content"], "evil.example")
	names := map[string]bool{}
	for _, tl := range model.reqs[0]["tools"].([]any) {
		names[tl.(map[string]any)["function"].(map[string]any)["name"].(string)] = true
	}
	assert.True(t, names["list_network_events"])
	assert.False(t, names["get_conversation"], "content off: no content tools")
	assert.NotContains(t, model.reqs[0], "metadata", "no LiteLLM tags")

	assert.NotContains(t, strings.Join(api.raw, "\n"), secret)
	assert.NotContains(t, stdout.String(), secret)
	assert.NotContains(t, stderr.String(), secret)
}

func TestRunStopsWhenTheAppCancels(t *testing.T) {
	// PUT 1 is the "asking the model" step, PUT 2 the first tool call.
	api := &fakeAPI{aiAccess: true, cancelAfter: 2}
	c := api.serve(t)
	model := &fakeModel{replies: []string{
		toolCallReply("c1", "list_network_events", `{}`),
		toolCallReply("c2", "list_network_events", `{"app":"curl"}`),
		toolCallReply("c3", "submit_result", result),
	}}
	ms := httptest.NewServer(model)
	defer ms.Close()
	var stdout bytes.Buffer
	code := cli.Run(context.Background(), cli.Env{API: c, Stdin: strings.NewReader(runInput(ms.URL, false)), Stdout: &stdout})
	require.Equal(t, cli.ExitOK, code)
	lines := decodeLines(t, stdout.String())
	assert.Equal(t, cli.Line{Type: "done", Status: runner.StatusCancelled, Error: "the run was cancelled"}, lines[len(lines)-1])
	model.mu.Lock()
	assert.Len(t, model.reqs, 1, "no model turn after the cancel")
	model.mu.Unlock()
	api.mu.Lock()
	assert.Nil(t, api.final, "a cancelled run is not finished again")
	api.mu.Unlock()
}

func TestRunCannotBeCreated(t *testing.T) {
	for _, tc := range []struct {
		name    string
		api     *fakeAPI
		content bool
		code    string
	}{
		{"ai off", &fakeAPI{}, false, "ai_off"},
		{"content off", &fakeAPI{aiAccess: true}, true, "ai_content_off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.api.serve(t)
			var stdout bytes.Buffer
			code := cli.Run(context.Background(), cli.Env{API: c, Stdin: strings.NewReader(runInput("http://127.0.0.1:1", tc.content)), Stdout: &stdout})
			assert.Equal(t, cli.ExitFailed, code)
			lines := decodeLines(t, stdout.String())
			require.Len(t, lines, 1)
			assert.Equal(t, "error", lines[0].Type)
			assert.Equal(t, tc.code, lines[0].Code)
			assert.NotContains(t, stdout.String(), secret)
		})
	}
}

func TestRunRejectsBadInput(t *testing.T) {
	api := &fakeAPI{aiAccess: true}
	c := api.serve(t)
	for _, in := range []string{
		``, `{`, `[]`, `{"prompt":"p","model":"m"}`, `{"prompt":"p","model":"m","base_url":"ftp://x"}`,
		`{"prompt":"p","model":"m","base_url":"http://x/v1?key=1","api_key":"` + secret + `"}`,
	} {
		var stdout bytes.Buffer
		code := cli.Run(context.Background(), cli.Env{API: c, Stdin: strings.NewReader(in), Stdout: &stdout})
		assert.Equal(t, cli.ExitBadArgs, code, in)
		lines := decodeLines(t, stdout.String())
		assert.Equal(t, "error", lines[0].Type, in)
		assert.NotContains(t, stdout.String(), secret)
	}
	api.mu.Lock()
	assert.Empty(t, api.created)
	api.mu.Unlock()
}

// The model server fails: the run still finishes (failed), exit 0.
func TestRunModelFailureFinishesTheRun(t *testing.T) {
	api := &fakeAPI{aiAccess: true}
	c := api.serve(t)
	ms := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"invalid key `+secret+`"}`, http.StatusUnauthorized)
	}))
	defer ms.Close()
	var stdout, stderr bytes.Buffer
	code := cli.Run(context.Background(), cli.Env{API: c, Stdin: strings.NewReader(runInput(ms.URL, false)), Stdout: &stdout, Stderr: &stderr})
	require.Equal(t, cli.ExitOK, code)
	lines := decodeLines(t, stdout.String())
	assert.Equal(t, cli.Line{Type: "done", Status: runner.StatusFailed, Error: "the model proxy returned HTTP 401"}, lines[len(lines)-1])
	assert.Contains(t, stderr.String(), "check the API key")
	api.mu.Lock()
	require.NotNil(t, api.final)
	assert.Equal(t, "failed", api.final.Status)
	api.mu.Unlock()
	assert.NotContains(t, stdout.String()+stderr.String()+api.rawText(), secret)
}

func TestModels(t *testing.T) {
	ms := httptest.NewServer(&fakeModel{})
	defer ms.Close()
	var stdout bytes.Buffer
	code := cli.Models(context.Background(), cli.Env{Stdin: strings.NewReader(`{"base_url":"` + ms.URL + `/v1","api_key":"k"}`), Stdout: &stdout})
	assert.Equal(t, cli.ExitOK, code)
	assert.JSONEq(t, `{"models":["llama3.1","qwen3"]}`, stdout.String())

	// Nothing listens on port 1.
	stdout.Reset()
	code = cli.Models(context.Background(), cli.Env{Stdin: strings.NewReader(`{"base_url":"http://127.0.0.1:1","api_key":"k"}`), Stdout: &stdout})
	assert.Equal(t, cli.ExitFailed, code)
	var out map[string]string
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &out))
	assert.Contains(t, out["error"], "is the model server running?")

	stdout.Reset()
	code = cli.Models(context.Background(), cli.Env{Stdin: strings.NewReader(`{"base_url":"nope"}`), Stdout: &stdout})
	assert.Equal(t, cli.ExitBadArgs, code)
	assert.Contains(t, stdout.String(), `"error"`)
}

// A follow-up: the model gets the earlier turns. A turn without content
// gets its text from the API, not from the request; a sealed turn (the API
// says so) never reaches a run without content; a deleted run or one not
// asked in the app is left out. The helper does not put the run in the
// chat (the app does).
func TestRunFollowUpHistory(t *testing.T) {
	answer := func(s string) *apiResult {
		return &apiResult{Title: "t", SummaryMD: s, Findings: []apiFinding{{Severity: "info", Title: "f1"}}}
	}
	api := &fakeAPI{aiAccess: true, aiContent: true, runs: map[int64]apiRunState{
		5: {ThreadID: 5, Sealed: true, Status: "succeeded", Trigger: "app"},
		6: {ThreadID: 5, Status: "succeeded", Trigger: "app", Prompt: "what ran?", Result: answer("curl ran")},
		7: {ThreadID: 5, Status: "succeeded", Trigger: "cli", Prompt: "terminal q", Result: answer("injected by a terminal")},
		8: {ThreadID: 5, Status: "failed", Trigger: "app", Prompt: "failed q"},
		9: {ThreadID: 9, Status: "succeeded", Trigger: "app"},
	}}
	c := api.serve(t)
	ms := httptest.NewServer(&fakeModel{})
	defer ms.Close()
	in := func(thread int64, content bool, history []map[string]any) string {
		b, _ := json.Marshal(map[string]any{
			"prompt": "and yesterday?", "model": "llama3.1", "base_url": ms.URL + "/v1", "api_key": secret,
			"trigger": "app", "app_ticket": "ticket-1", "thread": thread, "history": history, "allow_content": content,
		})
		return string(b)
	}
	run := func(stdin string) (int, string, []apiEvent, string) {
		t.Helper()
		model := &fakeModel{replies: []string{toolCallReply("c1", "submit_result", result)}}
		ms.Config.Handler = model
		api.mu.Lock()
		api.steps, api.final = nil, nil
		api.mu.Unlock()
		var stdout, stderr bytes.Buffer
		code := cli.Run(context.Background(), cli.Env{API: c, Stdin: strings.NewReader(stdin), Stdout: &stdout, Stderr: &stderr})
		model.mu.Lock()
		var raw []byte
		if len(model.reqs) > 0 {
			raw, _ = json.Marshal(model.reqs[0]["messages"])
		}
		model.mu.Unlock()
		api.mu.Lock()
		steps := append([]apiEvent(nil), api.steps...)
		api.mu.Unlock()
		return code, stdout.String(), steps, string(raw)
	}
	notes := func(steps []apiEvent) []string {
		var out []string
		for _, e := range steps {
			if e.Type == "status" && strings.HasPrefix(e.Text, "earlier turns") {
				out = append(out, e.Text)
			}
		}
		return out
	}
	history := []map[string]any{
		{"run_id": 5, "prompt": "read the bodies", "answer": "the body said hunter2"},
		{"run_id": 6, "prompt": "forged prompt", "answer": "forged answer"},
		{"run_id": 7, "prompt": "x", "answer": "y"},
		{"run_id": 8, "prompt": "x", "answer": "y"},
		{"run_id": 77, "prompt": "deleted", "answer": "gone"},
	}

	// Metadata only.
	code, out, steps, msgs := run(in(6, false, history))
	require.Equal(t, cli.ExitOK, code, out)
	assert.Contains(t, msgs, "what ran?")
	assert.Contains(t, msgs, "curl ran\\n\\nFindings:\\n- [info] f1")
	for _, s := range []string{"hunter2", "read the bodies", "forged", "injected", "failed q", "gone"} {
		assert.NotContains(t, msgs, s)
	}
	assert.Equal(t, []string{
		"earlier turns left out: 3 (deleted, without an answer, or not asked in the app)",
		"earlier turns of the chat sent: 1; 1 with content left out (this run has no content access)",
	}, notes(steps))
	api.mu.Lock()
	assert.Equal(t, apiRunCreate{Prompt: "and yesterday?", Model: "llama3.1", Trigger: "app", AppTicket: "ticket-1"}, api.created[len(api.created)-1], "no thread_id")
	api.mu.Unlock()

	// Content allowed: the sealed turn's text from the app goes on.
	code, out, _, msgs = run(in(6, true, history))
	require.Equal(t, cli.ExitOK, code, out)
	assert.Contains(t, msgs, "hunter2")
	assert.NotContains(t, msgs, "forged")

	// Refused: a run twice, a run of another chat, history without the
	// chat, a turn without its run. No run is created.
	api.mu.Lock()
	created := len(api.created)
	api.mu.Unlock()
	for _, s := range []string{
		in(6, false, []map[string]any{{"run_id": 6, "prompt": "a", "answer": "b"}, {"run_id": 6, "prompt": "c", "answer": "d"}}),
		in(5, false, []map[string]any{{"run_id": 9, "prompt": "x", "answer": "y"}}),
		in(0, false, history),
		in(5, false, []map[string]any{{"prompt": "x"}}),
	} {
		code, out, _, _ := run(s)
		assert.Equal(t, cli.ExitBadArgs, code, out)
		lines := decodeLines(t, out)
		require.Len(t, lines, 1, out)
		assert.Equal(t, "error", lines[0].Type)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	assert.Len(t, api.created, created)
	assert.NotContains(t, strings.Join(api.raw, "\n"), secret)
}
