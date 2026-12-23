package runner_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/GreyhavenHQ/greywatch/internal/local/ai/provider"
	"github.com/GreyhavenHQ/greywatch/internal/local/ai/runner"
	"github.com/GreyhavenHQ/greywatch/internal/local/ai/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// script replays one reply per turn and records each request.
type script struct {
	replies []provider.Reply
	reqs    []provider.TurnRequest
	err     error
}

func (s *script) Turn(_ context.Context, req provider.TurnRequest) (provider.Reply, error) {
	s.reqs = append(s.reqs, req)
	if s.err != nil {
		return provider.Reply{}, s.err
	}
	if len(s.reqs) > len(s.replies) {
		return provider.Reply{}, errors.New("script exhausted")
	}
	return s.replies[len(s.reqs)-1], nil
}

func (s *script) Models(context.Context) ([]provider.ModelInfo, error) { return nil, nil }

// Local tool names, no identity; a call records the
// transport and the agent the catalog would send.
type fakeTools struct {
	calls []string // name + args
	body  string
	metas []tools.CallMeta
}

func (f *fakeTools) Tools() []tools.Tool {
	obj := func(props ...string) map[string]any {
		p := map[string]any{}
		for _, k := range props {
			p[k] = map[string]any{"type": "string"}
		}
		return map[string]any{"type": "object", "properties": p}
	}
	return []tools.Tool{
		{Name: "list_network_events", InputSchema: obj("app")},
		{Name: "list_conversations", InputSchema: obj("from")},
		{Name: "get_conversation", InputSchema: obj("conversation_id"), Content: true},
		{Name: "list_file_reads", InputSchema: obj("path")},
	}
}

func (f *fakeTools) Call(_ context.Context, meta tools.CallMeta, name string, args json.RawMessage) tools.Result {
	f.calls = append(f.calls, name+" "+string(args)+" "+meta.Transport+"/"+meta.Agent.RunID)
	f.metas = append(f.metas, meta)
	body := f.body
	if body == "" {
		body = `{"items":[{"day":"2026-11-25","id":7,"sealed":true},{"day":"2026-11-25","id":8,"conversation_id":"conv-a"}]}`
	}
	return tools.Result{Status: http.StatusOK, Body: []byte(body)}
}

func call(id, name, args string) provider.Reply {
	return provider.Reply{
		Finish: "tool_calls", Usage: provider.Usage{PromptTokens: 100, CompletionTokens: 10},
		Message: provider.Message{Role: "assistant", ToolCalls: []provider.ToolCall{{ID: id, Name: name, Arguments: args}}},
	}
}

func text(s string) provider.Reply {
	return provider.Reply{Finish: "stop", Message: provider.Message{Role: "assistant", Content: s}}
}

const goodResult = `{"title":"Connections","summary_md":"Two connections.","findings":[{"severity":"warning","title":"7","evidence":[{"kind":"network_event","id":"2026-11-25/7"},{"kind":"network_event","id":"2026-11-25/99"}]}],"tables":[{"columns":["id"],"rows":[["7"],["8"]]}]}`

func TestRunSucceedsAndKeepsOnlySeenEvidence(t *testing.T) {
	cost := 0.01
	first := call("c1", "list_network_events", `{}`)
	first.CostUSD = &cost
	p := &script{replies: []provider.Reply{first, call("c2", "submit_result", goodResult)}}
	ft := &fakeTools{}
	var events []runner.Event
	out := (&runner.Runner{Provider: p, Tools: ft}).Run(context.Background(),
		runner.Spec{RunID: "r1", Client: "greywatch-run", Prompt: "list connections", Model: "m"},
		func(e runner.Event) {
			if !runner.IsProgress(e) {
				events = append(events, e)
			}
		})

	require.Equal(t, runner.StatusSucceeded, out.Status, out.Error)
	require.NotNil(t, out.Result)
	assert.Equal(t, []string{`list_network_events {} runner/r1`}, ft.calls)
	assert.Equal(t, "greywatch-run", ft.metas[0].Agent.Client)
	assert.Equal(t, "m", ft.metas[0].Agent.Model)
	ev := out.Result.Findings[0].Evidence
	require.Len(t, ev, 1)
	assert.Equal(t, "2026-11-25/7", ev[0].ID)
	assert.Equal(t, runner.Coverage{ToolCalls: 1, SealedItems: 1, DroppedEvidence: 1}, out.Result.Coverage)
	assert.Equal(t, 200, out.InputTokens)
	assert.Equal(t, 20, out.OutputTokens)
	require.NotNil(t, out.CostUSD)
	assert.InDelta(t, 0.01, *out.CostUSD, 1e-9)
	require.NotEmpty(t, events)
	assert.Equal(t, "tool_call", events[0].Type)
	assert.Equal(t, "status", events[len(events)-1].Type)

	// The second request carries the tool result for the first call.
	last := p.reqs[1].Messages
	assert.Equal(t, "tool", last[len(last)-1].Role)
	assert.Equal(t, "c1", last[len(last)-1].ToolCallID)
	// No LiteLLM user or tags.
	assert.Empty(t, p.reqs[0].Tags)
	assert.Empty(t, p.reqs[0].User)
}

// Evidence ids that a tool returned in another form.
func TestLocalEvidenceIDs(t *testing.T) {
	res := `{"title":"t","summary_md":"s","findings":[{"severity":"info","title":"f","evidence":[
 {"kind":"conversation","id":"conv-a"},{"kind":"conversation","id":"conv-zz"},
 {"kind":"file_read","id":"/Users/me/.ssh/id_ed25519"},{"kind":"file_read","id":"/etc/passwd"},
 {"kind":"http_event","id":"2026-11-25/8","endpoint_id":"e","provider":"p"},{"kind":"file_event","id":"8"}]}]}`
	p := &script{replies: []provider.Reply{
		call("c1", "list_network_events", `{}`),
		call("c2", "list_file_reads", `{"path":"/Users/me/.ssh/id_ed25519"}`),
		call("c3", "submit_result", res),
	}}
	out := (&runner.Runner{Provider: p, Tools: &fakeTools{}}).Run(context.Background(), runner.Spec{Prompt: "p", Model: "m"}, nil)
	require.Equal(t, runner.StatusSucceeded, out.Status, out.Error)
	assert.Equal(t, []runner.Evidence{
		{Kind: "conversation", ID: "conv-a"},
		{Kind: "file_read", ID: "/Users/me/.ssh/id_ed25519"},
		{Kind: "http_event", ID: "2026-11-25/8"},
	}, out.Result.Findings[0].Evidence, "seen ids stay; endpoint_id and provider are dropped")
	assert.Equal(t, 3, out.Result.Coverage.DroppedEvidence)

	_, err := json.Marshal(out.Result)
	require.NoError(t, err)
	bad := `{"title":"t","summary_md":"s","findings":[{"severity":"info","title":"f","evidence":[{"kind":"endpoint","id":"x"}]}]}`
	p = &script{replies: []provider.Reply{call("c1", "submit_result", bad), call("c2", "submit_result", `{"title":"t","summary_md":"s"}`)}}
	out = (&runner.Runner{Provider: p, Tools: &fakeTools{}}).Run(context.Background(), runner.Spec{Prompt: "p", Model: "m"}, nil)
	require.Equal(t, runner.StatusSucceeded, out.Status)
	msgs := p.reqs[1].Messages
	assert.Contains(t, msgs[len(msgs)-1].Content, "valid kind", "other kinds are not local kinds")
}

func TestContentToolsAreHiddenWhenContentIsOff(t *testing.T) {
	p := &script{replies: []provider.Reply{
		call("c1", "get_conversation", `{"conversation_id":"k"}`),
		call("c2", "list_conversations", `{"from":"x"}`),
		call("c3", "submit_result", `{"title":"t","summary_md":"s"}`),
	}}
	ft := &fakeTools{}
	out := (&runner.Runner{Provider: p, Tools: ft}).Run(context.Background(),
		runner.Spec{Prompt: "p", Model: "m"}, nil)
	require.Equal(t, runner.StatusSucceeded, out.Status, out.Error)

	names := map[string]map[string]any{}
	for _, d := range p.reqs[0].Tools {
		names[d.Name] = d.Parameters
	}
	assert.NotContains(t, names, "get_conversation")
	assert.Contains(t, names, "submit_result")
	assert.Contains(t, p.reqs[0].Messages[0].Content, "metadata only")

	require.Len(t, ft.calls, 1, "get_conversation never reaches the tools")
	assert.Contains(t, ft.calls[0], `"from":"x"`)
	msgs := p.reqs[1].Messages
	assert.Contains(t, msgs[len(msgs)-1].Content, "content_not_allowed")
	assert.False(t, out.Result.Coverage.ContentAllowed)

	p = &script{replies: []provider.Reply{call("c1", "submit_result", `{"title":"t","summary_md":"s"}`)}}
	(&runner.Runner{Provider: p, Tools: ft}).Run(context.Background(),
		runner.Spec{Prompt: "p", Model: "m", AllowContent: true}, nil)
	found := false
	for _, d := range p.reqs[0].Tools {
		found = found || d.Name == "get_conversation"
	}
	assert.True(t, found)
}

// Arguments that are not an object and unknown tools never reach the API.
func TestInvalidArgumentsAndUnknownToolsNeverReachTheAPI(t *testing.T) {
	p := &script{replies: []provider.Reply{
		call("c1", "get_application", `{"id":"x"}`),
		call("c3", "list_network_events", `null`),
		call("c4", "list_network_events", `[1]`),
		call("c5", "submit_result", `{"title":"t","summary_md":"s"}`),
	}}
	ft := &fakeTools{}
	out := (&runner.Runner{Provider: p, Tools: ft}).Run(context.Background(), runner.Spec{Prompt: "p", Model: "m"}, nil)
	require.Equal(t, runner.StatusSucceeded, out.Status, out.Error)
	assert.Empty(t, ft.calls)
	assert.Contains(t, p.reqs[1].Messages[len(p.reqs[1].Messages)-1].Content, "unknown_tool")
	msgs := p.reqs[3].Messages
	assert.Contains(t, msgs[len(msgs)-1].Content, "must be a JSON object")
}

func TestParallelIdenticalCallsAreNotALoop(t *testing.T) {
	two := call("a", "list_network_events", `{}`)
	two.Message.ToolCalls = append(two.Message.ToolCalls, provider.ToolCall{ID: "b", Name: "list_network_events", Arguments: `{}`},
		provider.ToolCall{ID: "c", Name: "list_network_events", Arguments: `{}`})
	p := &script{replies: []provider.Reply{two, call("s", "submit_result", `{"title":"t","summary_md":"s"}`)}}
	out := (&runner.Runner{Provider: p, Tools: &fakeTools{}}).Run(context.Background(),
		runner.Spec{Prompt: "p", Model: "m"}, nil)
	assert.Equal(t, runner.StatusSucceeded, out.Status, out.Error)
}

func TestRunFailureModes(t *testing.T) {
	submit := call("s", "submit_result", `{"title":"t","summary_md":"s"}`)
	cases := map[string]struct {
		replies []provider.Reply
		err     error
		spec    func(*runner.Spec)
		status  string
	}{
		"plain text three times": {replies: []provider.Reply{text("a"), text("b"), text("c")}, status: runner.StatusFailed},
		"plain text then submit": {replies: []provider.Reply{text("a"), submit}, status: runner.StatusSucceeded},
		"invalid then valid result": {replies: []provider.Reply{
			call("x", "submit_result", `{"title":"t","summary_md":"s","findings":[{"severity":"urgent","title":"f"}]}`), submit,
		}, status: runner.StatusSucceeded},
		"repeated identical calls": {replies: []provider.Reply{
			call("1", "list_network_events", `{}`), call("2", "list_network_events", `{}`), call("3", "list_network_events", `{}`),
		}, status: runner.StatusFailed},
		"output limit":     {replies: []provider.Reply{{Finish: "length", Message: provider.Message{Content: "…"}}}, status: runner.StatusBudgetExceeded},
		"content filter":   {replies: []provider.Reply{{Finish: "content_filter"}}, status: runner.StatusFailed},
		"provider error":   {err: errors.New("proxy down"), status: runner.StatusFailed},
		"token budget":     {replies: []provider.Reply{call("1", "list_network_events", `{}`)}, spec: func(s *runner.Spec) { s.MaxTokens = 50 }, status: runner.StatusBudgetExceeded},
		"turn limit":       {replies: []provider.Reply{call("1", "list_network_events", `{"a":"1"}`), call("2", "list_network_events", `{"a":"2"}`)}, spec: func(s *runner.Spec) { s.MaxTurns = 2 }, status: runner.StatusBudgetExceeded},
		"invalid json arg": {replies: []provider.Reply{call("1", "list_network_events", `{"app":`), submit}, status: runner.StatusSucceeded},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			spec := runner.Spec{Prompt: "p", Model: "m"}
			if tc.spec != nil {
				tc.spec(&spec)
			}
			out := (&runner.Runner{Provider: &script{replies: tc.replies, err: tc.err}, Tools: &fakeTools{}}).Run(context.Background(), spec, nil)
			assert.Equal(t, tc.status, out.Status, out.Error)
			if tc.status != runner.StatusSucceeded {
				assert.NotEmpty(t, out.Error)
				assert.Nil(t, out.Result)
			}
		})
	}
}

func TestCancelledRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out := (&runner.Runner{Provider: &script{err: fmt.Errorf("wrapped: %w", context.Canceled)}, Tools: &fakeTools{}}).
		Run(ctx, runner.Spec{Prompt: "p", Model: "m"}, nil)
	assert.Equal(t, runner.StatusCancelled, out.Status)
}

func TestLargeToolResultsAreTruncatedForTheModel(t *testing.T) {
	big := `{"data":"` + string(make([]byte, 0)) + fmt.Sprintf("%0*d", 5000, 0) + `"}`
	p := &script{replies: []provider.Reply{call("1", "list_network_events", `{}`), call("2", "submit_result", `{"title":"t","summary_md":"s"}`)}}
	out := (&runner.Runner{Provider: p, Tools: &fakeTools{body: big}}).Run(context.Background(),
		runner.Spec{Prompt: "p", Model: "m", MaxToolResult: 1000}, nil)
	require.Equal(t, runner.StatusSucceeded, out.Status)
	assert.True(t, out.Result.Coverage.TruncatedResult)
	msgs := p.reqs[1].Messages
	assert.Contains(t, msgs[len(msgs)-1].Content, "truncated")
	assert.Less(t, len(msgs[len(msgs)-1].Content), 1200)
}

func TestProxyErrorBodiesStayOutOfTheRun(t *testing.T) {
	out := (&runner.Runner{Provider: &script{err: &provider.Error{Status: 502, Body: "SECRET-INTERNAL"}}, Tools: &fakeTools{}}).
		Run(context.Background(), runner.Spec{Prompt: "p", Model: "m"}, nil)
	assert.Equal(t, runner.StatusFailed, out.Status)
	assert.NotContains(t, out.Error, "SECRET")
	assert.Contains(t, out.Error, "HTTP 502")
	var perr *provider.Error
	require.ErrorAs(t, out.Cause, &perr, "the cause is kept for server logs")
	assert.NotContains(t, out.Cause.Error(), "SECRET", "logs get the status, not the body")
}

// The tools and system prompt must not change between runs of an org, so a
// provider's prompt cache can reuse them; only Anthropic models get the
// explicit cache_control marker.
func TestPromptPrefixIsCacheable(t *testing.T) {
	run := func(model string, now time.Time) provider.TurnRequest {
		p := &script{replies: []provider.Reply{call("c1", "submit_result", goodResult)}}
		(&runner.Runner{Provider: p, Tools: &fakeTools{}}).Run(context.Background(),
			runner.Spec{RunID: "r", Prompt: "list connections", Model: model, Now: now}, nil)
		require.NotEmpty(t, p.reqs)
		return p.reqs[0]
	}
	a := run("deepseek/deepseek-v4-flash", time.Date(2026, 10, 26, 8, 0, 0, 0, time.UTC))
	b := run("deepseek/deepseek-v4-flash", time.Date(2026, 10, 27, 9, 30, 0, 0, time.UTC))
	assert.Equal(t, a.Messages[0], b.Messages[0], "the system prompt does not depend on the time")
	assert.Equal(t, a.Tools, b.Tools)
	assert.True(t, strings.HasPrefix(b.Messages[1].Content, "Current time: 2026-10-27T09:30:00Z\n\n"), b.Messages[1].Content)
	assert.False(t, a.CacheSystem, "providers that cache by themselves get no marker")

	assert.True(t, run("claude-sonnet-4-5", time.Now()).CacheSystem)
	assert.True(t, run("bedrock/anthropic.claude-haiku", time.Now()).CacheSystem)
}

// The step before the final status says how much input the prompt cache
// served, so the user sees whether the cache works.
func TestCacheNote(t *testing.T) {
	// run returns the status steps of a run of two turns (or one) whose
	// last reply reports cached tokens.
	run := func(cached int, oneTurn bool) []string {
		first, last := call("c1", "get_status", `{}`), call("c2", "submit_result", goodResult)
		last.Usage.CachedTokens = cached
		p := &script{replies: []provider.Reply{first, last}}
		if oneTurn {
			p.replies = p.replies[1:]
		}
		var steps []string
		out := (&runner.Runner{Provider: p, Tools: &fakeTools{}}).Run(context.Background(),
			runner.Spec{RunID: "r", Prompt: "status", Model: "m", Now: time.Now()}, func(e runner.Event) {
				if e.Type == "status" && !runner.IsProgress(e) {
					steps = append(steps, e.Text)
				}
			})
		require.Equal(t, runner.StatusSucceeded, out.Status)
		return steps
	}
	assert.Equal(t, []string{"prompt cache: 80 of 200 input tokens", runner.StatusSucceeded}, run(80, false))
	assert.Equal(t, []string{"prompt cache: 200 of 200 input tokens", runner.StatusSucceeded}, run(900, false),
		"a proxy that counts cache reads outside the prompt tokens")
	assert.Equal(t, []string{"prompt cache: the model server reported no cached tokens (200 input tokens)", runner.StatusSucceeded}, run(0, false),
		"no cached tokens is not called a fault")
	assert.Equal(t, []string{"prompt cache: 80 of 100 input tokens", runner.StatusSucceeded}, run(80, true),
		"one turn can read the cache of an earlier run")
	assert.Equal(t, []string{runner.StatusSucceeded}, run(0, true), "one turn without cached tokens says nothing")
}

// hangs is a provider whose request never returns before its context ends.
type hangs struct{}

func (hangs) Turn(ctx context.Context, _ provider.TurnRequest) (provider.Reply, error) {
	<-ctx.Done()
	return provider.Reply{}, ctx.Err()
}

func (hangs) Models(context.Context) ([]provider.ModelInfo, error) { return nil, nil }

// A model request that hangs fails the run with a clear
// message at the turn timeout, not as "time limit reached".
func TestTurnTimeoutNamesTheModel(t *testing.T) {
	var events []runner.Event
	out := (&runner.Runner{Provider: hangs{}, Tools: &fakeTools{}}).Run(context.Background(),
		runner.Spec{Prompt: "p", Model: "m", TurnTimeout: 50 * time.Millisecond, Timeout: time.Minute},
		func(e runner.Event) { events = append(events, e) })
	assert.Equal(t, runner.StatusFailed, out.Status)
	assert.Contains(t, out.Error, "the model did not answer within 50ms (turn 1)")
	require.NotEmpty(t, events)
	assert.Equal(t, runner.Event{Type: "status", Text: "asking the model (turn 1)"}, events[0])
}

// A follow-up gets the chat's earlier turns as prior
// user/assistant messages; a run without content never gets a turn from a
// sealed run.
func TestHistoryBecomesPriorMessages(t *testing.T) {
	history := []runner.Turn{
		{Prompt: "q1", Answer: "a1"},
		{Prompt: "q2 with content", Answer: "a2 quotes a body", Sealed: true},
		{Prompt: "q3", Answer: ""},
	}
	run := func(allow bool, h []runner.Turn) (provider.TurnRequest, []runner.Event) {
		p := &script{replies: []provider.Reply{call("c1", "submit_result", goodResult)}}
		var events []runner.Event
		out := (&runner.Runner{Provider: p, Tools: &fakeTools{}}).Run(context.Background(),
			runner.Spec{Prompt: "and now?", Model: "m", AllowContent: allow, History: h},
			func(e runner.Event) { events = append(events, e) })
		require.Equal(t, runner.StatusSucceeded, out.Status, out.Error)
		return p.reqs[0], events
	}
	type m struct{ role, content string }
	msgs := func(req provider.TurnRequest) []m {
		var out []m
		for _, x := range req.Messages[1 : len(req.Messages)-1] {
			out = append(out, m{x.Role, x.Content})
		}
		return out
	}

	// Metadata only: the sealed turn is left out, and the run says so.
	req, events := run(false, history)
	assert.Equal(t, "system", req.Messages[0].Role)
	assert.Equal(t, []m{{"user", "q1"}, {"assistant", "a1"}, {"user", "q3"}, {"assistant", "(no answer)"}}, msgs(req))
	last := req.Messages[len(req.Messages)-1]
	assert.Equal(t, "user", last.Role)
	assert.True(t, strings.HasPrefix(last.Content, "Current time: "), last.Content)
	assert.True(t, strings.HasSuffix(last.Content, "submit_result.\n\nand now?"), last.Content)
	for _, x := range req.Messages {
		assert.NotContains(t, x.Content, "body")
	}
	assert.Equal(t, runner.Event{Type: "status", Text: "earlier turns of the chat sent: 2; 1 with content left out (this run has no content access)"}, events[0])

	// Content allowed: every turn.
	req, _ = run(true, history)
	assert.Len(t, msgs(req), 6)
	assert.Equal(t, "a2 quotes a body", msgs(req)[3].content)

	// Only sealed turns and no content: no history, the plain question.
	req, events = run(false, history[1:2])
	assert.Len(t, req.Messages, 2)
	assert.True(t, strings.HasSuffix(req.Messages[1].Content, "\n\nand now?"))
	assert.NotContains(t, req.Messages[1].Content, "earlier questions")
	assert.Equal(t, "earlier turns of the chat sent: 0; 1 with content left out (this run has no content access)", events[0].Text)

	// No history: no note, the first message after the system prompt is the question.
	req, events = run(false, nil)
	assert.Len(t, req.Messages, 2)
	assert.Equal(t, "asking the model (turn 1)", events[0].Text)

	// Budgets: the newest turns that fit, at most MaxHistoryTurns.
	var many []runner.Turn
	for i := range 15 {
		many = append(many, runner.Turn{Prompt: fmt.Sprintf("q%d", i), Answer: "a"})
	}
	req, _ = run(false, many)
	got := msgs(req)
	require.Len(t, got, 2*runner.MaxHistoryTurns)
	assert.Equal(t, "q5", got[0].content)
	assert.Equal(t, "q14", got[len(got)-2].content)
	big := strings.Repeat("x", 7<<10)
	var large []runner.Turn
	for i := range 5 {
		large = append(large, runner.Turn{Prompt: fmt.Sprint(i), Answer: big})
	}
	req, _ = run(false, large)
	got = msgs(req)
	require.Len(t, got, 6, "three 7 KiB answers fit in 24 KiB")
	assert.Equal(t, "2", got[0].content)
}

// A clipped history turn stays valid UTF-8.
func TestHistoryClipKeepsUTF8(t *testing.T) {
	p := &script{replies: []provider.Reply{call("c1", "submit_result", goodResult)}}
	long := strings.Repeat("é", 5000) // 2 bytes each: the 8 KiB cut falls on a boundary or inside one
	long2 := "x" + long
	(&runner.Runner{Provider: p, Tools: &fakeTools{}}).Run(context.Background(),
		runner.Spec{Prompt: "q", Model: "m", History: []runner.Turn{{Prompt: long2, Answer: long2}}}, nil)
	require.NotEmpty(t, p.reqs)
	for _, m := range p.reqs[0].Messages {
		assert.True(t, utf8.ValidString(m.Content))
	}
}
