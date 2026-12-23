package writer

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

func jsonStr(v any) string { b, _ := json.Marshal(v); return string(b) }

func sseEvents(evs ...map[string]any) []byte {
	var out []byte
	for _, e := range evs {
		out = append(out, "event: "+e["type"].(string)+"\ndata: "+jsonStr(e)+"\n\n"...)
	}
	return out
}

func llmFrame(ts time.Time, session, host, uri string, req any, respCT string, resp []byte) endpointwire.HTTPTxnFrame {
	return endpointwire.HTTPTxnFrame{TS: ts.UnixMilli(), SessionID: session, Payload: endpointwire.HTTPTxnPayload{
		Method: "POST", Host: host, URI: uri, StatusCode: 200,
		RequestHeaders:  map[string][]string{"Content-Type": {"application/json"}, "Anthropic-Version": {"2023-06-01"}},
		ResponseHeaders: map[string][]string{"Content-Type": {respCT}},
		RequestBody:     []byte(jsonStr(req)), ResponseBody: resp,
	}}
}

// The timeline reads each call's prompt, reply and tool calls from the
// turns the writer's dissection stores, for Anthropic and OpenAI calls
// alike; the writer also fills the first-seen hosts.
func TestTimelineContentFromDissection(t *testing.T) {
	st, w := setup(t, Options{})
	stop := run(w)
	const sess = "b:4:1"
	w.Proc(procinfo.Info{Session: sess, TS: t0.UnixMilli(), PID: 4, UID: 501, Path: "/Users/u/.local/share/claude/versions/2.1.0", Args: []string{"claude"}, Started: true})
	meta := map[string]any{"user_id": jsonStr(map[string]string{"session_id": "11111111-2222-3333-4444-555555555555"})}
	toolUse := []map[string]any{{"type": "tool_use", "id": "tu1", "name": "Bash", "input": map[string]string{"command": "go test ./..."}}}
	// Anthropic: the prompt, then a reply with a Bash tool call; the next
	// request carries the tool result.
	w.HTTP(llmFrame(t0.Add(time.Second), sess, "api.anthropic.com", "/v1/messages", map[string]any{
		"model": "claude-x", "stream": true, "metadata": meta,
		"messages": []map[string]any{{"role": "user", "content": []map[string]any{{"type": "text", "text": "please run the tests"}}}},
	}, "text/event-stream", sseEvents(
		map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""}},
		map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": "Running them."}},
		map[string]any{"type": "content_block_start", "index": 1, "content_block": map[string]any{"type": "tool_use", "id": "tu1", "name": "Bash", "input": map[string]any{}}},
		map[string]any{"type": "content_block_delta", "index": 1, "delta": map[string]any{"type": "input_json_delta", "partial_json": `{"command":"go test ./..."}`}},
		map[string]any{"type": "message_stop"},
	)))
	w.HTTP(llmFrame(t0.Add(2*time.Second), sess, "api.anthropic.com", "/v1/messages", map[string]any{
		"model": "claude-x", "stream": true, "metadata": meta,
		"messages": []map[string]any{
			{"role": "user", "content": []map[string]any{{"type": "text", "text": "please run the tests"}}},
			{"role": "assistant", "content": append([]map[string]any{{"type": "text", "text": "Running them."}}, toolUse...)},
			{"role": "user", "content": []map[string]any{{"type": "tool_result", "tool_use_id": "tu1", "content": "ok  p 0.1s"}}},
		},
	}, "text/event-stream", sseEvents(
		map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""}},
		map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": "All tests pass."}},
		map[string]any{"type": "message_stop"},
	)))
	// OpenAI chat completions: a shell tool call, its result in a tool
	// message of the next request.
	toolCalls := []map[string]any{{"id": "call1", "type": "function", "function": map[string]string{"name": "shell", "arguments": `{"cmd":"ls"}`}}}
	w.HTTP(llmFrame(t0.Add(3*time.Second), sess, "api.openai.com", "/v1/chat/completions", map[string]any{
		"model": "gpt-x", "prompt_cache_key": "oa-1",
		"messages": []map[string]any{{"role": "system", "content": "be brief"}, {"role": "user", "content": "list the files"}},
	}, "application/json", []byte(jsonStr(map[string]any{"choices": []map[string]any{{"message": map[string]any{"content": "", "tool_calls": toolCalls}}}}))))
	w.HTTP(llmFrame(t0.Add(4*time.Second), sess, "api.openai.com", "/v1/chat/completions", map[string]any{
		"model": "gpt-x", "prompt_cache_key": "oa-1",
		"messages": []map[string]any{
			{"role": "system", "content": "be brief"},
			{"role": "user", "content": "list the files"},
			{"role": "assistant", "content": nil, "tool_calls": toolCalls},
			{"role": "tool", "tool_call_id": "call1", "content": "a.txt"},
		},
	}, "application/json", []byte(jsonStr(map[string]any{"choices": []map[string]any{{"message": map[string]any{"content": "There is a.txt."}}}}))))
	stop()

	p, err := st.Timeline(sess, store.TimelineQuery{Content: true})
	if err != nil {
		t.Fatal(err)
	}
	type got struct {
		Provider, Prompt, Reply string
		Tools                   []store.TimelineTool
	}
	var calls []got
	for _, s := range p.Steps {
		if c := s.Call; c != nil {
			calls = append(calls, got{c.Provider, c.Prompt, c.Reply, c.Tools})
		}
	}
	want := []got{
		{"anthropic", "please run the tests", "Running them.", []store.TimelineTool{{Name: "Bash", Input: `{"command":"go test ./..."}`, Result: "ok  p 0.1s"}}},
		{"anthropic", "", "All tests pass.", nil},
		{"openai", "list the files", "", []store.TimelineTool{{Name: "shell", Input: `{"cmd":"ls"}`, Result: "a.txt"}}},
		{"openai", "", "There is a.txt.", nil},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls\n got %+v\nwant %+v", calls, want)
	}
	h, err := st.Home(context.Background(), 0, 0, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for _, d := range h.NewDestinations {
		hosts = append(hosts, d.Host)
	}
	if !reflect.DeepEqual(hosts, []string{"api.openai.com", "api.anthropic.com"}) {
		t.Fatalf("first-seen hosts %v", hosts)
	}
}
