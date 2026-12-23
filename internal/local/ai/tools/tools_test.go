package tools_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/ai/client"
	"github.com/GreyhavenHQ/greywatch/internal/local/ai/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type seen struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (s *seen) last() *http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reqs) == 0 {
		return nil
	}
	return s.reqs[len(s.reqs)-1]
}

func fakeAPI(t *testing.T, h http.HandlerFunc) (*tools.Catalog, *seen) {
	t.Helper()
	s := &seen{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.reqs = append(s.reqs, r.Clone(context.Background()))
		s.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	t.Cleanup(srv.Close)
	addr := strings.TrimPrefix(srv.URL, "http://")
	c := client.NewWithDialer("test", func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	})
	return tools.New(c), s
}

// Each tool's parameters are the query parameters its route reads
// (internal/local/api query() and the handlers).
func TestCatalogMatchesTheAPI(t *testing.T) {
	cat, _ := fakeAPI(t, nil)
	want := map[string][]string{
		"get_status":           nil,
		"list_network_events":  {"from", "to", "domain", "hits", "limit", "after"},
		"list_file_events":     {"from", "to", "path_prefix", "hits", "limit", "after"},
		"list_http_events":     {"from", "to", "host", "limit", "after"},
		"get_http_content":     {"day", "id"},
		"list_conversations":   {"from", "to", "limit"},
		"get_conversation":     {"conversation_id", "from", "to"},
		"search_conversations": {"q", "from", "to", "limit"},
		"list_file_reads":      {"path", "from", "to", "limit"},
		"get_totals":           {"kind", "from", "to"},
		"get_capture_audit":    {"view", "from", "to", "host", "kind", "reason", "limit", "after"},
		"get_profiles":         nil,
		"get_learned_bypass":   nil,
		"list_processes":       {"from", "to", "q", "sort", "order", "limit", "after"},
		"get_process":          {"session", "from", "to"},
		"list_destinations":    {"from", "to", "q", "sort", "posture", "order", "limit", "after"},
		"get_tls_posture":      {"from", "to", "host", "posture", "ts", "session", "conn", "limit"},
		"list_agent_sessions":  {"from", "to", "q", "state", "sort", "order", "limit", "after"},
		"get_agent_session":    {"session", "from", "to"},
		"get_session_timeline": {"session", "from", "to", "limit", "after", "content"},
	}
	content := map[string]bool{"get_http_content": true, "get_conversation": true, "search_conversations": true}
	got := map[string][]string{}
	for _, tl := range cat.Tools() {
		props := tl.InputSchema["properties"].(map[string]any)
		var names []string
		for n := range props {
			names = append(names, n)
		}
		got[tl.Name] = names
		assert.Equal(t, "object", tl.InputSchema["type"], tl.Name)
		assert.Equal(t, false, tl.InputSchema["additionalProperties"], tl.Name)
		assert.Equal(t, content[tl.Name], tl.Content, tl.Name)
		assert.NotEmpty(t, tl.Description, tl.Name)
		b, err := json.Marshal(tl.InputSchema)
		require.NoError(t, err)
		assert.True(t, json.Valid(b))
	}
	require.Len(t, got, len(want))
	for name, params := range want {
		assert.ElementsMatch(t, params, got[name], name)
	}
	lim, _ := cat.Lookup("list_network_events")
	l := lim.InputSchema["properties"].(map[string]any)["limit"].(map[string]any)
	assert.Equal(t, "integer", l["type"])
	assert.EqualValues(t, 1000, l["maximum"])
	from := lim.InputSchema["properties"].(map[string]any)["from"].(map[string]any)
	assert.Equal(t, []string{"string", "integer"}, from["type"])
	hc, _ := cat.Lookup("get_http_content")
	assert.ElementsMatch(t, []string{"day", "id"}, hc.InputSchema["required"])
}

func TestCallBuildsTheRequest(t *testing.T) {
	cat, s := fakeAPI(t, nil)
	meta := tools.CallMeta{Transport: "mcp", Agent: client.Agent{Client: "Claude Code", Model: "m"}}
	cases := []struct {
		tool, args, path string
		query            url.Values
	}{
		{"get_status", `{}`, "/v1/status", url.Values{}},
		{
			"list_network_events", `{"from":"2026-11-25T00:00:00Z","to":1764100000000,"domain":"x.com","hits":true,"limit":5,"after":"abc"}`,
			"/v1/events/net",
			url.Values{"from": {"1795564800000"}, "to": {"1764100000000"}, "domain": {"x.com"}, "hits": {"1"}, "limit": {"5"}, "after": {"abc"}},
		},
		{"list_file_events", `{"path_prefix":"/Users/me/.ssh","hits":false,"after":null,"limit":"7"}`, "/v1/events/fs", url.Values{"path_prefix": {"/Users/me/.ssh"}, "limit": {"7"}}},
		{"list_http_events", `{"host":"api.openai.com","after":""}`, "/v1/events/http", url.Values{"host": {"api.openai.com"}}},
		{"get_http_content", `{"day":"2026-11-25","id":42}`, "/v1/http/2026-11-25/42/content", url.Values{}},
		{"list_conversations", `{"limit":10}`, "/v1/conversations", url.Values{"limit": {"10"}}},
		{"get_conversation", `{"conversation_id":"a/b c"}`, "/v1/conversations/a/b c", url.Values{"open": {"1"}}},
		{"search_conversations", `{"q":"password"}`, "/v1/search", url.Values{"q": {"password"}}},
		{"list_file_reads", `{"path":"/etc/hosts"}`, "/v1/reads", url.Values{"path": {"/etc/hosts"}}},
		{"get_totals", `{"kind":"fs","from":1}`, "/v1/totals/fs", url.Values{"from": {"1"}}},
		{"get_capture_audit", `{"host":"x"}`, "/v1/audit/counts", url.Values{"host": {"x"}}},
		{"get_capture_audit", `{"view":"samples","reason":"r","limit":2}`, "/v1/audit/samples", url.Values{"reason": {"r"}, "limit": {"2"}}},
		{"get_profiles", `null`, "/v1/profiles", url.Values{}},
		{"get_learned_bypass", ``, "/v1/bypass", url.Values{}},
		{
			"list_processes", `{"from":1,"q":"node","sort":"flows","order":"asc","limit":5,"after":"5"}`, "/v1/processes",
			url.Values{"from": {"1"}, "q": {"node"}, "sort": {"flows"}, "order": {"asc"}, "limit": {"5"}, "after": {"5"}},
		},
		{"get_process", `{"session":"b:10:1","to":2}`, "/v1/processes/b:10:1", url.Values{"to": {"2"}}},
		{"list_destinations", `{"sort":"host","q":"openai"}`, "/v1/destinations", url.Values{"sort": {"host"}, "q": {"openai"}}},
		{
			"list_agent_sessions", `{"from":1,"q":"claude","state":"running","sort":"tokens","order":"asc","limit":5,"after":"5"}`, "/v1/sessions",
			url.Values{"from": {"1"}, "q": {"claude"}, "state": {"running"}, "sort": {"tokens"}, "order": {"asc"}, "limit": {"5"}, "after": {"5"}},
		},
		{"get_agent_session", `{"session":"b:10:1","from":2}`, "/v1/sessions/b:10:1", url.Values{"from": {"2"}}},
		{
			"get_session_timeline", `{"session":"b:10:1","from":2,"limit":20,"after":"20","content":true}`, "/v1/sessions/b:10:1/timeline",
			url.Values{"from": {"2"}, "limit": {"20"}, "after": {"20"}, "content": {"1"}},
		},
		{"get_session_timeline", `{"session":"b:10:1","content":false}`, "/v1/sessions/b:10:1/timeline", url.Values{}},
	}
	for _, tc := range cases {
		res := cat.Call(context.Background(), meta, tc.tool, json.RawMessage(tc.args))
		require.True(t, res.OK(), "%s: %s", tc.tool, res.Body)
		r := s.last()
		assert.Equal(t, http.MethodGet, r.Method, tc.tool)
		assert.Equal(t, tc.path, r.URL.Path, tc.tool)
		assert.Equal(t, tc.query, r.URL.Query(), tc.tool)
		assert.Equal(t, "ai", r.Header.Get(client.HeaderClient))
		assert.Equal(t, tc.tool, r.Header.Get(client.HeaderTool))
		a, err := client.DecodeAgent(r.Header.Get(client.HeaderAgent))
		require.NoError(t, err)
		assert.Equal(t, meta.Agent, a)
	}
	// The conversation id is one escaped path segment.
	_ = cat.Call(context.Background(), meta, "get_conversation", json.RawMessage(`{"conversation_id":"a/b"}`))
	assert.Equal(t, "/v1/conversations/a%2Fb", s.last().URL.EscapedPath())
}

func TestInvalidArgumentsNeverReachTheAPI(t *testing.T) {
	cat, s := fakeAPI(t, nil)
	for _, tc := range []struct{ tool, args, msg string }{
		{"list_network_events", `{"limit":0}`, "limit"},
		{"list_network_events", `{"limit":1001}`, "limit"},
		{"list_network_events", `{"limit":1.5}`, "integer"},
		{"list_network_events", `{"from":"yesterday"}`, "RFC3339"},
		{"list_network_events", `{"from":-1}`, "RFC3339"},
		{"list_network_events", `{"hits":"maybe"}`, "true or false"},
		{"list_network_events", `{"domain":5}`, "string"},
		{"list_network_events", `{"app":"x"}`, "Unknown argument: app"},
		{"list_network_events", `[1]`, "JSON object"},
		{"get_http_content", `{"day":"2026-11-25"}`, "Missing required argument: id"},
		{"get_http_content", `{"day":"../../x","id":1}`, "YYYY-MM-DD"},
		{"get_http_content", `{"day":"2026-11-25","id":[1]}`, "integer"},
		{"get_totals", `{"kind":"http"}`, "net, fs"},
		{"get_capture_audit", `{"limit":5}`, "view=samples"},
		{"search_conversations", `{"q":""}`, "Missing required argument: q"},
		{"list_processes", `{"sort":"bogus"}`, "must be one of"},
		{"list_destinations", `{"order":"up"}`, "must be one of"},
		{"get_process", `{}`, "Missing required argument: session"},
		{"list_agent_sessions", `{"state":"unknown"}`, "must be one of"},
		{"get_agent_session", `{}`, "Missing required argument: session"},
		{"nope", `{}`, "Unknown tool"},
	} {
		res := cat.Call(context.Background(), tools.CallMeta{}, tc.tool, json.RawMessage(tc.args))
		assert.False(t, res.OK(), tc.args)
		assert.Contains(t, string(res.Body), tc.msg, tc.args)
		assert.NotEmpty(t, res.Code)
		var e struct{ Error, Code string }
		require.NoError(t, json.Unmarshal(res.Body, &e), "the local API's error shape")
	}
	assert.Nil(t, s.last())
}

func TestResultsAreCutWithANote(t *testing.T) {
	cat, _ := fakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/search" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"content off","code":"ai_content_off"}`))
			return
		}
		_, _ = w.Write([]byte(strings.Repeat("x", 300<<10)))
	})
	res := cat.Call(context.Background(), tools.CallMeta{}, "get_status", nil)
	require.True(t, res.OK())
	assert.Less(t, len(res.Body), tools.MaxResultMCP+300)
	assert.Contains(t, string(res.Body), "truncated: the result is larger than 256 KiB")
	res = cat.Call(context.Background(), tools.CallMeta{MaxResult: tools.MaxResultRun}, "get_status", nil)
	assert.Contains(t, string(res.Body), "larger than 32 KiB")

	res = cat.Call(context.Background(), tools.CallMeta{}, "search_conversations", json.RawMessage(`{"q":"x"}`))
	assert.Equal(t, http.StatusForbidden, res.Status)
	assert.Equal(t, "ai_content_off", res.Code)
}

func TestUnreachableAPIIsAResult(t *testing.T) {
	c := client.NewWithDialer("nowhere", func(context.Context) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: assertErr("refused")}
	})
	c.Timeout = time.Second
	res := tools.New(c).Call(context.Background(), tools.CallMeta{}, "get_status", nil)
	assert.Equal(t, http.StatusServiceUnavailable, res.Status)
	assert.Equal(t, "unavailable", res.Code)
	assert.Contains(t, string(res.Body), "cannot reach the Greywatch API")
}

type assertErr string

func (e assertErr) Error() string { return string(e) }

func TestSplitAgent(t *testing.T) {
	a, rest := tools.SplitAgent(json.RawMessage(`{"limit":5,"agent":{"model":"m","session_id":"s1","task":"t","reason":"r","extra":1}}`))
	assert.Equal(t, client.Agent{Model: "m", SessionID: "s1", Task: "t", Reason: "r"}, a)
	assert.JSONEq(t, `{"limit":5}`, string(rest))

	a, rest = tools.SplitAgent(json.RawMessage(`{"agent":"bad","limit":5}`))
	assert.Equal(t, client.Agent{}, a, "a malformed agent never fails the call")
	assert.JSONEq(t, `{"limit":5}`, string(rest))

	a, rest = tools.SplitAgent(json.RawMessage(`{"agent":{"model":7}}`))
	assert.Equal(t, client.Agent{}, a)
	assert.JSONEq(t, `{}`, string(rest))

	_, rest = tools.SplitAgent(json.RawMessage(`[1]`))
	assert.Equal(t, `[1]`, string(rest))

	schema := tools.WithAgent(map[string]any{"type": "object", "properties": map[string]any{"limit": map[string]any{}}, "required": []string{"limit"}})
	assert.Contains(t, schema["properties"], "agent")
	assert.Equal(t, []string{"limit"}, schema["required"], "agent stays optional")
}
