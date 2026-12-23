package cli_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/ai/cli"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// connect starts the MCP server over in-memory transports and returns a
// client session named "Claude Code".
func connect(t *testing.T, api *fakeAPI) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	srv := cli.NewMCPServer(ctx, api.serve(t), "test")
	st, ct := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, st, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "Claude Code", Version: "2.1"}, nil).Connect(ctx, ct, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func toolNames(t *testing.T, cs *mcp.ClientSession) []string {
	t.Helper()
	res, err := cs.ListTools(context.Background(), nil)
	require.NoError(t, err)
	var names []string
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
		assert.True(t, tl.Annotations.ReadOnlyHint, tl.Name)
	}
	return names
}

func callText(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	require.NoError(t, err)
	require.Len(t, res.Content, 1)
	return res.Content[0].(*mcp.TextContent).Text, res.IsError
}

func TestMCPListsContentToolsOnlyWhenAllowed(t *testing.T) {
	content := []string{"get_http_content", "get_conversation", "search_conversations"}

	names := toolNames(t, connect(t, &fakeAPI{aiAccess: true}))
	assert.Len(t, names, 17)
	for _, c := range content {
		assert.NotContains(t, names, c)
	}

	names = toolNames(t, connect(t, &fakeAPI{aiAccess: true, aiContent: true}))
	assert.Len(t, names, 20)
	for _, c := range content {
		assert.Contains(t, names, c)
	}

	// AI off: the settings read is refused, so metadata tools only.
	names = toolNames(t, connect(t, &fakeAPI{aiContent: true}))
	assert.Len(t, names, 17)
}

// The session timeline is a metadata tool; its content argument is listed
// only when content is allowed.
func TestMCPTimelineContentParam(t *testing.T) {
	props := func(api *fakeAPI) map[string]any {
		res, err := connect(t, api).ListTools(context.Background(), nil)
		require.NoError(t, err)
		for _, tl := range res.Tools {
			if tl.Name == "get_session_timeline" {
				b, err := json.Marshal(tl.InputSchema)
				require.NoError(t, err)
				var s struct {
					Properties map[string]any `json:"properties"`
				}
				require.NoError(t, json.Unmarshal(b, &s))
				return s.Properties
			}
		}
		t.Fatal("no get_session_timeline")
		return nil
	}
	off := props(&fakeAPI{aiAccess: true})
	assert.NotContains(t, off, "content")
	assert.Contains(t, off, "session")
	assert.Contains(t, props(&fakeAPI{aiAccess: true, aiContent: true}), "content")
}

func TestMCPCallSendsTheAgent(t *testing.T) {
	api := &fakeAPI{aiAccess: true}
	cs := connect(t, api)
	res, err := cs.ListTools(context.Background(), nil)
	require.NoError(t, err)
	i := slices.IndexFunc(res.Tools, func(tl *mcp.Tool) bool { return tl.Name == "list_network_events" })
	require.GreaterOrEqual(t, i, 0)
	schema := res.Tools[i].InputSchema.(map[string]any)
	assert.Contains(t, schema["properties"], "agent")

	text, isErr := callText(t, cs, "list_network_events", map[string]any{
		"limit": 5, "agent": map[string]any{"model": "claude-opus-4-5", "session_id": "7f3k9q2m", "task": "Find uploads", "reason": "List connections"},
	})
	assert.False(t, isErr, text)
	assert.Contains(t, text, "evil.example")

	api.mu.Lock()
	defer api.mu.Unlock()
	last := len(api.agents) - 1
	assert.Equal(t, "list_network_events", api.tools[last])
	a := api.agents[last]
	assert.Equal(t, "Claude Code", a.Client, "the MCP clientInfo name")
	assert.Equal(t, "claude-opus-4-5", a.Model)
	assert.Equal(t, "7f3k9q2m", a.SessionID)
	assert.Equal(t, "Find uploads", a.Task)
	assert.Equal(t, "List connections", a.Reason)
	assert.NotContains(t, api.raw[len(api.raw)-1], "agent=", "the agent argument is not a query parameter")
}

func TestMCPErrors(t *testing.T) {
	// AI turned off after the server started.
	api := &fakeAPI{aiAccess: true, aiContent: true}
	cs := connect(t, api)
	api.mu.Lock()
	api.aiAccess = false
	api.mu.Unlock()
	text, isErr := callText(t, cs, "get_status", nil)
	assert.True(t, isErr)
	assert.Equal(t, "Greywatch AI access is off. Turn on Settings → AI → Allow AI access in the Greywatch app.", text)

	// Content turned off after the server listed the content tools.
	api.mu.Lock()
	api.aiAccess, api.aiContent = true, false
	api.mu.Unlock()
	text, isErr = callText(t, cs, "get_conversation", map[string]any{"conversation_id": "c1"})
	assert.True(t, isErr)
	assert.Contains(t, text, "AI content access is off")

	api.mu.Lock()
	api.aiContent, api.locked = true, true
	api.mu.Unlock()
	text, isErr = callText(t, cs, "get_http_content", map[string]any{"day": "2026-11-25", "id": 3})
	assert.True(t, isErr)
	assert.Equal(t, "Content is locked. Unlock in the Greywatch app, then ask again.", text)

	// Invalid arguments: the catalog's error, for the agent to fix.
	text, isErr = callText(t, cs, "list_network_events", map[string]any{"limit": 5000})
	assert.True(t, isErr)
	assert.Contains(t, text, "limit")
	assert.Contains(t, text, "invalid_request")
}

func TestMCPWithoutTheAPI(t *testing.T) {
	// A client of a socket nobody serves.
	ctx := context.Background()
	srv := cli.NewMCPServer(ctx, deadClient(t), "test")
	st, ct := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, st, nil)
	require.NoError(t, err)
	defer func() { _ = ss.Close() }()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "x"}, nil).Connect(ctx, ct, nil)
	require.NoError(t, err)
	defer func() { _ = cs.Close() }()
	text, isErr := callText(t, cs, "get_status", nil)
	assert.True(t, isErr)
	assert.True(t, strings.HasPrefix(text, "cannot reach the Greywatch API"), text)
}
