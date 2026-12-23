package client_test

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/ai/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serveUnix serves h on a Unix socket in a short temp dir and returns a
// client of it.
func serveUnix(t *testing.T, h http.Handler) *client.Client {
	t.Helper()
	dir, err := os.MkdirTemp("", "gwai")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "api.sock")
	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return client.NewWithDialer(sock, func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	})
}

func TestHeadersOnEveryRequest(t *testing.T) {
	var got []http.Header
	var bodies []string
	c := serveUnix(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Clone())
		var b bytes.Buffer
		_, _ = b.ReadFrom(r.Body)
		bodies = append(bodies, r.Method+" "+r.URL.RequestURI()+" "+b.String())
		_, _ = w.Write([]byte(`{"id":3}`))
	}))
	agent := client.Agent{Client: "Claude Code", Model: "m", SessionID: "s123", Task: "t\nwith\tcontrol", Reason: "r", RunID: "12"}
	res, err := c.Do(context.Background(), client.Request{Path: "/v1/events/net", Query: map[string][]string{"limit": {"5"}}, Agent: agent, Tool: "list_network_events"})
	require.NoError(t, err)
	assert.True(t, res.OK())
	var out struct{ ID int }
	require.NoError(t, c.JSON(context.Background(), client.Request{Method: http.MethodPost, Path: "/v1/ai/runs", Body: map[string]any{"a": 1}}, &out))
	assert.Equal(t, 3, out.ID)

	require.Len(t, got, 2)
	assert.Equal(t, "ai", got[0].Get(client.HeaderClient))
	assert.Equal(t, "list_network_events", got[0].Get(client.HeaderTool))
	assert.Equal(t, "ai", got[1].Get(client.HeaderClient), "bookkeeping calls are AI requests too")
	assert.Empty(t, got[1].Values(client.HeaderTool), "no tool header for bookkeeping")
	assert.Equal(t, "application/json", got[1].Get("Content-Type"))
	assert.Equal(t, []string{"GET /v1/events/net?limit=5 ", `POST /v1/ai/runs {"a":1}`}, bodies)

	h := got[0].Get(client.HeaderAgent)
	assert.NotContains(t, h, "=", "base64url without padding")
	a, err := client.DecodeAgent(h)
	require.NoError(t, err)
	assert.Equal(t, client.Agent{Client: "Claude Code", Model: "m", SessionID: "s123", Task: "t with control", Reason: "r", RunID: "12"}, a)
	empty, err := client.DecodeAgent(got[1].Get(client.HeaderAgent))
	require.NoError(t, err)
	assert.Equal(t, client.Agent{}, empty)
}

func TestAgentHeaderStaysUnderTheLimit(t *testing.T) {
	long := strings.Repeat(`"<\é`, 2000)
	h := client.Agent{Client: long, Model: long, SessionID: long, Task: long, Reason: long, RunID: long}.Header()
	assert.LessOrEqual(t, len(h), client.MaxAgentHeader)
	a, err := client.DecodeAgent(h)
	require.NoError(t, err)
	assert.NotEmpty(t, a.Task)
	assert.LessOrEqual(t, len(a.SessionID), 64)
	for _, r := range a.Task {
		assert.NotEqual(t, '�', r, "no broken runes")
	}
}

func TestErrorsAndTruncation(t *testing.T) {
	c := serveUnix(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/off":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"AI access is off","code":"ai_off"}`))
		case "/v1/plain":
			http.Error(w, "boom", http.StatusInternalServerError)
		default:
			_, _ = w.Write([]byte(strings.Repeat("x", 100)))
		}
	}))
	err := c.JSON(context.Background(), client.Request{Path: "/v1/off"}, nil)
	var apiErr *client.APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, &client.APIError{Status: 403, Code: "ai_off", Message: "AI access is off"}, apiErr)
	assert.Equal(t, "ai_off", client.CodeOf(err))

	err = c.JSON(context.Background(), client.Request{Path: "/v1/plain"}, nil)
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, "boom", apiErr.Message)
	assert.Empty(t, apiErr.Code)

	res, err := c.Do(context.Background(), client.Request{Path: "/v1/big", MaxBytes: 10})
	require.NoError(t, err)
	assert.True(t, res.Truncated)
	assert.Len(t, res.Body, 10)

	// The {"error":{"code","message"}} shape decodes too.
	e := client.DecodeError(403, []byte(`{"error":{"code":"x","message":"y"}}`))
	assert.Equal(t, "x", e.Code)
	assert.Equal(t, "y", e.Message)
}

func TestUnreachable(t *testing.T) {
	c := client.New(filepath.Join(t.TempDir(), "none.sock"))
	_, err := c.Do(context.Background(), client.Request{Path: "/v1/status"})
	var u *client.UnreachableError
	require.ErrorAs(t, err, &u)
	assert.Contains(t, err.Error(), "cannot reach the Greywatch API")
}

func TestSocketEnv(t *testing.T) {
	t.Setenv("GREYWATCH_API_SOCKET", "/tmp/x.sock")
	assert.Equal(t, "/tmp/x.sock", client.Socket())
	t.Setenv("GREYWATCH_API_SOCKET", "")
	assert.NotEmpty(t, client.Socket())
}
