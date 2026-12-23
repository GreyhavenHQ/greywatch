package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/ai/client"
	"github.com/stretchr/testify/require"
)

// The run API bodies as the server (internal/local/api/ai.go) decodes
// them: unknown fields, nested too, are refused.
type apiEvent struct {
	Type   string `json:"type"`
	Tool   string `json:"tool,omitempty"`
	Args   string `json:"args,omitempty"`
	Status int    `json:"status,omitempty"`
	Bytes  int    `json:"bytes,omitempty"`
	Text   string `json:"text,omitempty"`
}

type apiResult struct {
	Title     string       `json:"title"`
	SummaryMD string       `json:"summary_md"`
	Findings  []apiFinding `json:"findings"`
	Tables    []apiTable   `json:"tables"`
	Charts    []apiChart   `json:"charts"`
	Coverage  apiCoverage  `json:"coverage"`
}

type apiFinding struct {
	Severity string        `json:"severity"`
	Title    string        `json:"title"`
	DetailMD string        `json:"detail_md"`
	Evidence []apiEvidence `json:"evidence"`
}

type apiEvidence struct {
	Kind       string `json:"kind"`
	ID         string `json:"id"`
	EndpointID string `json:"endpoint_id,omitempty"`
	Provider   string `json:"provider,omitempty"`
}

type apiTable struct {
	Title   string   `json:"title"`
	Columns []string `json:"columns"`
	Rows    [][]any  `json:"rows"`
}

type apiChart struct {
	Title  string `json:"title"`
	Type   string `json:"type"`
	X      string `json:"x"`
	Series []struct {
		Name   string `json:"name"`
		Points []struct {
			X string  `json:"x"`
			Y float64 `json:"y"`
		} `json:"points"`
	} `json:"series"`
}

type apiCoverage struct {
	ToolCalls       int  `json:"tool_calls"`
	SealedItems     int  `json:"sealed_items"`
	TruncatedResult bool `json:"truncated_results"`
	DroppedEvidence int  `json:"dropped_evidence"`
	ContentAllowed  bool `json:"content_allowed"`
}

type apiRunCreate struct {
	Prompt       string `json:"prompt"`
	Model        string `json:"model"`
	Trigger      string `json:"trigger"`
	AllowContent bool   `json:"allow_content"`
	AppTicket    string `json:"app_ticket,omitempty"`
	ThreadID     int64  `json:"thread_id,omitempty"`
}

// fakeRunToken is the run token the fake API gives run 12.
const fakeRunToken = "tok-12"

// apiRunState is what GET /v1/ai/runs/{id} tells an AI request: with
// answer=1 also the prompt and result of a run without content.
type apiRunState struct {
	ID       int64      `json:"id"`
	ThreadID int64      `json:"thread_id"`
	Sealed   bool       `json:"sealed"`
	Status   string     `json:"status"`
	Trigger  string     `json:"trigger"`
	Prompt   string     `json:"prompt,omitempty"`
	Result   *apiResult `json:"result,omitempty"`
}

type apiRunPatch struct {
	RunToken     string     `json:"run_token"`
	AppendSteps  []apiEvent `json:"append_steps,omitempty"`
	Status       string     `json:"status,omitempty"`
	Result       *apiResult `json:"result,omitempty"`
	Error        *string    `json:"error,omitempty"`
	InputTokens  *int64     `json:"input_tokens,omitempty"`
	OutputTokens *int64     `json:"output_tokens,omitempty"`
}

// fakeAPI is the local API's AI side: the switches, the run API and a few
// catalog routes. It records every request.
type fakeAPI struct {
	t *testing.T

	mu        sync.Mutex
	aiAccess  bool
	aiContent bool
	locked    bool
	// cancelAfter: the run is cancelled before this PUT (1: the first; 0: never).
	cancelAfter int
	puts        int
	cancelled   bool
	created     []apiRunCreate
	steps       []apiEvent
	final       *apiRunPatch
	agents      []client.Agent
	tools       []string
	raw         []string // every request, headers and body, for secret checks
	// runs are the stored runs GET /v1/ai/runs/{id} answers for.
	runs map[int64]apiRunState
}

func (f *fakeAPI) fail(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg, "code": code})
}

func strict(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	var hdr bytes.Buffer
	_ = r.Header.Write(&hdr)
	f.raw = append(f.raw, r.Method+" "+r.URL.String()+"\n"+hdr.String()+"\n"+string(body))
	if r.Header.Get(client.HeaderClient) != "ai" {
		f.fail(w, 400, "bad_request", "not an AI request")
		return
	}
	h := r.Header.Get(client.HeaderAgent)
	if len(h) > client.MaxAgentHeader {
		f.fail(w, 400, "bad_request", "agent header too long")
		return
	}
	a, err := client.DecodeAgent(h)
	if err != nil {
		f.t.Errorf("undecodable agent header %q", h)
	}
	f.agents = append(f.agents, a)
	f.tools = append(f.tools, r.Header.Get(client.HeaderTool))
	if !f.aiAccess {
		f.fail(w, 403, "ai_off", "AI access is off")
		return
	}
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/v1/settings":
		_ = json.NewEncoder(w).Encode(map[string]any{"ai_access": f.aiAccess, "ai_content": f.aiContent, "conversation_search": false})
	case r.Method == http.MethodGet && path == "/v1/status":
		_, _ = w.Write([]byte(`{"version":1,"mode":"local"}`))
	case r.Method == http.MethodGet && path == "/v1/events/net":
		_, _ = fmt.Fprintf(w, `{"items":[{"day":"2026-11-25","id":7,"ts":1,"app":"curl","domain":"evil.example","bytes_out":%d},{"day":"2026-11-25","id":8,"ts":2,"app":"git","domain":"github.com"}]}`, 1<<20)
	case r.Method == http.MethodGet && (strings.HasPrefix(path, "/v1/conversations/") || strings.HasPrefix(path, "/v1/http/")):
		if !f.aiContent {
			f.fail(w, 403, "ai_content_off", "AI content access is off")
			return
		}
		if f.locked {
			f.fail(w, 403, "locked", "unlock needed")
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"day":"2026-11-25","id":3,"turns":[]}]}`))
	case r.Method == http.MethodPost && path == "/v1/ai/runs":
		var in apiRunCreate
		if err := strict(body, &in); err != nil {
			f.t.Errorf("POST /v1/ai/runs: %v: %s", err, body)
			f.fail(w, 400, "bad_request", err.Error())
			return
		}
		if in.Prompt == "" {
			f.fail(w, 400, "bad_request", "prompt is required")
			return
		}
		if in.ThreadID != 0 {
			f.fail(w, 400, "bad_request", "thread_id is not accepted")
			return
		}
		if in.Trigger == "app" && in.AppTicket == "" {
			f.fail(w, 403, "not_app", "trigger app needs a ticket")
			return
		}
		if in.AllowContent && !f.aiContent {
			f.fail(w, 403, "ai_content_off", "AI content access is off")
			return
		}
		f.created = append(f.created, in)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 12, "status": "running", "steps": []any{}, "prompt": in.Prompt, "run_token": fakeRunToken})
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/v1/ai/runs/"):
		var id int64
		_, _ = fmt.Sscanf(strings.TrimPrefix(path, "/v1/ai/runs/"), "%d", &id)
		st, ok := f.runs[id]
		if !ok {
			f.fail(w, 404, "not_found", "run not found")
			return
		}
		st.ID = id
		if st.Sealed || r.URL.Query().Get("answer") != "1" {
			st.Prompt, st.Result = "", nil
		}
		_ = json.NewEncoder(w).Encode(st)
	case r.Method == http.MethodPut && path == "/v1/ai/runs/12":
		var in apiRunPatch
		if err := strict(body, &in); err != nil {
			f.t.Errorf("PUT /v1/ai/runs/12: %v: %s", err, body)
			f.fail(w, 400, "bad_request", err.Error())
			return
		}
		if in.RunToken != fakeRunToken {
			f.t.Errorf("PUT /v1/ai/runs/12 without the run token: %q", in.RunToken)
			f.fail(w, 403, "not_run_owner", "not the run's helper")
			return
		}
		f.puts++
		if f.cancelAfter > 0 && f.puts >= f.cancelAfter {
			f.cancelled = true // the app cancelled the run before this PUT
		}
		if f.cancelled || f.final != nil {
			f.fail(w, 409, "run_finished", "the run is finished")
			return
		}
		f.steps = append(f.steps, in.AppendSteps...)
		if in.Status != "" && in.Status != "running" {
			f.final = &in
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 12, "status": "running"})
	default:
		f.fail(w, 403, "ai_forbidden", "not for AI")
	}
}

// serve starts f on a Unix socket and returns a client of it.
func (f *fakeAPI) serve(t *testing.T) *client.Client {
	t.Helper()
	f.t = t
	dir, err := os.MkdirTemp("", "gwai")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "api.sock")
	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return client.NewWithDialer(sock, func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	})
}

func (f *fakeAPI) rawText() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.raw, "\n----\n")
}

// deadClient is a client of a socket that nobody serves.
func deadClient(t *testing.T) *client.Client {
	return client.New(filepath.Join(t.TempDir(), "none.sock"))
}
