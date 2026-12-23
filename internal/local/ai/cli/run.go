// Package cli implements the greywatch-ai subcommands: mcp,
// run, models. The command in internal/local/ai/cmd/greywatch-ai only wires them to
// the process's stdin, stdout and the local API.
package cli

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/ai/client"
	"github.com/GreyhavenHQ/greywatch/internal/local/ai/provider"
	"github.com/GreyhavenHQ/greywatch/internal/local/ai/runner"
	"github.com/GreyhavenHQ/greywatch/internal/local/ai/tools"
)

// RunClient is the client name of runs in the API's call log.
const RunClient = "greywatch-run"

// Exit codes.
const (
	ExitOK      = 0 // a run finished (in any status); models listed
	ExitFailed  = 1 // the run could not be created; models failed
	ExitBadArgs = 2 // invalid stdin or command line
)

// maxStdin bounds the request read from stdin.
const maxStdin = 1 << 20

// Env is what a subcommand runs with.
type Env struct {
	API    *client.Client
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// ModelHTTP calls the model server; nil uses provider.SafeClient.
	ModelHTTP *http.Client
	Version   string
}

// RunRequest is the one JSON object `run` reads on stdin.
type RunRequest struct {
	Prompt       string `json:"prompt"`
	Model        string `json:"model"`
	BaseURL      string `json:"base_url"`
	APIKey       string `json:"api_key"`
	AllowContent bool   `json:"allow_content"`
	Trigger      string `json:"trigger"`
	// AppTicket is the app's one-time ticket for trigger app (POST
	// /v1/ai/app-ticket, app only); the API refuses trigger app without it.
	AppTicket string `json:"app_ticket,omitempty"`
	// Thread names the chat (a run id of it) of a follow-up in the app's
	// Ask chat. The helper does not put the run in the chat: the app does
	// (POST /v1/ai/threads/{id}/runs), as the API refuses that to AI
	// clients.
	Thread int64 `json:"thread,omitempty"`
	// History are the chat's earlier turns, oldest first. They need
	// Thread. Each run must be in the chat, once. The text of a turn
	// without content comes from the API, not from the request; the
	// request's text is used only for a sealed turn, and only when this run
	// allows content.
	History []HistoryTurn `json:"history,omitempty"`
}

// HistoryTurn is one earlier turn of the chat.
type HistoryTurn struct {
	RunID  int64  `json:"run_id"`
	Prompt string `json:"prompt"`
	Answer string `json:"answer"`
}

// maxHistory bounds the turns checked; the runner sends at most
// runner.MaxHistoryTurns of them.
const maxHistory = 2 * runner.MaxHistoryTurns

// Line is one NDJSON line `run` writes on stdout.
type Line struct {
	Type   string        `json:"type"` // run | step | done | error
	ID     int64         `json:"id,omitempty"`
	Event  *runner.Event `json:"event,omitempty"`
	Status string        `json:"status,omitempty"`
	Error  string        `json:"error,omitempty"`
	Code   string        `json:"code,omitempty"`
}

// lines writes NDJSON lines; a failed write (the caller went away) is
// ignored, the run still reports to the API.
type lines struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func newLines(w io.Writer) *lines {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &lines{enc: enc}
}

func (l *lines) write(v Line) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = l.enc.Encode(v)
}

// Run is `greywatch-ai run`: one analysis run, reported to the API as it
// goes. The API key goes only to the model's base URL.
func Run(ctx context.Context, env Env) int {
	out := newLines(env.Stdout)
	var req RunRequest
	dec := json.NewDecoder(io.LimitReader(env.Stdin, maxStdin))
	if err := dec.Decode(&req); err != nil {
		out.write(Line{Type: "error", Error: "stdin: one JSON object {prompt, model, base_url, api_key, allow_content, trigger, app_ticket, thread, history}: " + jsonErr(err)})
		return ExitBadArgs
	}
	if err := req.check(); err != nil {
		out.write(Line{Type: "error", Error: err.Error()})
		return ExitBadArgs
	}
	history, left, code, err := chatHistory(ctx, env.API, req)
	if err != nil {
		out.write(Line{Type: "error", Error: err.Error(), Code: client.CodeOf(err)})
		return code
	}

	var run struct {
		ID int64 `json:"id"`
		// RunToken goes with every update: only the helper that created
		// the run may update it.
		RunToken string `json:"run_token"`
	}
	body := map[string]any{"prompt": req.Prompt, "model": req.Model, "trigger": req.Trigger, "allow_content": req.AllowContent}
	if req.AppTicket != "" {
		body["app_ticket"] = req.AppTicket
	}
	err = env.API.JSON(ctx, client.Request{
		Method: http.MethodPost, Path: "/v1/ai/runs",
		Body:  body,
		Agent: client.Agent{Client: RunClient, Model: req.Model},
	}, &run)
	if err == nil && run.ID == 0 {
		err = errors.New("the API returned no run id")
	}
	if err != nil {
		out.write(Line{Type: "error", Error: "create the run: " + err.Error(), Code: client.CodeOf(err)})
		return ExitFailed
	}
	out.write(Line{Type: "run", ID: run.ID})

	r := &reporter{api: env.API, id: run.ID, token: run.RunToken, model: req.Model, out: out, stderr: env.Stderr}
	ctx, r.cancel = context.WithCancel(ctx)
	defer r.cancel()
	if left > 0 {
		r.emit(runner.Event{Type: "status", Text: fmt.Sprintf("earlier turns left out: %d (deleted, without an answer, or not asked in the app)", left)})
	}
	httpc := env.ModelHTTP
	if httpc == nil {
		httpc = provider.SafeClient(5 * time.Minute)
	}
	prov := &provider.LiteLLM{BaseURL: req.BaseURL, APIKey: req.APIKey, HTTP: httpc, UserAgent: provider.UserAgent(env.Version)}
	prov.OnRetry = func(attempt int, err error, wait time.Duration) {
		r.emit(runner.Event{Type: "status", Text: fmt.Sprintf("model request failed (attempt %d): %s; retrying in %s",
			attempt, provider.PublicError(err), wait)})
	}
	rn := &runner.Runner{Provider: prov, Tools: tools.New(env.API)}
	outcome := rn.Run(ctx, runner.Spec{
		RunID: strconv.FormatInt(run.ID, 10), Client: RunClient,
		Prompt: req.Prompt, Model: req.Model, AllowContent: req.AllowContent, History: history,
	}, r.emit)

	status, msg := outcome.Status, outcome.Error
	if r.finished() {
		// The app cancelled the run (409 run_finished): it is already
		// terminal, nothing more to report.
		status, msg = runner.StatusCancelled, "the run was cancelled"
	} else {
		r.finish(outcome)
	}
	if outcome.Cause != nil && env.Stderr != nil {
		// The cause, not the user-facing text: still no key, no body.
		_, _ = fmt.Fprintf(env.Stderr, "greywatch-ai: run %d: %s\n", run.ID, modelError(outcome.Cause))
	}
	out.write(Line{Type: "done", Status: status, Error: msg})
	return ExitOK
}

func (r *RunRequest) check() error {
	if r.Prompt == "" || r.Model == "" || r.BaseURL == "" {
		return errors.New("prompt, model and base_url are required")
	}
	if r.Thread < 0 || (len(r.History) > 0 && r.Thread == 0) {
		return errors.New("history needs thread, the chat's run id")
	}
	for _, t := range r.History {
		if t.RunID <= 0 {
			return errors.New("every history turn needs its run_id")
		}
	}
	// An empty trigger is stored as "cli" by the API.
	return checkBaseURL(r.BaseURL)
}

// runState is what the helper may read of a run: the status, and with
// answer=1 the prompt and result of a run without content.
type runState struct {
	ID       int64      `json:"id"`
	ThreadID int64      `json:"thread_id"`
	Sealed   bool       `json:"sealed"`
	Trigger  string     `json:"trigger"`
	Status   string     `json:"status"`
	Prompt   string     `json:"prompt"`
	Result   *runAnswer `json:"result"`
}

// runAnswer is the part of a run's result a follow-up's history uses.
type runAnswer struct {
	Title     string `json:"title"`
	SummaryMD string `json:"summary_md"`
	Findings  []struct {
		Severity string `json:"severity"`
		Title    string `json:"title"`
	} `json:"findings"`
}

// text is an answer for a follow-up's history: the summary and the
// finding titles (as the app shows them).
func (a *runAnswer) text() string {
	out := a.SummaryMD
	if out == "" {
		out = a.Title
	}
	if len(a.Findings) > 0 {
		var b strings.Builder
		b.WriteString("Findings:")
		for _, f := range a.Findings {
			fmt.Fprintf(&b, "\n- [%s] %s", f.Severity, f.Title)
		}
		if out != "" {
			out += "\n\n"
		}
		out += b.String()
	}
	return out
}

// chatHistory builds a follow-up's history with the API. Each turn's run
// must be in the chat, once (else the request is refused). A turn without
// content gets its prompt and answer from the API; a sealed turn keeps the
// request's text only when this run allows content, else the runner leaves
// it out. A run that is gone (retention), has no answer, or was not started
// in the app (trigger) is left out: left counts them.
func chatHistory(ctx context.Context, api *client.Client, req RunRequest) (turns []runner.Turn, left, code int, err error) {
	if len(req.History) == 0 {
		return nil, 0, ExitOK, nil
	}
	h := req.History
	if len(h) > maxHistory {
		h = h[len(h)-maxHistory:]
	}
	get := func(id int64, answer bool) (runState, error) {
		var st runState
		path := "/v1/ai/runs/" + strconv.FormatInt(id, 10)
		if answer {
			path += "?answer=1"
		}
		err := api.JSON(ctx, client.Request{
			Method: http.MethodGet, Path: path,
			Agent: client.Agent{Client: RunClient, Model: req.Model},
		}, &st)
		return st, err
	}
	chat, err := get(req.Thread, false)
	if err != nil {
		return nil, 0, ExitFailed, fmt.Errorf("read chat %d: %w", req.Thread, err)
	}
	seen := map[int64]bool{}
	for _, t := range h {
		if seen[t.RunID] {
			return nil, 0, ExitBadArgs, fmt.Errorf("history run %d is there twice", t.RunID)
		}
		seen[t.RunID] = true
	}
	for _, t := range h {
		st, err := get(t.RunID, true)
		if client.CodeOf(err) == "not_found" {
			left++
			continue
		}
		if err != nil {
			return nil, 0, ExitFailed, fmt.Errorf("read history run %d: %w", t.RunID, err)
		}
		if st.ThreadID != chat.ThreadID {
			return nil, 0, ExitBadArgs, fmt.Errorf("history run %d is not in chat %d", t.RunID, req.Thread)
		}
		switch {
		case st.Trigger != "app" || st.Status != "succeeded":
			left++
		case st.Sealed && req.AllowContent:
			turns = append(turns, runner.Turn{Prompt: t.Prompt, Answer: t.Answer, Sealed: true})
		case st.Sealed:
			// Counted and left out by the runner; its text never goes on.
			turns = append(turns, runner.Turn{Sealed: true})
		case st.Result == nil:
			left++
		default:
			turns = append(turns, runner.Turn{Prompt: st.Prompt, Answer: st.Result.text()})
		}
	}
	return turns, left, ExitOK, nil
}

func checkBaseURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("base_url must be an http or https URL")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("base_url must not have a query or fragment")
	}
	return nil
}

// reporter appends each step to the run in the API and writes it on
// stdout. A 409 run_finished means the app cancelled the run: the run's
// context is cancelled and nothing more is sent.
type reporter struct {
	api    *client.Client
	id     int64
	token  string // the run token, sent with each update
	model  string
	out    *lines
	stderr io.Writer
	cancel context.CancelFunc

	mu     sync.Mutex
	done   bool // the API said run_finished
	warned bool
}

func (r *reporter) path() string { return "/v1/ai/runs/" + strconv.FormatInt(r.id, 10) }

func (r *reporter) agent() client.Agent {
	return client.Agent{Client: RunClient, Model: r.model, RunID: strconv.FormatInt(r.id, 10)}
}

func (r *reporter) finished() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.done
}

func (r *reporter) emit(e runner.Event) {
	r.out.write(Line{Type: "step", Event: &e})
	if r.finished() {
		return
	}
	r.put(context.Background(), map[string]any{"append_steps": []runner.Event{e}})
}

// finish sends the outcome. It uses its own context: the run's may be
// cancelled (signal) and the status must still be stored.
func (r *reporter) finish(o runner.Outcome) {
	body := map[string]any{
		"append_steps": []runner.Event{}, "status": o.Status, "error": o.Error,
		"input_tokens": o.InputTokens, "output_tokens": o.OutputTokens,
	}
	if o.Result != nil {
		body["result"] = o.Result
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r.put(ctx, body)
}

func (r *reporter) put(ctx context.Context, body map[string]any) {
	body["run_token"] = r.token
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err := r.api.JSON(ctx, client.Request{Method: http.MethodPut, Path: r.path(), Body: body, Agent: r.agent()}, nil)
	switch {
	case err == nil:
	case client.CodeOf(err) == "run_finished":
		r.mu.Lock()
		r.done = true
		r.mu.Unlock()
		r.cancel()
	default:
		r.mu.Lock()
		warn := !r.warned
		r.warned = true
		r.mu.Unlock()
		if warn && r.stderr != nil {
			_, _ = fmt.Fprintf(r.stderr, "greywatch-ai: run %d: report to the API: %v\n", r.id, err)
		}
	}
}

// ModelsRequest is the JSON object `models` reads on stdin.
type ModelsRequest struct {
	BaseURL string `json:"base_url"`
	APIKey  string `json:"api_key"`
}

// Models is `greywatch-ai models`: the model names of a base URL.
func Models(ctx context.Context, env Env) int {
	enc := json.NewEncoder(env.Stdout)
	enc.SetEscapeHTML(false)
	fail := func(code int, msg string) int {
		_ = enc.Encode(map[string]string{"error": msg})
		return code
	}
	var req ModelsRequest
	if err := json.NewDecoder(io.LimitReader(env.Stdin, maxStdin)).Decode(&req); err != nil {
		return fail(ExitBadArgs, "stdin: one JSON object {base_url, api_key}: "+jsonErr(err))
	}
	if err := checkBaseURL(req.BaseURL); err != nil {
		return fail(ExitBadArgs, err.Error())
	}
	httpc := env.ModelHTTP
	if httpc == nil {
		httpc = provider.SafeClient(30 * time.Second)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	p := &provider.LiteLLM{BaseURL: req.BaseURL, APIKey: req.APIKey, HTTP: httpc, MaxRetries: -1, UserAgent: provider.UserAgent(env.Version)}
	models, err := p.Models(ctx)
	if err != nil {
		return fail(ExitFailed, modelError(err))
	}
	names := make([]string, 0, len(models))
	for _, m := range models {
		names = append(names, m.Name)
	}
	_ = enc.Encode(map[string][]string{"models": names})
	return ExitOK
}

// modelError describes a model server error for the user who configured
// it: provider.PublicError (no response body, no URL, no key) and a hint.
func modelError(err error) string {
	msg := provider.PublicError(err)
	var perr *provider.Error
	var dns *net.DNSError
	var op *net.OpError
	var unknownCA x509.UnknownAuthorityError
	var hostname x509.HostnameError
	switch {
	case errors.As(err, &perr) && (perr.Status == http.StatusUnauthorized || perr.Status == http.StatusForbidden):
		msg += ": check the API key"
	case errors.As(err, &perr) && perr.Status == http.StatusNotFound:
		msg += ": check the base URL and the model name"
	case errors.As(err, &dns):
		msg += ": the host name does not resolve"
	case errors.Is(err, syscall.ECONNREFUSED):
		msg += ": connection refused (is the model server running?)"
	case errors.As(err, &op) && op.Op == "dial":
		msg += ": cannot connect (is the model server running?)"
	case errors.As(err, &unknownCA), errors.As(err, &hostname):
		msg += ": the server's TLS certificate is not trusted"
	}
	return msg
}

// jsonErr keeps a decode error's message without echoing the input.
func jsonErr(err error) string {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.Is(err, io.EOF):
		return "empty input"
	case errors.As(err, &se):
		return fmt.Sprintf("invalid JSON at byte %d", se.Offset)
	case errors.As(err, &te):
		return fmt.Sprintf("field %s has the wrong type", te.Field)
	}
	return "invalid JSON"
}
