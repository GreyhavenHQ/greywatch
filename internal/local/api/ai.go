package api

// AI requests and AI runs. The greywatch-ai helper marks every
// request with X-Greywatch-Client; such a request is gated by the AI
// switches and a route allowlist, and logged (ai_tool_calls). Requests
// without the header (the desktop app, greywatchctl) are served as before.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// AI request headers (sent by greywatch-ai).
const (
	// HeaderClient marks an AI request; its presence alone does.
	HeaderClient = "X-Greywatch-Client"
	// HeaderAgent is base64url (no padding) JSON of aiAgent.
	HeaderAgent = "X-Greywatch-Agent"
	// HeaderTool names the catalog tool behind the request.
	HeaderTool = "X-Greywatch-Tool"

	maxAgentHeader = 4 << 10
	maxToolHeader  = 128
	maxRunBody     = 1 << 20
)

// aiRoute is how the AI gate treats a route. bookkeeping: the run routes,
// which are not logged as tool calls. content: refused while ai_content is
// off. contentParam: a metadata route that is a content route when this
// query parameter asks for content (content=1).
type aiRoute struct {
	bookkeeping, content bool
	contentParam         string
}

// isContent reports whether the request reads content.
func (a aiRoute) isContent(r *http.Request) bool {
	if a.content {
		return true
	}
	if a.contentParam == "" {
		return false
	}
	v := r.URL.Query().Get(a.contentParam)
	return v == "1" || v == "true"
}

// aiAllowed are the route patterns an AI request may reach (as registered
// in routes).
var aiAllowed = map[string]aiRoute{
	"GET /v1/status":                  {},
	"GET /v1/events/net":              {},
	"GET /v1/events/fs":               {},
	"GET /v1/events/http":             {},
	"GET /v1/http/{day}/{id}/content": {content: true},
	"GET /v1/conversations":           {},
	"GET /v1/conversations/{id}":      {content: true},
	"GET /v1/search":                  {content: true},
	"GET /v1/reads":                   {},
	"GET /v1/files/sensitive":         {},
	"GET /v1/files/reads":             {},
	"GET /v1/totals/fs":               {},
	"GET /v1/totals/net":              {},
	"GET /v1/audit/counts":            {},
	"GET /v1/audit/samples":           {},
	"GET /v1/profiles":                {},
	"GET /v1/capture":                 {},
	"GET /v1/rules":                   {},
	"POST /v1/rules/preview":          {},
	"GET /v1/bypass":                  {},
	"GET /v1/settings":                {},
	"GET /v1/summary":                 {},
	"GET /v1/processes":               {},
	"GET /v1/processes/{session}":     {},
	"GET /v1/destinations":            {},
	"GET /v1/tls":                     {},
	"GET /v1/tls/conn":                {},
	"GET /v1/http/{day}/{id}/tls":     {},
	"GET /v1/sessions":                {},
	"GET /v1/sessions/{session}":      {},
	"GET /v1/agents":                  {},
	"POST /v1/ai/runs":                {bookkeeping: true},
	"PUT /v1/ai/runs/{id}":            {bookkeeping: true},
	"GET /v1/ai/runs/{id}":            {bookkeeping: true},
	// The timeline is metadata; with content=1 it carries prompts and
	// replies.
	"GET /v1/sessions/{session}/timeline":          {contentParam: "content"},
	"GET /v1/sessions/{session}/timeline/overview": {},
	"GET /v1/home": {},
}

func isAI(r *http.Request) bool { return len(r.Header.Values(HeaderClient)) > 0 }

// aiAgent is the X-Greywatch-Agent payload; every field is optional.
type aiAgent struct {
	Client    string          `json:"client"`
	Model     string          `json:"model"`
	SessionID string          `json:"session_id"`
	Task      string          `json:"task"`
	Reason    string          `json:"reason"`
	RunID     json.RawMessage `json:"run_id"`
}

var errAgentTooLong = fmt.Errorf("%s is longer than %d bytes", HeaderAgent, maxAgentHeader)

// decodeAgent reads X-Greywatch-Agent leniently: anything undecodable is an
// empty agent. Only a header over the size limit is an error.
func decodeAgent(r *http.Request) (aiAgent, error) {
	var a aiAgent
	h := strings.Join(r.Header.Values(HeaderAgent), "")
	if len(h) > maxAgentHeader {
		return a, errAgentTooLong
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(h, "="))
	if err != nil || json.Unmarshal(b, &a) != nil {
		return aiAgent{}, nil
	}
	return a, nil
}

// runID is the agent's run id ("12" or 12), or nil.
func (a aiAgent) runID() *int64 {
	var s string
	if json.Unmarshal(a.RunID, &s) != nil {
		s = string(a.RunID)
	}
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n <= 0 {
		return nil
	}
	return &n
}

// countingWriter records an AI request's status and response size.
type countingWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (c *countingWriter) WriteHeader(code int) {
	if c.status == 0 {
		c.status = code
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *countingWriter) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	n, err := c.ResponseWriter.Write(b)
	c.bytes += int64(n)
	return n, err
}

func (c *countingWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// gate serves AI requests through the AI switches, the route allowlist and
// the call log (contract order: ai_off, ai_forbidden, ai_content_off, then
// the route's own handler with its unlock).
func (s *Server) gate(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAI(r) {
			mux.ServeHTTP(w, r)
			return
		}
		start := s.cfg.Now()
		_, pattern := mux.Handler(r)
		route, allowed := aiAllowed[pattern]
		agent, agentErr := decodeAgent(r)
		tool := r.Header.Get(HeaderTool)
		if len(tool) > maxToolHeader {
			tool = tool[:maxToolHeader]
		}
		call := store.AICall{
			TS: start.UnixMilli(), Client: agent.Client, Model: agent.Model, SessionID: agent.SessionID,
			Task: agent.Task, Reason: agent.Reason, Tool: tool, Route: r.Method + " " + r.URL.Path,
			Query: r.URL.RawQuery, RunID: agent.runID(),
		}
		cw := &countingWriter{ResponseWriter: w}
		st := s.cfg.Store.Settings()
		switch {
		case !st.AIAccess:
			s.recordAIChange(r, pattern, agent.Client, "AI access is off")
			fail(cw, http.StatusForbidden, "ai_off", errors.New("AI access is off (Settings → AI)"))
		case !allowed:
			s.recordAIChange(r, pattern, agent.Client, "this route is not open to AI requests")
			fail(cw, http.StatusForbidden, "ai_forbidden", errors.New("this route is not open to AI requests"))
		case agentErr != nil:
			fail(cw, http.StatusBadRequest, "bad_request", agentErr)
		case route.isContent(r) && !st.AIContent:
			fail(cw, http.StatusForbidden, "ai_content_off", errors.New("AI content access is off (Settings → AI)"))
		case route.bookkeeping:
			mux.ServeHTTP(w, r)
			return
		default:
			// Logged before it is answered: no log row, no data.
			id, err := s.cfg.Store.LogAICall(call)
			if err != nil {
				fail(w, http.StatusInternalServerError, "internal", fmt.Errorf("log AI call: %w", err))
				return
			}
			mux.ServeHTTP(cw, r)
			if cw.status == 0 {
				cw.status = http.StatusOK
			}
			_ = s.cfg.Store.FinishAICall(id, cw.status, cw.bytes, s.cfg.Now().Sub(start).Milliseconds())
			return
		}
		if route.bookkeeping {
			return
		}
		call.Status, call.Bytes, call.DurationMs = cw.status, cw.bytes, s.cfg.Now().Sub(start).Milliseconds()
		_, _ = s.cfg.Store.LogAICall(call)
	})
}

// --- run wire types (runner.Event and runner.Result) -------------------------

// AIEvent is one run step (runner.Event).
type AIEvent struct {
	Type   string `json:"type"` // tool_call | text | status
	Tool   string `json:"tool,omitempty"`
	Args   string `json:"args,omitempty"`
	Status int    `json:"status,omitempty"` // tool HTTP status
	Bytes  int    `json:"bytes,omitempty"`
	Text   string `json:"text,omitempty"`
}

// AIResult is a run's answer (runner.Result).
type AIResult struct {
	Title     string      `json:"title"`
	SummaryMD string      `json:"summary_md"`
	Findings  []AIFinding `json:"findings"`
	Tables    []AITable   `json:"tables"`
	Charts    []AIChart   `json:"charts"`
	Coverage  AICoverage  `json:"coverage"`
}

// AIFinding is runner.Finding.
type AIFinding struct {
	Severity string       `json:"severity"` // info | warning | critical
	Title    string       `json:"title"`
	DetailMD string       `json:"detail_md"`
	Evidence []AIEvidence `json:"evidence"`
}

// AIEvidence is runner.Evidence. Kind: network_event | http_event |
// file_event | conversation | file_read; ID as the tool returned it (http
// events "<day>/<id>").
type AIEvidence struct {
	Kind       string `json:"kind"`
	ID         string `json:"id"`
	EndpointID string `json:"endpoint_id,omitempty"`
	Provider   string `json:"provider,omitempty"`
}

// AITable is runner.Table.
type AITable struct {
	Title   string   `json:"title"`
	Columns []string `json:"columns"`
	Rows    [][]any  `json:"rows"`
}

// AIChart is runner.Chart.
type AIChart struct {
	Title  string     `json:"title"`
	Type   string     `json:"type"` // line | bar
	X      string     `json:"x"`
	Series []AISeries `json:"series"`
}

// AISeries is runner.Series.
type AISeries struct {
	Name   string         `json:"name"`
	Points []AIChartPoint `json:"points"`
}

// AIChartPoint is runner.ChartPoint.
type AIChartPoint struct {
	X string  `json:"x"`
	Y float64 `json:"y"`
}

// AICoverage is runner.Coverage.
type AICoverage struct {
	ToolCalls       int  `json:"tool_calls"`
	SealedItems     int  `json:"sealed_items"`
	TruncatedResult bool `json:"truncated_results"`
	DroppedEvidence int  `json:"dropped_evidence"`
	ContentAllowed  bool `json:"content_allowed"`
}

// AIRun is ai.runs.get: a run with its prompt, steps and result. For an AI
// request (the helper) prompt, steps and result are left empty.
type AIRun struct {
	store.AIRunSummary
	Prompt string    `json:"prompt"`
	Steps  []AIEvent `json:"steps"`
	Result *AIResult `json:"result"`
	Error  string    `json:"error"`
}

// AIRunCreate is the body of ai.runs.create (helper only).
type AIRunCreate struct {
	Prompt       string `json:"prompt"`
	Model        string `json:"model"`
	Trigger      string `json:"trigger"` // app | mcp | cli (default cli)
	AllowContent bool   `json:"allow_content"`
	// AppTicket is required for trigger app: a ticket the app got from
	// ai.app_ticket and gave the helper (any caller
	// of the helper could mark its run as the app's, and so put its text
	// into the app's chat follow-ups).
	AppTicket string `json:"app_ticket,omitempty"`
	// ThreadID is refused (400 bad_request): only the app adds a run to a
	// chat (ai.threads.runs.add), so an AI client cannot put its answers in
	// a chat's later context.
	ThreadID int64 `json:"thread_id,omitempty"`
}

// AIRunCreated answers ai.runs.create: the run, and the token the helper
// sends with each update of it (only the helper that created
// the run updates it). The store keeps only its hash.
type AIRunCreated struct {
	AIRun
	RunToken string `json:"run_token"`
}

// AIAppTicket answers ai.app_ticket (app only).
type AIAppTicket struct {
	Ticket string `json:"ticket"`
}

// AIThreadAdd is the body of ai.threads.runs.add (app only).
type AIThreadAdd struct {
	RunID int64 `json:"run_id"`
}

// AIRunPatch is the body of ai.runs.update (helper only).
type AIRunPatch struct {
	// RunToken is the token ai.runs.create gave the helper (403
	// not_run_owner without it).
	RunToken     string    `json:"run_token"`
	AppendSteps  []AIEvent `json:"append_steps,omitempty"`
	Status       string    `json:"status,omitempty"`
	Result       *AIResult `json:"result,omitempty"`
	Error        *string   `json:"error,omitempty"`
	InputTokens  *int64    `json:"input_tokens,omitempty"`
	OutputTokens *int64    `json:"output_tokens,omitempty"`
}

// AIRunState answers ai.runs.update and ai.runs.cancel.
type AIRunState struct {
	ID     int64  `json:"id"`
	Status string `json:"status"`
}

// --- run handlers -------------------------------------------------------------

var errAIOnly = errors.New("only the greywatch-ai helper uses this route")

func runID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("bad run id"))
		return 0, false
	}
	return id, true
}

func runErr(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrRunFinished) {
		fail(w, http.StatusConflict, "run_finished", err)
		return
	}
	if errors.Is(err, store.ErrNotRunOwner) {
		fail(w, http.StatusForbidden, "not_run_owner", err)
		return
	}
	sealedErr(w, err)
}

// createRun is ai.runs.create: the helper starts a run.
func (s *Server) createRun(w http.ResponseWriter, r *http.Request) {
	if !isAI(r) {
		fail(w, http.StatusForbidden, "ai_only", errAIOnly)
		return
	}
	var in AIRunCreate
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRunBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	switch in.Trigger {
	case "":
		in.Trigger = "cli"
	case "app", "mcp", "cli":
	default:
		fail(w, http.StatusBadRequest, "bad_request", fmt.Errorf("unknown trigger %q", in.Trigger))
		return
	}
	if in.Trigger != "app" && in.AppTicket != "" {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("app_ticket is for trigger app only"))
		return
	}
	if strings.TrimSpace(in.Prompt) == "" {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("prompt is required"))
		return
	}
	if in.ThreadID != 0 {
		fail(w, http.StatusBadRequest, "bad_request",
			errors.New("thread_id is not accepted: the app adds a run to a chat (POST /v1/ai/threads/{id}/runs)"))
		return
	}
	st := s.cfg.Store.Settings()
	if in.AllowContent && !st.AIContent {
		fail(w, http.StatusForbidden, "ai_content_off", errors.New("AI content access is off (Settings → AI)"))
		return
	}
	now := s.cfg.Now()
	if st.AIMonthlyTokenCap > 0 {
		used, err := s.cfg.Store.AITokensThisMonth(now)
		if err != nil {
			fail(w, http.StatusInternalServerError, "internal", err)
			return
		}
		if used >= st.AIMonthlyTokenCap {
			fail(w, http.StatusTooManyRequests, "ai_token_cap",
				fmt.Errorf("monthly AI token cap reached (%d of %d)", used, st.AIMonthlyTokenCap))
			return
		}
	}
	// Last, so a refused request does not use the ticket up.
	if in.Trigger == "app" && !s.appTickets.use(in.AppTicket, now) {
		fail(w, http.StatusForbidden, "not_app",
			errors.New("trigger app needs a fresh ticket from the Greywatch app (POST /v1/ai/app-ticket)"))
		return
	}
	token, err := randomToken()
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	agent, _ := decodeAgent(r)
	sum, err := s.cfg.Store.CreateAIRun(store.NewAIRun{
		Created: now, Trigger: in.Trigger, Client: agent.Client, Model: in.Model,
		Prompt: in.Prompt, Sealed: in.AllowContent, OwnerHash: store.RunTokenHash(token),
	})
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	writeJSON(w, http.StatusCreated, AIRunCreated{
		AIRun:    AIRun{AIRunSummary: sum, Prompt: in.Prompt, Steps: []AIEvent{}},
		RunToken: token,
	})
}

// updateRun is ai.runs.update: the helper appends steps and finishes the
// run. 409 run_finished tells it the run was cancelled (or finished).
func (s *Server) updateRun(w http.ResponseWriter, r *http.Request) {
	if !isAI(r) {
		fail(w, http.StatusForbidden, "ai_only", errAIOnly)
		return
	}
	id, ok := runID(w, r)
	if !ok {
		return
	}
	var in AIRunPatch
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRunBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	switch in.Status {
	case "", store.AIRunning, store.AISucceeded, store.AIFailed, store.AIBudgetExceeded, store.AICancelled:
	default:
		fail(w, http.StatusBadRequest, "bad_request", fmt.Errorf("unknown status %q", in.Status))
		return
	}
	if (in.InputTokens != nil && *in.InputTokens < 0) || (in.OutputTokens != nil && *in.OutputTokens < 0) {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("tokens must be >= 0"))
		return
	}
	u := store.AIRunUpdate{
		OwnerHash: store.RunTokenHash(in.RunToken),
		Status:    in.Status, Error: in.Error, InputTokens: in.InputTokens, OutputTokens: in.OutputTokens,
	}
	for _, e := range in.AppendSteps {
		b, _ := json.Marshal(e)
		u.AppendSteps = append(u.AppendSteps, b)
	}
	if in.Result != nil {
		u.Result, _ = json.Marshal(in.Result)
	}
	status, err := s.cfg.Store.UpdateAIRun(id, u, s.cfg.Now())
	if err != nil {
		runErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, AIRunState{ID: id, Status: status})
}

// getRun is ai.runs.get. The app gets the whole run (a sealed run needs the
// unlock); the helper gets the status only, so polling never prompts.
func (s *Server) getRun(w http.ResponseWriter, r *http.Request) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	run, err := s.cfg.Store.AIRun(id, false)
	if err != nil {
		runErr(w, err)
		return
	}
	out := AIRun{AIRunSummary: run.AIRunSummary, Error: run.Error, Steps: []AIEvent{}}
	if isAI(r) {
		// answer=1: the prompt and result of a run without content (the
		// helper builds a follow-up's history from them). A sealed run
		// stays status only: this route never asks for the unlock.
		if v := r.URL.Query().Get("answer"); (v == "1" || v == "true") && !run.Sealed {
			if run, err = s.cfg.Store.AIRun(id, true); err != nil {
				runErr(w, err)
				return
			}
			full := openedRun(run)
			out.Prompt, out.Result = full.Prompt, full.Result
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	if run.Sealed && !s.unlock(w, r) {
		return
	}
	if run, err = s.cfg.Store.AIRun(id, true); err != nil {
		runErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, openedRun(run))
}

// openedRun is a run read with its content (store.AIRun with open set).
func openedRun(run *store.AIRunData) AIRun {
	out := AIRun{AIRunSummary: run.AIRunSummary, Prompt: run.Prompt, Error: run.Error, Steps: []AIEvent{}}
	for _, raw := range run.Steps {
		var e AIEvent
		if json.Unmarshal(raw, &e) == nil {
			out.Steps = append(out.Steps, e)
		}
	}
	if len(run.Result) > 0 {
		var res AIResult
		if err := json.Unmarshal(run.Result, &res); err == nil {
			out.Result = &res
		}
	}
	return out
}

// AIThreadRuns is ai.threads.get: one chat's runs, oldest first (at most
// store.MaxThreadRuns, the newest).
type AIThreadRuns struct {
	ID   int64   `json:"id"`
	Runs []AIRun `json:"runs"`
}

// appTicket is ai.app_ticket (app only): a one-time ticket that lets the
// helper the app starts create a run with trigger app. The AI gate refuses
// this route to AI requests, so the helper cannot get one itself.
func (s *Server) appTicket(w http.ResponseWriter, r *http.Request) {
	if isAI(r) {
		fail(w, http.StatusForbidden, "ai_forbidden", errors.New("only the app gets app tickets"))
		return
	}
	t, err := s.appTickets.issue(s.cfg.Now())
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	writeJSON(w, http.StatusOK, AIAppTicket{Ticket: t})
}

// addThreadRun is ai.threads.runs.add (app only): the run the app's helper
// just created joins the chat that holds run {id}. Only an app run, at most
// store.AttachMaxAge old, alone in its own chat may join (409
// not_attachable).
func (s *Server) addThreadRun(w http.ResponseWriter, r *http.Request) {
	chat, ok := runID(w, r)
	if !ok {
		return
	}
	var in AIThreadAdd
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRunBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || in.RunID <= 0 {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("body: {run_id}"))
		return
	}
	if _, err := s.cfg.Store.AttachAIRun(chat, in.RunID, s.cfg.Now()); err != nil {
		if errors.Is(err, store.ErrNotAttachable) {
			fail(w, http.StatusConflict, "not_attachable", err)
			return
		}
		runErr(w, err)
		return
	}
	run, err := s.cfg.Store.AIRun(in.RunID, false)
	if err != nil {
		runErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, run.AIRunSummary)
}

// listThreads is ai.threads.list (app only): chats by their newest run,
// newest first. A chat whose first run is sealed has no title or prompt.
func (s *Server) listThreads(w http.ResponseWriter, r *http.Request) {
	q, err := pageQuery(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	items, next, err := s.cfg.Store.AIThreads(store.Query{Limit: q.Limit, After: q.After})
	page(w, items, next, err)
}

// getThread is ai.threads.get (app only): the chat that holds run {id},
// with every run's prompt, steps and result. One unlock covers the sealed
// runs of the chat.
func (s *Server) getThread(w http.ResponseWriter, r *http.Request) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	_, runs, err := s.cfg.Store.AIThreadRuns(id, false)
	if err != nil {
		runErr(w, err)
		return
	}
	for _, run := range runs {
		if run.Sealed {
			if !s.unlock(w, r) {
				return
			}
			break
		}
	}
	thread, runs, err := s.cfg.Store.AIThreadRuns(id, true)
	if err != nil {
		runErr(w, err)
		return
	}
	out := AIThreadRuns{ID: thread, Runs: make([]AIRun, 0, len(runs))}
	for _, run := range runs {
		out.Runs = append(out.Runs, openedRun(run))
	}
	writeJSON(w, http.StatusOK, out)
}

// listRuns is ai.runs.list (app only): summaries, newest first.
func (s *Server) listRuns(w http.ResponseWriter, r *http.Request) {
	q, err := pageQuery(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	items, next, err := s.cfg.Store.AIRuns(store.Query{Limit: q.Limit, After: q.After})
	page(w, items, next, err)
}

// cancelRun is ai.runs.cancel (app only): a run not yet finished becomes
// cancelled; the helper's next update gets 409 run_finished.
func (s *Server) cancelRun(w http.ResponseWriter, r *http.Request) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	status, err := s.cfg.Store.CancelAIRun(id, s.cfg.Now())
	if err != nil {
		runErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, AIRunState{ID: id, Status: status})
}

// listCalls is ai.calls.list (app only): the AI call log, newest first.
// Filters: from, to (unix ms), client.
func (s *Server) listCalls(w http.ResponseWriter, r *http.Request) {
	q, err := pageQuery(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err)
		return
	}
	items, next, err := s.cfg.Store.AICalls(store.AICallQuery{
		From: q.From, To: q.To, Client: r.URL.Query().Get("client"), Limit: q.Limit, After: q.After,
	})
	page(w, items, next, err)
}

// pageQuery reads from, to, limit and the cursor: "after" as every list
// route, or "cursor" (the same value).
func pageQuery(r *http.Request) (store.Query, error) {
	q, err := query(r)
	if err != nil || q.After != nil {
		return q, err
	}
	if q.After, err = decodeCursor(r.URL.Query().Get("cursor")); err != nil {
		return q, fmt.Errorf("cursor: %w", err)
	}
	return q, nil
}
