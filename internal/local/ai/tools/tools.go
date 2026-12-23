// Package tools is the AI tool catalog: read-only tools, one
// local API GET route each, for MCP agents and analysis runs. The local API
// has no OpenAPI document, so the schemas are written here from the API's
// query parameters (internal/local/api query() and the handlers). The API enforces
// the AI switches and the unlock; the catalog only shapes the calls.
package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/ai/client"
)

// Result size limits: an MCP agent gets up to 256 KiB, a run's
// model 32 KiB (the runner cuts it).
const (
	MaxResultMCP = 256 << 10
	MaxResultRun = 32 << 10
)

// Tool is one agent-callable operation.
type Tool struct {
	Name        string
	Description string
	InputSchema map[string]any
	// Content: the tool returns captured bodies or conversation text. The
	// API refuses it while ai_content is off.
	Content bool
	// ContentParams make a metadata tool return content; they are left out
	// while content is not allowed (the API refuses them too).
	ContentParams []string

	params []param
	route  func(v map[string]string) (string, error)
	fixed  url.Values // query parameters the tool always sends
}

// HasParam reports whether the tool takes an argument named name.
func (t Tool) HasParam(name string) bool {
	return slices.ContainsFunc(t.params, func(p param) bool { return p.name == name })
}

// Result is the API's answer to one call. Body is JSON: the API payload on
// 2xx, otherwise {"error": "...", "code": "..."}.
type Result struct {
	Status int
	Body   []byte
	// Code is the API error code of a non-2xx result.
	Code string
}

// OK reports a 2xx status.
func (r Result) OK() bool { return r.Status >= 200 && r.Status <= 299 }

// CallMeta says who makes a call, for the API's call log.
type CallMeta struct {
	Transport string // mcp | runner
	// Agent goes into X-Greywatch-Agent (client, model, session, task,
	// reason, run id).
	Agent client.Agent
	// MaxResult bounds the result; zero uses MaxResultMCP. A longer result
	// is cut, with a note for the agent.
	MaxResult int
}

// Catalog holds the tools and calls the API.
type Catalog struct {
	api    *client.Client
	tools  []Tool
	byName map[string]int
}

// New builds the catalog over api.
func New(api *client.Client) *Catalog {
	c := &Catalog{api: api, byName: map[string]int{}}
	for _, t := range catalog() {
		t.InputSchema = schema(t.params)
		c.byName[t.Name] = len(c.tools)
		c.tools = append(c.tools, t)
	}
	return c
}

// Tools returns the tools in a stable order.
func (c *Catalog) Tools() []Tool { return slices.Clone(c.tools) }

// Lookup returns the named tool.
func (c *Catalog) Lookup(name string) (Tool, bool) {
	i, ok := c.byName[name]
	if !ok {
		return Tool{}, false
	}
	return c.tools[i], true
}

// Call runs one tool. It never returns a Go error: invalid calls, API errors
// and an unreachable API come back as a non-2xx Result the agent can read.
func (c *Catalog) Call(ctx context.Context, meta CallMeta, name string, args json.RawMessage) Result {
	t, ok := c.Lookup(name)
	if !ok {
		return errorResult(http.StatusNotFound, "unknown_tool", "Unknown tool: "+name)
	}
	values, res := decodeArgs(t, args)
	if res != nil {
		return *res
	}
	path, err := t.route(values)
	if err != nil {
		return errorResult(http.StatusBadRequest, "invalid_request", err.Error())
	}
	query := url.Values{}
	for k, v := range t.fixed {
		query[k] = v
	}
	for _, p := range t.params {
		if v, ok := values[p.name]; ok && !p.path && p.query != "" {
			query.Set(p.query, v)
		}
	}
	limit := meta.MaxResult
	if limit <= 0 {
		limit = MaxResultMCP
	}
	resp, err := c.api.Do(ctx, client.Request{Path: path, Query: query, Agent: meta.Agent, Tool: name, MaxBytes: limit})
	if err != nil {
		return errorResult(http.StatusServiceUnavailable, "unavailable", err.Error())
	}
	out := Result{Status: resp.Status, Body: resp.Body}
	if !resp.OK() {
		out.Code = client.DecodeError(resp.Status, resp.Body).Code
	}
	if resp.Truncated {
		out.Body = append(out.Body, fmt.Sprintf("\n…[truncated: the result is larger than %d KiB. Use a smaller limit, a shorter time range, or more filters.]", limit>>10)...)
	}
	return out
}

func errorResult(status int, code, msg string) Result {
	b, _ := json.Marshal(map[string]string{"error": msg, "code": code})
	return Result{Status: status, Body: b, Code: code}
}

// --- parameters ----------------------------------------------------------------

type kind int

const (
	kString kind = iota
	kInt
	kTime // unix ms or RFC3339, sent as unix ms
	kBool // sent as "1" when true
	kEnum
)

type param struct {
	name     string
	kind     kind
	desc     string
	enum     []string
	required bool
	path     bool   // a path segment, not a query parameter
	query    string // the API's query parameter name ("" = routing only)
	min, max int64  // kInt bounds when max > 0
}

func timeParam(name, desc string) param {
	return param{name: name, kind: kTime, query: name, desc: desc}
}

var (
	pFrom  = timeParam("from", "Start of the time range: RFC3339 (2026-11-25T08:00:00Z) or unix milliseconds. Without from and to, all stored days are read.")
	pTo    = timeParam("to", "End of the time range (exclusive): RFC3339 or unix milliseconds.")
	pLimit = param{name: "limit", kind: kInt, query: "limit", min: 1, max: 1000, desc: "Page size, 1 to 1000. Default 100."}
	pAfter = param{name: "after", kind: kString, query: "after", desc: "The next value of the previous page, to continue it. Keep the same filters."}
	pHits  = param{name: "hits", kind: kBool, query: "hits", desc: "Only events where a rule decided (result other than observe)."}
	pOrder = param{name: "order", kind: kEnum, query: "order", enum: []string{"asc", "desc"}, desc: "asc or desc. Default: desc, asc for name, pid and host."}
)

const pageNote = ` Returns {"items": [...], "next": "..."}; pass next as after for the next page.`

// catalog is the tool list.
func catalog() []Tool {
	return []Tool{
		{
			Name:        "get_status",
			Description: "Greywatch status on this computer: mode, store size, writer statistics, capture audit counts of the last 24 hours, settings, and whether content is locked.",
			route:       static("/v1/status"),
		},
		{
			Name: "list_network_events",
			Description: "Network connections made by apps on this computer, newest first: program (exe), destination IP, port, domain, protocol, bytes in and out, duration, rule result. Each event has day and id." +
				pageNote,
			params: []param{
				pFrom, pTo,
				{name: "domain", kind: kString, query: "domain", desc: "Exact destination domain or IP."},
				pHits, pLimit, pAfter,
			},
			route: static("/v1/events/net"),
		},
		{
			Name: "list_file_events",
			Description: "File access events of apps on this computer, newest first: program (exe), operation, path, target path, access, rule result. Each event has day and id." +
				pageNote,
			params: []param{
				pFrom, pTo,
				{name: "path_prefix", kind: kString, query: "path_prefix", desc: "Only paths under this folder, for example /Users/me/.ssh."},
				pHits, pLimit, pAfter,
			},
			route: static("/v1/events/fs"),
		},
		{
			Name: "list_http_events",
			Description: "HTTP requests that Greywatch captured on this computer, newest first (metadata only: program (exe), method, host, URI, status, body sizes). Each event has day and id; has_content tells whether get_http_content has its headers and bodies." +
				pageNote,
			params: []param{
				pFrom, pTo,
				{name: "host", kind: kString, query: "host", desc: "Exact request host or destination IP."},
				pLimit, pAfter,
			},
			route: static("/v1/events/http"),
		},
		{
			Name:        "get_http_content",
			Description: "Headers and bodies of one captured HTTP request (bodies are base64). Pass day and id from list_http_events.",
			Content:     true,
			params: []param{
				{name: "day", kind: kString, path: true, required: true, desc: "The event's day (YYYY-MM-DD)."},
				{name: "id", kind: kInt, path: true, required: true, min: 1, max: 1 << 62, desc: "The event's id."},
			},
			route: func(v map[string]string) (string, error) {
				if !validDay(v["day"]) {
					return "", errors.New("day must be YYYY-MM-DD")
				}
				return "/v1/http/" + v["day"] + "/" + v["id"] + "/content", nil
			},
		},
		{
			Name:        "list_conversations",
			Description: `AI tool conversations (LLM calls that apps on this computer made), most recent first: conversation_id, provider, model, first and last time, call count, tokens, flag level. Titles and metadata only. Returns {"items": [...]}.`,
			params:      []param{pFrom, pTo, pLimit},
			route:       static("/v1/conversations"),
		},
		{
			Name:        "get_conversation",
			Description: `One AI tool conversation: its calls, oldest first, with the system prompt and turns. Pass conversation_id from list_conversations.`,
			Content:     true,
			params: []param{
				{name: "conversation_id", kind: kString, path: true, required: true, desc: "The conversation_id from list_conversations."},
				pFrom, pTo,
			},
			route: func(v map[string]string) (string, error) {
				return "/v1/conversations/" + url.PathEscape(v["conversation_id"]), nil
			},
			fixed: url.Values{"open": {"1"}},
		},
		{
			Name:        "search_conversations",
			Description: `Full-text search in AI tool conversation text (needs conversation search on in Greywatch settings). Returns matching calls {"items": [{"day","id","ts","conversation_id"}]}, newest first.`,
			Content:     true,
			params: []param{
				{name: "q", kind: kString, query: "q", required: true, desc: "SQLite FTS5 query, for example password OR token."},
				pFrom, pTo, pLimit,
			},
			route: static("/v1/search"),
		},
		{
			Name:        "list_file_reads",
			Description: `Who read one file: the processes and apps that read it, with first and last time and count, newest first. Returns {"items": [...]}.`,
			params: []param{
				{name: "path", kind: kString, query: "path", required: true, desc: "Absolute file path."},
				pFrom, pTo, pLimit,
			},
			route: static("/v1/reads"),
		},
		{
			Name:        "get_totals",
			Description: `Totals over a time range (minute resolution). kind=net: connections and bytes per domain, largest first. kind=fs: file event counts per operation and result. Returns {"items": [...]}.`,
			params: []param{
				{name: "kind", kind: kEnum, enum: []string{"net", "fs"}, required: true, desc: "net or fs."},
				pFrom, pTo,
			},
			route: func(v map[string]string) (string, error) { return "/v1/totals/" + v["kind"], nil },
		},
		{
			Name: "get_capture_audit",
			Description: `What Greywatch could not capture or decode, and why. view=counts (default): counters per kind, reason and host, largest first. view=samples: single occurrences with detail, newest first, paged. Kind "change" is not a capture failure: it is the record of the changes to the settings, profiles and rules (applied, refused, failed).` +
				pageNote,
			params: []param{
				{name: "view", kind: kEnum, enum: []string{"counts", "samples"}, desc: "counts (default) or samples."},
				pFrom, pTo,
				{name: "host", kind: kString, query: "host", desc: "Exact host."},
				{name: "kind", kind: kString, query: "kind", desc: "samples only: audit kind, as in the counts."},
				{name: "reason", kind: kString, query: "reason", desc: "samples only: audit reason, as in the counts."},
				{name: "limit", kind: kInt, query: "limit", min: 1, max: 1000, desc: "samples only: page size, 1 to 1000."},
				{name: "after", kind: kString, query: "after", desc: "samples only: the next value of the previous page."},
			},
			route: func(v map[string]string) (string, error) {
				if v["view"] == "samples" {
					return "/v1/audit/samples", nil
				}
				for _, k := range []string{"kind", "reason", "limit", "after"} {
					if _, ok := v[k]; ok {
						return "", fmt.Errorf("%s is for view=samples only", k)
					}
				}
				return "/v1/audit/counts", nil
			},
		},
		{
			Name:        "get_profiles",
			Description: `The user's local profiles file: rules for network and file access per app on this computer (null: defaults only).`,
			route:       static("/v1/profiles"),
		},
		{
			Name:        "list_processes",
			Description: `Process instances on this computer that made a network connection, changed a file or accessed a sensitive file in the time range: session, pid, program path and name, arguments (credentials redacted), signature (apple, microsoft, signed, adhoc, unsigned, unknown), signing and team id, connections (flows), distinct hosts, bytes sent and received, file changes, sensitive accesses, HTTP requests, first and last time. Default order: sensitive accesses, then flows, most first. Returns {"items": [...], "next": "...", "total": n}; pass next as after for the next page.`,
			params: []param{
				pFrom, pTo,
				{name: "q", kind: kString, query: "q", desc: "Case-insensitive text in the program name, path, arguments or exe, or an exact pid."},
				{name: "sort", kind: kEnum, query: "sort", enum: []string{"sensitive", "flows", "hosts", "bytes_out", "bytes_in", "changes", "name", "pid", "last_ts"}, desc: "Sort column. Default sensitive."},
				pOrder, pLimit, pAfter,
			},
			route: static("/v1/processes"),
		},
		{
			Name:        "get_process",
			Description: `One process instance: its row as in list_processes, its identity (parent pid, user id, hash, whether it was seen at start), the hosts it connected to, its file changes and sensitive accesses (up to 200 each, newest first), and its HTTP requests (up to 100, with day and id for list_http_events and get_http_content). Pass session from list_processes.`,
			params: []param{
				{name: "session", kind: kString, path: true, required: true, desc: "The session from list_processes."},
				pFrom, pTo,
			},
			route: func(v map[string]string) (string, error) {
				return "/v1/processes/" + url.PathEscape(v["session"]), nil
			},
		},
		{
			Name:        "list_destinations",
			Description: `Hosts (domain, else IP address) that apps on this computer connected to in the time range: whether it is an IP only, how many processes, connections (flows), bytes sent and received, HTTP requests, first and last time, and the AI provider of its dissected calls ("" when none). Default order: flows, most first. Returns {"items": [...], "next": "...", "total": n}; pass next as after for the next page.`,
			params: []param{
				pFrom, pTo,
				{name: "q", kind: kString, query: "q", desc: "Case-insensitive text in the host or AI provider."},
				{name: "sort", kind: kEnum, query: "sort", enum: []string{"flows", "processes", "bytes_out", "bytes_in", "http", "first_ts", "last_ts", "host", "key_exchange"}, desc: "Sort column. Default flows."},
				{name: "posture", kind: kEnum, query: "posture", enum: []string{"pq", "classical", "legacy", "mixed", "resumed", "unknown"}, desc: "key_exchange filter."},
				pOrder, pLimit, pAfter,
			},
			route: static("/v1/destinations"),
		},
		{
			// post-quantum key exchange.
			Name:        "get_tls_posture",
			Description: `The key exchange of the TLS and QUIC connections in the time range, per host and app: posture (pq = a post-quantum ML-KEM group; classical = TLS 1.3 with a classical group such as x25519; legacy = TLS 1.2 or older, which has no post-quantum key exchange; resumed = no new key exchange; unknown = the server's handshake was not seen; a host is mixed when its connections differ), the number of connections, the newest connection's summary ("TLS 1.3, x25519 (not post-quantum)"), and its session and conn. Without conn: {"items": [{host, posture, conns, last_ts, apps: [{app, exe, posture, summary, conns, last_ts, session, conn}]}]}, newest first. With ts, session and conn (from an apps row: ts = its last_ts): that connection's detail: the groups the app offered (in its order) and the group the server picked, the TLS version, the cipher suite, a HelloRetryRequest, where it was seen (passthrough, or intercepted: mitm copies the app's ClientHello, mitm_go is Greywatch's own handshake), the server certificate when visible, the cause in words, and what went over it (bytes, HTTP and LLM calls).`,
			params: []param{
				pFrom, pTo,
				{name: "host", kind: kString, query: "host", desc: "Exact host."},
				{name: "posture", kind: kEnum, query: "posture", enum: []string{"pq", "classical", "legacy", "mixed", "resumed", "unknown"}, desc: "Posture filter."},
				{name: "ts", kind: kInt, query: "ts", desc: "An apps row's last_ts."},
				{name: "session", kind: kString, query: "session", desc: "An apps row's session."},
				{name: "conn", kind: kString, query: "conn", desc: "An apps row's conn: that connection's detail."},
				pLimit,
			},
			route: func(v map[string]string) (string, error) {
				if v["conn"] != "" {
					return "/v1/tls/conn", nil
				}
				return "/v1/tls", nil
			},
		},
		{
			Name:        "list_agent_sessions",
			Description: `AI agent sessions on this computer (Claude Code, Codex, Gemini CLI, … and the user's own agents): one row per agent process with every process it started, whose life overlaps the time range. Each row: session (the agent process), agent and agent_name, pid, program path, name and arguments (credentials redacted), signature, folder (the folder the agent started in: its scope) and folder_state (checked; unknown: no folder recorded; wide: started in a home or root folder, not checked; off: the check is off), started and ended (unix ms, 0 = no exit known; ended_inferred: the exit was not recorded and ended is the last activity seen before the process was found gone), state (running, ended, unknown), lasted_ms, last_ts, and the activity of the whole process tree in the range: commands (the shell commands the agent ran for the user), processes (every process started, one per pid), changes (files changed outside the agent's own state and /dev) and own_changes (the agent's own state files), sensitive accesses, hosts, flows, bytes sent and received, LLM calls, input and output tokens, conversations, models, flags (denied network and file operations, LLM calls with a secret in the prompt or a flag-rule match, sensitive files read by the agent or the commands it ran, and files changed outside the session's folder), outside (the files changed outside the folder, also in flags). Default order: started, newest first. Returns {"items": [...], "next": "...", "total": n, "running": n}; pass next as after for the next page.`,
			params: []param{
				pFrom, pTo,
				{name: "q", kind: kString, query: "q", desc: "Text in the agent, program, path or arguments, or a pid."},
				{name: "state", kind: kEnum, query: "state", enum: []string{"running", "ended"}, desc: "Only running or ended sessions."},
				{name: "sort", kind: kEnum, query: "sort", enum: []string{"started", "lasted", "commands", "processes", "changes", "sensitive", "hosts", "bytes_out", "llm_calls", "tokens", "flags", "name"}, desc: "Sort column. Default started."},
				pOrder, pLimit, pAfter,
			},
			route: static("/v1/sessions"),
		},
		{
			Name:        "get_agent_session",
			Description: `One AI agent session: its row as in list_agent_sessions, the agent process's identity, the process tree (pre-order, depth 0 = the agent, each with arguments, start, end, counts and command = a command the agent ran for the user; up to 2000, tree_truncated when cut), the hosts, the file changes as {files, own} (the user's files and the agent's own state, up to 200 each) and the sensitive accesses (up to 200), newest first, with the process, its conversations (metadata), its flags (denied network and file operations, flagged LLM calls, sensitive reads, outside_folder changes; up to 200), scope (the folders the session may change: start = where it started, argument = added on its command line, git = the repository's git folder) and outside (the files changed outside them, newest first, one per file, with the process; up to 200). Each process of the tree has its cwd. Pass session from list_agent_sessions (or agent_session from list_conversations).`,
			params: []param{
				{name: "session", kind: kString, path: true, required: true, desc: "The session from list_agent_sessions."},
				pFrom, pTo,
			},
			route: func(v map[string]string) (string, error) {
				return "/v1/sessions/" + url.PathEscape(v["session"]), nil
			},
		},
		{
			Name:        "get_session_timeline",
			Description: `One AI agent session as a timeline in steps: one step per LLM call of the session's process tree and what followed it until the next call; step 0 is what came before the first call. Each step has its call (day and id of the HTTP event, process, provider, model, conversation_id, tokens, tool_names, flag level and label) and its items in time order: command (a process started, with its arguments; command=true when the agent ran it for the user), exit, file (a file change, op and result), sensitive (a sensitive file read by the agent or its commands), connect (host:port, one per connection) and flag (net_deny, fs_deny, llm_flag, sensitive_read, plain_credentials, outside_folder). Many file changes in one folder, many connections to one host and the agent's own state files are folded (folds: kind, count, summary); more counts items beyond 200. With content=true (only when AI content access is on) each call also has prompt (the last user message), reply and tools (each tool call's input and result). Pass session from list_agent_sessions. Returns {"steps": [...], "next": "...", "total_steps": n}; pass next as after for the next page.`,
			params: []param{
				{name: "session", kind: kString, path: true, required: true, desc: "The session from list_agent_sessions."},
				pFrom, pTo,
				{name: "limit", kind: kInt, query: "limit", min: 1, max: 200, desc: "Steps per page, 1 to 200. Default 50."},
				pAfter,
				{name: "content", kind: kBool, query: "content", desc: "Also return each call's prompt, reply and tool calls (needs AI content access)."},
			},
			ContentParams: []string{"content"},
			route: func(v map[string]string) (string, error) {
				return "/v1/sessions/" + url.PathEscape(v["session"]) + "/timeline", nil
			},
		},
		{
			Name:        "get_learned_bypass",
			Description: `Apps and hosts whose HTTPS Greywatch could not decrypt (TLS interception failed), so their bodies are not captured, newest first.`,
			route:       static("/v1/bypass"),
		},
	}
}

func static(path string) func(map[string]string) (string, error) {
	return func(map[string]string) (string, error) { return path, nil }
}

func validDay(s string) bool {
	_, err := time.Parse("2006-01-02", s)
	return err == nil && len(s) == 10
}

// schema builds the JSON schema of a parameter list.
func schema(params []param) map[string]any {
	props := map[string]any{}
	required := []string{}
	for _, p := range params {
		s := map[string]any{}
		switch p.kind {
		case kString:
			s["type"] = "string"
		case kInt:
			s["type"] = "integer"
			if p.max > 0 {
				s["minimum"], s["maximum"] = p.min, p.max
			}
		case kTime:
			s["type"] = []string{"string", "integer"}
		case kBool:
			s["type"] = "boolean"
		case kEnum:
			s["type"], s["enum"] = "string", p.enum
		}
		if p.desc != "" {
			s["description"] = p.desc
		}
		props[p.name] = s
		if p.required {
			required = append(required, p.name)
		}
	}
	out := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

// decodeArgs checks a flat JSON object of scalars against the tool's
// parameters and returns the API values.
func decodeArgs(t Tool, raw json.RawMessage) (map[string]string, *Result) {
	values := map[string]string{}
	bad := func(msg string) (map[string]string, *Result) {
		r := errorResult(http.StatusBadRequest, "invalid_request", msg)
		return values, &r
	}
	var obj map[string]any
	if len(bytes.TrimSpace(raw)) > 0 && string(bytes.TrimSpace(raw)) != "null" {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil || obj == nil {
			return bad("Arguments must be a JSON object.")
		}
	}
	for k, v := range obj {
		i := slices.IndexFunc(t.params, func(p param) bool { return p.name == k })
		if i < 0 {
			return bad("Unknown argument: " + k)
		}
		if v == nil || v == "" {
			continue // models often send null or "" for optional arguments
		}
		s, err := t.params[i].value(v)
		if err != nil {
			return bad("Argument " + k + ": " + err.Error())
		}
		if s != "" {
			values[k] = s
		}
	}
	for _, p := range t.params {
		if _, ok := values[p.name]; p.required && !ok {
			return bad("Missing required argument: " + p.name)
		}
	}
	return values, nil
}

func (p param) value(v any) (string, error) {
	switch p.kind {
	case kString:
		s, ok := v.(string)
		if !ok {
			return "", errors.New("must be a string")
		}
		return s, nil
	case kEnum:
		s, ok := v.(string)
		if !ok || !slices.Contains(p.enum, s) {
			return "", fmt.Errorf("must be one of %s", strings.Join(p.enum, ", "))
		}
		return s, nil
	case kBool:
		switch v {
		case true, "true", "1":
			return "1", nil
		case false, "false", "0":
			return "", nil
		}
		return "", errors.New("must be true or false")
	case kInt:
		n, err := integer(v)
		if err != nil {
			return "", err
		}
		if p.max > 0 && (n < p.min || n > p.max) {
			return "", fmt.Errorf("must be from %d to %d", p.min, p.max)
		}
		return strconv.FormatInt(n, 10), nil
	case kTime:
		if s, ok := v.(string); ok {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				return strconv.FormatInt(t.UnixMilli(), 10), nil
			}
		}
		n, err := integer(v)
		if err != nil || n < 0 {
			return "", errors.New("must be RFC3339 (2026-11-25T08:00:00Z) or unix milliseconds")
		}
		return strconv.FormatInt(n, 10), nil
	}
	return "", errors.New("unsupported")
}

func integer(v any) (int64, error) {
	var s string
	switch v := v.(type) {
	case json.Number:
		s = v.String()
	case string:
		s = v
	default:
		return 0, errors.New("must be an integer")
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		// 1.7e12 or 12.0: a whole number in another notation.
		f, ferr := strconv.ParseFloat(s, 64)
		if ferr != nil || f != float64(int64(f)) {
			return 0, errors.New("must be an integer")
		}
		n = int64(f)
	}
	return n, nil
}
