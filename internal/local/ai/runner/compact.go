package runner

import (
	"strings"
)

// The tool definitions go to the model again on every turn, so the runner
// sends a compact form of each catalog tool: a short description written for
// the model instead of the API text (roles, caching, status codes), and a
// schema without limits the API enforces anyway. MCP keeps the full API text.

// toolBriefs are the model-facing tool descriptions. A tool not listed here
// gets the first line of its API description.
// The local catalog (internal/local/ai/tools).
var toolBriefs = map[string]string{
	"get_status":           "Greywatch status: mode, store size, capture audit of the last 24 hours, settings.",
	"list_network_events":  "Network connections (program, domain, IP, port, bytes, rule result), newest first. For the next page, pass next as after with the same filters.",
	"list_file_events":     "File access events (program, operation, path, rule result), newest first. For the next page, pass next as after with the same filters.",
	"list_http_events":     "HTTP requests (metadata: program, method, host, URI, status), newest first. For the next page, pass next as after with the same filters.",
	"get_http_content":     "Headers and bodies (base64) of one HTTP request. Pass day and id from list_http_events.",
	"list_conversations":   "AI tool conversations (metadata), most recent first.",
	"get_conversation":     "One AI tool conversation with its transcript. Pass conversation_id from list_conversations.",
	"search_conversations": "Full-text search (SQLite FTS5) in AI tool conversation text.",
	"list_file_reads":      "Which processes and apps read one file (absolute path).",
	"get_totals":           "Totals per domain (kind=net) or per operation and result (kind=fs).",
	"get_capture_audit":    "What Greywatch could not capture, and why: counts (view=counts) or single samples (view=samples).",
	"get_profiles":         "The user's local network and file rules per app.",
	"get_learned_bypass":   "Apps and hosts whose HTTPS is not decrypted (no bodies captured).",
	"list_processes":       "Processes with flows, file changes or sensitive accesses: program, arguments, signature, counts. For the next page, pass next as after with the same filters.",
	"get_process":          "One process: identity, hosts, file changes, sensitive accesses, HTTP requests. Pass session from list_processes.",
	"list_destinations":    "Hosts apps connected to: processes, flows, bytes, HTTP requests, AI provider, key exchange. For the next page, pass next as after with the same filters.",
	// post-quantum key exchange.
	"get_tls_posture": "Post-quantum or not: TLS/QUIC key exchange per host and app; with ts, session, conn: one connection's detail.",
	// Agent sessions.
	"list_agent_sessions": "AI agent sessions (an agent and the processes it started): state, duration, activity counts. For the next page, pass next as after with the same filters.",
	"get_agent_session":   "One agent session: process tree, hosts, file changes, conversations, flags. Pass session from list_agent_sessions.",
	// The session timeline.
	"get_session_timeline": "One agent session in steps (one per LLM call): commands, file changes, connections, flags; content=true adds prompts, replies, tool calls. For the next page, pass next as after.",
}

// plainParams need no description: the name says enough, and the system
// prompt explains time ranges.
var plainParams = map[string]bool{
	"limit": true, "offset": true, "cursor": true, "from": true, "to": true,
	"endpoint_id": true, "group_id": true, "session_id": true, "id": true,
	"day": true, // after keeps its note on next
}

// keptKeys are the property schema keys the model needs.
var keptKeys = []string{"type", "format", "enum", "items"}

func toolBrief(name, apiDescription string) string {
	if b, ok := toolBriefs[name]; ok {
		return b
	}
	first, _, _ := strings.Cut(apiDescription, "\n")
	return strings.TrimSpace(first)
}

// compactSchema returns a copy of an object schema with only the keys the
// model needs. No org_id to drop.
func compactSchema(schema map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"type", "required", "additionalProperties"} {
		if v, ok := schema[k]; ok {
			out[k] = v
		}
	}
	props := map[string]any{}
	in, _ := schema["properties"].(map[string]any)
	for name, v := range in {
		p, _ := v.(map[string]any)
		q := map[string]any{}
		for _, k := range keptKeys {
			if x, ok := p[k]; ok {
				q[k] = x
			}
		}
		if name == "limit" {
			if x, ok := p["maximum"]; ok {
				q["maximum"] = x // the API refuses a larger page
			}
		}
		if d, _ := p["description"].(string); d != "" && !plainParams[name] {
			q["description"] = firstSentence(d)
		}
		props[name] = q
	}
	out["properties"] = props
	return out
}

func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i >= 0 {
		return s[:i+1]
	}
	return s
}
