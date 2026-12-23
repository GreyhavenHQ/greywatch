package api

import (
	"encoding/json"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

func seedSessions(t *testing.T, st *store.Store, now time.Time) {
	t.Helper()
	at := func(m int) int64 { return now.Add(time.Duration(-m) * time.Minute).UnixMilli() }
	b := store.Batch{
		Procs: []store.ProcRow{
			{Session: "b:1:1", TS: at(30), PID: 1, UID: 501, Path: "/usr/local/bin/claude", Args: []string{"claude"}, Started: true},
			{Session: "b:2:1", ParentSession: "b:1:1", TS: at(20), PID: 2, UID: 501, Path: "/usr/bin/git", Args: []string{"git", "log"}, Started: true},
			{Session: "b:3:1", TS: at(25), PID: 3, UID: 501, Path: "/opt/homebrew/bin/codex", Args: []string{"codex"}, Started: true},
			procinfo.Exit("b:3:1", 501, 3, at(10)),
		},
		Net: []store.NetRow{{TS: at(15), Session: "b:2:1", ConnID: "c1", Domain: "github.com", DestIP: "1.1.1.1", Protocol: "tcp", BytesOut: 5, Result: "observe", Phase: "close"}},
		HTTP: []store.HTTPRow{{
			TS: at(5), Session: "b:1:1", Method: "POST", Host: "api.anthropic.com", URI: "/v1/messages", Proto: "HTTP/2.0", Status: 200,
			Dissected: &store.DissectedRow{Provider: "anthropic", ConversationID: "conv-1", InputTokens: 3, OutputTokens: 4},
		}},
	}
	if err := st.Write(&b); err != nil {
		t.Fatal(err)
	}
}

func TestSessionsAPI(t *testing.T) {
	e := newAIEnv(t)
	seedSessions(t, e.st, e.now)
	e.srv.cfg.Alive = func(s string) (bool, bool) { return s == "b:1:1", true }
	rng := fmt.Sprintf("from=%d&to=%d", e.now.Add(-time.Hour).UnixMilli(), e.now.Add(time.Minute).UnixMilli())

	r := e.call("GET", "/v1/sessions?"+rng+"&limit=1&order=asc", nil, nil)
	var p SessionPage
	if r.code != 200 || json.Unmarshal([]byte(r.body), &p) != nil {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if p.Total != 2 || p.Running != 1 || len(p.Items) != 1 || p.Next != "1" || p.Items[0].Session != "b:1:1" {
		t.Fatalf("page %+v", p)
	}
	c := p.Items[0]
	if c.AgentName != "Claude Code" || c.State != store.StateRunning || c.Commands != 0 || c.Processes != 1 || c.Flows != 1 || c.LLMCalls != 1 ||
		c.LastedMs != 30*60000 {
		t.Fatalf("row %+v", c)
	}
	r = e.call("GET", "/v1/sessions?"+rng+"&state=ended", nil, nil)
	p = SessionPage{}
	if json.Unmarshal([]byte(r.body), &p) != nil || p.Total != 1 || p.Running != 0 || p.Items[0].Session != "b:3:1" || p.Items[0].Ended == 0 {
		t.Fatalf("ended: %s", r.body)
	}
	for _, q := range []string{"sort=bogus", "order=x", "state=unknown", "after=x", "to=x"} {
		if r := e.call("GET", "/v1/sessions?"+q, nil, nil); r.code != 400 || r.errCode() != "bad_request" {
			t.Fatalf("%s: %d %s", q, r.code, r.body)
		}
	}

	r = e.call("GET", "/v1/sessions/"+url.PathEscape("b:1:1")+"?"+rng, nil, nil)
	var d store.SessionDetail
	if r.code != 200 || json.Unmarshal([]byte(r.body), &d) != nil {
		t.Fatalf("detail %d %s", r.code, r.body)
	}
	if len(d.Tree) != 2 || d.Tree[1].Depth != 1 || len(d.Hosts) != 1 || len(d.Conversations) != 1 || d.Changes.Files == nil || d.Changes.Own == nil || d.Flags == nil {
		t.Fatalf("detail %+v", d)
	}
	if r := e.call("GET", "/v1/sessions/b:2:1?"+rng, nil, nil); r.code != 404 || r.errCode() != "not_found" {
		t.Fatalf("member: %d %s", r.code, r.body)
	}

	// Conversations link to the session; the summary counts sessions.
	r = e.call("GET", "/v1/conversations?"+rng, nil, nil)
	var cp Page[store.ConversationSummary]
	if json.Unmarshal([]byte(r.body), &cp) != nil || len(cp.Items) != 1 || cp.Items[0].AgentSession != "b:1:1" {
		t.Fatalf("conversations %s", r.body)
	}
	r = e.call("GET", "/v1/summary?"+rng, nil, nil)
	var sum Summary
	if json.Unmarshal([]byte(r.body), &sum) != nil || sum.AgentSessions != 2 || sum.AgentRunning != 1 || sum.Since == 0 || sum.StoreBytes == 0 {
		t.Fatalf("summary %s", r.body)
	}
}

func TestAgentsAPI(t *testing.T) {
	e := newAIEnv(t)
	seedSessions(t, e.st, e.now)
	r := e.call("GET", "/v1/agents", nil, nil)
	var a Agents
	if r.code != 200 || json.Unmarshal([]byte(r.body), &a) != nil || len(a.Builtin) != 11 || a.Custom == nil || len(a.Custom) != 0 || !a.Builtin[0].Builtin {
		t.Fatalf("get: %d %s", r.code, r.body)
	}
	r = e.call("PUT", "/v1/agents", AgentsPut{Custom: []AgentDef{
		{ID: "custom:mine", Name: "Mine", Match: []string{"git"}},
		{Name: "Other", Match: []string{"other"}},
	}}, nil)
	a = Agents{}
	if r.code != 200 || json.Unmarshal([]byte(r.body), &a) != nil || len(a.Custom) != 2 ||
		a.Custom[0].ID != "custom:mine" || a.Custom[1].ID != "custom:other" || a.Custom[1].Builtin {
		t.Fatalf("put: %d %s", r.code, r.body)
	}
	if err := e.st.RetagAgents(); err != nil { // waits for the background re-tag
		t.Fatal(err)
	}
	// git is now an agent of its own, but stays inside the Claude session.
	rng := fmt.Sprintf("from=%d&to=%d", e.now.Add(-time.Hour).UnixMilli(), e.now.Add(time.Minute).UnixMilli())
	r = e.call("GET", "/v1/sessions?"+rng, nil, nil)
	var p SessionPage
	if json.Unmarshal([]byte(r.body), &p) != nil || p.Total != 2 {
		t.Fatalf("after put: %s", r.body)
	}
	for _, body := range []string{
		`{"custom":[{"name":"","match":["x"]}]}`, `{"custom":[{"name":"x","match":[]}]}`,
		`{"custom":[{"id":"bad","name":"x","match":["x"]}]}`, `{"nope":1}`, `[`,
	} {
		var raw json.RawMessage = []byte(body)
		if r := e.call("PUT", "/v1/agents", raw, nil); r.code != 400 || r.errCode() != "bad_request" {
			t.Fatalf("%s: %d %s", body, r.code, r.body)
		}
	}
}

// The session routes and GET /v1/agents are metadata routes; PUT
// /v1/agents is not for the AI client.
func TestAIGateSessionRoutes(t *testing.T) {
	e := newAIEnv(t)
	seedSessions(t, e.st, e.now)
	routes := []string{"/v1/sessions", "/v1/sessions/b:1:1", "/v1/agents"}
	for _, p := range routes {
		if r := e.call("GET", p, nil, aiHdr); r.code != 403 || r.errCode() != "ai_off" {
			t.Fatalf("%s with AI off: %d %s", p, r.code, r.body)
		}
	}
	e.setAI(t, true, false, 0)
	for _, p := range routes {
		if r := e.call("GET", p, nil, aiHdr); r.code != 200 {
			t.Fatalf("%s with AI on, content off: %d %s", p, r.code, r.body)
		}
	}
	e.setAI(t, true, true, 0)
	if r := e.call("PUT", "/v1/agents", AgentsPut{}, aiHdr); r.code != 403 || r.errCode() != "ai_forbidden" {
		t.Fatalf("PUT agents as AI: %d %s", r.code, r.body)
	}
}
