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

func seedProcesses(t *testing.T, st *store.Store, now time.Time) {
	t.Helper()
	at := func(m int) int64 { return now.Add(time.Duration(-m) * time.Minute).UnixMilli() }
	b := store.Batch{
		Net: []store.NetRow{
			{TS: at(5), Session: "b:10:1", ConnID: "c1", Domain: "api.anthropic.com", DestIP: "160.79.104.10", Protocol: "tcp", BytesOut: 100, BytesIn: 200, Result: "observe", Phase: "close"},
			{TS: at(4), Session: "b:20:1", ConnID: "c2", DestIP: "1.2.3.4", Protocol: "tcp", BytesOut: 1, BytesIn: 2, Result: "observe", Phase: "close"},
		},
		Fs: []store.FsRow{
			{TS: at(3), Session: "b:10:1", Op: "open", Path: "/u/.ssh/id", Result: "observe", Sensitive: true},
		},
		HTTP: []store.HTTPRow{
			{
				TS: at(5), Session: "b:10:1", Method: "POST", Host: "api.anthropic.com", URI: "/v1/messages", Proto: "HTTP/2.0", Status: 200,
				Dissected: &store.DissectedRow{Provider: "anthropic", ConversationID: "conv-1"},
			},
		},
		Procs: []store.ProcRow{{Session: "b:10:1", TS: at(10), PID: 10, Path: "/usr/local/bin/claude", Args: []string{"claude"}, Signature: procinfo.SigSigned, Started: true}},
	}
	if err := st.Write(&b); err != nil {
		t.Fatal(err)
	}
}

func TestProcessesAPI(t *testing.T) {
	e := newAIEnv(t)
	seedProcesses(t, e.st, e.now)
	rng := fmt.Sprintf("from=%d&to=%d", e.now.Add(-time.Hour).UnixMilli(), e.now.Add(time.Minute).UnixMilli())

	r := e.call("GET", "/v1/processes?"+rng+"&limit=1", nil, nil)
	var p ProcessPage
	if r.code != 200 || json.Unmarshal([]byte(r.body), &p) != nil {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if p.Total != 2 || len(p.Items) != 1 || p.Next != "1" || p.Items[0].Name != "claude" || p.Items[0].Sensitive != 1 {
		t.Fatalf("page 1: %+v", p)
	}
	r = e.call("GET", "/v1/processes?"+rng+"&limit=1&after="+p.Next, nil, nil)
	p = ProcessPage{}
	if r.code != 200 || json.Unmarshal([]byte(r.body), &p) != nil || len(p.Items) != 1 || p.Next != "" || p.Items[0].PID != 20 {
		t.Fatalf("page 2: %d %s", r.code, r.body)
	}
	for _, q := range []string{"sort=bogus", "order=sideways", "after=x", "after=-1", "from=x"} {
		if r := e.call("GET", "/v1/processes?"+q, nil, nil); r.code != 400 || r.errCode() != "bad_request" {
			t.Fatalf("%s: %d %s", q, r.code, r.body)
		}
	}
	if r := e.call("GET", "/v1/destinations?sort=pid", nil, nil); r.code != 400 {
		t.Fatalf("destinations bad sort: %d", r.code)
	}

	r = e.call("GET", "/v1/processes/"+url.PathEscape("b:10:1")+"?"+rng, nil, nil)
	var d store.ProcessDetail
	if r.code != 200 || json.Unmarshal([]byte(r.body), &d) != nil {
		t.Fatalf("detail: %d %s", r.code, r.body)
	}
	if d.Row.Session != "b:10:1" || d.Info == nil || len(d.Hosts) != 1 || len(d.Sensitive) != 1 || len(d.HTTP) != 1 || d.Changes == nil {
		t.Fatalf("detail %+v", d)
	}
	// path: the file lists have only that file's events.
	r = e.call("GET", "/v1/processes/"+url.PathEscape("b:10:1")+"?"+rng+"&path="+url.QueryEscape("/no/such/file"), nil, nil)
	d = store.ProcessDetail{}
	if r.code != 200 || json.Unmarshal([]byte(r.body), &d) != nil || len(d.Sensitive) != 0 || len(d.Changes) != 0 || len(d.Hosts) != 1 || d.FilePath != "/no/such/file" {
		t.Fatalf("detail with path: %d %s", r.code, r.body)
	}
	if r := e.call("GET", "/v1/processes/b:99:1?"+rng, nil, nil); r.code != 404 || r.errCode() != "not_found" {
		t.Fatalf("unknown: %d %s", r.code, r.body)
	}

	r = e.call("GET", "/v1/destinations?"+rng, nil, nil)
	var dp DestinationPage
	if r.code != 200 || json.Unmarshal([]byte(r.body), &dp) != nil || dp.Total != 2 || dp.Next != "" {
		t.Fatalf("destinations: %d %s", r.code, r.body)
	}
	byHost := map[string]store.DestinationRow{}
	for _, it := range dp.Items {
		byHost[it.Host] = it
	}
	if byHost["api.anthropic.com"].AIProvider != "anthropic" || !byHost["1.2.3.4"].IPOnly {
		t.Fatalf("destinations %+v", dp.Items)
	}

	r = e.call("GET", "/v1/summary?"+rng, nil, nil)
	var raw map[string]any
	if r.code != 200 || json.Unmarshal([]byte(r.body), &raw) != nil {
		t.Fatalf("summary: %d %s", r.code, r.body)
	}
	for k, want := range map[string]float64{"processes": 2, "destinations": 2, "agent_sessions": 1, "flows": 2, "sensitive": 1} {
		if raw[k] != want {
			t.Fatalf("summary %s = %v: %s", k, raw[k], r.body)
		}
	}
	rec, _ := raw["recording"].(map[string]any)
	if rec["recording"] != false || rec["reason"] == "" || rec["mode"] != "local" || rec["last_event_ts"].(float64) == 0 {
		t.Fatalf("recording %v", rec)
	}
	e.srv.cfg.Capture = func() (bool, string, bool) { return true, "", false }
	r = e.call("GET", "/v1/summary", nil, nil)
	if json.Unmarshal([]byte(r.body), &raw) != nil || raw["recording"].(map[string]any)["recording"] != true {
		t.Fatalf("capture hook: %s", r.body)
	}
}

// The new routes are metadata routes: an AI request reaches them with AI
// access on and content off, and not with AI access off.
func TestAIGateProcessRoutes(t *testing.T) {
	e := newAIEnv(t)
	seedProcesses(t, e.st, e.now)
	routes := []string{"/v1/summary", "/v1/processes", "/v1/processes/b:10:1", "/v1/destinations"}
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
}
