package api

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// seedTimeline adds a call with sealed turns to seedSessions' Claude
// session.
func seedTimeline(t *testing.T, st *store.Store, now time.Time) {
	t.Helper()
	seedSessions(t, st, now)
	turns, _ := json.Marshal([]map[string]any{
		{"role": "user", "text": "please run the tests"},
		{"role": "assistant", "text": "Running them."},
	})
	b := store.Batch{HTTP: []store.HTTPRow{{
		TS: now.Add(-4 * time.Minute).UnixMilli(), Session: "b:1:1", Method: "POST", Host: "api.anthropic.com",
		URI: "/v1/messages", Proto: "HTTP/2.0", Status: 200,
		Dissected: &store.DissectedRow{Provider: "anthropic", ConversationID: "conv-1", Model: "m", Turns: turns},
	}}}
	if err := st.Write(&b); err != nil {
		t.Fatal(err)
	}
}

func TestTimelineAPI(t *testing.T) {
	e := newAIEnv(t)
	seedTimeline(t, e.st, e.now)
	rng := fmt.Sprintf("from=%d&to=%d", e.now.Add(-time.Hour).UnixMilli(), e.now.Add(time.Minute).UnixMilli())
	get := func(q string) (reply, store.TimelinePage) {
		r := e.call("GET", "/v1/sessions/b:1:1/timeline?"+rng+q, nil, nil)
		var p store.TimelinePage
		if r.code == 200 {
			if err := json.Unmarshal([]byte(r.body), &p); err != nil {
				t.Fatal(err)
			}
		}
		return r, p
	}
	r, p := get("")
	if r.code != 200 || p.TotalSteps != 3 || len(p.Steps) != 3 || p.Steps[0].Index != 0 || p.Steps[1].Call == nil ||
		p.Steps[2].Call.Prompt != "" || p.Steps[0].Items == nil || p.Steps[0].Folds == nil {
		t.Fatalf("%d %s", r.code, r.body)
	}
	// Paging.
	r, p = get("&limit=2")
	if r.code != 200 || len(p.Steps) != 2 || p.Next != "2" {
		t.Fatalf("page 1: %s", r.body)
	}
	r, p = get("&limit=2&after=" + p.Next)
	if r.code != 200 || len(p.Steps) != 1 || p.Next != "" || p.Steps[0].Index != 2 {
		t.Fatalf("page 2: %s", r.body)
	}
	for _, q := range []string{"after=x", "after=9", "to=x"} {
		if r := e.call("GET", "/v1/sessions/b:1:1/timeline?"+q, nil, nil); r.code != 400 || r.errCode() != "bad_request" {
			t.Fatalf("%s: %d %s", q, r.code, r.body)
		}
	}
	if r := e.call("GET", "/v1/sessions/b:2:1/timeline?"+rng, nil, nil); r.code != 404 || r.errCode() != "not_found" {
		t.Fatalf("member: %d %s", r.code, r.body)
	}
	// Content: the unlock first; refused, no content.
	e.locked.Store(true)
	if r, _ := get("&content=1"); r.code != 403 || r.errCode() != "locked" {
		t.Fatalf("content while locked: %d %s", r.code, r.body)
	}
	if r, p := get(""); r.code != 200 || p.Steps[2].Call.Prompt != "" {
		t.Fatalf("metadata while locked: %d %s", r.code, r.body)
	}
	// The host reports the store locked: the app's read never prompts
	// (a live refresh after the unlock lapsed asked for
	// Touch ID); it gets the steps without content, marked sealed.
	prompted := 0
	e.srv.cfg.Locked = func() bool { return true }
	unlock := e.srv.cfg.Unlock
	e.srv.cfg.Unlock = func(ctx context.Context) error { prompted++; return unlock(ctx) }
	if r, p := get("&content=1"); r.code != 200 || !p.Sealed || p.Steps[2].Call.Prompt != "" || prompted != 0 {
		t.Fatalf("locked app read: %d prompted %d %s", r.code, prompted, r.body)
	}
	e.srv.cfg.Locked = nil
	e.srv.cfg.Unlock = unlock
	e.locked.Store(false)
	r, p = get("&content=1")
	if r.code != 200 || p.Sealed || p.Steps[2].Call.Prompt != "please run the tests" || p.Steps[2].Call.Reply != "Running them." {
		t.Fatalf("content: %d %s", r.code, r.body)
	}
}

func TestHomeAPI(t *testing.T) {
	e := newAIEnv(t)
	seedTimeline(t, e.st, e.now)
	e.srv.cfg.Alive = func(s string) (bool, bool) { return s == "b:1:1", true }
	e.srv.cfg.Locked = func() bool { return true }
	rng := fmt.Sprintf("from=%d&to=%d", e.now.Add(-time.Hour).UnixMilli(), e.now.Add(time.Minute).UnixMilli())
	r := e.call("GET", "/v1/home?"+rng, nil, nil)
	var h store.Home
	if r.code != 200 || json.Unmarshal([]byte(r.body), &h) != nil {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if len(h.Running) != 1 || h.Running[0].Session != "b:1:1" || h.Totals.Sessions != 2 || h.Totals.LLMCalls != 2 ||
		len(h.Recent) != 2 || h.Attention == nil || !h.Health.Locked || h.Health.Recording || h.Health.Reason == "" ||
		h.Health.Since == 0 || h.Health.StoreBytes == 0 || h.NewDestinations == nil {
		t.Fatalf("home %s", r.body)
	}
	if r := e.call("GET", "/v1/home?from=x", nil, nil); r.code != 400 {
		t.Fatalf("bad from: %d %s", r.code, r.body)
	}
}

// The timeline is a metadata route, a content route with content=1; Home
// is a metadata route.
func TestTimelineOverviewAPI(t *testing.T) {
	e := newAIEnv(t)
	seedTimeline(t, e.st, e.now)
	rng := fmt.Sprintf("from=%d&to=%d", e.now.Add(-time.Hour).UnixMilli(), e.now.Add(time.Minute).UnixMilli())
	r := e.call("GET", "/v1/sessions/b:1:1/timeline/overview?"+rng+"&buckets=50", nil, nil)
	var o store.TimelineOverview
	if r.code != 200 || json.Unmarshal([]byte(r.body), &o) != nil {
		t.Fatalf("overview %d %s", r.code, r.body)
	}
	if o.End <= o.Start || len(o.Lanes.Calls) == 0 || len(o.Lanes.Calls) > 50 || len(o.Steps) == 0 {
		t.Fatalf("overview %+v", o)
	}
	for _, c := range []struct {
		q    string
		code int
		err  string
	}{
		{"&buckets=-1", 400, "bad_request"},
		{"&buckets=x", 400, "bad_request"},
	} {
		if r := e.call("GET", "/v1/sessions/b:1:1/timeline/overview?"+rng+c.q, nil, nil); r.code != c.code || r.errCode() != c.err {
			t.Fatalf("%s: %d %s", c.q, r.code, r.body)
		}
	}
	if r := e.call("GET", "/v1/sessions/b:9:9/timeline/overview?"+rng, nil, nil); r.code != 404 {
		t.Fatalf("unknown session: %d %s", r.code, r.body)
	}
}

func TestAIGateTimelineAndHome(t *testing.T) {
	e := newAIEnv(t)
	seedTimeline(t, e.st, e.now)
	meta := []string{"/v1/sessions/b:1:1/timeline", "/v1/sessions/b:1:1/timeline/overview", "/v1/home"}
	content := "/v1/sessions/b:1:1/timeline?content=1"
	for _, p := range append(meta, content) {
		if r := e.call("GET", p, nil, aiHdr); r.code != 403 || r.errCode() != "ai_off" {
			t.Fatalf("%s with AI off: %d %s", p, r.code, r.body)
		}
	}
	e.setAI(t, true, false, 0)
	for _, p := range meta {
		if r := e.call("GET", p, nil, aiHdr); r.code != 200 {
			t.Fatalf("%s with content off: %d %s", p, r.code, r.body)
		}
	}
	for _, p := range []string{content, "/v1/sessions/b:1:1/timeline?content=true"} {
		if r := e.call("GET", p, nil, aiHdr); r.code != 403 || r.errCode() != "ai_content_off" {
			t.Fatalf("%s with content off: %d %s", p, r.code, r.body)
		}
	}
	e.setAI(t, true, true, 0)
	e.locked.Store(true)
	if r := e.call("GET", content, nil, aiHdr); r.code != 403 || r.errCode() != "locked" {
		t.Fatalf("content while locked: %d %s", r.code, r.body)
	}
	e.locked.Store(false)
	r := e.call("GET", content, nil, aiHdr)
	var p store.TimelinePage
	if r.code != 200 || json.Unmarshal([]byte(r.body), &p) != nil || p.Steps[len(p.Steps)-1].Call.Prompt == "" {
		t.Fatalf("content on: %d %s", r.code, r.body)
	}
	// Every AI request is logged.
	calls := e.calls(t)
	if len(calls) < 6 {
		t.Fatalf("logged %d calls", len(calls))
	}
}
