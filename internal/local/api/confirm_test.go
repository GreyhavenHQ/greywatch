package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// Every route that is not GET is either confirmed or listed with its
// reason: a new change route cannot skip the check
// unnoticed.
func TestEveryWriteRouteIsListed(t *testing.T) {
	e := newEnv(t, nil)
	seen := map[string]bool{}
	for _, p := range e.srv.patterns {
		seen[p] = true
		if strings.HasPrefix(p, "GET ") {
			continue
		}
		_, c := confirmRoutes[p]
		_, n := noConfirmRoutes[p]
		if c == n {
			t.Errorf("%s: list it in exactly one of confirmRoutes and noConfirmRoutes", p)
		}
	}
	for p := range confirmRoutes {
		if !seen[p] {
			t.Errorf("confirmRoutes: %s is not a route", p)
		}
	}
	for p := range noConfirmRoutes {
		if !seen[p] {
			t.Errorf("noConfirmRoutes: %s is not a route", p)
		}
	}
}

// confirmRec is a Confirm hook that records its calls and answers allow.
type confirmRec struct {
	mu    sync.Mutex
	calls []ConfirmCall
	allow atomic.Bool
}

func (c *confirmRec) hook(_ context.Context, call ConfirmCall) error {
	c.mu.Lock()
	c.calls = append(c.calls, call)
	c.mu.Unlock()
	if c.allow.Load() {
		return nil
	}
	return errors.New("the user canceled")
}

func (c *confirmRec) n() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.calls)
}

func (c *confirmRec) last() ConfirmCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls[len(c.calls)-1]
}

// Each change route asks first: refused, nothing changes; confirmed, it
// applies. A request that fails its checks, or changes nothing, asks for
// nothing.
func TestChangeRoutesConfirm(t *testing.T) {
	rec := &confirmRec{}
	e := newEnv(t, func(c *Config) { c.Confirm = rec.hook })
	if err := e.st.Write(&store.Batch{Procs: []store.ProcRow{
		{Session: "b:11:1", TS: ms(t0), PID: 11, Path: "/usr/local/bin/tool"},
	}}); err != nil {
		t.Fatal(err)
	}
	layer := func() string {
		b, err := os.ReadFile(e.layer)
		if errors.Is(err, os.ErrNotExist) {
			return ""
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	on := true
	file := json.RawMessage(`{"version": 1, "profiles": [{"id": "t", "rules": [{"path": "/opt/t"}]}]}`)
	steps := []struct {
		route, method, path string
		body                any
		state               func() string // what the change changes
	}{
		{"PUT /v1/settings", "PUT", "/v1/settings", func() store.Settings {
			s := store.DefaultSettings()
			s.AIMonthlyTokenCap = 5
			return s
		}(), func() string { b, _ := json.Marshal(e.st.Settings()); return string(b) }},
		{"PUT /v1/profiles", "PUT", "/v1/profiles", Profiles{File: file}, layer},
		{"PUT /v1/capture", "PUT", "/v1/capture", profile.BodyCapturePut{AllReads: &on}, layer},
		{"POST /v1/capture/app", "POST", "/v1/capture/app", CaptureApp{PID: 11, Session: "b:11:1"}, layer},
		{"PUT /v1/rules/all", "PUT", "/v1/rules/all", profile.RuleCardPut{Mode: "watch", Presets: []string{"persistence"}}, layer},
		{"POST /v1/rules/programs", "POST", "/v1/rules/programs", RulesProgramAdd{SigningID: "com.example.x"}, layer},
		{"PUT /v1/rules/programs/{id}", "PUT", "/v1/rules/programs/rules%3Acom.example.x", profile.RuleCardPut{Mode: "watch", Presets: []string{"secrets"}}, layer},
		{"DELETE /v1/rules/programs/{id}", "DELETE", "/v1/rules/programs/rules%3Acom.example.x", nil, layer},
		{"PUT /v1/profiles", "PUT", "/v1/profiles", Profiles{File: json.RawMessage("null")}, layer},
		{
			"PUT /v1/agents", "PUT", "/v1/agents",
			AgentsPut{Custom: []AgentDef{{Name: "Tool", Match: []string{"tool"}, ScopeArgs: []string{"--dir"}}}},
			func() string { b, _ := json.Marshal(e.st.Agents()); return string(b) },
		},
	}
	for _, s := range steps {
		before, calls, pushed := s.state(), rec.n(), e.changed.Load()
		rec.allow.Store(false)
		code, body := e.do(t, s.method, s.path, s.body)
		if code != 403 || !strings.Contains(string(body), `"not_confirmed"`) || rec.n() != calls+1 {
			t.Fatalf("%s refused: %d %s", s.route, code, body)
		}
		if s.state() != before || e.changed.Load() != pushed {
			t.Fatalf("%s refused but changed", s.route)
		}
		c := rec.last()
		if c.Route != s.route || c.Reason != confirmRoutes[s.route] {
			t.Fatalf("%s: call %+v", s.route, c)
		}
		rec.allow.Store(true)
		code, body = e.do(t, s.method, s.path, s.body)
		if code/100 != 2 || rec.n() != calls+2 || s.state() == before {
			t.Fatalf("%s confirmed: %d %s", s.route, code, body)
		}
		// The same change again changes nothing: no prompt.
		if s.method != "DELETE" && s.route != "POST /v1/rules/programs" {
			if code, body := e.do(t, s.method, s.path, s.body); code/100 != 2 || rec.n() != calls+2 {
				t.Fatalf("%s again: %d %s (%d calls)", s.route, code, body, rec.n()-calls)
			}
		}
	}

	// Failing requests ask for nothing.
	calls := rec.n()
	for _, f := range []struct{ method, path, body string }{
		{"PUT", "/v1/profiles", `{"file": {"version": 1, "bogus": true}}`},
		{"PUT", "/v1/settings", `{"disk_cap_bytes": -1}`},
		{"PUT", "/v1/capture", `{"all_bodies": true, "bogus": 1}`},
		{"PUT", "/v1/rules/programs/nope", `{"mode": "watch"}`},
		{"POST", "/v1/capture/app", `{"pid": 12, "session": "b:11:1"}`},
	} {
		if code, body := e.raw(t, f.method, f.path, f.body, nil); code/100 != 4 || code == 403 {
			t.Fatalf("%s %s: %d %s", f.method, f.path, code, body)
		}
	}
	if rec.n() != calls {
		t.Fatalf("a failing request asked %d times", rec.n()-calls)
	}
	// An AI request never reaches the check (ai_off, then ai_forbidden).
	if code, body := e.raw(t, "PUT", "/v1/capture", `{"all_reads": false}`, map[string]string{HeaderClient: "greywatch-ai"}); code != 403 || rec.n() != calls {
		t.Fatalf("AI: %d %s", code, body)
	}
}

// raw sends body as is, with headers.
func (e *env) raw(t *testing.T, method, path, body string, hdr map[string]string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, "http://local"+path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// Settings: the AI switches need only the confirmation;
// conversation search on needs the unlock too (the key builds the index),
// and the unlock comes first. The prompt names the change.
func TestSettingsConfirmAndUnlock(t *testing.T) {
	rec := &confirmRec{}
	rec.allow.Store(true)
	var unlocks atomic.Int32
	var unlocked atomic.Bool
	e := newEnv(t, func(c *Config) {
		c.Confirm = rec.hook
		c.Unlock = func(context.Context) error {
			unlocks.Add(1)
			if unlocked.Load() {
				return nil
			}
			return errors.New("locked")
		}
	})
	st := store.DefaultSettings()
	st.AIAccess, st.AIContent = true, true
	if code, body := e.do(t, "PUT", "/v1/settings", st); code != 200 || rec.n() != 1 || unlocks.Load() != 0 {
		t.Fatalf("AI on: %d %s (unlocks %d)", code, body, unlocks.Load())
	}
	if d := rec.last().Detail; d != "AI access on, AI content on" {
		t.Fatalf("detail %q", d)
	}
	st.ConversationSearch = true
	if code, body := e.do(t, "PUT", "/v1/settings", st); code != 403 || !strings.Contains(string(body), `"locked"`) || rec.n() != 1 || unlocks.Load() != 1 {
		t.Fatalf("search on, locked: %d %s (prompts %d, unlocks %d)", code, body, rec.n(), unlocks.Load())
	}
	if e.st.Settings().ConversationSearch {
		t.Fatal("search on without the unlock")
	}
	unlocked.Store(true)
	if code, body := e.do(t, "PUT", "/v1/settings", st); code != 200 || rec.n() != 2 || !e.st.Settings().ConversationSearch {
		t.Fatalf("search on: %d %s (prompts %d)", code, body, rec.n())
	}
	if c := rec.last(); c.Detail != "conversation search on" || c.Text() != c.Reason+" (conversation search on)" {
		t.Fatalf("call %+v", c)
	}
}

// The save reads the settings again after the prompt:
// search turned off meanwhile is not turned on again without the unlock.
// Any change made meanwhile gives 409.
func TestSettingsChangedDuringPrompt(t *testing.T) {
	var during func()
	e := newEnv(t, func(c *Config) {
		c.Confirm = func(context.Context, ConfirmCall) error {
			if during != nil {
				during()
			}
			return nil
		}
		c.Unlock = func(context.Context) error { return nil }
	})
	on := store.DefaultSettings()
	on.ConversationSearch = true
	if code, body := e.do(t, "PUT", "/v1/settings", on); code != 200 {
		t.Fatalf("search on: %d %s", code, body)
	}
	// This request keeps search on and changes the disk cap; meanwhile
	// search goes off.
	req := on
	req.DiskCapBytes = 5 << 30
	during = func() {
		off := e.st.Settings()
		off.ConversationSearch = false
		if err := e.st.SetSettings(off); err != nil {
			t.Error(err)
		}
	}
	if code, body := e.do(t, "PUT", "/v1/settings", req); code != 409 || !strings.Contains(string(body), "changed_meanwhile") {
		t.Fatalf("meanwhile: %d %s", code, body)
	}
	if got := e.st.Settings(); got.ConversationSearch || got.DiskCapBytes == 5<<30 {
		t.Fatalf("applied %+v", got)
	}
}

// A request whose prompt named only its own change does not revert a change
// saved during that prompt: the user confirms "AI
// access on" while another save sets the net retention; the body still has
// the old retention.
func TestSettingsPromptDoesNotRevert(t *testing.T) {
	var during func()
	rec := &confirmRec{}
	rec.allow.Store(true)
	e := newEnv(t, func(c *Config) {
		c.Confirm = func(ctx context.Context, call ConfirmCall) error {
			if err := rec.hook(ctx, call); err != nil {
				return err
			}
			if during != nil {
				d := during
				during = nil
				d()
			}
			return nil
		}
	})
	base := e.st.Settings()
	req := base
	req.AIAccess = !base.AIAccess
	during = func() {
		other := base
		other.RetentionDays = map[string]int{"net": 3}
		if err := e.st.SetSettings(other); err != nil {
			t.Error(err)
		}
	}
	code, body := e.do(t, "PUT", "/v1/settings", req)
	if code != 409 || !strings.Contains(string(body), "changed_meanwhile") {
		t.Fatalf("meanwhile: %d %s", code, body)
	}
	if d := rec.last().Detail; strings.Contains(d, "retention") {
		t.Fatalf("prompt %q named the other change", d)
	}
	got := e.st.Settings()
	if got.RetentionDays["net"] != 3 || got.AIAccess != base.AIAccess {
		t.Fatalf("settings %+v: the change made meanwhile was reverted, or this one applied", got)
	}
	// Saved again on the new settings, it applies.
	req = got
	req.AIAccess = !base.AIAccess
	if code, body := e.do(t, "PUT", "/v1/settings", req); code != 200 {
		t.Fatalf("again: %d %s", code, body)
	}
	if got := e.st.Settings(); got.RetentionDays["net"] != 3 || got.AIAccess == base.AIAccess {
		t.Fatalf("again: %+v", got)
	}
}

// Rules, body capture and profiles name their change in the prompt.
func TestConfirmDetails(t *testing.T) {
	rec := &confirmRec{}
	rec.allow.Store(true)
	e := newEnv(t, func(c *Config) { c.Confirm = rec.hook })
	if code, body := e.raw(t, "PUT", "/v1/profiles", `{"file": {"version": 1, "profiles": []}}`, nil); code != 200 {
		t.Fatalf("profiles: %d %s", code, body)
	}
	if d := rec.last().Detail; d != "save the profiles file: 0 profiles" {
		t.Fatalf("profiles detail %q", d)
	}
	n := rec.n()
	if code, body := e.raw(t, "PUT", "/v1/profiles", `{"file": null}`, nil); code != 200 || rec.n() != n+1 {
		t.Fatalf("remove: %d %s", code, body)
	}
	if d := rec.last().Detail; !strings.HasPrefix(d, "remove the profiles file") {
		t.Fatalf("remove detail %q", d)
	}
	// No file any more: null changes nothing and asks nothing.
	if code, body := e.raw(t, "PUT", "/v1/profiles", `{"file": null}`, nil); code != 200 || rec.n() != n+1 {
		t.Fatalf("remove again: %d %s (prompts %d)", code, body, rec.n())
	}
}

// The settings detail names what changes, readably.
func TestSettingsDiff(t *testing.T) {
	a := store.DefaultSettings()
	b := a
	b.DiskCapBytes = 5 << 30
	b.KeylogCapture = true
	b.RetentionDays = map[string]int{"net": 7}
	if got := settingsDiff(a, b); got != "retention days, disk cap 5.0 GB, keylog capture on" {
		t.Fatalf("%q", got)
	}
	d := a
	d.CAEnvSession = true
	if got := settingsDiff(a, d); got != "certificate variables for Python and OpenSSL tools on" {
		t.Fatalf("%q", got)
	}
	c := a
	c.PQIgnoreHosts = []string{"api.openai.com"}
	if got := settingsDiff(a, c); got != "hosts accepted without post-quantum" {
		t.Fatalf("%q", got)
	}
	if got := settingsDiff(a, a); got != "" {
		t.Fatalf("no change: %q", got)
	}
}

// Each change request that reached the confirmation leaves an audit record
// (audit.KindChange): refused, applied, and applied with no prompt after a
// confirmation a short time before. A request that changes nothing leaves
// none, and the records are not among the capture problems of the status.
func TestChangeAudit(t *testing.T) {
	rec := &confirmRec{}
	e := newEnv(t, func(c *Config) { c.Confirm = rec.hook })
	changes := func() []store.AuditSample {
		t.Helper()
		out, _, err := e.st.AuditSamples(store.AuditQuery{Kind: string(audit.KindChange)})
		if err != nil {
			t.Fatal(err)
		}
		return out // newest first
	}
	s := store.DefaultSettings()
	s.AIMonthlyTokenCap = 5

	// Refused by the user: nothing changed, one record.
	if code, _ := e.do(t, "PUT", "/v1/settings", s); code != http.StatusForbidden {
		t.Fatalf("refused: %d", code)
	}
	got := changes()
	if len(got) != 1 || got[0].Reason != "change_refused" || got[0].Path != "PUT /v1/settings" ||
		!strings.Contains(got[0].Detail, "change the Greywatch settings") || !strings.Contains(got[0].Detail, "the user canceled") {
		t.Fatalf("refused: %+v", got)
	}

	// Confirmed and applied.
	rec.allow.Store(true)
	if code, body := e.do(t, "PUT", "/v1/settings", s); code != http.StatusOK {
		t.Fatalf("applied: %d %s", code, body)
	}
	got = changes()
	if len(got) != 2 || got[0].Reason != "change_applied" || !strings.Contains(got[0].Detail, "confirmed by the user") ||
		!strings.Contains(got[0].Detail, "AI monthly token cap 5") {
		t.Fatalf("applied: %+v", got)
	}

	// The same settings again: no prompt, no change, no record.
	if code, _ := e.do(t, "PUT", "/v1/settings", s); code != http.StatusOK || len(changes()) != 2 {
		t.Fatalf("no change: %d, %d records", code, len(changes()))
	}

	// A bad request asks for nothing and leaves no record.
	if code, _ := e.raw(t, "PUT", "/v1/settings", "{", nil); code != http.StatusBadRequest || len(changes()) != 2 {
		t.Fatalf("bad request: %d, %d records", code, len(changes()))
	}

	// A file change is recorded with its route and detail.
	file := json.RawMessage(`{"version": 1, "profiles": [{"id": "t", "rules": [{"path": "/opt/t"}]}]}`)
	if code, body := e.do(t, "PUT", "/v1/profiles", Profiles{File: file}); code/100 != 2 {
		t.Fatalf("profiles: %d %s", code, body)
	}
	got = changes()
	if len(got) != 3 || got[0].Reason != "change_applied" || got[0].Path != "PUT /v1/profiles" || !strings.Contains(got[0].Detail, "1 profiles") {
		t.Fatalf("profiles: %+v", got)
	}

	// Status lists capture problems only.
	var st Status
	if code, body := e.do(t, "GET", "/v1/status", nil); code != http.StatusOK || json.Unmarshal(body, &st) != nil {
		t.Fatalf("status: %d %s", code, body)
	}
	for _, c := range st.Audit24h {
		if c.Kind == string(audit.KindChange) {
			t.Fatalf("a change among the capture problems: %+v", c)
		}
	}
	counts, err := e.st.AuditCounts(store.Query{})
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int64{}
	for _, c := range counts {
		n[c.Reason] += c.N
	}
	if n["change_applied"] != 2 || n["change_refused"] != 1 {
		t.Fatalf("counts %v", n)
	}
}

// Without a Confirm hook (a host that asks for nothing) a change is still
// recorded.
func TestChangeAuditNoConfirmHook(t *testing.T) {
	e := newEnv(t, nil)
	s := store.DefaultSettings()
	s.AIMonthlyTokenCap = 7
	if code, body := e.do(t, "PUT", "/v1/settings", s); code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	got, _, err := e.st.AuditSamples(store.AuditQuery{Kind: string(audit.KindChange)})
	if err != nil || len(got) != 1 || got[0].Reason != "change_applied" || !strings.Contains(got[0].Detail, "asks for no confirmation") {
		t.Fatalf("%+v %v", got, err)
	}
}

// An AI helper's change request is refused by the AI gate before any
// handler. It is in the change record too, with AI access off and on.
func TestChangeAuditAIRequest(t *testing.T) {
	e := newEnv(t, nil)
	s := store.DefaultSettings()
	s.AIMonthlyTokenCap = 9
	body, _ := json.Marshal(s)
	ai := map[string]string{HeaderClient: "test-agent"}
	if code, _ := e.raw(t, "PUT", "/v1/settings", string(body), ai); code != http.StatusForbidden {
		t.Fatalf("AI off: %d", code)
	}
	on := store.DefaultSettings()
	on.AIAccess = true
	if err := e.st.SetSettings(on); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.raw(t, "PUT", "/v1/settings", string(body), ai); code != http.StatusForbidden {
		t.Fatalf("AI on: %d", code)
	}
	// A read route of an AI request is not a change.
	_, _ = e.raw(t, "GET", "/v1/status", "", ai)
	got, _, err := e.st.AuditSamples(store.AuditQuery{Kind: string(audit.KindChange)})
	if err != nil || len(got) != 2 {
		t.Fatalf("%d records (%v): %+v", len(got), err, got)
	}
	for i, why := range []string{"not open to AI requests", "AI access is off"} { // newest first
		if got[i].Reason != "change_refused" || got[i].Path != "PUT /v1/settings" ||
			!strings.Contains(got[i].Detail, "AI request") || !strings.Contains(got[i].Detail, why) {
			t.Fatalf("record %d: %+v", i, got[i])
		}
	}
	if e.st.Settings().AIMonthlyTokenCap == 9 {
		t.Fatal("the AI request changed the settings")
	}
}

// The record's program is the one read before the handler, and an error
// after a part of the change is in force is recorded as applied.
func TestRecordChangeFields(t *testing.T) {
	e := newEnv(t, nil)
	base := pendingConfirm{route: "PUT /v1/settings", reason: "change the Greywatch settings", detail: "conversation search off", exe: "/usr/bin/tool"}
	partial, failed, none := base, base, base
	partial.passed, partial.partial = "confirmed by the user", true
	failed.passed = "confirmed by the user"
	e.srv.recordChange(&failed, http.StatusConflict)
	e.srv.recordChange(&partial, http.StatusInternalServerError)
	e.srv.recordChange(&none, http.StatusBadRequest) // asked for nothing
	got, _, err := e.st.AuditSamples(store.AuditQuery{Kind: string(audit.KindChange)})
	if err != nil || len(got) != 2 {
		t.Fatalf("%d records (%v)", len(got), err)
	}
	if p := got[0]; p.Reason != "change_applied" || p.Code != 500 || p.Exe != "/usr/bin/tool" || !strings.Contains(p.Detail, "applied in part") {
		t.Fatalf("partial: %+v", p)
	}
	if f := got[1]; f.Reason != "change_failed" || f.Code != 409 || f.Exe != "/usr/bin/tool" {
		t.Fatalf("failed: %+v", f)
	}
}

// A change record that the writer's queue refuses is tried again.
func TestRetry(t *testing.T) {
	n := 0
	if !retry(func() bool { n++; return n == 3 }, 5, time.Millisecond) || n != 3 {
		t.Fatalf("stopped after %d tries", n)
	}
	n = 0
	if retry(func() bool { n++; return false }, 4, time.Millisecond) || n != 4 {
		t.Fatalf("%d tries, want 4", n)
	}
}

// A settings save that answers an error after the save (the search index of
// a day could not be emptied) is recorded as applied, through the route: the
// handler must find the status of the answer it gave.
func TestChangeAuditPartialSettings(t *testing.T) {
	rec := &confirmRec{}
	rec.allow.Store(true)
	e := newEnv(t, func(c *Config) { c.Confirm = rec.hook })
	on := store.DefaultSettings()
	on.ConversationSearch = true
	if code, body := e.do(t, "PUT", "/v1/settings", on); code != http.StatusOK {
		t.Fatalf("search on: %d %s", code, body)
	}
	// A day whose HTTP file is not a database: the clear fails on it.
	day := filepath.Join(e.dir, "days", "2026-01-01")
	if err := os.MkdirAll(day, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(day, "http.db"), []byte("this is not a database file, it is a test"), 0o600); err != nil {
		t.Fatal(err)
	}
	off := on
	off.ConversationSearch = false
	code, body := e.do(t, "PUT", "/v1/settings", off)
	if code != http.StatusInternalServerError {
		t.Fatalf("search off with a bad day file: %d %s", code, body)
	}
	if e.st.Settings().ConversationSearch {
		t.Fatal("the setting was not saved before the error")
	}
	got, _, err := e.st.AuditSamples(store.AuditQuery{Kind: string(audit.KindChange)})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Reason != "change_applied" || got[0].Code != http.StatusInternalServerError ||
		!strings.Contains(got[0].Detail, "applied in part") {
		t.Fatalf("partial save: %+v", got)
	}
}
