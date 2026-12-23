package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

func TestSettingsGrace(t *testing.T) {
	base := func() store.Settings {
		s := store.DefaultSettings()
		s.PQIgnoreHosts = []string{"a.test"}
		s.ScopeAllowed = []string{"/cache/**"}
		return s
	}
	for _, c := range []struct {
		name string
		from func(*store.Settings) // before, over base
		to   func(*store.Settings) // after, over before
		want bool
	}{
		{"key log on", nil, func(s *store.Settings) { s.KeylogCapture = true }, true},
		{"key log off", func(s *store.Settings) { s.KeylogCapture = true }, func(s *store.Settings) { s.KeylogCapture = false }, false},
		{"certificate variables on", nil, func(s *store.Settings) { s.CAEnvSession = true }, true},
		{"certificate variables off", func(s *store.Settings) { s.CAEnvSession = true }, func(s *store.Settings) { s.CAEnvSession = false }, false},
		{"search on", nil, func(s *store.Settings) { s.ConversationSearch = true }, true},
		{"search off", func(s *store.Settings) { s.ConversationSearch = true }, func(s *store.Settings) { s.ConversationSearch = false }, true},
		{"AI access on", nil, func(s *store.Settings) { s.AIAccess = true }, false},
		{"AI access off", func(s *store.Settings) { s.AIAccess = true }, func(s *store.Settings) { s.AIAccess = false }, false},
		{"AI content on", func(s *store.Settings) { s.AIAccess = true }, func(s *store.Settings) { s.AIContent = true }, false},
		{"token cap", nil, func(s *store.Settings) { s.AIMonthlyTokenCap = 9 }, false},
		{"kept longer", nil, func(s *store.Settings) { s.RetentionDays[store.KindNet] = 90 }, true},
		{"kept without a limit", nil, func(s *store.Settings) { s.RetentionDays[store.KindNet] = 0 }, true},
		{"kept shorter", nil, func(s *store.Settings) { s.RetentionDays[store.KindNet] = 1 }, false},
		{"a limit again", func(s *store.Settings) { s.RetentionDays[store.KindNet] = 0 }, func(s *store.Settings) { s.RetentionDays[store.KindNet] = 3650 }, false},
		{"one longer, one shorter", nil, func(s *store.Settings) { s.RetentionDays[store.KindNet], s.RetentionDays[store.KindFs] = 90, 1 }, false},
		{"a new kind with a limit", nil, func(s *store.Settings) { s.RetentionDays["x"] = 1 }, false},
		{"a kind gone", nil, func(s *store.Settings) { delete(s.RetentionDays, store.KindNet) }, false},
		{"larger disk limit", nil, func(s *store.Settings) { s.DiskCapBytes *= 2 }, true},
		{"no disk limit", nil, func(s *store.Settings) { s.DiskCapBytes = 0 }, true},
		{"smaller disk limit", nil, func(s *store.Settings) { s.DiskCapBytes /= 2 }, false},
		{"a disk limit again", func(s *store.Settings) { s.DiskCapBytes = 0 }, func(s *store.Settings) { s.DiskCapBytes = 1 << 40 }, false},
		{"host alerts again", nil, func(s *store.Settings) { s.PQIgnoreHosts = []string{} }, true},
		{"host no longer alerts", nil, func(s *store.Settings) { s.PQIgnoreHosts = []string{"a.test", "b.test"} }, false},
		{"host swapped", nil, func(s *store.Settings) { s.PQIgnoreHosts = []string{"b.test"} }, false},
		{"scope flags off", nil, func(s *store.Settings) { s.ScopeCheck = false }, false},
		{"scope flags on", func(s *store.Settings) { s.ScopeCheck = false }, func(s *store.Settings) { s.ScopeCheck = true }, true},
		{"path no longer flagged", nil, func(s *store.Settings) { s.ScopeAllowed = []string{"/cache/**", "/**"} }, false},
		{"path flagged again", nil, func(s *store.Settings) { s.ScopeAllowed = nil }, true},
		{"allowed with one that asks", nil, func(s *store.Settings) { s.KeylogCapture, s.AIAccess = true, true }, false},
	} {
		a := base()
		if c.from != nil {
			c.from(&a)
		}
		b := a
		b.RetentionDays = map[string]int{}
		for k, v := range a.RetentionDays {
			b.RetentionDays[k] = v
		}
		c.to(&b)
		if got := settingsGrace([]store.Settings{a}, a, b); got != c.want { // nothing changed since the confirmation
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// The undo: base is the state before the confirmation, a now, b asked for.
func TestSettingsGraceUndo(t *testing.T) {
	days := func(n int) map[string]int { return map[string]int{"net": n} }
	for _, c := range []struct {
		name       string
		base, a, b store.Settings
		want       bool
	}{
		{"on, then off again", store.Settings{}, store.Settings{KeylogCapture: true}, store.Settings{}, true},
		{"on before, off now", store.Settings{KeylogCapture: true}, store.Settings{KeylogCapture: true}, store.Settings{}, false},
		{"another one was turned on", store.Settings{CAEnvSession: true}, store.Settings{CAEnvSession: true, KeylogCapture: true}, store.Settings{KeylogCapture: true}, false},
		{"days up and back", store.Settings{RetentionDays: days(30)}, store.Settings{RetentionDays: days(90)}, store.Settings{RetentionDays: days(30)}, true},
		{"days up and part of the way back", store.Settings{RetentionDays: days(30)}, store.Settings{RetentionDays: days(90)}, store.Settings{RetentionDays: days(60)}, true},
		{"days up and below", store.Settings{RetentionDays: days(30)}, store.Settings{RetentionDays: days(90)}, store.Settings{RetentionDays: days(7)}, false},
		{"no limit and back", store.Settings{RetentionDays: days(30), DiskCapBytes: 5}, store.Settings{RetentionDays: days(0)}, store.Settings{RetentionDays: days(30), DiskCapBytes: 5}, true},
		{"below was confirmed, then a bit up", store.Settings{RetentionDays: days(30)}, store.Settings{RetentionDays: days(7)}, store.Settings{RetentionDays: days(14)}, true},
		{"disk below", store.Settings{DiskCapBytes: 5}, store.Settings{DiskCapBytes: 9}, store.Settings{DiskCapBytes: 4}, false},
		{"host alerts again, then not", store.Settings{PQIgnoreHosts: []string{"a"}}, store.Settings{PQIgnoreHosts: []string{}}, store.Settings{PQIgnoreHosts: []string{"a"}}, true},
		{"another host", store.Settings{PQIgnoreHosts: []string{"a"}}, store.Settings{PQIgnoreHosts: []string{}}, store.Settings{PQIgnoreHosts: []string{"b"}}, false},
		{"AI access back", store.Settings{}, store.Settings{AIAccess: true}, store.Settings{}, false},
	} {
		if got := settingsGrace([]store.Settings{c.base}, c.a, c.b); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// A settings field nobody thought about must ask. This lists the fields
// settingsGrace names; a new one fails here until somebody decides.
func TestSettingsGraceKnowsEveryField(t *testing.T) {
	decided := map[string]bool{
		"RetentionDays": true, "DiskCapBytes": true, "ConversationSearch": true, "KeylogCapture": true, "CAEnvSession": true,
		"AIAccess": true, "AIContent": true, "AIMonthlyTokenCap": true, "PQIgnoreHosts": true, "ScopeCheck": true, "ScopeAllowed": true,
	}
	for f := range reflect.TypeFor[store.Settings]().Fields() {
		if !decided[f.Name] {
			t.Errorf("settings field %s: decide in settingsGrace whether it always asks, then list it here", f.Name)
		}
	}
}

// graced sends a change with the secret and returns the answer's secret.
func (e *env) graced(t *testing.T, path, body, secret string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPut, "http://local"+path, strings.NewReader(body))
	if secret != "" {
		req.Header.Set(HeaderGrace, secret)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get(HeaderGrace)
}

func TestConfirmGrace(t *testing.T) {
	rec := &confirmRec{}
	var off atomic.Int64
	e := newEnv(t, func(c *Config) {
		c.Confirm = rec.hook
		c.Now = func() time.Time { return t0.Add(time.Duration(off.Load())) }
	})
	put := func(body, secret string, wantCode, wantPrompts int) string {
		t.Helper()
		n := rec.n()
		code, s := e.graced(t, "/v1/settings", body, secret)
		if code != wantCode || rec.n()-n != wantPrompts {
			t.Fatalf("%s: %d with %d prompts, want %d with %d", body, code, rec.n()-n, wantCode, wantPrompts)
		}
		return s
	}
	// A refused confirmation gives nothing.
	if s := put(`{"keylog_capture":true}`, "", 403, 1); s != "" {
		t.Fatal("a secret for a refused change")
	}
	rec.allow.Store(true)
	s := put(`{"keylog_capture":true}`, "", 200, 1)
	if s == "" {
		t.Fatal("no secret")
	}
	rec.allow.Store(false) // from here a prompt refuses
	if again := put(`{"ca_env_session":true}`, s, 200, 0); again != "" {
		t.Fatal("a change without a prompt made a new secret: the time would never end")
	}
	// Another program of the user, without the secret or with a guess.
	put(`{"disk_cap_bytes":0}`, "", 403, 1)
	put(`{"disk_cap_bytes":0}`, s[:len(s)-1]+"x", 403, 1)
	// What always asks.
	put(`{"ai_access":true}`, s, 403, 1)
	put(`{"disk_cap_bytes":1}`, s, 403, 1)
	// The undo: both were off before the confirmation.
	put(`{"keylog_capture":false}`, s, 200, 0)
	put(`{"ca_env_session":false}`, s, 200, 0)
	put(`{"keylog_capture":true}`, s, 200, 0)
	put(`{"scope_check":false}`, s, 403, 1) // on before
	capture := func(body string, wantCode, wantPrompts int) {
		t.Helper()
		n := rec.n()
		if code, _ := e.graced(t, "/v1/capture", body, s); code != wantCode || rec.n()-n != wantPrompts {
			t.Fatalf("%s: %d with %d prompts", body, code, rec.n()-n)
		}
	}
	capture(`{"all_reads":true}`, 200, 0)
	capture(`{"all_reads":false}`, 200, 0)
	capture(`{"all_bodies":true,"all_reads":true}`, 200, 0)
	// Other kinds of changes never use it.
	n := rec.n()
	if code, _ := e.graced(t, "/v1/profiles", `{"file":{"version":1,"profiles":[{"id":"t","rules":[{"path":"/opt/t"}]}]}}`, s); code != 403 || rec.n()-n != 1 {
		t.Fatalf("profiles: %d with %d prompts", code, rec.n()-n)
	}
	// The end of the time, counted from the prompt.
	off.Store(int64(confirmGrace - time.Second))
	put(`{"disk_cap_bytes":0}`, s, 200, 0)
	off.Store(int64(confirmGrace))
	put(`{"conversation_search":false,"retention_days":{"net":0}}`, s, 403, 1)
	off.Store(0)
	put(`{"retention_days":{"net":0}}`, s, 403, 1) // an ended one stays ended

	// "Lock now" ends it, and a new confirmation replaces the old secret.
	rec.allow.Store(true)
	s1 := put(`{"retention_days":{"net":0}}`, "", 200, 1)
	s2 := put(`{"keylog_capture":false}`, s1, 200, 1) // on before s1's confirmation
	rec.allow.Store(false)
	put(`{"keylog_capture":true}`, s1, 403, 1)
	// All bodies and all reads are on since before this confirmation.
	s = s2
	capture(`{"all_bodies":false}`, 403, 1)
	put(`{"keylog_capture":true}`, s2, 200, 0)
	put(`{"keylog_capture":false}`, s2, 200, 0) // s2's prompt confirmed it
	put(`{"disk_cap_bytes":5}`, s2, 403, 1)     // and not this
	if code, _ := e.do(t, "POST", "/v1/lock", nil); code != 204 {
		t.Fatalf("lock: %d", code)
	}
	put(`{"ca_env_session":true}`, s2, 403, 1)
}

// The state a confirmed change made counts too, for body capture as well, but
// not the state a change without a prompt made.
func TestGraceApplied(t *testing.T) {
	rec := &confirmRec{}
	e := newEnv(t, func(c *Config) { c.Confirm = rec.hook })
	rec.allow.Store(true)
	step := func(path, body, secret string, wantPrompts int) string {
		t.Helper()
		n := rec.n()
		code, s := e.graced(t, path, body, secret)
		if code != 200 || rec.n()-n != wantPrompts {
			t.Fatalf("%s %s: %d with %d prompts, want %d", path, body, code, rec.n()-n, wantPrompts)
		}
		return s
	}
	step("/v1/capture", `{"all_reads":true,"all_bodies":true}`, "", 1)
	step("/v1/settings", `{"retention_days":{"net":90}}`, "", 1)
	s := step("/v1/capture", `{"all_reads":false}`, "", 1)
	step("/v1/capture", `{"all_reads":true}`, s, 0)
	step("/v1/capture", `{"all_reads":false}`, s, 0)
	s = step("/v1/capture", `{"all_bodies":false}`, s, 1) // never confirmed before
	step("/v1/settings", `{"retention_days":{"net":120}}`, s, 0)
	step("/v1/settings", `{"retention_days":{"net":90}}`, s, 0)
	step("/v1/settings", `{"retention_days":{"net":89}}`, s, 1)
}

// graceEnv answers each prompt with yes and reports status, prompts and secret.
func graceEnv(t *testing.T) (*env, func(method, path, body, secret string, wantCode, wantPrompts int) string) {
	t.Helper()
	rec := &confirmRec{}
	rec.allow.Store(true)
	e := newEnv(t, func(c *Config) { c.Confirm = rec.hook })
	return e, func(method, path, body, secret string, wantCode, wantPrompts int) string {
		t.Helper()
		n := rec.n()
		req, _ := http.NewRequest(method, "http://local"+path, strings.NewReader(body))
		if secret != "" {
			req.Header.Set(HeaderGrace, secret)
		}
		resp, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != wantCode || rec.n()-n != wantPrompts {
			t.Fatalf("%s %s %s: %d with %d prompts, want %d with %d", method, path, body, resp.StatusCode, rec.n()-n, wantCode, wantPrompts)
		}
		return resp.Header.Get(HeaderGrace)
	}
}

// What counts is what the edit does to each profile.
func TestGraceCaptureResult(t *testing.T) {
	e, do := graceEnv(t)
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(e.layer, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The default's reads are off; the switch would turn off the profile's.
	write(`{"version":1,"profiles":[{"id":"bodies:tool","rules":[{"path":"/opt/tool"}],"capture_bodies":true,"fs_reads":true}]}`)
	s := do("PUT", "/v1/settings", `{"keylog_capture":true}`, "", 200, 1)
	do("PUT", "/v1/capture", `{"all_reads":false}`, s, 200, 1)

	// One host before, all hosts now: off is less than before.
	write(`{"version":1,"profiles":[{"id":"t","rules":[{"path":"/opt/t"}],"capture_bodies":true,"body_hosts":["a.test"]}]}`)
	s = do("PUT", "/v1/settings", `{"disk_cap_bytes":0}`, "", 200, 1)
	do("PUT", "/v1/profiles", `{"file":{"version":1,"profiles":[{"id":"t","rules":[{"path":"/opt/t"}],"capture_bodies":true}]}}`, s, 200, 1)
	do("PUT", "/v1/capture", `{"remove":["t"]}`, s, 200, 1)
}

// Only a change of the Settings page starts the grace, and only a saved one.
func TestGraceStarts(t *testing.T) {
	e, do := graceEnv(t)
	if s := do("PUT", "/v1/profiles", `{"file":{"version":1,"profiles":[{"id":"t","rules":[{"path":"/opt/t"}]}]}}`, "", 200, 1); s != "" {
		t.Fatal("profiles started it")
	}
	if s := do("PUT", "/v1/agents", `{"custom":[{"name":"Tool","match":["tool"]}]}`, "", 200, 1); s != "" {
		t.Fatal("agents started it")
	}
	if s := do("PUT", "/v1/capture", `{"all_bodies":true}`, "", 200, 1); s == "" {
		t.Fatal("body capture did not")
	}
	// The settings change while the prompt is open: 409, nothing saved.
	e.srv.cfg.Confirm = func(_ context.Context, c ConfirmCall) error {
		if !c.Grace {
			t.Error("the prompt cannot tell that it counts for 5 minutes")
		}
		st := e.st.Settings()
		st.DiskCapBytes = 7 << 30
		return e.st.SetSettings(st)
	}
	if s := do("PUT", "/v1/settings", `{"ca_env_session":true}`, "", 409, 0); s != "" {
		t.Fatal("a change that was not saved started it")
	}
	var st Status
	if code, b := e.do(t, "GET", "/v1/status", nil); code != 200 || json.Unmarshal(b, &st) != nil || st.ConfirmGraceSeconds != 300 {
		t.Fatalf("status: %d %s", code, b)
	}
}

// "Ask again now": the status says until when, the route ends it; an AI request
// does not learn of it and cannot call the route.
func TestGraceEnd(t *testing.T) {
	e, do := graceEnv(t)
	status := func(hdr map[string]string) int64 {
		t.Helper()
		code, b := e.raw(t, "GET", "/v1/status", "", hdr)
		var st Status
		if code != 200 || json.Unmarshal(b, &st) != nil {
			t.Fatalf("status: %d %s", code, b)
		}
		return st.ConfirmGraceUntil
	}
	if u := status(nil); u != 0 {
		t.Fatalf("before: %d", u)
	}
	st := e.st.Settings()
	st.AIAccess = true
	if err := e.st.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	s := do("PUT", "/v1/settings", `{"keylog_capture":true}`, "", 200, 1)
	if u, want := status(nil), e.srv.cfg.Now().Add(confirmGrace).UnixMilli(); u != want {
		t.Fatalf("until %d, want %d", u, want)
	}
	ai := map[string]string{HeaderClient: "greywatch-ai"}
	if u := status(ai); u != 0 {
		t.Fatal("an AI request sees it")
	}
	if code, b := e.raw(t, "POST", "/v1/grace/end", "", ai); code != 403 {
		t.Fatalf("AI: %d %s", code, b)
	}
	do("PUT", "/v1/settings", `{"disk_cap_bytes":0}`, s, 200, 0)
	do("POST", "/v1/grace/end", "", "", 204, 0)
	if u := status(nil); u != 0 {
		t.Fatalf("after: %d", u)
	}
	do("PUT", "/v1/settings", `{"ca_env_session":true}`, s, 200, 1)
}

func TestGraceClock(t *testing.T) {
	var g grace
	now := time.Now()
	s := g.issue(now, graceBase{})
	valid := func(s string, at time.Time) bool { _, ok := g.valid(s, at); return ok }
	if !valid(s, now.Add(time.Minute)) || valid("", now) {
		t.Fatal("valid")
	}
	if valid(s, now.Round(0).Add(-time.Second)) { // the wall clock was set back
		t.Fatal("valid before it was made")
	}
	if valid(s, now) {
		t.Fatal("came back")
	}
}
