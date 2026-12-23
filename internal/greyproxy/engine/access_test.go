package engine

import "testing"

func app(def Action, rules ...AccessRule) *Application {
	return &Application{ID: "a", Name: "A", DefaultAction: def, AccessRules: rules}
}

func connVerdict(a *Application, host string) Verdict {
	v, _ := a.ConnRuleMatch(host)
	return v
}

func httpVerdict(a *Application, host, method, reqPath string) Verdict {
	v, _ := a.HTTPRuleMatch(host, method, reqPath)
	return v
}

func TestConnVerdict(t *testing.T) {
	cases := []struct {
		name string
		app  *Application
		host string
		want Verdict
	}{
		{"no rules, default observe", app(ActionObserve), "x.com", VerdictObserve},
		{"no rules, default deny", app(ActionDeny), "x.com", VerdictDeny},
		{"no rules, empty default = observe", app(""), "x.com", VerdictObserve},
		{"conn deny host match", app(ActionObserve, AccessRule{Action: ActionDeny, Hosts: []string{"telemetry.example.com"}}), "telemetry.example.com", VerdictDeny},
		{"conn deny host miss → default", app(ActionObserve, AccessRule{Action: ActionDeny, Hosts: []string{"telemetry.example.com"}}), "api.example.com", VerdictObserve},
		{"conn allow subdomain match", app(ActionDeny, AccessRule{Action: ActionAllow, Hosts: []string{"*.api.example.com"}}), "v1.api.example.com", VerdictAllow},
		{"conn rule any-host (no hosts) matches", app(ActionObserve, AccessRule{Action: ActionDeny}), "anything.com", VerdictDeny},
		{"first-match-wins: deny before allow", app(ActionObserve,
			AccessRule{Action: ActionDeny, Hosts: []string{"x.com"}},
			AccessRule{Action: ActionAllow, Hosts: []string{"x.com"}}), "x.com", VerdictDeny},
		{"request-level rule matching host → need MITM", app(ActionObserve, AccessRule{Action: ActionDeny, Methods: []string{"DELETE"}}), "x.com", VerdictNeedMITM},
		{"request-level host-scoped, host miss → skipped → default", app(ActionAllow, AccessRule{Action: ActionDeny, Hosts: []string{"other.com"}, Paths: []string{"/x"}}), "x.com", VerdictAllow},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := connVerdict(c.app, c.host); got != c.want {
				t.Errorf("ConnVerdict(%q) = %v, want %v", c.host, got, c.want)
			}
		})
	}
}

func TestHTTPVerdict(t *testing.T) {
	a := app(ActionObserve,
		AccessRule{Action: ActionDeny, Methods: []string{"DELETE"}, Paths: []string{"/v1/keys/**"}},
		AccessRule{Action: ActionDeny, Hosts: []string{"telemetry.example.com"}},
		AccessRule{Action: ActionAllow, Paths: []string{"/health"}},
	)
	cases := []struct {
		name               string
		host, method, path string
		want               Verdict
	}{
		{"method+path deny", "api.example.com", "DELETE", "/v1/keys/abc", VerdictDeny},
		{"method case-insensitive", "api.example.com", "delete", "/v1/keys/abc", VerdictDeny},
		{"same path, wrong method → falls through to default", "api.example.com", "GET", "/v1/keys/abc", VerdictObserve},
		{"path traversal bypass attempt still denied", "api.example.com", "DELETE", "/v1/../v1/keys/x", VerdictDeny},
		{"percent-encoded traversal canonicalized", "api.example.com", "DELETE", "/v1/keys/%2e%2e/keys/x", VerdictDeny},
		{"conn-level host deny also applies at request time", "telemetry.example.com", "GET", "/beacon", VerdictDeny},
		{"allow rule", "api.example.com", "GET", "/health", VerdictAllow},
		{"no match → default observe", "api.example.com", "GET", "/other", VerdictObserve},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := httpVerdict(a, c.host, c.method, c.path); got != c.want {
				t.Errorf("HTTPVerdict(%q,%q,%q) = %v, want %v", c.host, c.method, c.path, got, c.want)
			}
		})
	}
}

// ConnDecisionRule maps (enforcement_mode × connection verdict) to (block, result).
func TestConnDecision(t *testing.T) {
	denyHost := AccessRule{Action: ActionDeny, Hosts: []string{"bad.com"}}
	allowHost := AccessRule{Action: ActionAllow, Hosts: []string{"good.com"}}
	reqRule := AccessRule{Action: ActionDeny, Methods: []string{"DELETE"}} // request-level

	mk := func(mode Mode, def Action, rules ...AccessRule) *Application {
		a := app(def, rules...)
		a.EnforcementMode = mode
		return a
	}
	cases := []struct {
		name       string
		app        *Application
		host       string
		wantBlock  bool
		wantResult string
	}{
		{"off: rules inert even with deny", mk(ModeOff, ActionObserve, denyHost), "bad.com", false, ResultObserve},
		{"empty mode == off", mk("", ActionObserve, denyHost), "bad.com", false, ResultObserve},
		{"enforce + deny match → block/deny", mk(ModeEnforce, ActionObserve, denyHost), "bad.com", true, ResultDeny},
		{"enforce + deny miss → observe", mk(ModeEnforce, ActionObserve, denyHost), "ok.com", false, ResultObserve},
		{"shadow + deny match → would_deny, no block", mk(ModeShadow, ActionObserve, denyHost), "bad.com", false, ResultWouldDeny},
		{"enforce + allow match → allow, no block", mk(ModeEnforce, ActionDeny, allowHost), "good.com", false, ResultAllow},
		{"enforce + default deny (allowlist) → block", mk(ModeEnforce, ActionDeny), "anything.com", true, ResultDeny},
		{"shadow + default deny → would_deny", mk(ModeShadow, ActionDeny), "anything.com", false, ResultWouldDeny},
		{"enforce + request-level rule → relay (handled post-MITM)", mk(ModeEnforce, ActionObserve, reqRule), "x.com", false, ResultObserve},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			block, result, _ := c.app.ConnDecisionRule(c.host)
			if block != c.wantBlock || result != c.wantResult {
				t.Errorf("ConnDecisionRule(%q) = (%v,%q), want (%v,%q)", c.host, block, result, c.wantBlock, c.wantResult)
			}
		})
	}
}

func TestValidateMode(t *testing.T) {
	for _, ok := range []string{"", "off", "shadow", "enforce"} {
		if err := ValidateMode(ok); err != nil {
			t.Errorf("ValidateMode(%q) rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"monitor", "block", "Enforce", "on"} {
		if err := ValidateMode(bad); err == nil {
			t.Errorf("ValidateMode(%q) should be rejected", bad)
		}
	}
}

func TestValidateAccessRules_Caps(t *testing.T) {
	many := make([]AccessRule, maxAccessRules+1)
	for i := range many {
		many[i] = AccessRule{Action: ActionDeny, Hosts: []string{"x.com"}}
	}
	if err := ValidateAccessRules(many); err == nil {
		t.Error("expected rejection for > maxAccessRules")
	}
	tooManyPatterns := make([]string, maxPatternsPerField+1)
	for i := range tooManyPatterns {
		tooManyPatterns[i] = "x.com"
	}
	if err := ValidateAccessRules([]AccessRule{{Action: ActionDeny, Hosts: tooManyPatterns}}); err == nil {
		t.Error("expected rejection for > maxPatternsPerField hosts")
	}
}

func TestNeedsMITM(t *testing.T) {
	if app(ActionObserve, AccessRule{Action: ActionDeny, Hosts: []string{"x.com"}}).NeedsMITM() {
		t.Error("host-only rules must not force MITM")
	}
	if !app(ActionObserve, AccessRule{Action: ActionDeny, Methods: []string{"POST"}}).NeedsMITM() {
		t.Error("a method rule must force MITM")
	}
	if !app(ActionObserve, AccessRule{Action: ActionDeny, Paths: []string{"/x"}}).NeedsMITM() {
		t.Error("a path rule must force MITM")
	}
}

func TestCanonicalRequestPath(t *testing.T) {
	cases := map[string]string{
		"/admin/x?y=1&z=2":       "/admin/x",
		"/admin/x#frag":          "/admin/x",
		"//admin":                "/admin",
		"/admin/":                "/admin",
		"/a/../b":                "/b",
		"/%2e%2e/admin":          "/admin",
		"/v1/%6b%65ys":           "/v1/keys",
		"":                       "/",
		"relative/path":          "/relative/path",
		"/a/../../../etc/passwd": "/etc/passwd", // .. stops at root, no escape
	}
	for in, want := range cases {
		if got := canonicalRequestPath(in); got != want {
			t.Errorf("canonicalRequestPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidateAccessRules(t *testing.T) {
	ok := []AccessRule{
		{Action: ActionDeny, Hosts: []string{"*.example.com"}, Methods: []string{"DELETE"}, Paths: []string{"/admin/**"}},
		{Action: ActionAllow},
	}
	if err := ValidateAccessRules(ok); err != nil {
		t.Errorf("valid rules rejected: %v", err)
	}
	bad := []struct {
		name string
		rule AccessRule
	}{
		{"bad action", AccessRule{Action: "observe"}},
		{"empty action", AccessRule{Action: ""}},
		{"bad host pattern", AccessRule{Action: ActionDeny, Hosts: []string{"*.*.bad"}}},
		{"empty method", AccessRule{Action: ActionDeny, Methods: []string{""}}},
	}
	for _, c := range bad {
		t.Run(c.name, func(t *testing.T) {
			if err := ValidateAccessRules([]AccessRule{c.rule}); err == nil {
				t.Errorf("expected rejection for %s", c.name)
			}
		})
	}
}

// ParseApplications carries default_action + access_rules through the on-wire
// payload and validates the rules (so a bad rule is rejected at parse time).
func TestParseApplications_CarriesAccessRules(t *testing.T) {
	blob := []byte(`{"version":1,"applications":[{"id":"a","name":"A",
		"rules":[{"signing_id":"com.x"}],
		"default_action":"deny",
		"access_rules":[{"action":"allow","hosts":["api.example.com"]}]}]}`)
	set, err := ParseApplications(blob)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got, ok := set.lookup(Identity{SigningID: "com.x"})
	if !ok {
		t.Fatal("app not found")
	}
	if got.DefaultAction != ActionDeny {
		t.Errorf("default_action = %q, want deny", got.DefaultAction)
	}
	if len(got.AccessRules) != 1 || got.AccessRules[0].Action != ActionAllow {
		t.Errorf("access_rules not carried: %+v", got.AccessRules)
	}
	if connVerdict(got, "api.example.com") != VerdictAllow {
		t.Error("allow rule should win for the listed host")
	}
	if connVerdict(got, "other.com") != VerdictDeny {
		t.Error("unlisted host should hit default deny")
	}

	// A malformed rule is rejected at parse (endpoint refuses a bad ruleset).
	if _, err := ParseApplications([]byte(`{"version":1,"applications":[{"id":"a","name":"A","rules":[{"signing_id":"x"}],"access_rules":[{"action":"nope"}]}]}`)); err == nil {
		t.Error("expected parse to reject a bad access rule action")
	}
}

// HTTPDecisionRule is the request-tier analogue of ConnDecisionRule.
func TestHTTPDecision(t *testing.T) {
	rule := AccessRule{Action: ActionDeny, Methods: []string{"DELETE"}, Paths: []string{"/admin/**"}}
	mk := func(mode Mode) *Application {
		a := app(ActionObserve, rule)
		a.EnforcementMode = mode
		return a
	}
	cases := []struct {
		name               string
		app                *Application
		host, method, path string
		wantBlock          bool
		wantResult         string
	}{
		{"off inert", mk(ModeOff), "x.com", "DELETE", "/admin/x", false, ResultObserve},
		{"enforce deny → block", mk(ModeEnforce), "x.com", "DELETE", "/admin/x", true, ResultDeny},
		{"enforce non-match → observe", mk(ModeEnforce), "x.com", "GET", "/admin/x", false, ResultObserve},
		{"shadow deny → would_deny, no block", mk(ModeShadow), "x.com", "DELETE", "/admin/x", false, ResultWouldDeny},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			block, result, _ := c.app.HTTPDecisionRule(c.host, c.method, c.path)
			if block != c.wantBlock || result != c.wantResult {
				t.Errorf("HTTPDecisionRule = (%v,%q), want (%v,%q)", block, result, c.wantBlock, c.wantResult)
			}
		})
	}
}
