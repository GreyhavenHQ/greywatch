package engine

import "testing"

func TestApplicationMatch(t *testing.T) {
	apps, err := ParseApplications([]byte(`{"applications":[
		{"id":"claude-code","name":"Claude Code","rules":[
			{"team_id":"Q6L2SF6YDW","signing_id":"com.anthropic.claude-code"},
			{"team_id":"Q6L2SF6YDW","signing_id_prefix":"com.anthropic.claudefordesktop."},
			{"cdhash":"DEADBEEF"}
		]},
		{"id":"curl","name":"curl","rules":[{"path":"/usr/bin/*"}]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		id   Identity
		want string // matched app id, "" = no match
	}{
		{"team+signing exact", Identity{TeamID: "Q6L2SF6YDW", SigningID: "com.anthropic.claude-code"}, "claude-code"},
		{"signing prefix helper", Identity{TeamID: "Q6L2SF6YDW", SigningID: "com.anthropic.claudefordesktop.gpu"}, "claude-code"},
		{"cdhash case-insensitive", Identity{CDHash: "deadbeef"}, "claude-code"},
		{"team matches but signing doesn't", Identity{TeamID: "Q6L2SF6YDW", SigningID: "com.anthropic.other"}, ""},
		{"path glob", Identity{Path: "/usr/bin/curl"}, "curl"},
		{"no match", Identity{SigningID: "com.unknown.app"}, ""},
		{"empty identity", Identity{}, ""},
	}
	for _, c := range cases {
		id, _, matched := apps.MatchIdentity(c.id)
		if (c.want == "") == matched {
			t.Errorf("%s: matched=%v want match=%q", c.name, matched, c.want)
		}
		if matched && id != c.want {
			t.Errorf("%s: matched app %q, want %q", c.name, id, c.want)
		}
	}
}

// TestGlobstarPathMatch locks the doublestar migration: `**` spans path
// segments (the new capability) while a single `*` stays path.Match-compatible
// (matches within one segment, never crosses `/`). The single-* cases are the
// regression guard so existing rules keep matching exactly as before.
func TestGlobstarPathMatch(t *testing.T) {
	apps, err := ParseApplications([]byte(`{"applications":[
		{"id":"opencode","name":"opencode","rules":[{"path":"/**/opencode-ai/**/opencode.exe"}]},
		{"id":"amp","name":"amp","rules":[{"path":"/**/bin/amp"}]},
		{"id":"brew-opencode","name":"brew opencode","rules":[{"path":"/opt/homebrew/Cellar/opencode/*/bin/opencode.exe"}]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		id   Identity
		want string
	}{
		{"globstar deep nesting", Identity{Path: "/opt/homebrew/Cellar/opencode/1.17.10/libexec/lib/node_modules/opencode-ai/bin/opencode.exe"}, "opencode"},
		{"globstar tail segment", Identity{Path: "/opt/homebrew/Cellar/amp/0.7.1/bin/amp"}, "amp"},
		{"single-star matches version dir", Identity{Path: "/opt/homebrew/Cellar/opencode/1.17.10/bin/opencode.exe"}, "brew-opencode"},
		{"single-star does not cross slash", Identity{Path: "/opt/homebrew/Cellar/opencode/1.17.10/libexec/opencode.exe"}, ""},
		{"globstar no false positive", Identity{Path: "/usr/local/bin/node"}, ""},
	}
	for _, c := range cases {
		id, _, matched := apps.MatchIdentity(c.id)
		if (c.want == "") == matched {
			t.Errorf("%s: matched=%v want match=%q", c.name, matched, c.want)
		}
		if matched && id != c.want {
			t.Errorf("%s: matched app %q, want %q", c.name, id, c.want)
		}
	}
}

// TestScriptGlobMatch locks the Phase-B script_glob field: it ANDs with the
// interpreter's signing identity so a rule matches gemini/aider without matching
// other node/python tools, and a native binary (empty Script) never matches a
// script_glob rule.
func TestScriptGlobMatch(t *testing.T) {
	apps, err := ParseApplications([]byte(`{"applications":[
		{"id":"gemini","name":"Gemini CLI","rules":[
			{"team_id":"HX7739G8FX","signing_id":"node","script_glob":"**/@google/gemini-cli/**"}]},
		{"id":"aider","name":"aider","rules":[
			{"signing_id":"org.python.python","script_glob":"**/Cellar/aider/**/bin/aider"}]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		id   Identity
		want string
	}{
		{"gemini node+script", Identity{TeamID: "HX7739G8FX", SigningID: "node", Path: "/usr/local/bin/node", Script: "/opt/homebrew/lib/node_modules/@google/gemini-cli/dist/index.js"}, "gemini"},
		{"aider python+script", Identity{SigningID: "org.python.python", Path: "/Library/Frameworks/Python.framework/.../python3", Script: "/opt/homebrew/Cellar/aider/0.86.2/libexec/bin/aider"}, "aider"},
		{"node but wrong script", Identity{TeamID: "HX7739G8FX", SigningID: "node", Script: "/some/other/tool/cli.js"}, ""},
		{"right script but wrong signing id", Identity{SigningID: "deno", Script: "/opt/homebrew/lib/node_modules/@google/gemini-cli/dist/index.js"}, ""},
		{"native binary no script never matches", Identity{SigningID: "node"}, ""},
	}
	for _, c := range cases {
		id, _, matched := apps.MatchIdentity(c.id)
		if (c.want == "") == matched {
			t.Errorf("%s: matched=%v want match=%q", c.name, matched, c.want)
		}
		if matched && id != c.want {
			t.Errorf("%s: matched app %q, want %q", c.name, id, c.want)
		}
	}
}

// TestScriptGlobCatchAllRequiresScript guards the regression where a catch-all
// script_glob ("*"/"**") — which globMatch short-circuits to true — would match
// native binaries that have no script, turning `signing_id:node + script_glob:*`
// into "every node process".
func TestScriptGlobCatchAllRequiresScript(t *testing.T) {
	for _, pat := range []string{"*", "**"} {
		apps, err := ParseApplications([]byte(`{"applications":[
			{"id":"any-node-script","name":"any node script","rules":[
				{"signing_id":"node","script_glob":"` + pat + `"}]}
		]}`))
		if err != nil {
			t.Fatalf("pattern %q: %v", pat, err)
		}
		// A node process actually hosting a script → matches.
		if _, _, matched := apps.MatchIdentity(Identity{SigningID: "node", Script: "/x/tool.js"}); !matched {
			t.Errorf("script_glob %q should match a node process WITH a script", pat)
		}
		// A native node process (no script) → must NOT match.
		if _, _, matched := apps.MatchIdentity(Identity{SigningID: "node"}); matched {
			t.Errorf("script_glob %q must NOT match a node process with no script", pat)
		}
	}
}

// TestPathCatchAllRequiresPath is the Path analogue of
// TestScriptGlobCatchAllRequiresScript: a catch-all path glob must not match a
// binary whose Path failed to resolve (empty id.Path), which is reachable when
// SecCodeCopyPath fails but signing info resolves.
func TestPathCatchAllRequiresPath(t *testing.T) {
	for _, pat := range []string{"*", "**"} {
		apps, err := ParseApplications([]byte(`{"applications":[
			{"id":"any-node","name":"any node","rules":[
				{"signing_id":"node","path":"` + pat + `"}]}
		]}`))
		if err != nil {
			t.Fatalf("pattern %q: %v", pat, err)
		}
		if _, _, matched := apps.MatchIdentity(Identity{SigningID: "node", Path: "/usr/local/bin/node"}); !matched {
			t.Errorf("path %q should match a node process WITH a resolved path", pat)
		}
		if _, _, matched := apps.MatchIdentity(Identity{SigningID: "node"}); matched {
			t.Errorf("path %q must NOT match a node process with an unresolved (empty) path", pat)
		}
	}
}

func TestScriptGlobRejectsBadPattern(t *testing.T) {
	if _, err := ParseApplications([]byte(`{"applications":[{"id":"x","rules":[{"script_glob":"[bad"}]}]}`)); err == nil {
		t.Fatal("expected error for malformed script_glob")
	}
}

func TestNilApplicationsMatchesNothing(t *testing.T) {
	var apps *Applications
	if _, _, matched := apps.MatchIdentity(Identity{SigningID: "x"}); matched {
		t.Fatal("nil Applications should match nothing")
	}
}

func TestParseApplicationsRejectsBadGlob(t *testing.T) {
	if _, err := ParseApplications([]byte(`{"applications":[{"id":"x","rules":[{"path":"["}]}]}`)); err == nil {
		t.Fatal("expected error for malformed path glob")
	}
}

func TestEmptyRuleMatchesNothing(t *testing.T) {
	apps, err := ParseApplications([]byte(`{"applications":[{"id":"x","name":"X","rules":[{}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, matched := apps.MatchIdentity(Identity{SigningID: "anything", TeamID: "T"}); matched {
		t.Fatal("an empty rule must not match every binary")
	}
}
