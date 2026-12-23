package profile

import (
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/dissector"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

const home = "/Users/me"

var (
	claudeCode = engine.Identity{SigningID: "com.anthropic.claude-code", TeamID: "Q6L2SF6YDW", Path: "/Users/me/.local/bin/claude"}
	safari     = engine.Identity{SigningID: "com.apple.Safari", TeamID: "", Path: "/Applications/Safari.app/Contents/MacOS/Safari"}
	slack      = engine.Identity{SigningID: "com.tinyspeck.slackmacgap", TeamID: "BQR82RBBHL", Path: "/Applications/Slack.app/Contents/MacOS/Slack"}
)

func mustLayer(t *testing.T, src string) *Layer {
	t.Helper()
	var f *File
	if src != "" {
		var err error
		if f, err = Parse([]byte(src)); err != nil {
			t.Fatal(err)
		}
	}
	l, err := Compile(f, Options{Home: home})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// An unmatched process gets a metadata event, AI hosts
// get MITM, other hosts do not.
func TestDefaultProfileFlows(t *testing.T) {
	l := mustLayer(t, "")
	cases := []struct {
		id     engine.Identity
		host   string
		bodies bool
	}{
		{safari, "example.com", false},
		{safari, "news.ycombinator.com:443", false},
		{slack, "", false}, // host not sniffed yet: reported, never MITM'd from a list
		{safari, "api.anthropic.com", true},
		{safari, "claude.ai", true},
		{safari, "a.claude.ai", true},
		{slack, "chatgpt.com", true},
		{slack, "API.OPENAI.COM.", true},
		{slack, "agentn.api5.cursor.sh:443", true},
		{slack, "cursor.sh", false}, // apex not in the list
		{slack, "evilanthropic.com", false},
	}
	for _, c := range cases {
		d := l.Flow(c.id, c.host)
		if !d.Matched || !d.Default || d.ProfileID != DefaultID {
			t.Errorf("%s -> %q: not reported by the default profile: %+v", c.id.SigningID, c.host, d)
		}
		if d.CaptureBodies != c.bodies {
			t.Errorf("%s -> %q: capture bodies = %v, want %v", c.id.SigningID, c.host, d.CaptureBodies, c.bodies)
		}
	}
}

func TestDefaultProfileFs(t *testing.T) {
	l := mustLayer(t, "")
	cases := []struct {
		path, op, access string
		want             bool
	}{
		{"/Users/me/src/app/main.go", "write", "", true},
		{"/Users/me/src/app/main.go", "open", "write", true},
		{"/Users/me/src/app/main.go", "open", "readwrite", true},
		{"/Users/me/src/app/main.go", "open", "read", false}, // O3: no reads
		{"/Users/me/src/app/main.go", "open", "", false},
		{"/Users/me/src/app/new.go", "create", "", true},
		{"/Users/me/src/app/old.go", "unlink", "", true},
		{"/Users/me/.ssh/config", "rename", "", true},
		{"/tmp/x", "write", "", true},
		{"/private/var/folders/xy/abc/T/tmp123", "write", "", true},
		// Full audit: caches, build dirs, system and other users' paths
		// are all reported; only the user's own exclude_paths cut volume.
		{"/Users/me/Library/Caches/com.foo/db", "write", "", true},
		{"/Users/me/src/app/node_modules/x/index.js", "create", "", true},
		{"/usr/local/lib/libfoo.dylib", "write", "", true},
		{"/Library/LaunchDaemons/x.plist", "create", "", true},
		{"/private/var/db/x", "write", "", true},
		{"/Users/other/secret", "write", "", true},
	}
	for _, c := range cases {
		if got := l.Fs(safari, c.path, c.op, c.access).Matched; got != c.want {
			t.Errorf("Fs(%s %s/%s) = %v, want %v", c.path, c.op, c.access, got, c.want)
		}
	}
	if !l.Tracks(safari) {
		t.Error("default profile should track every process")
	}
}

func TestUserProfiles(t *testing.T) {
	l := mustLayer(t, `{
	  "version": 1,
	  "profiles": [
	    {"id": "claude", "name": "Claude Code", "rules": [{"signing_id_prefix": "com.anthropic."}],
	     "exclude_hosts": ["statsig.anthropic.com"],
	     "capture_bodies": true, "body_hosts": ["api.anthropic.com", "*.example.dev"],
	     "monitor_paths": ["~/src"], "fs_reads": true},
	    {"id": "slack-meta", "rules": [{"team_id": "BQR82RBBHL"}]}
	  ],
	  "default_profile": {"exclude_hosts": ["*.apple.com"], "body_hosts": ["llm.internal.example"],
	    "exclude_apps": [{"signing_id": "com.apple.Safari"}], "exclude_paths": ["~/Downloads"]}
	}`)

	// User profile owns claude-code.
	if d := l.Flow(claudeCode, "api.anthropic.com"); !d.Matched || d.ProfileID != "claude" || !d.CaptureBodies {
		t.Errorf("claude api: %+v", d)
	}
	if d := l.Flow(claudeCode, "x.example.dev"); !d.CaptureBodies {
		t.Errorf("claude body host: %+v", d)
	}
	if d := l.Flow(claudeCode, "github.com"); !d.Matched || d.CaptureBodies {
		t.Errorf("claude other host: %+v", d)
	}
	// Excluded host: unmatched, no fall-through to the default profile.
	if d := l.Flow(claudeCode, "statsig.anthropic.com"); d.Matched {
		t.Errorf("excluded host fell through: %+v", d)
	}
	// A profile without capture_bodies gets no MITM, even for AI hosts.
	if d := l.Flow(slack, "api.openai.com"); !d.Matched || d.ProfileID != "slack-meta" || d.CaptureBodies {
		t.Errorf("slack: %+v", d)
	}
	// Default profile settings: extra body host, excluded host, excluded app.
	other := engine.Identity{SigningID: "org.mozilla.firefox", Path: "/Applications/Firefox.app/Contents/MacOS/firefox"}
	if d := l.Flow(other, "llm.internal.example"); !d.Default || !d.CaptureBodies {
		t.Errorf("default extra body host: %+v", d)
	}
	if d := l.Flow(other, "swscan.apple.com"); d.Matched {
		t.Errorf("default excluded host: %+v", d)
	}
	if d := l.Flow(safari, "example.com"); d.Matched || l.Tracks(safari) {
		t.Errorf("excluded app still captured: %+v", d)
	}
	// fs: claude's own paths and reads; the default's extra exclusion.
	if !l.Fs(claudeCode, "/Users/me/src/a.go", "open", "read").Matched {
		t.Error("fs_reads profile dropped a read")
	}
	if l.Fs(claudeCode, "/Users/me/notes.txt", "write", "").Matched {
		t.Error("claude profile reported a path outside its monitor_paths")
	}
	if l.Fs(other, "/Users/me/Downloads/x.zip", "create", "").Matched {
		t.Error("default exclude_paths ignored")
	}
}

func TestDefaultDisabledAndCaptureAll(t *testing.T) {
	off := mustLayer(t, `{"version":1,"default_profile":{"disabled":true}}`)
	if d := off.Flow(safari, "api.anthropic.com"); d.Matched || off.Tracks(safari) {
		t.Errorf("disabled default still matches: %+v", d)
	}
	if off.Fs(safari, "/Users/me/a", "write", "").Matched {
		t.Error("disabled default still reports fs")
	}
	all := mustLayer(t, `{"version":1,"default_profile":{"capture_all_bodies":true}}`)
	if d := all.Flow(safari, "example.com"); !d.CaptureBodies {
		t.Errorf("capture_all_bodies: %+v", d)
	}
}

func TestParseRejects(t *testing.T) {
	bad := map[string]string{
		"unknown field":         `{"version":1,"profiles":[{"id":"a","rules":[{"signing_id":"x"}],"monitord":true}]}`,
		"trailing data":         `{"version":1} {}`,
		"version":               `{"version":2}`,
		"no id":                 `{"version":1,"profiles":[{"rules":[{"signing_id":"x"}]}]}`,
		"duplicate id":          `{"version":1,"profiles":[{"id":"a","rules":[{"signing_id":"x"}]},{"id":"a","rules":[{"signing_id":"y"}]}]}`,
		"no rules":              `{"version":1,"profiles":[{"id":"a"}]}`,
		"empty rule":            `{"version":1,"profiles":[{"id":"a","rules":[{}]}]}`,
		"bad glob":              `{"version":1,"profiles":[{"id":"a","rules":[{"path":"/a/[b"}]}]}`,
		"bad host":              `{"version":1,"profiles":[{"id":"a","rules":[{"signing_id":"x"}],"monitor_hosts":["a b"]}]}`,
		"relative path":         `{"version":1,"profiles":[{"id":"a","rules":[{"signing_id":"x"}],"monitor_paths":["src"]}]}`,
		"body_hosts w/o switch": `{"version":1,"profiles":[{"id":"a","rules":[{"signing_id":"x"}],"body_hosts":["a.com"]}]}`,
		"bad rule action":       `{"version":1,"profiles":[{"id":"a","rules":[{"signing_id":"x"}],"access_rules":[{"action":"ask","hosts":["a.com"]}]}]}`,
		"bad mode":              `{"version":1,"profiles":[{"id":"a","rules":[{"signing_id":"x"}],"enforcement_mode":"block"}]}`,
		"bad default action":    `{"version":1,"profiles":[{"id":"a","rules":[{"signing_id":"x"}],"default_action":"block"}]}`,
		"rule provenance":       `{"version":1,"profiles":[{"id":"a","rules":[{"signing_id":"x"}],"access_rules":[{"action":"deny","origin":"admin"}]}]}`,
		"fs rule relative path": `{"version":1,"profiles":[{"id":"a","rules":[{"signing_id":"x"}],"fs_rules":[{"action":"deny","paths":["x"]}]}]}`,
		"fs rule provenance":    `{"version":1,"profiles":[{"id":"a","rules":[{"signing_id":"x"}],"fs_rules":[{"action":"deny","paths":["/x"],"ref":"app:a:0"}]}]}`,
		"fs bad mode":           `{"version":1,"profiles":[{"id":"a","rules":[{"signing_id":"x"}],"fs_enforcement_mode":"on"}]}`,
		"control char":          `{"version":1,"profiles":[{"id":"a\u0001","rules":[{"signing_id":"x"}]}]}`,
		"default bad path":      `{"version":1,"default_profile":{"exclude_paths":["relative"]}}`,
		"default empty app":     `{"version":1,"default_profile":{"exclude_apps":[{}]}}`,
		"too long id":           `{"version":1,"profiles":[{"id":"` + strings.Repeat("a", MaxIDBytes+1) + `","rules":[{"signing_id":"x"}]}]}`,
	}
	for name, src := range bad {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse(make([]byte, MaxFileBytes+1)); err == nil {
		t.Error("oversized file accepted")
	}
	if _, err := Compile(nil, Options{Home: "relative"}); err == nil {
		t.Error("relative home accepted")
	}
}

// AIHosts must follow the dissectors: every dissector is reached by a sample
// request whose host is in the list, and every list entry is used.
func TestAIHostsMatchTheDissectors(t *testing.T) {
	samples := []struct{ url, method, host string }{
		{"https://api.anthropic.com/v1/messages", "POST", "api.anthropic.com"},
		{"https://claude.ai/api/organizations/o/chat_conversations/c/completion", "POST", "claude.ai"},
		{"https://a.claude.ai/api/organizations/o/chat_conversations/c/completion", "POST", "a.claude.ai"},
		{"https://api.openai.com/v1/responses", "POST", "api.openai.com"},
		{"https://api.openai.com/v1/chat/completions", "POST", "api.openai.com"},
		{"wss://api.openai.com/v1/responses", "WS_REQ", "api.openai.com"},
		{"https://openrouter.ai/api/v1/chat/completions", "POST", "openrouter.ai"},
		{"https://chatgpt.com/backend-api/conversation", "POST", "chatgpt.com"},
		{"https://chatgpt.com/backend-api/codex/responses", "POST", "chatgpt.com"},
		{"https://ab.chatgpt.com/backend-api/codex/responses", "POST", "ab.chatgpt.com"},
		{"https://generativelanguage.googleapis.com/v1beta/models/gemini:generateContent", "POST", "generativelanguage.googleapis.com"},
		{"https://agentn.api5.cursor.sh/agent.v1.AgentService/Run", "POST", "agentn.api5.cursor.sh"},
		{"https://cli-chat-proxy.grok.com/v1/responses", "POST", "cli-chat-proxy.grok.com"},
		{"https://api.grok.com/v1/responses", "POST", "api.grok.com"},
	}
	reached := map[string]bool{}
	used := map[string]bool{}
	for _, s := range samples {
		d := dissector.FindDissector(s.url, s.method, s.host)
		if d == nil {
			t.Errorf("no dissector claims %s %s (fix the sample or the list)", s.method, s.url)
			continue
		}
		reached[d.Name()] = true
		ok := false
		for _, p := range AIHosts {
			if engine.HostAllowed([]string{p}, nil, s.host) {
				used[p], ok = true, true
			}
		}
		if !ok {
			t.Errorf("host %s (dissector %s) is not in AIHosts", s.host, d.Name())
		}
	}
	for _, info := range dissector.RegisteredDissectors() {
		if !reached[info.Name] {
			t.Errorf("dissector %q has no sample: add its hosts to AIHosts and a sample here", info.Name)
		}
	}
	for _, p := range AIHosts {
		if !used[p] {
			t.Errorf("AIHosts entry %q is not used by any dissector sample", p)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"version":1}`))
	f.Add([]byte(`{"version":1,"profiles":[{"id":"a","rules":[{"signing_id_prefix":"com.","path":"/**"}],"capture_bodies":true,"body_hosts":["*.a.com"],"monitor_paths":["~/x","/y/**"]}],"default_profile":{"exclude_apps":[{"team_id":"T"}],"exclude_paths":["$HOME/z"]}}`))
	f.Add([]byte(`{"version":1,"default_profile":{"disabled":true}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := Parse(data)
		if err != nil {
			return
		}
		// Anything Parse accepts must compile (no gap between our validation
		// and the engine's), and the decisions must not panic.
		l, err := Compile(file, Options{Home: home})
		if err != nil {
			t.Fatalf("Parse accepted but Compile failed: %v\n%s", err, data)
		}
		id := engine.Identity{SigningID: "com.x", TeamID: "T", Path: "/a/b"}
		_ = l.Flow(id, "api.anthropic.com")
		_ = l.Flow(id, "")
		_ = l.Fs(id, "/Users/me/x", "write", "")
		_ = l.Tracks(id)
	})
}
