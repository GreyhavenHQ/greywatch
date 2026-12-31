package agents

import (
	"errors"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

func TestMatchBuiltin(t *testing.T) {
	s := NewSet(nil)
	cases := []struct {
		name string
		p    procinfo.Info
		want string
	}{
		// Claude Code: the native install as seen on macOS (argv[0] "claude",
		// image ~/.local/share/claude/versions/<ver>), npm, Claude.app's copy.
		{"claude native", procinfo.Info{Path: "/Users/u/.local/share/claude/versions/2.1.332", Args: []string{"claude"}}, "claude-code"},
		// The native binary is multi-call: run as ugrep or bfs for Claude
		// Code's own tools it is a child, not an agent (seen on this Mac).
		{"claude native as ugrep", procinfo.Info{Path: "/Users/u/.local/share/claude/versions/2.1.329", Args: []string{"ugrep", "-G", "--hidden", "x"}, SigningID: "com.anthropic.claude-code"}, ""},
		{"claude native as bfs", procinfo.Info{Path: "/Users/u/.local/share/claude/versions/2.1.329", Args: []string{"bfs", "-S", "dfs", "."}, SigningID: "com.anthropic.claude-code"}, ""},
		{"claude native, signing id", procinfo.Info{Path: "/Users/u/.local/share/claude/versions/2.1.332", Args: []string{"claude"}, SigningID: "com.anthropic.claude-code"}, "claude-code"},
		{"claude signing id", procinfo.Info{Path: "/opt/x/bin", SigningID: "com.anthropic.claude-code"}, "claude-code"},
		{"claude npm", procinfo.Info{Path: "/opt/homebrew/Cellar/node/23.1.0/bin/node", Args: []string{"node", "/opt/homebrew/bin/claude", "--resume"}}, "claude-code"},
		{"claude npm module path", procinfo.Info{Path: "/usr/bin/node", Args: []string{"node", "--max-old-space-size=4096", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"}}, "claude-code"},
		{"claude npx", procinfo.Info{Path: "/usr/local/bin/npx", Args: []string{"npx", "-y", "@anthropic-ai/claude-code@latest"}}, "claude-code"},
		{"claude in Claude.app support dir", procinfo.Info{Path: "/Users/u/Library/Application Support/Claude/claude-code/2.1.330/4262a1273231/claude.app/Contents/MacOS/claude", Args: []string{"claude"}}, "claude-code"},
		{"claude linux", procinfo.Info{Path: "/home/u/.local/share/claude/versions/2.1.0", Args: []string{"claude", "-p", "hi"}}, "claude-code"},
		{"claude bun", procinfo.Info{Path: "/Users/u/.bun/bin/bun", Args: []string{"bun", "run", "/Users/u/.bun/bin/claude"}}, "claude-code"},
		{"claude bun x", procinfo.Info{Path: "/Users/u/.bun/bin/bun", Args: []string{"bun", "x", "@anthropic-ai/claude-code@1.0.0"}}, "claude-code"},
		{"claude via env", procinfo.Info{Path: "/opt/homebrew/bin/node", Args: []string{"node", "/opt/homebrew/bin/claude"}}, "claude-code"},
		{"codex", procinfo.Info{Path: "/opt/homebrew/bin/codex", Args: []string{"codex", "exec", "x"}}, "codex"},
		{"codex npm shim", procinfo.Info{Path: "/usr/bin/node", Args: []string{"node", "/usr/local/lib/node_modules/@openai/codex/bin/codex.js"}}, "codex"},
		{"codex native under npm", procinfo.Info{Path: "/usr/local/lib/node_modules/@openai/codex/vendor/aarch64-apple-darwin/codex/codex", Args: []string{"codex"}}, "codex"},
		{"gemini", procinfo.Info{Path: "/opt/homebrew/Cellar/node/23/bin/node", Args: []string{"node", "/opt/homebrew/bin/gemini"}}, "gemini-cli"},
		{"gemini bundle", procinfo.Info{Path: "/opt/homebrew/Cellar/node/23/bin/node", Args: []string{"node", "--no-warnings", "/opt/homebrew/lib/node_modules/@google/gemini-cli/bundle/gemini.js"}}, "gemini-cli"},
		{"gemini deno", procinfo.Info{Path: "/usr/local/bin/deno", Args: []string{"deno", "run", "-A", "npm:@google/gemini-cli"}}, "gemini-cli"},
		{"cursor-agent", procinfo.Info{Path: "/Users/u/.local/bin/cursor-agent", Args: []string{"cursor-agent"}}, "cursor-agent"},
		{"cursor-agent node", procinfo.Info{Path: "/Users/u/.local/share/cursor-agent/versions/2025.1/node", Args: []string{"node", "/Users/u/.local/share/cursor-agent/versions/2025.1/index.js"}}, "cursor-agent"},
		{"cursor-agent shell wrapper", procinfo.Info{Path: "/bin/bash", Args: []string{"/bin/bash", "/Users/u/.local/bin/cursor-agent", "-p"}}, "cursor-agent"},
		{"aider script", procinfo.Info{Path: "/Users/u/.local/share/uv/tools/aider-chat/bin/python3.12", Args: []string{"/Users/u/.local/share/uv/tools/aider-chat/bin/python3", "/Users/u/.local/bin/aider", "--model", "x"}}, "aider"},
		{"aider module", procinfo.Info{Path: "/usr/bin/python3", Args: []string{"python3", "-m", "aider"}}, "aider"},
		{"aider uvx", procinfo.Info{Path: "/Users/u/.cargo/bin/uvx", Args: []string{"uvx", "aider-chat"}}, "aider"},
		{"opencode", procinfo.Info{Path: "/Users/u/.opencode/bin/opencode", Args: []string{"opencode"}}, "opencode"},
		{"goose", procinfo.Info{Path: "/usr/local/bin/goose", Args: []string{"goose", "session"}}, "goose"},
		{"copilot", procinfo.Info{Path: "/usr/bin/node", Args: []string{"node", "/usr/lib/node_modules/@github/copilot/index.js"}}, "copilot-cli"},
		// Same-named tools that are not agents.
		{"copilot npm link", procinfo.Info{Path: "/opt/homebrew/bin/node", Args: []string{"node", "/opt/homebrew/bin/copilot"}}, "copilot-cli"},
		{"aws copilot", procinfo.Info{Path: "/opt/homebrew/bin/copilot", Args: []string{"copilot", "app", "deploy"}}, ""},
		{"pressly goose go install", procinfo.Info{Path: "/Users/u/go/bin/goose", Args: []string{"goose", "up"}}, ""},
		{"pressly goose brew", procinfo.Info{Path: "/opt/homebrew/Cellar/goose/3.24.0/bin/goose", Args: []string{"goose", "status"}}, ""},
		{"block goose", procinfo.Info{Path: "/Users/u/.local/bin/goose", Args: []string{"goose", "session"}}, "goose"},
		{"amp", procinfo.Info{Path: "/usr/bin/node", Args: []string{"node", "/usr/local/bin/amp"}}, "amp"},
		{"qwen", procinfo.Info{Path: "/usr/bin/node", Args: []string{"node", "/usr/local/bin/qwen"}}, "qwen-code"},
		{"crush", procinfo.Info{Path: "/opt/homebrew/bin/crush", Args: []string{"crush"}}, "crush"},

		// Must not match.
		{"Claude desktop mac", procinfo.Info{Path: "/Applications/Claude.app/Contents/MacOS/Claude", Args: []string{"/Applications/Claude.app/Contents/MacOS/Claude"}, SigningID: "com.anthropic.claudefordesktop"}, ""},
		{"Claude desktop helper", procinfo.Info{Path: "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper", Args: []string{"/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper", "--type=gpu-process"}}, ""},
		{"Cursor editor", procinfo.Info{Path: "/Applications/Cursor.app/Contents/MacOS/Cursor", Args: []string{"/Applications/Cursor.app/Contents/MacOS/Cursor"}}, ""},
		{"cursor cli", procinfo.Info{Path: "/bin/sh", Args: []string{"/bin/sh", "/Applications/Cursor.app/Contents/Resources/app/bin/cursor", "."}}, ""},
		{"VS Code", procinfo.Info{Path: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron", Args: []string{"/Applications/Visual Studio Code.app/Contents/MacOS/Electron"}}, ""},
		{"Codex desktop", procinfo.Info{Path: "/Applications/Codex.app/Contents/MacOS/Codex", Args: []string{"/Applications/Codex.app/Contents/MacOS/Codex"}}, ""},
		{"Codex desktop app-server", procinfo.Info{Path: "/Applications/Codex.app/Contents/Resources/codex", Args: []string{"codex", "app-server"}}, ""},
		{"Gemini desktop", procinfo.Info{Path: "/Applications/Gemini.app/Contents/MacOS/Gemini"}, ""},
		{"node other script", procinfo.Info{Path: "/usr/bin/node", Args: []string{"node", "/srv/app/server.js"}}, ""},
		{"node eval", procinfo.Info{Path: "/usr/bin/node", Args: []string{"node", "-e", "claude"}}, ""},
		{"bash -c", procinfo.Info{Path: "/bin/bash", Args: []string{"bash", "-c", "claude -p hi"}}, ""},
		{"git", procinfo.Info{Path: "/usr/bin/git", Args: []string{"git", "status"}}, ""},
		{"claude-like name", procinfo.Info{Path: "/usr/local/bin/claudette", Args: []string{"claudette"}}, ""},
		{"empty", procinfo.Info{}, ""},
	}
	for _, c := range cases {
		got, ok := s.Match(c.p)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("%s: got %q %v, want %q", c.name, got, ok, c.want)
		}
	}
}

func TestMatchCustom(t *testing.T) {
	custom, err := Validate([]Def{
		{Name: "My bot", Match: []string{"mybot"}},
		{Name: "Tools", Match: []string{"*/opt/agents/*", "signing:com.example.agent"}},
		// A custom entry comes before the built-in one.
		{Name: "My claude", Match: []string{"claude"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := NewSet(custom)
	for _, c := range []struct {
		p    procinfo.Info
		want string
	}{
		{procinfo.Info{Path: "/usr/local/bin/mybot"}, "custom:my-bot"},
		{procinfo.Info{Path: "/srv/opt/agents/x/run"}, "custom:tools"},
		{procinfo.Info{Path: "/bin/x", SigningID: "com.example.agent"}, "custom:tools"},
		{procinfo.Info{Path: "/usr/local/bin/claude"}, "custom:my-claude"},
		{procinfo.Info{Path: "/usr/local/bin/MYBOT"}, ""},
	} {
		if got, _ := s.Match(c.p); got != c.want {
			t.Errorf("%+v: got %q, want %q", c.p, got, c.want)
		}
	}
	if s.Name("custom:tools") != "Tools" || s.Name("codex") != "Codex" || s.Name("nope") != "" {
		t.Fatal("Name")
	}
	if a, b := NewSet(nil), NewSet(nil); NewSet(custom).Fingerprint() == a.Fingerprint() || a.Fingerprint() != b.Fingerprint() {
		t.Fatal("Fingerprint")
	}
}

func TestValidate(t *testing.T) {
	got, err := Validate([]Def{
		{ID: "custom:kept", Name: " A ", Match: []string{" a "}, Builtin: true},
		{Name: "Kept", Match: []string{"b"}}, // its slug is taken by the first entry's id
		{Name: "Kept", Match: []string{"c"}},
		{Name: "日本", Match: []string{"d"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"custom:kept", "custom:kept-2", "custom:kept-3", "custom:agent"}
	for i, d := range got {
		if d.ID != want[i] || d.Builtin {
			t.Fatalf("%d: %+v", i, d)
		}
	}
	if got[0].Name != "A" || got[0].Match[0] != "a" {
		t.Fatalf("not trimmed: %+v", got[0])
	}
	many := make([]Def, MaxCustom+1)
	for i := range many {
		many[i] = Def{Name: "x", Match: []string{"x"}}
	}
	for name, in := range map[string][]Def{
		"too many":        many,
		"no name":         {{Name: " ", Match: []string{"x"}}},
		"no match":        {{Name: "x"}},
		"too many pats":   {{Name: "x", Match: strings.Split(strings.Repeat("a,", MaxPatterns+1), ",")}},
		"empty pattern":   {{Name: "x", Match: []string{""}}},
		"star only":       {{Name: "x", Match: []string{"**"}}},
		"empty signing":   {{Name: "x", Match: []string{"signing:"}}},
		"control":         {{Name: "x\x01y", Match: []string{"x"}}},
		"bad id prefix":   {{ID: "claude-code", Name: "x", Match: []string{"x"}}},
		"bad id chars":    {{ID: "custom:a b", Name: "x", Match: []string{"x"}}},
		"id too long":     {{ID: "custom:" + strings.Repeat("a", 58), Name: "x", Match: []string{"x"}}},
		"id used twice":   {{ID: "custom:a", Name: "x", Match: []string{"x"}}, {ID: "custom:a", Name: "y", Match: []string{"y"}}},
		"empty id suffix": {{ID: "custom:", Name: "x", Match: []string{"x"}}},
	} {
		if _, err := Validate(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		pat, s string
		want   bool
	}{
		{"*/claude/versions/*", "/u/.local/share/claude/versions/2.1", true},
		{"*/claude/versions/*", "/u/claude/version/2", false},
		{"a?c", "abc", true},
		{"a*", "a", true},
		{"*b*b", "abxbb", true},
		{"x", "xy", false},
	} {
		if glob(c.pat, c.s) != c.want {
			t.Errorf("glob(%q, %q) != %v", c.pat, c.s, c.want)
		}
	}
}

func TestIsService(t *testing.T) {
	s := NewSet(nil)
	daemon := procinfo.Info{
		Path: "/Users/a/.codex/packages/app-server-daemon/releases/0.180.0/bin/codex",
		Args: []string{"codex", "app-server", "--listen", "unix://", "--managed-daemon"},
	}
	if id, _ := s.Match(daemon); id != "codex" || !s.IsService(id, daemon) {
		t.Fatalf("the managed daemon is not a codex service (agent %q)", id)
	}
	for _, args := range [][]string{
		{"codex"},
		{"codex", "-m", "gpt-5"},
		{"codex", "app-server", "daemon", "pid-update-loop"},
		{"codex", "-c", "features.code_mode_host=true", "app-server", "--analytics-default-enabled"},
		{"--managed-daemon"}, // argv[0] is not an argument
	} {
		if s.IsService("codex", procinfo.Info{Path: "/usr/local/bin/codex", Args: args}) {
			t.Errorf("%q is a service", args)
		}
	}
	if s.IsService("claude-code", daemon) || s.HasService("claude-code") || !s.HasService("codex") {
		t.Error("only codex has a service")
	}
	// A user's entry cannot set a service.
	c := NewSet([]Def{{ID: "custom:x", Name: "X", Match: []string{"x"}, service: []string{"*"}}})
	if c.HasService("custom:x") {
		t.Error("a custom entry has a service")
	}
}

func TestThreadTime(t *testing.T) {
	// The time is 2026-12-27 20:15:50.359 UTC.
	if ms, ok := ThreadTime("01a2b925-2a57-70b3-883c-f454e3e96713"); !ok || ms != 0x01a2b9252a57 {
		t.Fatalf("ThreadTime = %d, %v", ms, ok)
	}
	if ms, ok := ThreadTime("01A2B925-2A57-70B3-883C-F454E3E96713"); !ok || ms != 0x01a2b9252a57 {
		t.Fatalf("upper case: %d, %v", ms, ok)
	}
	for _, id := range []string{
		"", "guardian:01a2b925-2a57-70b3-883c-f454e3e96713",
		"01a2b925-2a57-40b3-883c-f454e3e96713",  // version 4
		"01a2b925-2a57-70b3-c83c-f454e3e96713",  // not the RFC variant
		"01a2b925-2a57-70b3-883c-f454e3e9671",   // short
		"01a2b925-2a57-70b3-883c-f454e3e9671g",  // not hex
		"01a2b9252a57-70b3-883c-f454e3e96713xx", // hyphens in other places
		"00000000-0000-7000-8000-000000000000",  // no time
	} {
		if _, ok := ThreadTime(id); ok {
			t.Errorf("ThreadTime(%q) is ok", id)
		}
	}
}
