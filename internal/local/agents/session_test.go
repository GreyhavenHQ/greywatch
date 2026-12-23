package agents

import (
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

func TestIsCommand(t *testing.T) {
	s := NewSet([]Def{{ID: "custom:x", Name: "X", Match: []string{"x"}}})
	zsh := func(args ...string) procinfo.Info {
		return procinfo.Info{Path: "/bin/zsh", Args: append([]string{"/bin/zsh"}, args...)}
	}
	cases := []struct {
		name    string
		id      string
		p       procinfo.Info
		byAgent bool
		want    bool
	}{
		// Seen on this Mac: the Bash tool's shell, the snapshot maker, the
		// agent's own sh -c.
		{"claude bash tool", "claude-code", zsh("-c", "source /Users/u/.claude/shell-snapshots/snapshot-zsh-1-a.sh 2>/dev/null || true && eval 'ls'"), true, true},
		{"claude bash tool, nested", "claude-code", zsh("-c", "source /Users/u/.claude/shell-snapshots/snapshot-zsh-1-a.sh && x"), false, true},
		{"claude snapshot maker", "claude-code", zsh("-c", "-l", "SNAPSHOT_FILE=/Users/u/.claude/shell-snapshots/snapshot-zsh-1-a.sh\n source x"), true, false},
		{"claude own sh -c", "claude-code", procinfo.Info{Path: "/bin/sh", Args: []string{"/bin/sh", "-c", "security find-generic-password -s x"}}, true, false},
		{"claude git", "claude-code", procinfo.Info{Path: "/usr/bin/git", Args: []string{"git", "status"}}, true, false},
		// Fallback: a shell with a command string started by the agent.
		{"fallback bash -lc", "codex", procinfo.Info{Path: "/bin/bash", Args: []string{"bash", "-lc", "ls"}}, true, true},
		{"fallback not by agent", "codex", procinfo.Info{Path: "/bin/bash", Args: []string{"bash", "-lc", "ls"}}, false, false},
		{"fallback no -c", "codex", procinfo.Info{Path: "/bin/bash", Args: []string{"bash", "script.sh"}}, true, false},
		{"fallback --rcfile", "codex", procinfo.Info{Path: "/bin/bash", Args: []string{"bash", "--rcfile", "x"}}, true, false},
		{"fallback pwsh -Command", "custom:x", procinfo.Info{Path: "/usr/bin/pwsh", Args: []string{"pwsh", "-Command", "ls"}}, true, true},
		{"fallback pwsh script", "custom:x", procinfo.Info{Path: "/usr/bin/pwsh", Args: []string{"pwsh", "-File", "x.ps1"}}, true, false},
		{"unknown agent, fallback", "nope", procinfo.Info{Path: "/bin/sh", Args: []string{"sh", "-c", "x"}}, true, true},
	}
	for _, c := range cases {
		if got := s.IsCommand(c.id, c.p, c.byAgent); got != c.want {
			t.Errorf("%s: IsCommand = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestIsOwnPath(t *testing.T) {
	s := NewSet(nil)
	cases := []struct {
		id, path string
		want     bool
	}{
		{"claude-code", "/Users/u/.claude/projects/p/1.jsonl", true},
		{"claude-code", "/Users/u/.claude.json.lock", true},
		{"claude-code", "/Users/u/.claude.json.tmp.1.a", true},
		{"claude-code", "/private/tmp/claude-501/bash-edit-diff/x/index.lock", true},
		{"claude-code", "/tmp/claude-1000/x", true},
		{"claude-code", "/Users/u/.local/state/claude/locks/2.1.332#1.lock", true},
		{"claude-code", "/private/tmp/cc-socks/68761.sock", true},
		{"claude-code", "/private/tmp/claude-ssh-config-tyQFRD", true},
		{"claude-code", "/private/tmp/claude-c89f-cwd", true},
		{"claude-code", "/private/tmp/claudette/x", false},
		{"claude-code", "/Users/u/greyhaven-demo/dist/sw.js", false},
		{"claude-code", "/Users/u/greyhaven-demo/main.go", false},
		{"claude-code", "/Users/u/project/.claudeignore", false},
		{"codex", "/Users/u/.codex/sessions/x.jsonl", true},
		{"codex", "/Users/u/.claude/x", false},
		{"nope", "/Users/u/.claude/x", false},
		{"goose", "/Users/u/src/goose/main.go", false}, // a repo named like the agent
		{"goose", "/Users/u/.config/goose/config.yaml", true},
		{"opencode", "/Users/u/work/opencode/README.md", false},
	}
	for _, c := range cases {
		if got := s.IsOwnPath(c.id, c.path); got != c.want {
			t.Errorf("IsOwnPath(%s, %s) = %v, want %v", c.id, c.path, got, c.want)
		}
	}
	if !IgnoredChange("/dev/null") || !IgnoredChange("/dev/ttys003") || IgnoredChange("/devices/x") {
		t.Error("IgnoredChange")
	}
}

func TestValidateCommandsOwn(t *testing.T) {
	out, err := Validate([]Def{{Name: "A", Match: []string{"a"}, Commands: []string{" run * ", ""}, Own: []string{"*/.a/*"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(out[0].Commands) != 1 || out[0].Commands[0] != "run *" || len(out[0].Own) != 1 {
		t.Fatalf("got %+v", out[0])
	}
	if _, err := Validate([]Def{{Name: "A", Match: []string{"a"}, Own: []string{"**"}}}); err == nil {
		t.Fatal("want an error for a match-all own pattern")
	}
}
