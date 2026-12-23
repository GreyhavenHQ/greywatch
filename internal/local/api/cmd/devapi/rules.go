package main

import (
	"errors"
	"os"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// devHome is the home folder of the seeded paths.
const devHome = "/Users/dev"

// seedRulesRows adds file events the Rules page preview can hit: secret reads, rc and history writes, env files, deletes in and
// out of the project, a launch agent, a path with glob characters; spread
// over the last days. Claude Code's tree is in its profile (Block this
// opens its card; its children are offered it), python in its own.
func seedRulesRows(b *store.Batch, now time.Time) {
	uid := uint32(os.Getuid())
	ts := now.Add(-20 * time.Hour).UnixMilli()
	b.Procs = append(b.Procs, store.ProcRow{
		Session: "uuid:14:0", ParentSession: "uuid:1:0", TS: ts + 180000, PID: 14, PPID: 1, UID: uid, Path: "/usr/bin/git",
		Args: []string{"git", "commit", "-m", "wip"}, SigningID: "com.apple.git", Signature: procinfo.SigApple, Started: true,
	})
	type ev struct {
		session, exe, op, access, path, target string
		ago                                    time.Duration
		sensitive                              bool
	}
	h := devHome
	evs := []ev{
		{"uuid:9:0", "/usr/bin/python3", "open", "read", h + "/.ssh/id_ed25519", "", 2 * time.Hour, true},
		{"uuid:12:0", "/usr/bin/curl", "open", "read", h + "/.aws/credentials", "", 3 * time.Hour, true},
		{"uuid:1:0", "com.anthropic.claude-code", "open", "read", h + "/.claude/.credentials.json", "", 30 * time.Minute, true},
		{"uuid:1:0", "com.anthropic.claude-code", "write", "", h + "/.zshrc", "", 26 * time.Hour, false},
		{"uuid:21:0", "/bin/zsh", "write", "", h + "/.zsh_history", "", 3 * time.Hour, false},
		{"uuid:1:0", "com.anthropic.claude-code", "create", "", h + "/project/.env", "", 50 * time.Hour, false},
		{"uuid:1:0", "com.anthropic.claude-code", "write", "", h + "/project/.env.local", "", 49 * time.Hour, false},
		{"uuid:1:0", "com.anthropic.claude-code", "unlink", "", h + "/Documents/notes.txt", "", 4 * time.Hour, false},
		{"uuid:1:0", "com.anthropic.claude-code", "unlink", "", h + "/project/build/out1.o", "", 4 * time.Hour, false},
		{"uuid:1:0", "com.anthropic.claude-code", "unlink", "", "/private/tmp/claude-tmp-1", "", 5 * time.Hour, false},
		{"uuid:1:0", "com.anthropic.claude-code", "create", "", h + "/project/app/[id]/page.tsx", "", 7 * time.Hour, false},
		{"uuid:14:0", "/usr/bin/git", "unlink", "", h + "/project/.git/index.lock", "", 6 * time.Hour, false},
		{"uuid:14:0", "/usr/bin/git", "unlink", "", h + "/Desktop/old.git.lock", "", 6 * time.Hour, false},
		{"uuid:13:0", "/Users/dev/bin/agent-helper", "create", "", h + "/Library/LaunchAgents/com.helper.agent.plist", "", 70 * time.Hour, false},
		{"uuid:13:0", "/Users/dev/bin/agent-helper", "open", "read", h + "/.ssh/id_rsa", "", 71 * time.Hour, true},
		{"uuid:13:0", "/Users/dev/bin/agent-helper", "rename", "", h + "/.bashrc.tmp", h + "/.bashrc", 72 * time.Hour, false},
	}
	profileOf := map[string]string{"uuid:1:0": "rules:claude-code", "uuid:12:0": "rules:claude-code", "uuid:14:0": "rules:claude-code", "uuid:9:0": "python"}
	for i, e := range evs {
		prof := profileOf[e.session]
		if prof == "" {
			prof = "default"
		}
		for k := 0; k < 1+i%3; k++ { // a few repeats
			b.Fs = append(b.Fs, store.FsRow{
				TS: now.Add(-e.ago - time.Duration(k)*time.Minute).UnixMilli(), Seq: int64(5000 + i*10 + k), Session: e.session,
				Op: e.op, Access: e.access, Path: e.path, TargetPath: e.target, Result: "observe", Sensitive: e.sensitive,
				Origin: store.Origin{Profile: prof, Exe: e.exe},
			})
		}
	}
}

// seedLayer writes a local layer file with file rules when there is none:
// a Claude Code card in Watch with presets and a custom rule, an
// all-programs card with the secrets preset, a profile with other
// settings, and one the Rules page cannot edit (notify).
func seedLayer(path string) error {
	if _, err := os.Stat(path); err == nil || !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.WriteFile(path, []byte(devLayer), 0o600)
}

const devLayer = `{
  "version": 1,
  "all_programs": {
    "fs_enforcement_mode": "enforce",
    "fs_presets": ["secrets"],
    "fs_rules": [
      {"action": "deny", "paths": ["/**/.env"], "ops": ["write", "create"], "except": [{"team_id": "HX7739G8FX"}]}
    ]
  },
  "profiles": [
    {
      "id": "rules:claude-code",
      "name": "Claude Code",
      "rules": [{"team_id": "HX7739G8FX", "signing_id": "node"}],
      "capture_bodies": true,
      "body_hosts": ["api.anthropic.com", "claude.ai", "*.claude.ai"],
      "fs_enforcement_mode": "shadow",
      "fs_presets": ["secrets", "persistence", "deletes"],
      "fs_preset_folders": ["~/project"],
      "fs_rules": [
        {"action": "deny", "paths": ["~/Documents"], "ops": ["write", "delete", "rename"]}
      ]
    },
    {
      "id": "python",
      "name": "Python scripts",
      "rules": [{"path": "/usr/bin/python3"}],
      "fs_reads": true,
      "exclude_hosts": ["pypi.org"]
    },
    {
      "id": "vim",
      "name": "Vim",
      "rules": [{"path": "/usr/bin/vim"}],
      "fs_enforcement_mode": "shadow",
      "fs_rules": [
        {"action": "deny", "paths": ["~/notes"], "ops": ["write"], "notify": true}
      ]
    }
  ]
}
`
