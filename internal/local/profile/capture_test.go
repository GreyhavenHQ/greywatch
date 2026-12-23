package profile

import (
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// ChildProfile: a user profile that owns the image takes
// the process; else it keeps the profile it had while that profile still
// owns its identity; else the image's own profile (default, or none).
func TestChildProfile(t *testing.T) {
	l := mustLayer(t, `{"version":1,"profiles":[
		{"id":"agent","rules":[{"path":"/usr/local/bin/agent"}]},
		{"id":"shell","rules":[{"path":"/bin/zsh"}]}]}`)
	agent := engine.Identity{Path: "/usr/local/bin/agent"}
	zsh := engine.Identity{Path: "/bin/zsh"}
	sh := engine.Identity{Path: "/bin/sh"}
	for _, c := range []struct {
		name      string
		cur       string
		curOwner  engine.Identity
		self      engine.Identity
		want      string
		wantOwner engine.Identity
	}{
		{"unowned image keeps the parent's profile", "agent", agent, sh, "agent", agent},
		{"user profile takes it", "agent", agent, zsh, "shell", zsh},
		{"no profile yet: default", "", engine.Identity{}, sh, DefaultID, sh},
		{"default keeps default", DefaultID, sh, catBin, DefaultID, sh},
		{"stale profile gives way", "gone", agent, sh, DefaultID, sh},
		{"top-level user image", "", engine.Identity{}, agent, "agent", agent},
	} {
		got, owner := l.ChildProfile(c.cur, c.curOwner, c.self)
		if got != c.want || owner != c.wantOwner {
			t.Errorf("%s: %q %+v, want %q %+v", c.name, got, owner, c.want, c.wantOwner)
		}
	}
	off := mustLayer(t, `{"version":1,"default_profile":{"disabled":true}}`)
	if got, owner := off.ChildProfile("", engine.Identity{}, sh); got != "" || owner != (engine.Identity{}) {
		t.Fatalf("default off: %q %+v", got, owner)
	}
}

// The per-event cost of file rules in capture: FsOpFor for
// a default-profile process over a mix of event paths, with no all-programs
// chain, and with the four presets in Block for all programs.
func BenchmarkFsOpForCapture(b *testing.B) {
	plain := benchLayer(b, `{"version":1}`)
	all := benchLayer(b, `{"version":1,"all_programs":{"fs_enforcement_mode":"enforce",
		"fs_presets":["secrets","persistence","env_history","deletes"],"fs_preset_folders":["~/src"]}}`)
	app := benchLayer(b, `{"version":1,"profiles":[{"id":"agent","rules":[{"signing_id":"com.anthropic.claude-code"}],
		"fs_enforcement_mode":"enforce","fs_presets":["secrets","persistence","env_history","deletes"],"fs_preset_folders":["~/src"]}],
		"all_programs":{"fs_enforcement_mode":"enforce",
		"fs_presets":["secrets","persistence","env_history","deletes"],"fs_preset_folders":["~/src"]}}`)
	events := []struct{ path, op, access string }{
		{home + "/src/proj/main.go", "write", ""},
		{"/private/var/folders/xy/abc/T/tmp.123", "create", ""},
		{home + "/Library/Caches/com.example/blob", "unlink", ""},
		{home + "/Library/Application Support/Google/Chrome/Default/Cookies", "write", ""},
		{"/usr/lib/libSystem.B.dylib", "open", "read"},
		{home + "/.zshrc", "write", ""},
		{home + "/.ssh/id_ed25519", "open", "read"},
		{home + "/src/proj/.env", "write", ""},
		{home + "/Documents/report.pdf", "unlink", ""},
		{home + "/src/proj/node_modules/x/index.js", "open", "read"},
	}
	run := func(b *testing.B, l *Layer, prof string) {
		b.Helper()
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			e := events[i%len(events)]
			_ = l.FsOpFor(prof, catBin, e.path, e.op, e.access)
		}
	}
	b.Run("no_all_chain", func(b *testing.B) { run(b, plain, DefaultID) })
	b.Run("all_4_presets", func(b *testing.B) { run(b, all, DefaultID) })
	b.Run("app_and_all_4_presets", func(b *testing.B) { run(b, app, "agent") })
	b.Run("old_FsOp_no_rules", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			e := events[i%len(events)]
			_ = plain.FsOp(DefaultID, e.path, e.op, e.access)
		}
	})
}

func benchLayer(b *testing.B, src string) *Layer {
	b.Helper()
	f, err := Parse([]byte(src))
	if err != nil {
		b.Fatal(err)
	}
	l, err := Compile(f, Options{Home: home})
	if err != nil {
		b.Fatal(err)
	}
	return l
}
