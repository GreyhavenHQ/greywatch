package agents

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

func withGOOS(t *testing.T, g string) {
	t.Helper()
	old := goos
	goos = g
	t.Cleanup(func() { goos = old })
}

func TestInFolder(t *testing.T) {
	withGOOS(t, "linux")
	for _, c := range []struct {
		p, f string
		want bool
	}{
		{"/work/app/x.go", "/work/app", true},
		{"/work/app", "/work/app", true},
		{"/work/app2/x", "/work/app", false},
		{"/work/x", "/work/app", false},
		{"/work/App/x", "/work/app", false}, // Linux: exact case
		{"/anything", "/", true},
	} {
		if got := InFolder(c.p, c.f); got != c.want {
			t.Errorf("linux InFolder(%q, %q) = %v", c.p, c.f, got)
		}
	}
	withGOOS(t, "darwin")
	if !InFolder("/Users/A/Work/x", "/Users/a/work") {
		t.Error("darwin: case must not matter")
	}
}

func TestWideFolder(t *testing.T) {
	withGOOS(t, "darwin")
	for f, want := range map[string]bool{
		"/": true, "/Users": true, "/Users/dev": true, "/Users/dev/work": false,
		"/home/dev": true, "/root": true, "/var/root": true, "/private/var/root": true,
		"/srv/app": false, "/tmp": false,
	} {
		if got := WideFolder(f); got != want {
			t.Errorf("darwin WideFolder(%q) = %v", f, got)
		}
	}
	// Linux compares case exactly: /Home/ci and /Users/build are not homes.
	withGOOS(t, "linux")
	for f, want := range map[string]bool{"/home/ci": true, "/Home/ci": false, "/Users/build": false, "/users/build": true} {
		if got := WideFolder(f); got != want {
			t.Errorf("linux WideFolder(%q) = %v", f, got)
		}
	}
}

func TestScopeArgFolders(t *testing.T) {
	withGOOS(t, "linux")
	s := NewSet(nil)
	root := procinfo.Info{Args: []string{"claude", "--add-dir", "/data/a", "../b", "--model", "x", "--add-dir=c", "--", "--add-dir", "/no"}}
	got := s.ScopeArgFolders("claude-code", root, "/work/app")
	want := []string{"/data/a", "/work/b", "/work/app/c"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("claude: %q, want %q", got, want)
	}
	got = s.ScopeArgFolders("gemini-cli", procinfo.Info{Args: []string{"gemini", "--include-directories", "/a,rel", "~/x"}}, "/w")
	if want := []string{"/a", "/w/rel"}; !reflect.DeepEqual(got, want) {
		t.Errorf("gemini: %q, want %q", got, want)
	}
	got = s.ScopeArgFolders("codex", procinfo.Info{Args: []string{"codex", "-C/repo", "-C", "/r2"}}, "")
	if want := []string{"/repo", "/r2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("codex: %q, want %q", got, want)
	}
	// Codex's flags take one value; the prompt after one is
	// not a folder.
	got = s.ScopeArgFolders("codex", procinfo.Info{Args: []string{"codex", "--cd", "/repo", "fix the bug", "--add-dir", "/a", "/etc/passwd is wrong"}}, "/w")
	if want := []string{"/repo", "/a"}; !reflect.DeepEqual(got, want) {
		t.Errorf("codex prompt: %q, want %q", got, want)
	}
	// A user's entry: one value per flag, even when named like a built-in.
	custom := NewSet([]Def{{ID: "tool", Name: "Tool", Match: []string{"tool"}, ScopeArgs: []string{"--add-dir"}}})
	got = custom.ScopeArgFolders("tool", procinfo.Info{Args: []string{"tool", "--add-dir", "/a", "/b"}}, "/w")
	if want := []string{"/a"}; !reflect.DeepEqual(got, want) {
		t.Errorf("custom: %q, want %q", got, want)
	}
}

func TestOutsideScope(t *testing.T) {
	withGOOS(t, "linux")
	s := NewSet(nil)
	folders := []string{"/work/app"}
	for p, want := range map[string]bool{
		"/work/app/x":                      false,
		"/work/other/x":                    true,
		"/home/dev/.claude/settings.json":  false, // own state
		"/dev/null":                        false,
		"/tmp/x":                           false,
		"/home/dev/.cache/go-build/ab":     false, // default allowed
		"/home/dev/.bashrc":                true,
		"/home/dev/.cargo/registry/x/y.rs": false,
	} {
		if got := s.OutsideScope("claude-code", p, folders, DefaultScopeAllowed); got != want {
			t.Errorf("OutsideScope(%q) = %v", p, got)
		}
	}
	if s.OutsideScope("claude-code", "/home/dev/.bashrc", folders, []string{"*/.bashrc"}) {
		t.Error("an allowed pattern must allow")
	}
}

func TestValidateAllowed(t *testing.T) {
	got, err := ValidateAllowed([]string{" */.cache/* ", "", "*/.cache/*", "*/x/*"})
	if err != nil || !reflect.DeepEqual(got, []string{"*/.cache/*", "*/x/*"}) {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{"*", "/*", `*\*`, "a\x01"} {
		if _, err := ValidateAllowed([]string{bad}); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	if got, _ := ValidateAllowed(nil); got == nil {
		t.Error("never nil")
	}
}

func TestValidateScopeArgs(t *testing.T) {
	v, err := Validate([]Def{{Name: "x", Match: []string{"x"}, ScopeArgs: []string{" --dir ", "-d", ""}}})
	if err != nil || !reflect.DeepEqual(v[0].ScopeArgs, []string{"--dir", "-d"}) {
		t.Fatalf("%+v %v", v, err)
	}
	for _, bad := range []string{"dir", "--", "--a=b", "--a b", "-"} {
		if _, err := Validate([]Def{{Name: "x", Match: []string{"x"}, ScopeArgs: []string{bad}}}); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestGitFolders(t *testing.T) {
	withGOOS(t, "linux")
	// The real path: the start folder is a process's working folder, and
	// macOS' temp folder is under a symlink (/var -> /private/var).
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(d, "repo")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(repo, ".git", "worktrees", "wt"), 0o755))
	must(os.MkdirAll(filepath.Join(repo, "sub"), 0o755))
	// The top folder: .git is inside the start folder.
	if got := GitFolders(repo); got != nil {
		t.Errorf("top: %q", got)
	}
	// A subfolder: the repository's .git is outside it.
	if got := GitFolders(filepath.Join(repo, "sub")); !reflect.DeepEqual(got, []string{filepath.Join(repo, ".git")}) {
		t.Errorf("sub: %q", got)
	}
	// A linked worktree: its gitdir and the common folder.
	wt := filepath.Join(d, "wt")
	must(os.MkdirAll(wt, 0o755))
	must(os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+filepath.Join(repo, ".git", "worktrees", "wt")+"\n"), 0o644))
	must(os.WriteFile(filepath.Join(repo, ".git", "worktrees", "wt", "commondir"), []byte("../..\n"), 0o644))
	want := []string{filepath.Join(repo, ".git", "worktrees", "wt"), filepath.Join(repo, ".git")}
	if got := GitFolders(wt); !reflect.DeepEqual(got, want) {
		t.Errorf("worktree: %q, want %q", got, want)
	}
	// A submodule: gitdir under the superproject's .git/modules.
	sm := filepath.Join(repo, "sub", "mod")
	must(os.MkdirAll(sm, 0o755))
	must(os.MkdirAll(filepath.Join(repo, ".git", "modules", "mod"), 0o755))
	must(os.WriteFile(filepath.Join(sm, ".git"), []byte("gitdir: ../../.git/modules/mod\n"), 0o644))
	if got := GitFolders(sm); !reflect.DeepEqual(got, []string{filepath.Join(repo, ".git", "modules", "mod")}) {
		t.Errorf("submodule: %q", got)
	}
	// A .git file the session wrote itself: a gitdir git would not write,
	// or one that holds the start folder, adds nothing.
	bad := filepath.Join(d, "home", "work", "app")
	must(os.MkdirAll(bad, 0o755))
	for _, g := range []string{
		"/",
		filepath.Join(d, "home"),
		"../..",
		filepath.Join(d, "home", "x", ".git"), // a .git folder, not a worktree's
		filepath.Join(d, "home", ".git", "worktrees"),
		filepath.Join(bad, ".git", "worktrees", "x", "..", "..", ".."),
	} {
		must(os.WriteFile(filepath.Join(bad, ".git"), []byte("gitdir: "+g+"\n"), 0o644))
		if got := GitFolders(bad); got != nil {
			t.Errorf("gitdir %q: %q", g, got)
		}
	}
	// A worktree gitdir with a wide commondir keeps only the gitdir.
	evil := filepath.Join(d, "home", ".git", "worktrees", "w")
	must(os.MkdirAll(evil, 0o755))
	for _, c := range []string{"/", "../../..", "../../../.."} {
		must(os.WriteFile(filepath.Join(bad, ".git"), []byte("gitdir: "+evil+"\n"), 0o644))
		must(os.WriteFile(filepath.Join(evil, "commondir"), []byte(c+"\n"), 0o644))
		if got := GitFolders(bad); !reflect.DeepEqual(got, []string{evil}) {
			t.Errorf("commondir %q: %q", c, got)
		}
	}
	// A gitdir through a symlinked folder is resolved: git's writes there
	// carry the real path. A symlink that makes a worktree path a wide
	// folder is refused.
	alias := filepath.Join(d, "alias")
	must(os.Symlink(repo, alias))
	must(os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+filepath.Join(alias, ".git", "worktrees", "wt")+"\n"), 0o644))
	if got := GitFolders(wt); !reflect.DeepEqual(got, want) {
		t.Errorf("symlinked gitdir: %q, want %q", got, want)
	}
	must(os.MkdirAll(filepath.Join(d, "trap", ".git", "worktrees"), 0o755))
	must(os.Symlink(d, filepath.Join(d, "trap", ".git", "worktrees", "w")))
	must(os.WriteFile(filepath.Join(bad, ".git"), []byte("gitdir: "+filepath.Join(d, "trap", ".git", "worktrees", "w")+"\n"), 0o644))
	if got := GitFolders(bad); got != nil {
		t.Errorf("symlink to a wide folder: %q", got)
	}
	// A symlinked .git is not followed.
	ln := filepath.Join(d, "ln")
	must(os.MkdirAll(ln, 0o755))
	must(os.Symlink(filepath.Join(wt, ".git"), filepath.Join(ln, ".git")))
	if got := GitFolders(ln); got != nil {
		t.Errorf("symlink: %q", got)
	}
}
