package proc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScriptOptions(t *testing.T) {
	cases := []struct {
		name string
		argv []string
		want string
	}{
		{"combined Python evaluation", []string{"python3", "-Ic", "print(1)"}, ""},
		{"attached Python evaluation", []string{"python3", "-Iucprint(1)", "extra"}, ""},
		{"Python warning before evaluation", []string{"python3", "-W", "ignore", "-c", "print(1)"}, ""},
		{"Python warning before file", []string{"python3", "-W", "ignore", "app.py"}, "app.py"},
		{"attached warning value", []string{"python3", "-Wignore", "app.py"}, "app.py"},
		{"empty option value", []string{"python3", "-W", "", "app.py"}, "app.py"},
		{"Python implementation option", []string{"python3", "-IX", "dev", "app.py"}, "app.py"},
		{"module is not a file", []string{"python3", "-Im", "http.server"}, ""},
		{"attached module", []string{"python3", "-mhttp.server", "arg"}, ""},
		{"stdin", []string{"python3", "-", "arg"}, ""},
		{"script arguments", []string{"python3", "app.py", "-c", "example"}, "app.py"},
		{"explicit dash filename", []string{"python3", "--", "-script.py"}, "-script.py"},
		{"end of flags without file", []string{"python3", "--"}, ""},
		{"unknown option", []string{"python3", "--future-option", "value", "app.py"}, ""},
		{"missing option value", []string{"python3", "-W"}, ""},
		{"Node preload", []string{"node", "--require", "pre.js", "app.js"}, "app.js"},
		{"Node attached preload", []string{"node", "-rpre.js", "app.js"}, "app.js"},
		{"Node import", []string{"node", "--import=pre.js", "app.js"}, "app.js"},
		{"Node inspector", []string{"node", "--inspect=127.0.0.1:9229", "app.js"}, "app.js"},
		{"Node evaluation after preload", []string{"node", "-r", "pre.js", "-pe", "1+1"}, ""},
		{"Node attached evaluation", []string{"node", "--eval=1+1", "extra"}, ""},
		{"Ruby encoding and require", []string{"ruby", "-E", "UTF-8", "-rjson", "app.rb"}, "app.rb"},
		{"Ruby evaluation", []string{"ruby", "-we", "puts 1"}, ""},
		{"Perl print loop is not inline evaluation", []string{"perl", "-wp", "app.pl"}, "app.pl"},
		{"Perl evaluation", []string{"perl", "-wE", "say 1"}, ""},
		{"Perl include", []string{"perl", "-I", "lib", "app.pl"}, "app.pl"},
		{"Deno local file", []string{"deno", "run", "--allow-read=/tmp", "app.ts"}, "app.ts"},
		{"Deno evaluation", []string{"deno", "eval", "1+1"}, ""},
		{"Deno remote module", []string{"deno", "run", "https://example.invalid/app.ts"}, ""},
		{"Bun local file", []string{"bun", "run", "app.ts"}, "app.ts"},
		{"Bun task is not a file", []string{"bun", "run", "build"}, ""},
		{"Bun evaluation", []string{"bun", "--preload", "pre.js", "-p", "1+1"}, ""},
		{"unknown interpreter", []string{"other", "app.py"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ScriptFromArgv(tc.argv); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestScriptPath(t *testing.T) {
	oldRoot := Root
	Root = t.TempDir()
	t.Cleanup(func() { Root = oldRoot })
	if err := os.Mkdir(filepath.Join(Root, "42"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/home/user/project", filepath.Join(Root, "42", "cwd")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ script, want string }{
		{"", ""},
		{"app.py", "/home/user/project/app.py"},
		{"./sub/../app.py", "/home/user/project/app.py"},
		{"../app.py", "/home/user/app.py"},
		{"/opt/app.py", "/opt/app.py"},
		{"https://example.invalid/app.ts", ""},
	} {
		if got := scriptPath(42, tc.script); got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.script, got, tc.want)
		}
	}
	if got := scriptPath(43, "app.py"); got != "" {
		t.Errorf("missing cwd: got %q", got)
	}
	// Longer than PATH_MAX: not a path, no script. The
	// cwd is 18 bytes ("/home/user/project"), plus "/".
	for _, tc := range []struct {
		script string
		want   bool
	}{
		{"/" + strings.Repeat("a", maxScript-1), true},
		{"/" + strings.Repeat("a", maxScript), false},
		{strings.Repeat("a", maxScript-19), true},
		{strings.Repeat("a", maxScript-18), false},
		{strings.Repeat("a", 128<<10), false},
	} {
		if got := scriptPath(42, tc.script); (got != "") != tc.want {
			t.Errorf("%d-byte script: got %d bytes, want kept=%v", len(tc.script), len(got), tc.want)
		}
	}
}

func TestEmptyArgvValues(t *testing.T) {
	argv := SplitArgv([]byte("python3\x00-W\x00\x00app.py\x00"))
	if got := ScriptFromArgv(argv); got != "app.py" {
		t.Fatalf("empty option value lost: got %q", got)
	}
	if got := SplitArgv(nil); got != nil {
		t.Fatalf("empty cmdline: got %q", got)
	}
}
