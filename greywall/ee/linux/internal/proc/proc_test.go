package proc

import (
	"testing"
)

func TestParseStat(t *testing.T) {
	// comm with spaces and parens must not confuse field numbering.
	line := "4242 (my (weird) prog) S 1 4242 4242 0 -1 4194560 100 0 0 0 5 3 0 0 20 0 1 0 987654 1234 56 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0\n"
	info, err := ParseStat([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	if info.PPID != 1 || info.StartTime != 987654 {
		t.Fatalf("got %+v", info)
	}
	if _, err := ParseStat([]byte("garbage")); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseStatusUID(t *testing.T) {
	uid, err := ParseStatusUID([]byte("Name:\tbash\nUid:\t1000\t1001\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n"))
	if err != nil || uid != 1001 {
		t.Fatalf("uid=%d err=%v", uid, err)
	}
}

func TestSplitDeleted(t *testing.T) {
	p, d, _ := SplitDeleted("/usr/bin/curl (deleted)")
	if p != "/usr/bin/curl" || !d {
		t.Fatalf("%q %v", p, d)
	}
	p, d, _ = SplitDeleted("/usr/bin/curl")
	if p != "/usr/bin/curl" || d {
		t.Fatalf("%q %v", p, d)
	}
}

func TestIsKnownInterpreter(t *testing.T) {
	yes := []string{"/usr/bin/node", "/usr/bin/python3", "/usr/bin/python3.12", "/home/u/.nvm/versions/node/v20/bin/node", "/usr/bin/ruby", "/usr/local/bin/bun"}
	no := []string{"/usr/bin/curl", "/usr/bin/pythonic-tool", "/usr/bin/nodemon", "/usr/bin/python-config"}
	for _, p := range yes {
		if !IsKnownInterpreter(p) {
			t.Errorf("%s should be an interpreter", p)
		}
	}
	for _, p := range no {
		if IsKnownInterpreter(p) {
			t.Errorf("%s should not be an interpreter", p)
		}
	}
}

func TestScriptFromArgv(t *testing.T) {
	cases := []struct {
		argv []string
		want string
	}{
		{[]string{"node", "/opt/gemini/cli.js", "chat"}, "/opt/gemini/cli.js"},
		{[]string{"python3", "-u", "/home/u/.local/bin/aider"}, "/home/u/.local/bin/aider"},
		{[]string{"python3", "-c", "print(1)"}, ""},
		{[]string{"node", "-e", "require('x')"}, ""},
		{[]string{"node", "--eval", "1+1"}, ""},
		{[]string{"bun", "-p", "1+1"}, ""},
		{[]string{"node"}, ""},
		{[]string{"python3", "-cprint(1)"}, ""},
		{[]string{"ruby", "--", "script.rb"}, "script.rb"},
	}
	for _, c := range cases {
		if got := ScriptFromArgv(c.argv); got != c.want {
			t.Errorf("%v: got %q want %q", c.argv, got, c.want)
		}
	}
}

func TestSplitArgv(t *testing.T) {
	got := SplitArgv([]byte("a\x00b c\x00\x00d\x00"))
	if len(got) != 4 || got[1] != "b c" || got[2] != "" || got[3] != "d" {
		t.Fatalf("%q", got)
	}
}

func TestPackageFromPath(t *testing.T) {
	cases := map[string]string{
		"/snap/firefox/1234/usr/lib/firefox/firefox":                                "snap:firefox",
		"/var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable/abc/files/x":        "flatpak:org.mozilla.firefox",
		"/home/u/.local/share/flatpak/app/com.foo.Bar/x86_64/stable/a/b":            "",
		"/nix/store/abcdefghijklmnopqrstuvwxyz012345-curl-8.6.0/bin/curl":           "nix:curl",
		"/nix/store/abcdefghijklmnopqrstuvwxyz012345-python3-3.12.1/bin/python3.12": "nix:python3",
		"/tmp/.mount_CursorXYZ/AppRun":                                              "",
		"/usr/bin/curl":                                                             "",
	}
	for p, want := range cases {
		if got := PackageFromPath(p); got != want {
			t.Errorf("%s: got %q want %q", p, got, want)
		}
	}
}

func TestSessionIDShape(t *testing.T) {
	s := SessionID(42, 1000)
	if s[len(s)-len(":42:1000"):] != ":42:1000" {
		t.Fatalf("session id %q", s)
	}
}
