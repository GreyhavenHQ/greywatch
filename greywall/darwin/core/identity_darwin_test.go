package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestResolveProfileBadToken(t *testing.T) {
	// Wrong-sized / garbage tokens must not yield a trusted identity.
	for _, tok := range [][]byte{nil, {}, {1, 2, 3}, make([]byte, 8)} {
		if _, _, valid := resolveProfile(tok); valid {
			t.Fatalf("resolveProfile(%d bytes) reported valid", len(tok))
		}
	}
}

func TestHandleIdentityBadTokenNoCrash(t *testing.T) {
	// Invalid token => no profile, empty join key, no panic.
	if _, cd := handleIdentity([]byte{1, 2, 3}); cd != "" {
		t.Fatalf("got cdhash %q, want empty", cd)
	}
}

func TestParentPID(t *testing.T) {
	if ppid := parentPID(os.Getpid()); ppid <= 0 {
		t.Fatalf("parentPID(self) = %d, want > 0", ppid)
	}
	// launchd (pid 1) has no real parent.
	if ppid := parentPID(1); ppid > 1 {
		t.Fatalf("parentPID(1) = %d, want <= 1", ppid)
	}
}

func TestScriptFromArgv(t *testing.T) {
	cases := []struct {
		name string
		argv []string
		want string
	}{
		{"node script is argv[1]", []string{"node", "/opt/homebrew/lib/node_modules/@google/gemini-cli/dist/index.js"}, "/opt/homebrew/lib/node_modules/@google/gemini-cli/dist/index.js"},
		{"python script via shebang is argv[1]", []string{"/opt/homebrew/Cellar/aider/0.86.2/libexec/bin/python", "/opt/homebrew/Cellar/aider/0.86.2/libexec/bin/aider"}, "/opt/homebrew/Cellar/aider/0.86.2/libexec/bin/aider"},
		{"skips leading interpreter flags", []string{"python", "-u", "-m", "/x/aider"}, "/x/aider"},
		{"no script", []string{"node"}, ""},
		{"only flags", []string{"python", "-c"}, ""},
		{"empty argv", nil, ""},
		// Inline-code invocations must NOT record the code text as the script.
		{"python -c inline code", []string{"python", "-c", "import os; os.system('x')"}, ""},
		{"node -e inline code", []string{"node", "-e", "console.log(process.env)"}, ""},
		{"ruby -e inline code", []string{"ruby", "-e", "puts 1"}, ""},
		{"node --eval inline code", []string{"node", "--eval", "1+1"}, ""},
		{"node -p inline code", []string{"node", "-p", "process.env"}, ""},
		{"node --print inline code", []string{"node", "--print", "process.env"}, ""},
		{"bun --print inline code", []string{"bun", "--print", "Bun.env"}, ""},
		{"eval flag ignores trailing arg", []string{"node", "-e", "code", "extra.js"}, ""},
		{"attached -c form is flag-shaped and skipped", []string{"python", "-cprint(1)"}, ""},
	}
	for _, c := range cases {
		if got := scriptFromArgv(c.argv); got != c.want {
			t.Errorf("%s: scriptFromArgv(%v) = %q, want %q", c.name, c.argv, got, c.want)
		}
	}
}

func TestSplitArgvBlob(t *testing.T) {
	// The kernel stores argv as back-to-back NUL-terminated strings; the trailing
	// terminator must not yield a phantom empty entry.
	blob := []byte("node\x00/path/gemini.js\x00")
	got := splitArgvBlob(blob)
	if len(got) != 2 || got[0] != "node" || got[1] != "/path/gemini.js" {
		t.Fatalf("splitArgvBlob = %q, want [node /path/gemini.js]", got)
	}
}

func TestReadArgvChildProcess(t *testing.T) {
	// The extension runs as root and reads any process's argv via KERN_PROCARGS2;
	// here we read a child we spawned (same-user is always permitted) and confirm
	// we recover its first argument as the "script".
	cmd := exec.Command("/bin/sleep", "31337")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot spawn child: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }()

	// argv is populated at exec, but the kernel blob can lag a beat right after
	// Start; retry briefly before giving up.
	var got string
	for i := 0; i < 50; i++ {
		if got = readScript(cmd.Process.Pid); got != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got != "31337" {
		t.Fatalf("readScript(child) = %q, want %q", got, "31337")
	}
}

// A script argument longer than maxScript is not a path: no script. The real argv of a child, as readScript reads it; readArgv first
// shows that the child's argv is readable, so "" is the limit, not a gone
// process.
func TestReadScriptLong(t *testing.T) {
	for _, n := range []int{maxScript, maxScript + 1, 1_000_000} {
		arg := strings.Repeat("a", n)
		cmd := exec.Command("/usr/bin/yes", arg) // runs until killed; stdout is /dev/null
		if err := cmd.Start(); err != nil {
			t.Fatalf("spawn with a %d-byte argument: %v", n, err)
		}
		// Until the exec: before it, the child still has the argv of the test.
		var argv []string
		for i := 0; i < 500; i++ {
			if argv = readArgv(cmd.Process.Pid); len(argv) >= 2 && argv[1] == arg {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		got := readScript(cmd.Process.Pid)
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		if len(argv) < 2 || argv[1] != arg {
			t.Fatalf("%d bytes: argv not readable (%d entries)", n, len(argv))
		}
		if n <= maxScript && got != arg {
			t.Errorf("%d bytes: script lost (got %d bytes)", n, len(got))
		}
		if n > maxScript && got != "" {
			t.Errorf("%d bytes: script kept (%d bytes)", n, len(got))
		}
	}
}

func TestReadScriptDeadPID(t *testing.T) {
	// A pid that cannot be read (invalid) must degrade to "" without crashing.
	if s := readScript(-1); s != "" {
		t.Fatalf("readScript(-1) = %q, want empty", s)
	}
}

func TestProcLinkChain(t *testing.T) {
	self, ok := procLinkInfo(os.Getpid())
	if !ok {
		t.Fatal("procLinkInfo(self) failed")
	}
	if self.uniqueID == 0 {
		t.Fatal("self uniqueID is zero")
	}
	if self.ppid <= 0 {
		t.Fatalf("self ppid = %d", self.ppid)
	}
	// The reuse-safe invariant the walk relies on: our parent's current unique
	// id equals the parent unique id we recorded.
	parent, ok := procLinkInfo(self.ppid)
	if !ok {
		t.Skip("parent vanished")
	}
	if parent.uniqueID != self.parentUniqueID {
		t.Fatalf("parent uniqueID %d != recorded parentUniqueID %d", parent.uniqueID, self.parentUniqueID)
	}
}
