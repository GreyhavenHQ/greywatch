//go:build linux

package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/GreyhavenHQ/greywatch/internal/local/api"
)

// A polkit detail is one printable line of at most 200 bytes (the prompt names the program and the change).
func TestPromptSafe(t *testing.T) {
	if got := promptSafe("change the settings\n(AI access on)\x00"); got != "change the settings (AI access on) " {
		t.Fatalf("%q", got)
	}
	long := strings.Repeat("é", 150) // 300 bytes
	got := promptSafe(long)
	if len(got) > 200 || !utf8.ValidString(got) {
		t.Fatalf("%d bytes, valid %v", len(got), utf8.ValidString(got))
	}
}

// The prompt names the program read at accept, and
// refuses when the process runs another program since.
func TestPromptProgram(t *testing.T) {
	if got, err := promptProgram(7, "/usr/bin/greywatch-app", "/usr/bin/greywatch-app"); err != nil || got != "/usr/bin/greywatch-app" {
		t.Fatalf("same program: %q %v", got, err)
	}
	if _, err := promptProgram(7, "/tmp/evil", "/usr/bin/greywatch-app"); err == nil {
		t.Fatal("exec after connect was not refused")
	}
	if _, err := promptProgram(7, "/tmp/evil", ""); err == nil {
		t.Fatal("unreadable program now was not refused")
	}
	if got, err := promptProgram(7, "", "/usr/bin/greywatch-app"); err != nil || got != "process 7" {
		t.Fatalf("unknown at accept: %q %v", got, err)
	}
}

// The real case: a client connects, the daemon reads its program, the
// client execs another binary (same pid and start time, so polkit still
// accepts it), and the prompt is refused instead of naming that binary.
func TestPeerProgramExec(t *testing.T) {
	if os.Getenv("GW_F11_CHILD") != "" {
		c, err := net.Dial("unix", os.Getenv("GW_F11_CHILD"))
		if err != nil {
			os.Exit(2)
		}
		var b [1]byte
		_, _ = c.Read(b[:]) // the daemon side has read the program
		sleep, _ := exec.LookPath("sleep")
		_ = syscall.Exec(sleep, []string{"sleep", "10"}, os.Environ())
		os.Exit(3)
	}
	sock := filepath.Join(t.TempDir(), "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	child := exec.Command(os.Args[0], "-test.run=^TestPeerProgramExec$")
	child.Env = append(os.Environ(), "GW_F11_CHILD="+sock)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	c, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	atAccept := peerProgram(c)
	pid, err := peerPID(c)
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	if atAccept != self {
		t.Fatalf("program at accept %q, want %q", atAccept, self)
	}
	start, err := procStartTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{1})
	now := atAccept
	for deadline := time.Now().Add(5 * time.Second); now == atAccept && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
		now = procExe(pid)
	}
	if now == atAccept || !strings.HasSuffix(now, "/sleep") {
		t.Fatalf("program after exec %q", now)
	}
	if s2, err := procStartTime(pid); err != nil || s2 != start {
		t.Fatalf("start time %d -> %d (%v): polkit would see another process", start, s2, err)
	}
	if _, err := promptProgram(pid, atAccept, procExe(pid)); err == nil {
		t.Fatal("prompt named the exec'd program")
	}
}

// A confirmation that counts for later changes says so.
func TestPromptChange(t *testing.T) {
	c := api.ConfirmCall{Reason: "change the Greywatch settings", Detail: "keylog capture on"}
	if got := promptChange(c); got != "change the Greywatch settings (keylog capture on)" {
		t.Fatal(got)
	}
	c.Grace = true
	if got := promptChange(c); !strings.HasPrefix(got, "change the Greywatch settings (keylog capture on), and") || !strings.Contains(got, "5 minutes") {
		t.Fatal(got)
	}
	// A long change is cut, what the confirmation counts for is not.
	c.Detail = strings.Repeat("é", 300)
	got := promptSafe(promptChange(c))
	if !strings.HasSuffix(got, "settings changes for 5 minutes") || len(got) > maxPromptDetail || !utf8.ValidString(got) {
		t.Fatalf("%d bytes: %q", len(got), got)
	}
}
