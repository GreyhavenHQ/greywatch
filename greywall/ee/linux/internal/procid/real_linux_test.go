//go:build linux

package procid

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/proc"
)

// The test process itself, through the real /proc.
func TestRealProc(t *testing.T) {
	pid := os.Getpid()
	st, err := proc.StatIdentity(pid)
	if err != nil {
		t.Fatal(err)
	}
	tap, out := startTap(t, nil)
	tap.Exec(pid, 0, 0, "")
	session := proc.SessionID(pid, st.StartTime)
	tap.See(session, time.Now().UnixMilli(), tag(1000))
	got := next(t, out)
	for got.Session != session { // the parent's row (ancestor fill) may come first
		got = next(t, out)
	}
	exe, _ := os.Executable()
	if !got.Started || got.Path != exe || len(got.Hash) != 64 || got.PPID != os.Getppid() ||
		strings.Join(got.Args, " ") != strings.Join(os.Args, " ") {
		t.Fatalf("info %+v (exe %s)", got, exe)
	}
}
