package localsink

import (
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/host"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// A process identity reaches its owner's store, redacted; root's goes nowhere.
func TestSinkProc(t *testing.T) {
	flushed := make(chan uint32, 16)
	users, err := host.New(host.Options{
		BaseDir: t.TempDir(), InScope: host.HumanUsers(1000, 60000),
		OnFlush: func(uid uint32, _ int) { flushed <- uid },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer users.Close()
	s := &Sink{Users: users}
	now := time.Now().UnixMilli()
	s.Proc(procinfo.Info{Session: "b:1:1", TS: now, PID: 1, UID: 0, Path: "/sbin/launchd"})
	s.Proc(procinfo.Info{Session: "b:42:7", TS: now, PID: 42, UID: 1000, Path: "/usr/bin/gh", Args: []string{"gh", "--token", "abc"}, Started: true})
	select {
	case uid := <-flushed:
		if uid != 1000 {
			t.Fatalf("flushed uid %d", uid)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no flush")
	}
	if got := users.Opened(); len(got) != 1 {
		t.Fatalf("opened %v", got)
	}
	d, err := users.Get(1000).Store.Process("b:42:7", 0, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if d.Info == nil || !d.Info.Started || d.Row.Name != "gh" || len(d.Row.Args) != 3 || d.Row.Args[2] != "[redacted:3]" {
		t.Fatalf("stored %+v %+v", d.Row, d.Info)
	}
}
