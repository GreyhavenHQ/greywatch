package main

import (
	"fmt"
	"os"
	"os/exec"
	"testing"
)

func TestSessionAliveParsing(t *testing.T) {
	if bootSession == "" {
		t.Skip("no kern.bootsessionuuid")
	}
	orig := pidIncarnation
	t.Cleanup(func() { pidIncarnation = orig })
	live := map[int32]struct {
		pv    uint32
		state int
	}{
		10: {7, 1},  // running as pidversion 7
		11: {0, -1}, // another user's: cannot tell
	}
	pidIncarnation = func(pid int32) (uint32, int) {
		l, ok := live[pid]
		if !ok {
			return 0, 0
		}
		return l.pv, l.state
	}
	for _, c := range []struct {
		session      string
		alive, known bool
	}{
		{bootSession + ":10:7", true, true},
		{bootSession + ":10:6", false, true}, // exec'd since, or a reused pid
		{bootSession + ":12:7", false, true}, // gone
		{bootSession + ":11:3", false, false},
		{bootSession + ":10:0", false, false}, // pidversion unknown
		{"00000000-0000-0000-0000-000000000000:10:7", false, true},
		{"", false, false},
		{"10:7", false, false},
		{bootSession + ":x:7", false, false},
		{bootSession + ":10:", false, false},
		{bootSession + ":0:7", false, false},
		{bootSession + ":-3:7", false, false},
	} {
		if a, k := sessionAlive(c.session); a != c.alive || k != c.known {
			t.Errorf("%q: alive %v known %v, want %v %v", c.session, a, k, c.alive, c.known)
		}
	}
}

// Live: this process runs as its current pidversion; a process that has
// exited (and been reaped) is not running.
func TestSessionAliveLive(t *testing.T) {
	if bootSession == "" {
		t.Skip("no kern.bootsessionuuid")
	}
	pv, state := pidIncarnation(int32(os.Getpid()))
	if state != 1 || pv == 0 {
		t.Fatalf("own pidversion %d state %d", pv, state)
	}
	if a, k := sessionAlive(fmt.Sprintf("%s:%d:%d", bootSession, os.Getpid(), pv)); !a || !k {
		t.Fatalf("self: alive %v known %v", a, k)
	}
	if a, k := sessionAlive(fmt.Sprintf("%s:%d:%d", bootSession, os.Getpid(), pv-1)); a || !k {
		t.Fatalf("self, older image: alive %v known %v", a, k)
	}
	cmd := exec.Command("/usr/bin/true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if _, state := pidIncarnation(int32(cmd.Process.Pid)); state == 1 {
		t.Skip("pid reused already")
	}
	if a, k := sessionAlive(fmt.Sprintf("%s:%d:%d", bootSession, cmd.Process.Pid, 5)); a || !k {
		t.Fatalf("exited: alive %v known %v", a, k)
	}
	// launchd (root): runs; this user may not read its token.
	if _, state := pidIncarnation(1); state == 0 {
		t.Fatal("pid 1 not found")
	}
}
