package store

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// The look-back keeps a long session's members that were still running at
// the end of their row's day, and their ancestors, not its finished
// commands. The row of the range is the same: the server's flow and its
// sensitive read (a flag: it runs below a command) still count.
func TestLookbackKeepsLiveMembers(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	old := t0.AddDate(0, 0, -3)
	cmd := "source /Users/u/.claude/shell-snapshots/snapshot-zsh-1.sh && node server.js &"
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		proc("b:1:1", "", old, "/usr/local/bin/claude", "claude"),
		// A command that ends at once.
		proc("b:2:1", "b:1:1", old.Add(time.Minute), "/usr/bin/git", "git", "status"),
		procinfo.Exit("b:2:1", 501, 2, ms(old.Add(2*time.Minute))),
		// A command that starts a server and ends; the server runs on.
		proc("b:3:1", "b:1:1", old.Add(time.Hour), "/bin/zsh", "zsh", "-c", cmd),
		proc("b:4:1", "b:3:1", old.Add(time.Hour), "/usr/bin/node", "node", "server.js"),
		procinfo.Exit("b:3:1", 501, 3, ms(old.Add(time.Hour+time.Second))),
		// A command that ended a day later (another day file): kept, harmless.
		proc("b:5:1", "b:1:1", old.Add(2*time.Hour), "/usr/bin/make", "make"),
		procinfo.Exit("b:5:1", 501, 5, ms(old.AddDate(0, 0, 1))),
	}})
	mustWrite(t, s, &Batch{
		Net: []NetRow{netEv(t0, "b:4:1", "c1", "x.com", "1.1.1.1", 1, 1)},
		Fs:  []FsRow{fsEv(t0, "b:4:1", "open", "/Users/u/.ssh/id_ed25519", true)},
	})
	lb, err := s.lookbackTrees(context.Background(), day20)
	if err != nil {
		t.Fatal(err)
	}
	got := keys(lb)
	sort.Strings(got)
	if want := []string{"b:1:1", "b:3:1", "b:4:1", "b:5:1"}; !equalStrings(got, want) {
		t.Fatalf("look-back nodes %v, want %v", got, want)
	}
	if lb["b:1:1"].Signature == "" || lb["b:4:1"].argsJSON == "" {
		t.Fatalf("root not in full or member without arguments: %+v %+v", lb["b:1:1"], lb["b:4:1"])
	}
	rng := ListQuery{From: ms(t0.Add(-time.Hour)), To: ms(t0.Add(time.Hour))}
	rows, total, _, err := s.Sessions(SessionQuery{ListQuery: rng, Alive: func(string) (bool, bool) { return true, true }})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || rows[0].Flows != 1 || rows[0].Sensitive != 1 || rows[0].Flags != 1 {
		t.Fatalf("row %+v", rows)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// One load at a time: a query that waits for another's load stops when its
// context ends, and goes on when the load is done.
func TestLookbackOneLoad(t *testing.T) {
	s := openTest(t, t.TempDir())
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:1:1", "", day0().AddDate(0, 0, -1), "/usr/local/bin/claude", "claude")}})
	ch := make(chan struct{})
	s.lookback.mu.Lock()
	s.lookback.loading = ch
	s.lookback.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := s.lookbackTrees(ctx, day20)
		errc <- err
	}()
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the wait did not stop")
	}
	done := make(chan map[string]*procNode, 1)
	go func() {
		n, _ := s.lookbackTrees(context.Background(), day20)
		done <- n
	}()
	s.lookback.mu.Lock()
	s.lookback.loading = nil
	close(ch)
	s.lookback.mu.Unlock()
	select {
	case n := <-done:
		if n["b:1:1"] == nil {
			t.Fatalf("after the load: %v", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no result after the load")
	}
}
