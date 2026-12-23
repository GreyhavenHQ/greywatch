package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// Lost exits: a process of an agent tree without an exit record that the
// host reports gone gets an inferred exit at its last activity; a root at
// its tree's last known time (tree A: quiet since the start, a command
// worked a day later), and only when no process of its tree runs, was seen
// just now or cannot be checked (trees B and C). A recorded exit (also on
// a later day) wins; rows without a tree are not read.
func TestInferLostExits(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	old := t0.AddDate(0, 0, -2)
	now := t0.Add(2 * time.Hour)
	late := old.AddDate(0, 0, 1).Add(8 * time.Hour) // tree A's last work
	lateB := old.AddDate(0, 0, 1).Add(9 * time.Hour)
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		// Tree A: the root is quiet after old+1h.
		proc("b:1:1", "", old, "/usr/local/bin/claude", "claude"),
		proc("b:2:1", "b:1:1", old.Add(time.Minute), "/usr/bin/git", "git"),   // recorded exit
		proc("b:6:1", "b:1:1", old.Add(2*time.Hour), "/usr/bin/make", "make"), // exit on a later day
		proc("b:7:1", "b:1:1", old.Add(3*time.Hour), "/usr/bin/node", "node"), // gone, works until late
		procinfo.Exit("b:2:1", 501, 2, ms(old.Add(2*time.Minute))),
		procinfo.Exit("b:6:1", 501, 6, ms(old.AddDate(0, 0, 1))),
		// Tree B: b:21:1 runs at first, b:24:1 is gone (works until lateB).
		proc("b:20:1", "", old, "/usr/local/bin/claude", "claude"),
		proc("b:21:1", "b:20:1", old.Add(time.Hour), "/usr/bin/vim", "vim"),
		proc("b:24:1", "b:20:1", old.Add(time.Hour), "/usr/bin/node", "node"),
		// Tree C: its root; a process of it seen moments ago follows.
		proc("b:30:1", "", old, "/usr/local/bin/claude", "claude"),
		// No agent tree.
		proc("b:9:1", "", old, "/bin/zsh", "zsh"),
	}})
	// In its own batch, after its root, as the capture sends them: one
	// batch writes its days in map order, and a child two days after a
	// root not written yet gets no root (the push-down reaches the days
	// next to the root's only). CI failed 1 run in 8 on that.
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:31:1", "b:30:1", now.Add(-time.Minute), "/bin/ls", "ls")}})
	mustWrite(t, s, &Batch{Net: []NetRow{
		netEv(old.Add(time.Hour), "b:1:1", "c1", "api.anthropic.com", "1.1.1.1", 1, 1),
		netEv(late, "b:7:1", "c2", "registry.npmjs.org", "2.2.2.2", 1, 1),
		netEv(lateB, "b:24:1", "c3", "registry.npmjs.org", "2.2.2.2", 1, 1),
	}})
	running := map[string]bool{"b:21:1": true}
	alive := func(k string) (bool, bool) { return running[k], true }
	byKey := func(r LostExits) map[string]int64 {
		m := map[string]int64{}
		for _, e := range r.Exits {
			m[e.Session] = e.TS
		}
		return m
	}

	// Scan 1: tree A whole; B's gone member, B's root waits; C waits.
	r, err := s.FindLostExits(context.Background(), alive, now)
	if err != nil {
		t.Fatal(err)
	}
	got := byKey(r)
	want := map[string]int64{"b:1:1": ms(late), "b:7:1": ms(late), "b:24:1": ms(lateB)}
	if len(got) != len(want) || got["b:1:1"] != want["b:1:1"] || got["b:7:1"] != want["b:7:1"] || got["b:24:1"] != want["b:24:1"] {
		t.Fatalf("scan 1: %v, want %v", got, want)
	}
	// Candidates: A 1,6,7; B 20,21,24; C 30,31. Gone: 1,7,20,24,30 (31 is
	// young). Deferred: the roots 20 and 30.
	if r.Candidates != 8 || r.Gone != 5 || r.Deferred != 2 {
		t.Fatalf("scan 1 counts %+v", r)
	}
	_ = s.TakeSessionChanges()
	if err := s.WriteInferredExits(r.Exits); err != nil {
		t.Fatal(err)
	}
	if n := s.TakeSessionChanges(); n != 1 { // tree A's root, not its member
		t.Fatalf("session changes after scan 1: %d", n)
	}
	// The session stays in a range after its root went quiet: its end is its tree's last work.
	rng := ListQuery{From: ms(late.Add(-2 * time.Hour)), To: ms(late.Add(time.Hour))}
	rows, _, _, err := s.Sessions(SessionQuery{ListQuery: rng, Alive: alive, Now: ms(now)})
	if err != nil {
		t.Fatal(err)
	}
	var a *SessionRow
	for i := range rows {
		if rows[i].Session == "b:1:1" {
			a = &rows[i]
		}
	}
	if a == nil || a.State != StateEnded || a.Ended != ms(late) || !a.EndedInferred {
		t.Fatalf("tree A in the later range: %+v", rows)
	}
	lb, err := s.lookbackTrees(context.Background(), day20)
	if err != nil {
		t.Fatal(err)
	}
	if lb["b:1:1"] != nil {
		t.Fatalf("look-back still has tree A's root: %v", keys(lb))
	}

	// Scan 2: the resolved rows are not read again; nothing new.
	r, err = s.FindLostExits(context.Background(), alive, now)
	if err != nil || len(r.Exits) != 0 || r.Candidates != 4 {
		t.Fatalf("scan 2: %+v %v", r, err)
	}
	// Scan 3: all gone, an hour later: B and C end. B's root counts its
	// member resolved in scan 1 (lateB), C's root its young member's row.
	running = map[string]bool{}
	r, err = s.FindLostExits(context.Background(), alive, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	got = byKey(r)
	if got["b:20:1"] != ms(lateB) || got["b:21:1"] != ms(old.Add(time.Hour)) || got["b:30:1"] != ms(now.Add(-time.Minute)) || got["b:31:1"] != ms(now.Add(-time.Minute)) || len(got) != 4 {
		t.Fatalf("scan 3: %v", got)
	}
	if err := s.WriteInferredExits(r.Exits); err != nil {
		t.Fatal(err)
	}

	// A recorded exit that comes after all wins: in its day file it
	// replaces the inferred one, in another one exitsOf prefers it.
	real := late.Add(time.Minute)
	mustWrite(t, s, &Batch{Procs: []ProcRow{procinfo.Exit("b:1:1", 501, 1, ms(real))}})
	rows, _, _, err = s.Sessions(SessionQuery{ListQuery: rng, Alive: alive, Now: ms(now)})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range rows {
		if x.Session == "b:1:1" && (x.Ended != ms(real) || x.EndedInferred) {
			t.Fatalf("after the recorded exit: %+v", x)
		}
	}
	other := now.Add(-30 * time.Minute)
	mustWrite(t, s, &Batch{Procs: []ProcRow{procinfo.Exit("b:7:1", 501, 7, ms(other))}})
	ex, inf := map[string]int64{}, map[string]bool{}
	days, _ := s.Days()
	if err := s.exitsOf(days, []string{"b:7:1"}, ex, inf); err != nil || ex["b:7:1"] != ms(other) || inf["b:7:1"] {
		t.Fatalf("recorded exit on another day: %v %v %v", ex, inf, err)
	}
}

// At most inferMaxPerScan exits per scan, oldest first; the rest comes in
// the next scan.
func TestInferLostExitsLimit(t *testing.T) {
	s := openTest(t, t.TempDir())
	old := day0().AddDate(0, 0, -1)
	var b Batch
	n := inferMaxPerScan + 10
	for i := 0; i < n; i++ {
		b.Procs = append(b.Procs, proc(fmt.Sprintf("b:%d:1", 100+i), "", old.Add(time.Duration(i)*time.Second), "/usr/local/bin/claude", "claude"))
	}
	mustWrite(t, s, &b)
	gone := func(string) (bool, bool) { return false, true }
	r, err := s.FindLostExits(context.Background(), gone, day0())
	if err != nil || len(r.Exits) != inferMaxPerScan || r.Deferred != 10 || r.Exits[0].Session != "b:100:1" {
		t.Fatalf("scan 1: %d exits, %+v %v", len(r.Exits), r.Deferred, err)
	}
	if err := s.WriteInferredExits(r.Exits); err != nil {
		t.Fatal(err)
	}
	if r, err = s.FindLostExits(context.Background(), gone, day0()); err != nil || len(r.Exits) != 10 {
		t.Fatalf("scan 2: %d exits %v", len(r.Exits), err)
	}
}

// A day file written before proc_exits.inferred gets the column when it
// opens.
func TestOldExitsTable(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	t0 := day0()
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		proc("b:1:1", "", t0, "/usr/local/bin/claude", "claude"),
		procinfo.Exit("b:1:1", 501, 1, ms(t0.Add(time.Hour))),
	}})
	_ = s.Close()
	path := filepath.Join(dir, "store", "days", day20, "net.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE proc_exits DROP COLUMN inferred`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	s = openTest(t, dir)
	ex := map[string]int64{}
	if err := s.exitsOf([]string{day20}, []string{"b:1:1"}, ex, nil); err != nil || ex["b:1:1"] != ms(t0.Add(time.Hour)) {
		t.Fatalf("old file: %v %v", ex, err)
	}
	if err := s.WriteInferredExits([]InferredExit{{Session: "b:2:1", TS: ms(t0)}}); err != nil {
		t.Fatal(err)
	}
}
