package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// tagOf reads a session's agent and root from a day file.
func tagOf(t *testing.T, s *Store, day, session string) (agent, root string) {
	t.Helper()
	err := s.eachFile([]string{day}, KindNet, func(_ string, f *dayFile) error {
		return f.db.QueryRow(`SELECT IFNULL(agent,''), IFNULL(root,'') FROM processes WHERE session = ?`, session).Scan(&agent, &root)
	})
	if err != nil {
		t.Fatalf("%s/%s: %v", day, session, err)
	}
	return agent, root
}

func proc(session, parent string, ts time.Time, path string, args ...string) ProcRow {
	return ProcRow{Session: session, ParentSession: parent, TS: ms(ts), PID: sessionPID(session), UID: 501, Path: path, Args: args, Started: true}
}

const (
	day20 = "2026-11-20"
	day19 = "2026-11-19"
)

// A tree: shell (not an agent) → claude (agent) → zsh → git, and claude →
// codex (an agent inside an agent: part of the outer session).
func treeRows(t0 time.Time) map[string]ProcRow {
	return map[string]ProcRow{
		"shell":  proc("b:1:1", "", t0, "/bin/zsh", "-zsh"),
		"claude": proc("b:2:1", "b:1:1", t0.Add(time.Second), "/Users/u/.local/share/claude/versions/2.1.0", "claude"),
		"zsh":    proc("b:3:1", "b:2:1", t0.Add(2*time.Second), "/bin/zsh", "zsh", "-c", "git status"),
		"git":    proc("b:4:1", "b:3:1", t0.Add(3*time.Second), "/usr/bin/git", "git", "status"),
		"codex":  proc("b:5:1", "b:2:1", t0.Add(4*time.Second), "/opt/homebrew/bin/codex", "codex"),
		"tool":   proc("b:6:1", "b:5:1", t0.Add(5*time.Second), "/bin/ls", "ls"),
	}
}

func checkTree(t *testing.T, s *Store, day string) {
	t.Helper()
	want := map[string][2]string{
		"b:1:1": {"", ""},
		"b:2:1": {"claude-code", "b:2:1"},
		"b:3:1": {"", "b:2:1"},
		"b:4:1": {"", "b:2:1"},
		"b:5:1": {"codex", "b:2:1"},
		"b:6:1": {"", "b:2:1"},
	}
	for sess, w := range want {
		if a, r := tagOf(t, s, day, sess); a != w[0] || r != w[1] {
			t.Errorf("%s: agent %q root %q, want %v", sess, a, r, w)
		}
	}
}

func TestRootsOrderIndependent(t *testing.T) {
	t0 := day0()
	r := treeRows(t0)
	orders := map[string][][]string{
		"parent first":            {{"shell", "claude", "zsh", "git", "codex", "tool"}},
		"child before parent":     {{"zsh"}, {"claude"}, {"git", "shell", "codex", "tool"}},
		"grandchild before both":  {{"git"}, {"zsh"}, {"shell", "claude", "tool", "codex"}},
		"one batch, reversed":     {{"tool", "codex", "git", "zsh", "claude", "shell"}},
		"leaves first, separated": {{"tool"}, {"git"}, {"codex"}, {"zsh"}, {"shell"}, {"claude"}},
	}
	for name, batches := range orders {
		t.Run(name, func(t *testing.T) {
			s := openTest(t, t.TempDir())
			for _, b := range batches {
				var rows []ProcRow
				for _, k := range b {
					rows = append(rows, r[k])
				}
				mustWrite(t, s, &Batch{Procs: rows})
			}
			checkTree(t, s, day20)
			// The re-tag computes the same.
			if err := s.retagAll(s.agents()); err != nil {
				t.Fatal(err)
			}
			checkTree(t, s, day20)
		})
	}
}

// The parent's row is on an earlier day (a long-running agent): the child
// finds it there.
func TestRootParentOnEarlierDay(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:2:1", "", t0.AddDate(0, 0, -1), "/usr/local/bin/claude", "claude")}})
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:3:1", "b:2:1", t0, "/bin/zsh", "zsh")}})
	s.procMu.Lock()
	s.rootCache = map[string]string{} // from disk, not the cache
	s.procMu.Unlock()
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:4:1", "b:3:1", t0.Add(time.Second), "/usr/bin/git", "git")}})
	if _, r := tagOf(t, s, day20, "b:3:1"); r != "b:2:1" {
		t.Fatalf("zsh root %q", r)
	}
	// Child written on day 20 first, its parent (an agent) on day 19 later:
	// the propagation reaches the day after.
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:8:1", "b:7:1", t0, "/bin/ls", "ls")}})
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:7:1", "", t0.AddDate(0, 0, -1), "/usr/local/bin/gemini", "gemini")}})
	if _, r := tagOf(t, s, day20, "b:8:1"); r != "b:7:1" {
		t.Fatalf("child of a later parent row: root %q", r)
	}
	if err := s.retagAll(s.agents()); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ day, sess, root string }{
		{day19, "b:2:1", "b:2:1"}, {day20, "b:3:1", "b:2:1"}, {day20, "b:4:1", "b:2:1"}, {day20, "b:8:1", "b:7:1"},
	} {
		if _, r := tagOf(t, s, c.day, c.sess); r != c.root {
			t.Fatalf("after re-tag %s: root %q", c.sess, r)
		}
	}
}

// A chain over three days that arrives newest first (the
// propagation window was the changed row's day ±1 only).
func TestRootChainThreeDays(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0() // day 20
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:4:1", "b:3:1", t0.AddDate(0, 0, 1), "/usr/bin/git", "git")}})
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:3:1", "b:2:1", t0, "/bin/zsh", "zsh")}})
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:2:1", "", t0.AddDate(0, 0, -1), "/usr/local/bin/claude", "claude")}})
	for _, c := range []struct{ day, sess string }{{day20, "b:3:1"}, {"2026-11-21", "b:4:1"}} {
		if _, r := tagOf(t, s, c.day, c.sess); r != "b:2:1" {
			t.Fatalf("%s on %s: root %q", c.sess, c.day, r)
		}
	}
}

// Exit records go to proc_exits of their exit day and never touch the
// identity row.
func TestExitRecords(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:2:1", "", t0, "/usr/local/bin/claude", "claude")}})
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		procinfo.Exit("b:2:1", 501, 2, ms(t0.Add(25*time.Hour))),
		procinfo.Exit("b:2:1", 501, 2, ms(t0.Add(24*time.Hour))), // the first exit wins
		procinfo.Exit("b:9:1", 501, 9, ms(t0)),                   // a session without a row
	}})
	ids, err := s.identities([]string{day20}, []string{"b:2:1"})
	if err != nil {
		t.Fatal(err)
	}
	if p := ids["b:2:1"]; p.Path != "/usr/local/bin/claude" || p.Ended != 0 || p.TS != ms(t0) {
		t.Fatalf("identity changed: %+v", p)
	}
	var ts int64
	if err := s.eachFile([]string{"2026-11-21"}, KindNet, func(_ string, f *dayFile) error {
		return f.db.QueryRow(`SELECT ts FROM proc_exits WHERE session = 'b:2:1'`).Scan(&ts)
	}); err != nil || ts != ms(t0.Add(24*time.Hour)) {
		t.Fatalf("exit ts %d %v", ts, err)
	}
	if days, _ := s.Days(); len(days) != 2 {
		t.Fatalf("days %v (an exit must not create 1970)", days)
	}
}

// A day file from before the tree columns opens, gains them, and queries.
func TestOldProcessesTable(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	t0 := day0()
	mustWrite(t, s, &Batch{Net: []NetRow{netEv(t0, "b:2:1", "c1", "x.com", "1.1.1.1", 1, 2)}})
	_ = s.Close()
	// Rebuild processes as it was (no tree columns, no proc_exits).
	path := filepath.Join(dir, "store", "days", day20, "net.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE processes; DROP TABLE proc_exits;
		CREATE TABLE processes (session TEXT PRIMARY KEY, ts INTEGER NOT NULL, pid INTEGER, ppid INTEGER, uid INTEGER,
		  path TEXT, args TEXT, signing_id TEXT, team_id TEXT, signature TEXT, hash TEXT, exe TEXT, started INTEGER);
		INSERT INTO processes(session, ts, pid, path, args, signature) VALUES ('b:2:1', ` + strconv.FormatInt(ms(t0), 10) + `, 2, '/usr/local/bin/claude', '["claude"]', 'signed');`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	s = openTest(t, dir)
	rows, total, _, err := s.Sessions(SessionQuery{ListQuery: ListQuery{From: ms(t0.Add(-time.Hour)), To: ms(t0.Add(time.Hour))}, Now: ms(t0)})
	if err != nil {
		t.Fatal(err)
	}
	if total != 0 || len(rows) != 0 {
		t.Fatalf("old rows are not tagged before a re-tag: %+v", rows)
	}
	if p, _, err := s.Processes(ListQuery{From: ms(t0.Add(-time.Hour)), To: ms(t0.Add(time.Hour))}); err != nil || len(p) != 1 || p[0].Name != "claude" {
		t.Fatalf("processes on an old file: %+v %v", p, err)
	}
	// The re-tag makes the old claude row an agent session (no tree, no exit).
	if err := s.retagAll(s.agents()); err != nil {
		t.Fatal(err)
	}
	rows, total, _, err = s.Sessions(SessionQuery{ListQuery: ListQuery{From: ms(t0.Add(-time.Hour)), To: ms(t0.Add(time.Hour))}, Now: ms(t0)})
	if err != nil || total != 1 || rows[0].State != StateUnknown || rows[0].Flows != 1 {
		t.Fatalf("after re-tag: %+v %v", rows, err)
	}
}

// A store opened with rows tagged by another agent list re-tags them in the
// background; SetAgents re-tags too.
func TestRetagAgents(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	t0 := day0()
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		proc("b:1:1", "", t0, "/opt/bot/mybot", "mybot"),
		proc("b:2:1", "b:1:1", t0.Add(time.Second), "/bin/ls", "ls"),
	}})
	if a, r := tagOf(t, s, day20, "b:2:1"); a != "" || r != "" {
		t.Fatalf("before: %q %q", a, r)
	}
	v, err := s.SetAgents([]agents.Def{{Name: "My bot", Match: []string{"mybot"}}})
	if err != nil || len(v) != 1 || v[0].ID != "custom:my-bot" {
		t.Fatalf("SetAgents %+v %v", v, err)
	}
	if err := s.RetagAgents(); err != nil { // waits for the background run
		t.Fatal(err)
	}
	if a, r := tagOf(t, s, day20, "b:1:1"); a != "custom:my-bot" || r != "b:1:1" {
		t.Fatalf("root after: %q %q", a, r)
	}
	if _, r := tagOf(t, s, day20, "b:2:1"); r != "b:1:1" {
		t.Fatalf("child after: %q", r)
	}
	if got := s.Agents(); len(got) != 1 || got[0].Name != "My bot" {
		t.Fatalf("Agents %+v", got)
	}
	if _, err := s.SetAgents([]agents.Def{{Name: ""}}); err == nil {
		t.Fatal("invalid entry accepted")
	}
	// Reopen: the list is kept and nothing is stale.
	_ = s.Close()
	s = openTest(t, dir)
	if s.retagGen != 0 || len(s.Agents()) != 1 {
		t.Fatalf("reopen: gen %d agents %+v", s.retagGen, s.Agents())
	}
	// A list change while closed (stale fingerprint): the open re-tags.
	if err := s.setMeta("agents", "[]"); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s = openTest(t, dir)
	if err := s.RetagAgents(); err != nil {
		t.Fatal(err)
	}
	if a, r := tagOf(t, s, day20, "b:2:1"); a != "" || r != "" {
		t.Fatalf("after removal: %q %q", a, r)
	}
}

// A loop in parent_session (bad data) neither hangs the write nor the re-tag.
func TestRootParentLoop(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		proc("b:1:1", "b:2:1", t0, "/bin/a", "a"),
		proc("b:2:1", "b:1:1", t0, "/usr/local/bin/claude", "claude"),
		proc("b:3:1", "b:3:1", t0, "/bin/self", "self"),
	}})
	if err := s.retagAll(s.agents()); err != nil {
		t.Fatal(err)
	}
	// A loop cannot happen (a parent starts before its child); with one, the
	// result depends on the order, but the agent stays its own root.
	if _, r := tagOf(t, s, day20, "b:2:1"); r != "b:2:1" {
		t.Fatalf("loop root %q", r)
	}
	if _, r := tagOf(t, s, day20, "b:3:1"); r != "" {
		t.Fatalf("self parent root %q", r)
	}
}

// TakeSessionChanges counts agent sessions that start or end: a new root,
// a root's exit; not a child, its exit, or a process outside any tree. A
// root seen before a reopen is known again through the tree cache.
func TestSessionChanges(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	t0 := day0()
	step := func(name string, b *Batch, want int64) {
		t.Helper()
		mustWrite(t, s, b)
		if got := s.TakeSessionChanges(); got != want {
			t.Fatalf("%s: %d changes, want %d", name, got, want)
		}
	}
	step("root", &Batch{Procs: []ProcRow{proc("b:1:1", "", t0, "/usr/local/bin/claude", "claude")}}, 1)
	step("root again", &Batch{Procs: []ProcRow{proc("b:1:1", "", t0, "/usr/local/bin/claude", "claude", "--resume")}}, 0)
	step("child", &Batch{Procs: []ProcRow{proc("b:2:1", "b:1:1", t0.Add(time.Second), "/usr/bin/git", "git")}}, 0)
	step("other", &Batch{Procs: []ProcRow{proc("b:9:1", "", t0, "/bin/zsh", "zsh")}}, 0)
	step("child exit", &Batch{Procs: []ProcRow{procinfo.Exit("b:2:1", 501, 2, ms(t0.Add(2*time.Second)))}}, 0)
	step("root exit", &Batch{Procs: []ProcRow{procinfo.Exit("b:1:1", 501, 1, ms(t0.Add(time.Minute)))}}, 1)

	step("second root", &Batch{Procs: []ProcRow{proc("b:3:1", "", t0, "/usr/local/bin/claude", "claude")}}, 1)
	_ = s.Close()
	s = openTest(t, dir)
	nodes := map[string]*procNode{}
	if err := s.treeNodes(context.Background(), []string{day20}, nodes); err != nil {
		t.Fatal(err)
	}
	step("root exit after a reopen", &Batch{Procs: []ProcRow{procinfo.Exit("b:3:1", 501, 3, ms(t0.Add(time.Hour)))}}, 1)
}
