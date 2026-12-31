package store

import (
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// tool is a tool command of thread, as the daemon starts it.
func tool(session, parent, thread string, ts time.Time, args ...string) ProcRow {
	p := proc(session, parent, ts, "/bin/zsh", args...)
	p.Thread = thread
	return p
}

// procRoots reads each process's root from the day file.
func procRoots(t *testing.T, s *Store, day string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := s.eachFile([]string{day}, KindNet, func(_ string, f *dayFile) error {
		rows, err := f.db.Query(`SELECT session, IFNULL(root,'') FROM processes`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var k, v string
			if err := rows.Scan(&k, &v); err != nil {
				return err
			}
			out[k] = v
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// treeOf is the sessions of an agent session's tree, with a "*" on each
// command.
func treeOf(t *testing.T, s *Store, session string, q SessionQuery) []string {
	t.Helper()
	d, err := s.Session(session, q)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range d.Tree {
		k := p.Session
		if p.Command {
			k += "*"
		}
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// The daemon runs the tool commands of every CLI. A command that has the
// thread id of a CLI's conversation is in that CLI's session, with the
// processes below it, and counts as a command there.
func TestThreadLink(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	q := SessionQuery{ListQuery: ListQuery{From: ms(t0.Add(-24 * time.Hour)), To: ms(t0.Add(time.Hour))}}
	mustWrite(t, s, &Batch{Procs: append(daemonRows(t0), proc("b:1:1", "", t0.Add(-time.Hour), "/bin/zsh", "-zsh"),
		proc("b:20:1", "b:1:1", t0, codexBin, "codex"))})
	conv := threadID(t0.Add(400*time.Millisecond), 1)
	old := threadID(t0.Add(-3*time.Hour), 2) // a thread that no CLI started
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		// The command, then git below it (the variable is inherited), in
		// one batch.
		tool("b:30:1", "b:11:1", conv, t0.Add(10*time.Second), "zsh", "-lc", "git status"),
		tool("b:31:1", "b:30:1", conv, t0.Add(11*time.Second), "git", "status"),
		tool("b:40:1", "b:11:1", old, t0.Add(12*time.Second), "zsh", "-lc", "ls"),
		// A helper of the daemon without a thread.
		proc("b:50:1", "b:11:1", t0.Add(13*time.Second), "/usr/bin/git", "git", "--version"),
	}})
	// A later batch: a process below the command, and the command's row
	// again (a second sight of it).
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		proc("b:32:1", "b:31:1", t0.Add(14*time.Second), "/usr/bin/ssh", "ssh", "git@example.test"),
		tool("b:30:1", "b:11:1", conv, t0.Add(10*time.Second), "zsh", "-lc", "git status"),
		tool("b:33:1", "b:11:1", conv, t0.Add(15*time.Second), "zsh", "-lc", "make test"),
	}})
	roots := procRoots(t, s, day20)
	want := map[string]string{
		"b:30:1": "b:20:1", "b:31:1": "b:20:1", "b:32:1": "b:20:1", "b:33:1": "b:20:1",
		"b:40:1": "b:10:1", "b:50:1": "b:10:1", "b:20:1": "b:20:1",
	}
	for k, v := range want {
		if roots[k] != v {
			t.Errorf("root of %s = %q, want %q", k, roots[k], v)
		}
	}
	if got, want := treeOf(t, s, "b:20:1", q), []string{"b:20:1", "b:30:1*", "b:31:1", "b:32:1", "b:33:1*"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("CLI tree = %v, want %v", got, want)
	}
	// A thread without a client stays with the daemon, as a command there.
	if got, want := treeOf(t, s, "b:10:1", q), []string{"b:10:1", "b:11:1", "b:40:1*", "b:50:1"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("daemon tree = %v, want %v", got, want)
	}
	rows, _, _, err := s.Sessions(q)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Session == "b:20:1" && r.Commands != 2 {
			t.Errorf("CLI commands = %d, want 2", r.Commands)
		}
	}

	// A change of the agent list computes each root again: the moved rows
	// stay with the CLI.
	if err := s.RetagAgents(); err != nil {
		t.Fatal(err)
	}
	roots = procRoots(t, s, day20)
	for k, v := range want {
		if roots[k] != v {
			t.Errorf("after the re-tag: root of %s = %q, want %q", k, roots[k], v)
		}
	}
}

// A command of a thread whose CLI has ended stays with the daemon, as the
// thread's LLM call does. The commands from before the end stay the CLI's,
// also when their row is seen again.
func TestThreadClientEnded(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Procs: append(daemonRows(t0), proc("b:20:1", "", t0, codexBin, "codex"))})
	conv := threadID(t0.Add(400*time.Millisecond), 1)
	first := tool("b:30:1", "b:11:1", conv, t0.Add(10*time.Second), "zsh", "-lc", "ls")
	mustWrite(t, s, &Batch{Procs: []ProcRow{first}})
	mustWrite(t, s, &Batch{Procs: []ProcRow{procinfo.Exit("b:20:1", 501, 20, ms(t0.Add(time.Minute)))}})
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{call("b:11:1", conv, t0.Add(11*time.Minute))}})
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		tool("b:31:1", "b:11:1", conv, t0.Add(11*time.Minute), "zsh", "-lc", "pwd"),
		tool("b:32:1", "b:31:1", conv, t0.Add(11*time.Minute+time.Second), "pwd"),
		first,
	}})
	if got, want := callSessions(t, s, day20), [][2]string{{"b:11:1", ""}}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("calls = %v, want %v", got, want)
	}
	roots := procRoots(t, s, day20)
	for k, v := range map[string]string{"b:30:1": "b:20:1", "b:31:1": "b:10:1", "b:32:1": "b:10:1"} {
		if roots[k] != v {
			t.Errorf("root of %s = %q, want %q", k, roots[k], v)
		}
	}
}

// A command just after the CLI's exit stays with the daemon.
func TestThreadExitIsExact(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Procs: append(daemonRows(t0), proc("b:20:1", "", t0, codexBin, "codex"))})
	conv := threadID(t0.Add(400*time.Millisecond), 1)
	mustWrite(t, s, &Batch{Procs: []ProcRow{tool("b:30:1", "b:11:1", conv, t0.Add(10*time.Second), "zsh", "-lc", "ls")}})
	mustWrite(t, s, &Batch{Procs: []ProcRow{procinfo.Exit("b:20:1", 501, 20, ms(t0.Add(12*time.Second)))}})
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		tool("b:31:1", "b:11:1", conv, t0.Add(15*time.Second), "zsh", "-lc", "pwd"),
		tool("b:32:1", "b:11:1", conv, t0.Add(11*time.Second), "zsh", "-lc", "id"), // a late row from before the exit
	}})
	roots := procRoots(t, s, day20)
	for k, v := range map[string]string{"b:30:1": "b:20:1", "b:31:1": "b:10:1", "b:32:1": "b:20:1"} {
		if roots[k] != v {
			t.Errorf("root of %s = %q, want %q", k, roots[k], v)
		}
	}
}

// A second sight of a linked command that lacks the thread (a row that is
// not from the exec) keeps the link: after a restart of the store, and
// when the kept result is no longer good for the command's time.
func TestThreadSecondSight(t *testing.T) {
	t0 := day0()
	conv := threadID(t0.Add(400*time.Millisecond), 1)
	for _, reopen := range []bool{true, false} {
		t.Run(fmt.Sprintf("reopen %v", reopen), func(t *testing.T) {
			dir := t.TempDir()
			s := openTest(t, dir)
			mustWrite(t, s, &Batch{Procs: append(daemonRows(t0), proc("b:20:1", "", t0, codexBin, "codex"))})
			mustWrite(t, s, &Batch{Procs: []ProcRow{
				tool("b:30:1", "b:11:1", conv, t0.Add(10*time.Second), "zsh", "-lc", "git fetch"),
				tool("b:31:1", "b:30:1", conv, t0.Add(11*time.Second), "git", "fetch"),
			}})
			if reopen {
				_ = s.Close()
				s = openTest(t, dir)
			} else {
				mustWrite(t, s, &Batch{Procs: []ProcRow{
					tool("b:32:1", "b:11:1", conv, t0.Add(5*time.Minute), "zsh", "-lc", "pwd"),
					procinfo.Exit("b:20:1", 501, 20, ms(t0.Add(6*time.Minute))),
				}})
			}
			mustWrite(t, s, &Batch{Procs: []ProcRow{
				tool("b:30:1", "b:11:1", "", t0.Add(10*time.Second), "zsh", "-lc", "git fetch"),
				tool("b:31:1", "b:30:1", "", t0.Add(11*time.Second), "git", "fetch"),
			}})
			roots := procRoots(t, s, day20)
			for _, k := range []string{"b:30:1", "b:31:1"} {
				if roots[k] != "b:20:1" {
					t.Errorf("root of %s = %q, want the CLI", k, roots[k])
				}
			}
		})
	}
}

// A command whose row comes before the rows of the daemon above it is
// linked when those rows come.
func TestThreadParentLate(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:20:1", "", t0, codexBin, "codex")}})
	conv := threadID(t0.Add(400*time.Millisecond), 1)
	old := threadID(t0.Add(-3*time.Hour), 2) // a thread that no CLI started
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		tool("b:30:1", "b:11:1", conv, t0.Add(10*time.Second), "zsh", "-lc", "git status"),
		tool("b:31:1", "b:30:1", conv, t0.Add(11*time.Second), "git", "status"),
		tool("b:40:1", "b:11:1", old, t0.Add(12*time.Second), "zsh", "-lc", "ls"),
	}})
	mustWrite(t, s, &Batch{Procs: daemonRows(t0)})
	roots := procRoots(t, s, day20)
	for k, v := range map[string]string{"b:30:1": "b:20:1", "b:31:1": "b:20:1", "b:40:1": "b:10:1"} {
		if roots[k] != v {
			t.Errorf("root of %s = %q, want %q", k, roots[k], v)
		}
	}
	q := SessionQuery{ListQuery: ListQuery{From: ms(t0.Add(-24 * time.Hour)), To: ms(t0.Add(time.Hour))}}
	if got, want := treeOf(t, s, "b:20:1", q), []string{"b:20:1", "b:30:1*", "b:31:1"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("CLI tree = %v, want %v", got, want)
	}
}

// A CLI that does its own work (no daemon) keeps its commands, and a
// command of a thread counts as one also below a helper of the CLI.
func TestThreadNoService(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	q := SessionQuery{ListQuery: ListQuery{From: ms(t0.Add(-24 * time.Hour)), To: ms(t0.Add(time.Hour))}}
	conv := threadID(t0.Add(400*time.Millisecond), 1)
	mustWrite(t, s, &Batch{Procs: append(daemonRows(t0),
		proc("b:20:1", "", t0, codexBin, "codex"),                        // the CLI of the thread's time
		proc("b:60:1", "", t0.Add(time.Minute), codexBin, "codex", "-m"), // another CLI, which runs the commands itself
		proc("b:61:1", "b:60:1", t0.Add(61*time.Second), "/Users/u/.codex/bin/codex-code-mode-host", "codex-code-mode-host"),
		tool("b:62:1", "b:61:1", conv, t0.Add(62*time.Second), "zsh", "-lc", "ls"),
		tool("b:63:1", "b:62:1", conv, t0.Add(63*time.Second), "zsh", "-c", "true"),
	)})
	roots := procRoots(t, s, day20)
	if roots["b:62:1"] != "b:60:1" || roots["b:63:1"] != "b:60:1" {
		t.Fatalf("roots = %v", roots)
	}
	if got, want := treeOf(t, s, "b:60:1", q), []string{"b:60:1", "b:61:1", "b:62:1*", "b:63:1"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("tree = %v, want %v", got, want)
	}
}

// The thread column is added to a day file written before it.
func TestThreadOldDayFile(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	t0 := day0()
	mustWrite(t, s, &Batch{Procs: daemonRows(t0.Add(20 * time.Hour))}) // rows at t0
	if err := s.eachFile([]string{day20}, KindNet, func(_ string, f *dayFile) error {
		_, err := f.db.Exec(`ALTER TABLE processes DROP COLUMN thread`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s = openTest(t, dir)
	mustWrite(t, s, &Batch{Procs: []ProcRow{tool("b:30:1", "b:11:1", threadID(t0, 1), t0.Add(time.Second), "zsh", "-lc", "ls")}})
	if roots := procRoots(t, s, day20); roots["b:30:1"] != "b:10:1" {
		t.Fatalf("roots = %v", roots)
	}
}
