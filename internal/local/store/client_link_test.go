package store

import (
	"fmt"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// threadID is a UUID version 7 made at t (a Codex thread id).
func threadID(t time.Time, n int) string {
	h := fmt.Sprintf("%012x", t.UnixMilli())
	return fmt.Sprintf("%s-%s-7000-8000-%012x", h[:8], h[8:], n)
}

const (
	codexBin    = "/Users/u/.local/bin/codex"
	codexDaemon = "/Users/u/.codex/packages/app-server-daemon/releases/0.180.0/bin/codex"
)

// The Codex daemon and its keeper (started the day before), as on a Mac.
func daemonRows(t0 time.Time) []ProcRow {
	return []ProcRow{
		proc("b:10:1", "", t0.Add(-20*time.Hour), codexDaemon, "codex", "app-server", "daemon", "pid-update-loop"),
		proc("b:11:1", "b:10:1", t0.Add(-20*time.Hour), codexDaemon, "codex", "app-server", "--listen", "unix://", "--managed-daemon"),
	}
}

func call(session, conv string, ts time.Time) HTTPRow {
	return HTTPRow{
		TS: ms(ts), Session: session, Method: "POST", Host: "chatgpt.com", URI: "/backend-api/codex/responses", Status: 200,
		Dissected: &DissectedRow{Provider: "openai", ConversationID: conv, Model: "gpt-5", InputTokens: 100, OutputTokens: 10},
	}
}

// callSessions reads each call's session and via session from the day file.
func callSessions(t *testing.T, s *Store, day string) [][2]string {
	t.Helper()
	var out [][2]string
	err := s.eachFile([]string{day}, KindHTTP, func(_ string, f *dayFile) error {
		rows, err := f.db.Query(`SELECT se.s, IFNULL(v.s,'') FROM events_http_dissected x JOIN strs se ON se.id = x.session
			LEFT JOIN strs v ON v.id = x.via_session ORDER BY x.ts, x.id`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var a [2]string
			if err := rows.Scan(&a[0], &a[1]); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A plain `codex` is the screen of the daemon: the daemon's calls of the
// thread the CLI made go to the CLI's session.
func TestClientLink(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	cli := proc("b:20:1", "b:1:1", t0, codexBin, "codex")
	mustWrite(t, s, &Batch{Procs: append(daemonRows(t0), proc("b:1:1", "", t0.Add(-time.Hour), "/bin/zsh", "-zsh"), cli)})
	conv := threadID(t0.Add(400*time.Millisecond), 1)
	// The daemon's own conversation ids that are not a thread of a CLI.
	old := threadID(t0.Add(-3*time.Hour), 2)
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{
		call("b:11:1", conv, t0.Add(8*time.Second)),
		call("b:11:1", conv, t0.Add(20*time.Second)),
		call("b:11:1", old, t0.Add(21*time.Second)),
		call("b:11:1", "not-a-uuid", t0.Add(22*time.Second)),
		call("b:20:1", conv, t0.Add(23*time.Second)), // the CLI's own call stays its own
	}})
	want := [][2]string{{"b:20:1", "b:11:1"}, {"b:20:1", "b:11:1"}, {"b:11:1", ""}, {"b:11:1", ""}, {"b:20:1", ""}}
	if got := callSessions(t, s, day20); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}

	// The CLI's agent session has the calls; the daemon's has the rest.
	rows, _, _, err := s.Sessions(SessionQuery{ListQuery: ListQuery{From: ms(t0.Add(-24 * time.Hour)), To: ms(t0.Add(time.Hour))}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][2]int64{}
	for _, r := range rows {
		got[r.Session] = [2]int64{r.LLMCalls, r.Conversations}
	}
	if got["b:20:1"] != [2]int64{3, 1} || got["b:10:1"] != [2]int64{2, 2} {
		t.Fatalf("sessions = %v", got)
	}

	// Each side names the other.
	q := SessionQuery{ListQuery: ListQuery{From: ms(t0.Add(-24 * time.Hour)), To: ms(t0.Add(time.Hour))}}
	d, err := s.Session("b:20:1", q)
	if err != nil {
		t.Fatal(err)
	}
	if want := []SessionLink{{Session: "b:11:1", AgentSession: "b:10:1", PID: 11, Name: "codex", Calls: 2}}; fmt.Sprint(d.Services) != fmt.Sprint(want) || len(d.Clients) != 0 {
		t.Fatalf("cli: services %v clients %v", d.Services, d.Clients)
	}
	if d, err = s.Session("b:10:1", q); err != nil {
		t.Fatal(err)
	}
	if want := []SessionLink{{Session: "b:20:1", AgentSession: "b:20:1", PID: 20, Name: "codex", Calls: 2}}; fmt.Sprint(d.Clients) != fmt.Sprint(want) || len(d.Services) != 0 {
		t.Fatalf("daemon: services %v clients %v", d.Services, d.Clients)
	}
	// A range without the calls has no link, and JSON gets [] not null.
	q.To = ms(t0.Add(time.Second))
	if d, err = s.Session("b:20:1", q); err != nil || d.Services == nil || d.Clients == nil || len(d.Services)+len(d.Clients) != 0 {
		t.Fatalf("empty range: %v %v %v", d.Services, d.Clients, err)
	}
}

func TestClientLinkRules(t *testing.T) {
	t0 := day0()
	at := func(d time.Duration) time.Time { return t0.Add(d) }
	shell := proc("b:1:1", "", at(-time.Hour), "/bin/zsh", "-zsh")
	cases := []struct {
		name   string
		procs  []ProcRow
		made   time.Duration // thread creation
		sender string
		want   string // the call's session
	}{
		{"cli started 1 s before", []ProcRow{proc("b:20:1", "b:1:1", at(-time.Second), codexBin, "codex")}, 0, "b:11:1", "b:20:1"},
		{"cli started 1.5 s after (clock slack)", []ProcRow{proc("b:20:1", "b:1:1", at(1500*time.Millisecond), codexBin, "codex")}, 0, "b:11:1", "b:20:1"},
		{"cli started 11 s before: a later thread", []ProcRow{proc("b:20:1", "b:1:1", at(-11*time.Second), codexBin, "codex")}, 0, "b:11:1", "b:11:1"},
		{"cli started 3 s after", []ProcRow{proc("b:20:1", "b:1:1", at(3*time.Second), codexBin, "codex")}, 0, "b:11:1", "b:11:1"},
		{"no cli", nil, 0, "b:11:1", "b:11:1"},
		{"two clis 2 s apart: not told apart", []ProcRow{
			proc("b:20:1", "b:1:1", at(-3*time.Second), codexBin, "codex"),
			proc("b:21:1", "b:1:1", at(-time.Second), codexBin, "codex"),
		}, 0, "b:11:1", "b:11:1"},
		{"two clis 8 s apart: the last one", []ProcRow{
			proc("b:20:1", "b:1:1", at(-9*time.Second), codexBin, "codex"),
			proc("b:21:1", "b:1:1", at(-time.Second), codexBin, "codex"),
		}, 0, "b:11:1", "b:21:1"},
		{"a launcher and the program it starts are one candidate", []ProcRow{
			proc("b:20:1", "b:1:1", at(-2*time.Second), "/opt/homebrew/bin/node", "node", "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js"),
			proc("b:21:1", "b:20:1", at(-time.Second), "/opt/homebrew/lib/node_modules/@openai/codex/vendor/codex", "codex"),
		}, 0, "b:11:1", "b:20:1"},
		// As on a Mac: plain codex starts a helper of the daemon package
		// that ends at once.
		{"a helper of the cli that ended: the cli", []ProcRow{
			proc("b:20:1", "b:1:1", at(-500*time.Millisecond), codexBin, "codex"),
			proc("b:21:1", "b:20:1", at(-460*time.Millisecond), codexDaemon, "codex", "app-server", "daemon", "pid-update-loop", "--help"),
			procinfo.Exit("b:21:1", 501, 21, ms(at(-450*time.Millisecond))),
		}, 0, "b:11:1", "b:20:1"},
		// An exec gives a new session on a Mac: the images before the last
		// one have ended.
		{"images that an exec replaced are no candidates", []ProcRow{
			proc("b:20:1", "b:1:1", at(-520*time.Millisecond), "/bin/sh", "sh", codexBin),
			procinfo.Exit("b:20:1", 501, 20, ms(at(-510*time.Millisecond))),
			proc("b:20:2", "b:1:1", at(-510*time.Millisecond), codexBin, "codex"),
		}, 0, "b:11:1", "b:20:2"},
		{"a cli that ended before the call", []ProcRow{
			proc("b:20:1", "b:1:1", at(-time.Second), codexBin, "codex"),
			procinfo.Exit("b:20:1", 501, 20, ms(at(10*time.Second))),
		}, 0, "b:11:1", "b:11:1"},
		// The newer CLI made the thread; when it has ended, the older one
		// that is still open does not get the thread.
		{"the owner ended: an older cli is no client", []ProcRow{
			proc("b:20:1", "b:1:1", at(-9*time.Second), codexBin, "codex"),
			proc("b:21:1", "b:1:1", at(-time.Second), codexBin, "codex"),
			procinfo.Exit("b:21:1", 501, 21, ms(at(10*time.Second))),
		}, 0, "b:11:1", "b:11:1"},
		{"a cli that ended before the thread was made is no candidate", []ProcRow{
			proc("b:20:1", "b:1:1", at(-9*time.Second), codexBin, "codex"),
			proc("b:21:1", "b:1:1", at(-3*time.Second), codexBin, "codex", "--version"),
			procinfo.Exit("b:21:1", 501, 21, ms(at(-2900*time.Millisecond))),
		}, 0, "b:11:1", "b:20:1"},
		{"another agent's process", []ProcRow{proc("b:20:1", "b:1:1", at(-time.Second), "/Users/u/.local/share/claude/versions/2.1.0", "claude")}, 0, "b:11:1", "b:11:1"},
		{"a first-sight row has no start time", []ProcRow{{Session: "b:20:1", ParentSession: "b:1:1", TS: ms(at(-time.Second)), PID: 20, UID: 501, Path: codexBin, Args: []string{"codex"}}}, 0, "b:11:1", "b:11:1"},
		{"a second service is no client", []ProcRow{proc("b:20:1", "b:1:1", at(-time.Second), codexDaemon, "codex", "app-server", "--managed-daemon")}, 0, "b:11:1", "b:11:1"},
		{"the sender is not a service", []ProcRow{
			proc("b:20:1", "b:1:1", at(-time.Second), codexBin, "codex"),
			proc("b:30:1", "b:1:1", at(-time.Hour), codexBin, "codex", "exec", "fix"),
		}, 0, "b:30:1", "b:30:1"},
		{"the daemon's keeper is not a service", []ProcRow{proc("b:20:1", "b:1:1", at(-time.Second), codexBin, "codex")}, 0, "b:10:1", "b:10:1"},
		{"a process in the service's tree", []ProcRow{proc("b:20:1", "b:11:1", at(-time.Second), codexBin, "codex", "exec", "x")}, 0, "b:11:1", "b:11:1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := openTest(t, t.TempDir())
			mustWrite(t, s, &Batch{Procs: append(append(daemonRows(t0), shell), c.procs...)})
			mustWrite(t, s, &Batch{HTTP: []HTTPRow{call(c.sender, threadID(at(c.made), 1), at(30*time.Second))}})
			if got := callSessions(t, s, day20); len(got) != 1 || got[0][0] != c.want {
				t.Fatalf("call session = %v, want %s", got, c.want)
			}
		})
	}
}

// A client that exited is no client: the thread was resumed elsewhere. And
// a CLI whose row comes after the first call gets the later calls.
func TestClientLinkExitAndLateRow(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	cli := proc("b:20:1", "b:1:1", t0, codexBin, "codex")
	conv := threadID(t0.Add(300*time.Millisecond), 1)
	mustWrite(t, s, &Batch{Procs: daemonRows(t0)})
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{call("b:11:1", conv, t0.Add(5*time.Second))}}) // the CLI's row is not written yet
	mustWrite(t, s, &Batch{Procs: []ProcRow{cli}})
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{call("b:11:1", conv, t0.Add(6*time.Second))}})                          // inside the retry time
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{call("b:11:1", conv, t0.Add(5*time.Second+linkTTL*time.Millisecond))}}) // looked up again
	mustWrite(t, s, &Batch{Procs: []ProcRow{procinfo.Exit("b:20:1", 501, 20, ms(t0.Add(2*time.Minute)))}})
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{
		call("b:11:1", conv, t0.Add(90*time.Second)), // before the exit
		call("b:11:1", conv, t0.Add(10*time.Minute)), // after it
	}})
	want := [][2]string{{"b:11:1", ""}, {"b:11:1", ""}, {"b:20:1", "b:11:1"}, {"b:20:1", "b:11:1"}, {"b:11:1", ""}}
	if got := callSessions(t, s, day20); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

// Two CLIs 8 s apart: the newer one has the thread. After it ends, a
// resumed call of the thread stays the daemon's, not the older CLI's.
func TestClientLinkOwnerEnded(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Procs: append(daemonRows(t0), proc("b:20:1", "", t0, codexBin, "codex"),
		proc("b:21:1", "", t0.Add(8*time.Second), codexBin, "codex"))})
	conv := threadID(t0.Add(8400*time.Millisecond), 1)
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{call("b:11:1", conv, t0.Add(20*time.Second))}})
	mustWrite(t, s, &Batch{Procs: []ProcRow{procinfo.Exit("b:21:1", 501, 21, ms(t0.Add(time.Minute)))}})
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{call("b:11:1", conv, t0.Add(10*time.Minute))}})
	want := [][2]string{{"b:21:1", "b:11:1"}, {"b:11:1", ""}}
	if got := callSessions(t, s, day20); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

// The CLI's row and its first call in one batch: the call has its client,
// and so has the next call.
func TestClientLinkSameBatch(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Procs: daemonRows(t0)})
	conv := threadID(t0.Add(300*time.Millisecond), 1)
	mustWrite(t, s, &Batch{
		Procs: []ProcRow{proc("b:20:1", "", t0, codexBin, "codex")},
		HTTP:  []HTTPRow{call("b:11:1", conv, t0.Add(450*time.Millisecond))},
	})
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{call("b:11:1", conv, t0.Add(5*time.Second))}})
	want := [][2]string{{"b:20:1", "b:11:1"}, {"b:20:1", "b:11:1"}}
	if got := callSessions(t, s, day20); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

// A kept result ends at the client's exit: a call just after the exit has
// no client, in each order of the rows.
func TestClientLinkExitIsExact(t *testing.T) {
	t0 := day0()
	conv := threadID(t0.Add(300*time.Millisecond), 1)
	exit := procinfo.Exit("b:20:1", 501, 20, ms(t0.Add(12*time.Second)))
	at := func(d time.Duration) *Batch { return &Batch{HTTP: []HTTPRow{call("b:11:1", conv, t0.Add(d))}} }
	open := func(t *testing.T) *Store {
		s := openTest(t, t.TempDir())
		mustWrite(t, s, &Batch{Procs: append(daemonRows(t0), proc("b:20:1", "", t0, codexBin, "codex"))})
		return s
	}
	cli, daemon := [2]string{"b:20:1", "b:11:1"}, [2]string{"b:11:1", ""}
	t.Run("the exit is stored after a result was kept", func(t *testing.T) {
		s := open(t)
		mustWrite(t, s, at(8*time.Second))
		mustWrite(t, s, &Batch{Procs: []ProcRow{exit}})
		mustWrite(t, s, at(15*time.Second)) // after the exit
		mustWrite(t, s, at(10*time.Second)) // a late row from before the exit
		mustWrite(t, s, at(16*time.Second))
		// Read in time order: 8 s, 10 s, 15 s, 16 s.
		if got, want := callSessions(t, s, day20), [][2]string{cli, cli, daemon, daemon}; fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})
	t.Run("the exit is stored before the lookup", func(t *testing.T) {
		s := open(t)
		mustWrite(t, s, &Batch{Procs: []ProcRow{exit}})
		mustWrite(t, s, at(11*time.Second)) // before the exit: kept only up to it
		mustWrite(t, s, at(13*time.Second))
		mustWrite(t, s, at(11500*time.Millisecond))
		// 11 s, 11.5 s, 13 s.
		if got, want := callSessions(t, s, day20), [][2]string{cli, cli, daemon}; fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})
	// A call at the millisecond of the exit is the CLI's, in each order.
	for _, laterFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("a call at the exit time, later call first %v", laterFirst), func(t *testing.T) {
			s := open(t)
			mustWrite(t, s, &Batch{Procs: []ProcRow{exit}})
			if laterFirst {
				mustWrite(t, s, at(17*time.Second))
			}
			mustWrite(t, s, at(12*time.Second))
			mustWrite(t, s, at(12*time.Second+time.Millisecond))
			got := callSessions(t, s, day20)
			if got[0] != cli || got[1] != daemon {
				t.Fatalf("calls = %v, want the CLI's, then the daemon's", got)
			}
		})
	}
	t.Run("an inferred exit", func(t *testing.T) {
		s := open(t)
		mustWrite(t, s, at(8*time.Second))
		if err := s.WriteInferredExits([]InferredExit{{Session: "b:20:1", TS: ms(t0.Add(12 * time.Second)), Root: "b:20:1"}}); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, s, at(15*time.Second))
		if got, want := callSessions(t, s, day20), [][2]string{cli, daemon}; fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})
}

// A day file written before via_session gains the column.
func TestClientLinkOldDayFile(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	t0 := day0()
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{call("b:11:1", "x", t0)}})
	err := s.eachFile([]string{day20}, KindHTTP, func(_ string, f *dayFile) error {
		_, err := f.db.Exec(`ALTER TABLE events_http_dissected DROP COLUMN via_session`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, dir)
	mustWrite(t, s, &Batch{Procs: append(daemonRows(t0), proc("b:20:1", "", t0, codexBin, "codex"))})
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{call("b:11:1", threadID(t0, 1), t0.Add(time.Second))}})
	want := [][2]string{{"b:11:1", ""}, {"b:20:1", "b:11:1"}}
	if got := callSessions(t, s, day20); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}
