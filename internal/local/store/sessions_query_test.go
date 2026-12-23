package store

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// sessionFixture: a Claude Code session (claude → zsh → git, claude → curl)
// with net, fs and LLM activity, a denied flow, a denied write and a
// flagged call; a Codex session that ended; a non-agent shell above both.
func sessionFixture(t *testing.T) (*Store, time.Time) {
	t.Helper()
	return sessionFixtureIn(t, t.TempDir())
}

// sessionFixtureIn is sessionFixture in dir (to reopen the store).
func sessionFixtureIn(t *testing.T, dir string) (*Store, time.Time) {
	t.Helper()
	s := openTest(t, dir)
	t0 := day0()
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	deny := netEv(at(6), "b:5:1", "c3", "evil.example", "6.6.6.6", 0, 0)
	deny.Result, deny.Rule = "deny", `{"label":"no evil"}`
	denyFs := fsEv(at(7), "b:3:1", "write", "/etc/hosts", false)
	denyFs.Result = "deny"
	mustWrite(t, s, &Batch{
		Procs: []ProcRow{
			proc("b:4:1", "b:3:1", at(3), "/usr/bin/git", "git", "commit"),
			proc("b:2:1", "b:1:1", at(1), "/Users/u/.local/share/claude/versions/2.1.0", "claude", "--resume"),
			proc("b:1:1", "", at(0), "/bin/zsh", "-zsh"),
			// Claude Code's Bash tool: a shell that sources the snapshot.
			proc("b:3:1", "b:2:1", at(2), "/bin/zsh", "zsh", "-c", "source /Users/u/.claude/shell-snapshots/snapshot-zsh-1.sh && git commit"),
			// The agent's own shell (a credential lookup): not a command.
			proc("b:6:1", "b:2:1", at(2), "/bin/sh", "sh", "-c", "security find-generic-password"),
			// An exec chain in one pid (/usr/bin/git → Xcode's git): one process.
			proc("b:6:2", "b:2:1", at(2), "/usr/bin/security", "security", "find-generic-password"),
			proc("b:5:1", "b:2:1", at(5), "/usr/bin/curl", "curl", "https://evil.example"),
			proc("b:7:1", "b:1:1", at(10), "/opt/homebrew/bin/codex", "codex", "exec"),
			proc("b:8:1", "b:7:1", at(11), "/bin/ls", "ls"),
			procinfo.Exit("b:7:1", 501, 7, ms(at(20))),
			procinfo.Exit("b:3:1", 501, 3, ms(at(4))),
		},
		Net: []NetRow{
			netEv(at(3), "b:4:1", "c1", "github.com", "140.82.1.1", 100, 200),
			netEv(at(4), "b:2:1", "c2", "api.anthropic.com", "160.79.1.1", 1000, 2000),
			deny,
			netEv(at(12), "b:8:1", "c4", "x.com", "1.1.1.1", 5, 5),
			netEv(at(4), "b:1:1", "c5", "shell.example", "2.2.2.2", 1, 1),
		},
		Fs: []FsRow{
			fsEv(at(3), "b:4:1", "write", "/repo/.git/index", false),
			fsEv(at(3), "b:4:1", "rename", "/repo/.git/index", false),                   // the same file again
			fsEv(at(3), "b:4:1", "write", "/dev/null", false),                           // not a change
			fsEv(at(5), "b:2:1", "write", "/Users/u/.claude/projects/p/1.jsonl", false), // the agent's own
			fsEv(at(5), "b:2:1", "create", "/Users/u/.claude.json.lock", false),         // the agent's own
			fsEv(at(3), "b:2:1", "open", "/Users/u/.ssh/id_rsa", true),                  // the agent read a key: flagged
			fsEv(at(3), "b:4:1", "open", "/Users/u/.ssh/id_ed25519", true),              // git under the command: flagged
			fsEv(at(3), "b:4:1", "open", "/Users/u/.ssh/known_hosts", true),             // no secret in it: not flagged
			fsEv(at(3), "b:6:2", "open", "/Users/u/Library/Keychains/k.db", true),       // the agent's own helper: not flagged
			fsEv(at(3), "b:2:1", "open", "/Library/Keychains/System.keychain", true),    // Security framework: not flagged
			denyFs,
		},
		HTTP: []HTTPRow{
			httpEv(at(4), "b:2:1", "api.anthropic.com", &DissectedRow{Provider: "anthropic", ConversationID: "conv-1", Model: "claude-x", InputTokens: 10, OutputTokens: 20}),
			httpEv(at(8), "b:2:1", "api.anthropic.com", &DissectedRow{Provider: "anthropic", ConversationID: "conv-1", Model: "claude-y", InputTokens: 1, OutputTokens: 2, FlagLevel: 2, FlagRuleLabel: "secret in prompt"}),
			httpEv(at(9), "b:1:1", "api.openai.com", &DissectedRow{Provider: "openai", ConversationID: "conv-2"}),
		},
	})
	return s, t0
}

func TestSessionsList(t *testing.T) {
	s, t0 := sessionFixture(t)
	from, to := ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour))
	alive := func(sess string) (bool, bool) { return sess == "b:2:1", true }
	now := ms(t0.Add(30 * time.Minute))
	rows, total, running, err := s.Sessions(SessionQuery{ListQuery: ListQuery{From: from, To: to}, Alive: alive, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || running != 1 || len(rows) != 2 {
		t.Fatalf("total %d running %d: %+v", total, running, rows)
	}
	codex, claude := rows[0], rows[1] // started, newest first
	if claude.Session != "b:2:1" || codex.Session != "b:7:1" {
		t.Fatalf("order %+v", rows)
	}
	want := SessionRow{
		Session: "b:2:1", Agent: "claude-code", AgentName: "Claude Code", PID: 2,
		Path: "/Users/u/.local/share/claude/versions/2.1.0", Name: "2.1.0", Args: []string{"claude", "--resume"},
		Signature: procinfo.SigUnknown, FolderState: FolderUnknown, Started: ms(t0.Add(time.Minute)), State: StateRunning,
		LastedMs: now - ms(t0.Add(time.Minute)), LastTS: ms(t0.Add(8 * time.Minute)),
		Commands: 1, Processes: 4, Changes: 2, OwnChanges: 2, Sensitive: 5, Hosts: 3, Flows: 3, BytesOut: 1100, BytesIn: 2200,
		LLMCalls: 2, InputTokens: 11, OutputTokens: 22, Conversations: 1, Models: []string{"claude-x", "claude-y"},
		Flags: 5,
	}
	if !reflect.DeepEqual(claude, want) {
		t.Fatalf("claude\n got %+v\nwant %+v", claude, want)
	}
	if codex.State != StateEnded || codex.Ended != ms(t0.Add(20*time.Minute)) || codex.LastedMs != 10*60000 ||
		codex.Commands != 0 || codex.Processes != 1 || codex.Flows != 1 || codex.AgentName != "Codex" {
		t.Fatalf("codex %+v", codex)
	}
	// Filters, search, sort, paging.
	for _, c := range []struct {
		q    SessionQuery
		want []string
	}{
		{SessionQuery{State: StateRunning}, []string{"b:2:1"}},
		{SessionQuery{State: StateEnded}, []string{"b:7:1"}},
		{SessionQuery{ListQuery: ListQuery{Q: "RESUME"}}, []string{"b:2:1"}},
		{SessionQuery{ListQuery: ListQuery{Q: "codex"}}, []string{"b:7:1"}},
		{SessionQuery{ListQuery: ListQuery{Q: "7"}}, []string{"b:7:1"}},
		{SessionQuery{ListQuery: ListQuery{Sort: "commands"}}, []string{"b:2:1", "b:7:1"}},
		{SessionQuery{ListQuery: ListQuery{Sort: "name"}}, []string{"b:2:1", "b:7:1"}},
		{SessionQuery{ListQuery: ListQuery{Sort: "tokens", Order: "asc"}}, []string{"b:7:1", "b:2:1"}},
		{SessionQuery{ListQuery: ListQuery{Limit: 1, Offset: 1}}, []string{"b:2:1"}},
		// The range starts after codex exited: only claude (running).
		{SessionQuery{ListQuery: ListQuery{From: ms(t0.Add(25 * time.Minute))}}, []string{"b:2:1"}},
		// The range ends before claude started.
		{SessionQuery{ListQuery: ListQuery{To: ms(t0.Add(time.Minute))}}, nil},
	} {
		if c.q.From == 0 && c.q.To == 0 {
			c.q.From, c.q.To = from, to
		}
		c.q.Alive, c.q.Now = alive, now
		rows, _, _, err := s.Sessions(c.q)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rows {
			got = append(got, r.Session)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v: got %v want %v", c.q, got, c.want)
		}
	}
	if _, _, _, err := s.Sessions(SessionQuery{State: "sleeping"}); !errors.Is(err, ErrBadSort) {
		t.Fatalf("bad state: %v", err)
	}
	if _, _, _, err := s.Sessions(SessionQuery{ListQuery: ListQuery{Sort: "pid"}}); !errors.Is(err, ErrBadSort) {
		t.Fatalf("bad sort: %v", err)
	}
	// Without Alive: unknown, lasted up to the last activity.
	rows, _, running, _ = s.Sessions(SessionQuery{ListQuery: ListQuery{From: from, To: to}, Now: now})
	if running != 0 || rows[1].State != StateUnknown || rows[1].LastedMs != 7*60000 {
		t.Fatalf("no Alive: %+v", rows[1])
	}
	// Summary.
	sum, err := s.Summary(context.Background(), from, to, alive, now)
	if err != nil || sum.AgentSessions != 2 || sum.AgentRunning != 1 {
		t.Fatalf("summary %+v %v", sum, err)
	}
	// Summary skips the per-session counts: its numbers match the list's.
	for _, r := range [][2]int64{{from, to}, {0, 0}, {from, from + 3*60000}} {
		sum, err := s.Summary(context.Background(), r[0], r[1], alive, now)
		if err != nil {
			t.Fatal(err)
		}
		_, total, running, err := s.Sessions(SessionQuery{ListQuery: ListQuery{From: r[0], To: r[1]}, Alive: alive, Now: now})
		if err != nil || sum.AgentSessions != int64(total) || sum.AgentRunning != int64(running) {
			t.Fatalf("range %v: summary %d/%d, list %d/%d (%v)", r, sum.AgentSessions, sum.AgentRunning, total, running, err)
		}
	}
	// A done context stops the scans (the API's request context).
	done, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Summary(done, from, to, alive, now); !errors.Is(err, context.Canceled) {
		t.Fatalf("summary, canceled: %v", err)
	}
	if _, err := s.Home(done, from, to, alive, now); !errors.Is(err, context.Canceled) {
		t.Fatalf("home, canceled: %v", err)
	}
	lq := ListQuery{From: from, To: to, Ctx: done}
	if _, _, _, err := s.Sessions(SessionQuery{ListQuery: lq, Alive: alive, Now: now}); !errors.Is(err, context.Canceled) {
		t.Fatalf("sessions, canceled: %v", err)
	}
	if _, _, err := s.Processes(lq); !errors.Is(err, context.Canceled) {
		t.Fatalf("processes, canceled: %v", err)
	}
	if _, _, err := s.Destinations(lq); !errors.Is(err, context.Canceled) {
		t.Fatalf("destinations, canceled: %v", err)
	}
	// Conversations carry the agent session.
	convs, err := s.Conversations(Query{From: from, To: to})
	if err != nil || len(convs) != 2 {
		t.Fatalf("conversations %+v %v", convs, err)
	}
	for _, c := range convs {
		if w := map[string]string{"conv-1": "b:2:1", "conv-2": ""}[c.ConversationID]; c.AgentSession != w {
			t.Fatalf("%s agent_session %q", c.ConversationID, c.AgentSession)
		}
	}
}

func TestSessionDetail(t *testing.T) {
	s, t0 := sessionFixture(t)
	from, to := ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour))
	q := SessionQuery{ListQuery: ListQuery{From: from, To: to}, Now: ms(t0.Add(30 * time.Minute))}
	d, err := s.Session("b:2:1", q)
	if err != nil {
		t.Fatal(err)
	}
	var tree []string
	for _, p := range d.Tree {
		tree = append(tree, fmt.Sprintf("%d %s %s", p.Depth, p.Session, p.Name))
	}
	if want := []string{"0 b:2:1 2.1.0", "1 b:3:1 zsh", "2 b:4:1 git", "1 b:6:1 sh", "1 b:6:2 security", "1 b:5:1 curl"}; !reflect.DeepEqual(tree, want) {
		t.Fatalf("tree %v", tree)
	}
	if d.TreeTruncated || d.Tree[1].Ended != ms(t0.Add(4*time.Minute)) || d.Tree[2].Flows != 1 || d.Tree[2].Changes != 1 ||
		!d.Tree[1].Command || d.Tree[2].Command || d.Tree[3].Command || d.Tree[0].Command || d.Tree[0].Changes != 0 {
		t.Fatalf("tree rows %+v", d.Tree)
	}
	if d.Row.Commands != 1 || d.Row.Processes != 4 || d.Row.Flows != 3 || d.Info.TS != ms(t0.Add(time.Minute)) {
		t.Fatalf("row %+v info %+v", d.Row, d.Info)
	}
	ch := d.Changes
	if len(ch.Own) != 2 || ch.Own[0].Name != "2.1.0" || len(ch.Files) != 3 || ch.Files[0].Result != "deny" || ch.Files[2].Name != "git" || ch.Files[2].PID != 4 {
		t.Fatalf("changes %+v", ch)
	}
	if len(d.Hosts) != 3 ||
		len(d.Sensitive) != 5 {
		t.Fatalf("hosts %+v sensitive %+v", d.Hosts, d.Sensitive)
	}
	if len(d.Conversations) != 1 || d.Conversations[0].ConversationID != "conv-1" || d.Conversations[0].Calls != 2 ||
		d.Conversations[0].AgentSession != "b:2:1" {
		t.Fatalf("conversations %+v", d.Conversations)
	}
	var flags []string
	for _, f := range d.Flags {
		flags = append(flags, f.Kind+" "+f.Name+" "+f.Detail)
	}
	if want := []string{
		"llm_flag 2.1.0 secret in prompt", "fs_deny zsh /etc/hosts", "net_deny curl evil.example:443",
		"sensitive_read git /Users/u/.ssh/id_ed25519", "sensitive_read 2.1.0 /Users/u/.ssh/id_rsa",
	}; !reflect.DeepEqual(flags, want) {
		t.Fatalf("flags %v", flags)
	}
	if d.Flags[2].Rule != `{"label":"no evil"}` {
		t.Fatalf("rule %q", d.Flags[2].Rule)
	}
	for _, bad := range []string{"b:3:1", "b:1:1", "b:99:1", ""} {
		if _, err := s.Session(bad, q); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: %v", bad, err)
		}
	}
	// A range after zsh exited: zsh stays as the parent of git (no exit
	// record, so it may still run); commands count starts in the range.
	q.From = ms(t0.Add(5 * time.Minute))
	d, err = s.Session("b:2:1", q)
	if err != nil {
		t.Fatal(err)
	}
	tree = nil
	for _, p := range d.Tree {
		tree = append(tree, p.Session)
	}
	if want := []string{"b:2:1", "b:3:1", "b:4:1", "b:6:1", "b:6:2", "b:5:1"}; !reflect.DeepEqual(tree, want) {
		t.Fatalf("narrow tree %v", tree)
	}
	if d.Row.Commands != 0 || d.Row.Processes != 1 || d.Row.Changes != 1 || d.Row.OwnChanges != 2 {
		t.Fatalf("narrow row %+v", d.Row)
	}
	// With git's exit before the range, zsh and git drop out.
	mustWrite(t, s, &Batch{Procs: []ProcRow{procinfo.Exit("b:4:1", 501, 4, ms(t0.Add(4*time.Minute)))}})
	d, _ = s.Session("b:2:1", q)
	tree = nil
	for _, p := range d.Tree {
		tree = append(tree, p.Session)
	}
	if want := []string{"b:2:1", "b:6:1", "b:6:2", "b:5:1"}; !reflect.DeepEqual(tree, want) {
		t.Fatalf("narrow tree after exit %v", tree)
	}
}

// A long-running agent started three days before the range is found by the
// look-back; one that exited before the range is not.
func TestSessionsLookback(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	old := t0.AddDate(0, 0, -3)
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		proc("b:1:1", "", old, "/usr/local/bin/claude", "claude"),
		proc("b:2:1", "", old, "/usr/local/bin/gemini", "gemini"),
		proc("b:3:1", "b:1:1", old.Add(time.Hour), "/usr/bin/node", "node", "server.js"),
		procinfo.Exit("b:2:1", 501, 2, ms(old.Add(time.Hour))),
	}})
	mustWrite(t, s, &Batch{Net: []NetRow{netEv(t0, "b:3:1", "c1", "x.com", "1.1.1.1", 1, 1)}})
	rng := ListQuery{From: ms(t0.Add(-time.Hour)), To: ms(t0.Add(time.Hour))}
	rows, total, _, err := s.Sessions(SessionQuery{ListQuery: rng, Alive: func(string) (bool, bool) { return true, true }})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || rows[0].Session != "b:1:1" || rows[0].Flows != 1 || rows[0].Commands != 0 || rows[0].State != StateRunning {
		t.Fatalf("lookback %+v", rows)
	}
	d, err := s.Session("b:1:1", SessionQuery{ListQuery: rng})
	if err != nil || len(d.Tree) != 2 || d.Row.Flows != 1 {
		t.Fatalf("detail %+v %v", d, err)
	}
	// Not running and nothing in the range: not listed.
	_, total, _, _ = s.Sessions(SessionQuery{ListQuery: ListQuery{From: rng.From + 2*3600000, To: rng.To + 2*3600000}, Alive: func(string) (bool, bool) { return false, true }})
	if total != 0 {
		t.Fatalf("dead agent listed: %d", total)
	}
}
