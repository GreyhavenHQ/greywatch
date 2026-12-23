package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
)

func steps(ss ...string) []json.RawMessage {
	var out []json.RawMessage
	for _, s := range ss {
		out = append(out, json.RawMessage(`{"type":"text","text":"`+s+`"}`))
	}
	return out
}

func i64(n int64) *int64 { return &n }

func TestAIRunLifecycle(t *testing.T) {
	s := openTest(t, t.TempDir())
	now := time.Now()
	for _, sealed := range []bool{false, true} {
		run, err := s.CreateAIRun(NewAIRun{OwnerHash: testOwner, Created: now, Trigger: "app", Client: "greywatch-run", Model: "m", Prompt: "why?", Sealed: sealed})
		if err != nil || run.Status != AIRunning || run.ID == 0 {
			t.Fatalf("create: %+v %v", run, err)
		}
		if _, err := s.UpdateAIRun(run.ID, AIRunUpdate{OwnerHash: testOwner, AppendSteps: steps("a", "b")}, now); err != nil {
			t.Fatal(err)
		}
		st, err := s.UpdateAIRun(run.ID, AIRunUpdate{
			OwnerHash:   testOwner,
			AppendSteps: steps("c"), Status: AISucceeded, Result: json.RawMessage(`{"title":"T","summary_md":"S"}`),
			InputTokens: i64(10), OutputTokens: i64(5),
		}, now.Add(time.Second))
		if err != nil || st != AISucceeded {
			t.Fatalf("finish: %s %v", st, err)
		}
		if _, err := s.UpdateAIRun(run.ID, AIRunUpdate{OwnerHash: testOwner, AppendSteps: steps("late")}, now); !errors.Is(err, ErrRunFinished) {
			t.Fatalf("update after finish: %v", err)
		}
		if st, err := s.CancelAIRun(run.ID, now); err != nil || st != AISucceeded {
			t.Fatalf("cancel after finish: %s %v", st, err)
		}
		got, err := s.AIRun(run.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		if got.Prompt != "why?" || len(got.Steps) != 3 || string(got.Steps[2]) != `{"type":"text","text":"c"}` ||
			string(got.Result) != `{"title":"T","summary_md":"S"}` || got.Finished == nil || got.InputTokens != 10 {
			t.Fatalf("sealed=%v run: %+v steps=%s", sealed, got, got.Steps)
		}
		if wantTitle := map[bool]string{false: "T", true: ""}[sealed]; got.Title != wantTitle {
			t.Fatalf("sealed=%v title %q", sealed, got.Title)
		}
		meta, _ := s.AIRun(run.ID, false)
		if meta.Prompt != "" || meta.Steps != nil || meta.Result != nil {
			t.Fatalf("open=false returned content: %+v", meta)
		}
	}
	// Sealed rows hold no clear text.
	var n int
	if err := s.meta.QueryRow(`SELECT COUNT(*) FROM ai_runs WHERE sealed=1 AND (prompt LIKE '%why%' OR result LIKE '%summary%')`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("clear text in a sealed run: %d %v", n, err)
	}
	if err := s.meta.QueryRow(`SELECT COUNT(*) FROM ai_run_steps WHERE key_id<>'' AND blob LIKE '%text%'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("clear text in sealed steps: %d %v", n, err)
	}

	// Cancel a running run: the helper's next update gets ErrRunFinished.
	run, _ := s.CreateAIRun(NewAIRun{OwnerHash: testOwner, Created: now, Trigger: "cli", Prompt: "p"})
	if st, err := s.CancelAIRun(run.ID, now); err != nil || st != AICancelled {
		t.Fatalf("cancel: %s %v", st, err)
	}
	if st, err := s.UpdateAIRun(run.ID, AIRunUpdate{OwnerHash: testOwner, Status: AISucceeded}, now); !errors.Is(err, ErrRunFinished) || st != AICancelled {
		t.Fatalf("update after cancel: %s %v", st, err)
	}
	if _, err := s.UpdateAIRun(999, AIRunUpdate{OwnerHash: testOwner}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing run: %v", err)
	}

	// Paging, newest first.
	p1, next, err := s.AIRuns(Query{Limit: 2})
	if err != nil || len(p1) != 2 || next == nil || p1[0].ID != run.ID {
		t.Fatalf("page 1: %+v %v %v", p1, next, err)
	}
	p2, next, err := s.AIRuns(Query{Limit: 2, After: next})
	if err != nil || len(p2) != 1 || next != nil || p2[0].ID >= p1[1].ID {
		t.Fatalf("page 2: %+v %v %v", p2, next, err)
	}
	if sum, err := s.AITokensThisMonth(now); err != nil || sum != 30 {
		t.Fatalf("tokens: %d %v", sum, err)
	}
}

// A sealed run's steps can be appended while the key is locked (sealing
// needs only the public half); reading them needs the unlock.
func TestAISealedRunNeedsKey(t *testing.T) {
	priv, pub, err := seal.GenerateBox()
	if err != nil {
		t.Fatal(err)
	}
	k, err := seal.NewBoxKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(t.TempDir(), Options{Keys: seal.NewKeyring(k), Location: utc})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	now := time.Now()
	sealed, _ := s.CreateAIRun(NewAIRun{OwnerHash: testOwner, Created: now, Prompt: "secret", Sealed: true})
	clear, _ := s.CreateAIRun(NewAIRun{OwnerHash: testOwner, Created: now, Prompt: "plain"})
	for _, id := range []int64{sealed.ID, clear.ID} {
		if _, err := s.UpdateAIRun(id, AIRunUpdate{OwnerHash: testOwner, AppendSteps: steps("x"), Status: AISucceeded, Result: json.RawMessage(`{"title":"t"}`)}, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AIRun(sealed.ID, true); !errors.Is(err, seal.ErrLocked) {
		t.Fatalf("sealed run while locked: %v", err)
	}
	if r, err := s.AIRun(sealed.ID, false); err != nil || r.Status != AISucceeded {
		t.Fatalf("summary while locked: %+v %v", r, err)
	}
	if r, err := s.AIRun(clear.ID, true); err != nil || r.Prompt != "plain" || len(r.Steps) != 1 {
		t.Fatalf("clear run while locked: %+v %v", r, err)
	}
	if err := k.Unlock(priv, time.Minute); err != nil {
		t.Fatal(err)
	}
	if r, err := s.AIRun(sealed.ID, true); err != nil || r.Prompt != "secret" || len(r.Steps) != 1 || string(r.Result) != `{"title":"t"}` {
		t.Fatalf("sealed run unlocked: %+v %v", r, err)
	}
}

func TestAIStaleRunsFailOnOpen(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	now := time.Now()
	old, _ := s.CreateAIRun(NewAIRun{OwnerHash: testOwner, Created: now.Add(-11 * time.Minute), Prompt: "p"})
	young, _ := s.CreateAIRun(NewAIRun{OwnerHash: testOwner, Created: now.Add(-2 * time.Minute), Prompt: "p"})
	done, _ := s.CreateAIRun(NewAIRun{OwnerHash: testOwner, Created: now.Add(-time.Hour), Prompt: "p"})
	if _, err := s.UpdateAIRun(done.ID, AIRunUpdate{OwnerHash: testOwner, Status: AISucceeded}, now); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s = openTest(t, dir)
	for id, want := range map[int64]string{old.ID: AIFailed, young.ID: AIRunning, done.ID: AISucceeded} {
		r, err := s.AIRun(id, false)
		if err != nil || r.Status != want {
			t.Fatalf("run %d: %+v %v, want %s", id, r, err, want)
		}
		if id == old.ID && (r.Error != "interrupted" || r.Finished == nil) {
			t.Fatalf("stale run: %+v", r)
		}
	}
}

func TestAIRetention(t *testing.T) {
	s := openTest(t, t.TempDir())
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, utc)
	st := s.Settings()
	st.RetentionDays[KindHTTP] = 7
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, ago := range []time.Duration{40 * 24 * time.Hour, 22 * 24 * time.Hour, time.Hour} {
		r, _ := s.CreateAIRun(NewAIRun{OwnerHash: testOwner, Created: now.Add(-ago), Prompt: "p"})
		if _, err := s.UpdateAIRun(r.ID, AIRunUpdate{OwnerHash: testOwner, AppendSteps: steps("x"), Status: AISucceeded}, now); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.ID)
	}
	for _, ago := range []time.Duration{91 * 24 * time.Hour, 10 * 24 * time.Hour} {
		if _, err := s.LogAICall(AICall{TS: now.Add(-ago).UnixMilli(), Route: "GET /v1/status", Status: 200}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Prune(now); err != nil {
		t.Fatal(err)
	}
	// 40 days: older than 7 days and last month: gone. 22 days (Nov 3): older
	// than 7 days but this month, kept for the token cap.
	if _, err := s.AIRun(ids[0], false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old run kept: %v", err)
	}
	for _, id := range ids[1:] {
		if _, err := s.AIRun(id, false); err != nil {
			t.Fatalf("run %d: %v", id, err)
		}
	}
	var n int
	_ = s.meta.QueryRow(`SELECT COUNT(*) FROM ai_run_steps WHERE run_id=?`, ids[0]).Scan(&n)
	if n != 0 {
		t.Fatal("steps of a pruned run kept")
	}
	calls, _, err := s.AICalls(AICallQuery{})
	if err != nil || len(calls) != 1 || calls[0].TS != now.Add(-10*24*time.Hour).UnixMilli() {
		t.Fatalf("calls after prune: %+v %v", calls, err)
	}
}

func TestAICallLogQuery(t *testing.T) {
	s := openTest(t, t.TempDir())
	long := make([]byte, 3000)
	for i := range long {
		long[i] = 'q'
	}
	for i := range 5 {
		c := AICall{TS: int64(1000 + i), Client: map[bool]string{true: "a", false: "b"}[i%2 == 0], Route: "GET /v1/status", Query: string(long)}
		if i == 4 {
			c.RunID = i64(7)
		}
		id, err := s.LogAICall(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.FinishAICall(id, 200, 42, 3); err != nil {
			t.Fatal(err)
		}
	}
	got, next, err := s.AICalls(AICallQuery{Client: "a", Limit: 2})
	if err != nil || len(got) != 2 || next == nil || got[0].TS != 1004 || got[0].RunID == nil || *got[0].RunID != 7 ||
		len(got[0].Query) != 1024 || got[0].Status != 200 || got[0].Bytes != 42 {
		t.Fatalf("page 1: %+v %v", got, err)
	}
	got, next, err = s.AICalls(AICallQuery{Client: "a", Limit: 2, After: next})
	if err != nil || len(got) != 1 || next != nil || got[0].TS != 1000 {
		t.Fatalf("page 2: %+v %v", got, err)
	}
	if got, _, _ := s.AICalls(AICallQuery{From: 1001, To: 1003}); len(got) != 2 {
		t.Fatalf("range: %+v", got)
	}
}

// A meta.db from before the AI tables gains them on open.
func TestMetaDBGainsAITables(t *testing.T) {
	dir := t.TempDir()
	sd := filepath.Join(dir, "store")
	if err := os.MkdirAll(sd, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(sd, "meta.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
		INSERT INTO settings(k,v) VALUES('store','{"disk_cap_bytes":5,"conversation_search":true}')`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	s := openTest(t, dir)
	if st := s.Settings(); st.DiskCapBytes != 5 || !st.ConversationSearch || st.AIAccess || st.AIContent || st.AIMonthlyTokenCap != 0 {
		t.Fatalf("settings: %+v", st)
	}
	if _, err := s.CreateAIRun(NewAIRun{OwnerHash: testOwner, Created: time.Now(), Prompt: "p"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LogAICall(AICall{TS: 1}); err != nil {
		t.Fatal(err)
	}
}

// Chats: a follow-up joins the thread of the run it names (any run of
// it); the list is by newest run; a sealed first run hides its title.
func TestAIThreads(t *testing.T) {
	s := openTest(t, t.TempDir())
	now := time.Now()
	create := func(n NewAIRun) AIRunSummary {
		t.Helper()
		n.Created = now
		if n.Trigger == "" {
			n.Trigger = "app"
		}
		r, err := s.CreateAIRun(n)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	follow := func(n NewAIRun, chat int64) AIRunSummary {
		t.Helper()
		r := create(n)
		th, err := s.AttachAIRun(chat, r.ID, now)
		if err != nil {
			t.Fatal(err)
		}
		r.ThreadID = th
		return r
	}
	finish := func(id int64, title string) {
		t.Helper()
		if _, err := s.UpdateAIRun(id, AIRunUpdate{OwnerHash: testOwner, Status: AISucceeded, Result: json.RawMessage(`{"title":"` + title + `"}`)}, now); err != nil {
			t.Fatal(err)
		}
	}
	a := create(NewAIRun{OwnerHash: testOwner, Prompt: "first  question\nwith lines"})
	if a.ThreadID != a.ID {
		t.Fatalf("new chat: %+v", a)
	}
	finish(a.ID, "Chat A")
	b := create(NewAIRun{OwnerHash: testOwner, Prompt: "secret question", Sealed: true})
	finish(b.ID, "secret title")
	a2 := follow(NewAIRun{OwnerHash: testOwner, Prompt: "follow-up"}, a.ID)
	a3 := follow(NewAIRun{OwnerHash: testOwner, Prompt: "follow-up 2", Sealed: true}, a2.ID) // names a follow-up: same thread
	if a2.ThreadID != a.ID || a3.ThreadID != a.ID {
		t.Fatalf("follow-ups: %+v %+v", a2, a3)
	}
	if th, err := s.AttachAIRun(a.ID, a3.ID, now); err != nil || th != a.ID {
		t.Fatalf("attach again: %d %v", th, err)
	}
	if _, err := s.AttachAIRun(999, a3.ID, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown chat: %v", err)
	}
	if _, err := s.AttachAIRun(a.ID, 999, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown run: %v", err)
	}
	// Who may join: an app run, young, alone in its own chat.
	cli := create(NewAIRun{OwnerHash: testOwner, Prompt: "from a terminal", Trigger: "cli"})
	if _, err := s.AttachAIRun(a.ID, cli.ID, now); !errors.Is(err, ErrNotAttachable) {
		t.Fatalf("cli run: %v", err)
	}
	if _, err := s.AttachAIRun(a.ID, b.ID, now.Add(AttachMaxAge+time.Second)); !errors.Is(err, ErrNotAttachable) {
		t.Fatalf("old run: %v", err)
	}
	if _, err := s.AttachAIRun(b.ID, a2.ID, now); !errors.Is(err, ErrNotAttachable) {
		t.Fatalf("run of another chat: %v", err)
	}
	if _, err := s.AttachAIRun(b.ID, a.ID, now); !errors.Is(err, ErrNotAttachable) {
		t.Fatalf("first run of a chat with follow-ups: %v", err)
	}
	if _, err := s.meta.Exec(`DELETE FROM ai_runs WHERE id=?`, cli.ID); err != nil {
		t.Fatal(err)
	}
	if r, err := s.AIRun(a3.ID, false); err != nil || r.ThreadID != a.ID {
		t.Fatalf("summary thread: %+v %v", r, err)
	}

	list, next, err := s.AIThreads(Query{Limit: 10})
	if err != nil || next != nil || len(list) != 2 {
		t.Fatalf("threads: %+v %v %v", list, next, err)
	}
	ta, tb := list[0], list[1]
	if ta.ID != a.ID || ta.LastRun != a3.ID || ta.Runs != 3 || ta.SealedRuns != 1 || ta.Title != "Chat A" ||
		ta.Prompt != "first question with lines" || ta.Sealed || ta.Status != AIRunning {
		t.Fatalf("chat a: %+v", ta)
	}
	if tb.ID != b.ID || tb.Title != "" || tb.Prompt != "" || !tb.Sealed || tb.Runs != 1 || tb.Status != AISucceeded {
		t.Fatalf("sealed chat: %+v", tb)
	}
	p1, next, err := s.AIThreads(Query{Limit: 1})
	if err != nil || len(p1) != 1 || next == nil || p1[0].ID != a.ID {
		t.Fatalf("page 1: %+v %v %v", p1, next, err)
	}
	p2, next, err := s.AIThreads(Query{Limit: 1, After: next})
	if err != nil || len(p2) != 1 || p2[0].ID != b.ID {
		t.Fatalf("page 2: %+v %v %v", p2, next, err)
	}
	if p3, _, err := s.AIThreads(Query{Limit: 1, After: next}); err != nil || len(p3) != 0 {
		t.Fatalf("page 3: %+v %v", p3, err)
	}

	// The runs of a thread, from any of its runs, oldest first.
	for _, id := range []int64{a.ID, a2.ID, a3.ID} {
		th, runs, err := s.AIThreadRuns(id, true)
		if err != nil || th != a.ID || len(runs) != 3 || runs[0].ID != a.ID || runs[2].ID != a3.ID ||
			runs[1].Prompt != "follow-up" || runs[2].Prompt != "follow-up 2" {
			t.Fatalf("thread of %d: %d %+v %v", id, th, runs, err)
		}
	}
	if _, _, err := s.AIThreadRuns(999, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing thread: %v", err)
	}
	// A thread whose first run was pruned is still found by its id.
	if _, err := s.meta.Exec(`DELETE FROM ai_runs WHERE id=?`, a.ID); err != nil {
		t.Fatal(err)
	}
	if th, runs, err := s.AIThreadRuns(a.ID, false); err != nil || th != a.ID || len(runs) != 2 {
		t.Fatalf("pruned first run: %d %+v %v", th, runs, err)
	}
	if list, _, _ := s.AIThreads(Query{}); len(list) != 2 || list[0].ID != a.ID || list[0].Prompt != "follow-up" {
		t.Fatalf("threads after prune: %+v", list)
	}
}

// A meta.db with runs from before chats gains thread_id on open: each old
// run is its own chat, and a follow-up can join it.
func TestMetaDBGainsAIThreadID(t *testing.T) {
	dir := t.TempDir()
	sd := filepath.Join(dir, "store")
	if err := os.MkdirAll(sd, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(sd, "meta.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE ai_runs (
  id INTEGER PRIMARY KEY,
  created INTEGER NOT NULL, finished INTEGER,
  status TEXT NOT NULL, trigger TEXT NOT NULL, client TEXT NOT NULL, model TEXT NOT NULL,
  sealed INTEGER NOT NULL,
  prompt_key TEXT NOT NULL DEFAULT '', prompt BLOB,
  result_key TEXT NOT NULL DEFAULT '', result BLOB,
  title TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '',
  input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0
);
INSERT INTO ai_runs(id,created,status,trigger,client,model,sealed,prompt,title) VALUES
  (1,1000,'succeeded','app','greywatch-run','m',0,'"old one"','Old one'),
  (2,2000,'failed','cli','greywatch-run','m',0,'"old two"','');`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	s := openTest(t, dir)
	list, _, err := s.AIThreads(Query{})
	if err != nil || len(list) != 2 || list[0].ID != 2 || list[1].ID != 1 || list[1].Title != "Old one" || list[0].Prompt != "old two" {
		t.Fatalf("old runs as chats: %+v %v", list, err)
	}
	runs, _, err := s.AIRuns(Query{})
	if err != nil || len(runs) != 2 || runs[0].ThreadID != 2 || runs[1].ThreadID != 1 {
		t.Fatalf("old runs: %+v %v", runs, err)
	}
	f, err := s.CreateAIRun(NewAIRun{OwnerHash: testOwner, Created: time.Now(), Trigger: "app", Prompt: "more"})
	if err != nil {
		t.Fatal(err)
	}
	if th, err := s.AttachAIRun(1, f.ID, time.Now()); err != nil || th != 1 {
		t.Fatalf("follow-up on an old run: %d %v", th, err)
	}
	if th, rr, err := s.AIThreadRuns(1, true); err != nil || th != 1 || len(rr) != 2 || rr[0].Prompt != "old one" || rr[1].Prompt != "more" {
		t.Fatalf("old thread: %+v %v", rr, err)
	}
	// Opening again keeps the column and the index.
	_ = s.Close()
	s = openTest(t, dir)
	var n int
	if err := s.meta.QueryRow(`SELECT COUNT(*) FROM pragma_index_list('ai_runs') WHERE name='ai_runs_thread'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("index: %d %v", n, err)
	}
	// owner_hash too: an old run has none, so it
	// cannot be updated; the new run's owner can update it.
	if _, err := s.UpdateAIRun(2, AIRunUpdate{OwnerHash: testOwner, Status: AISucceeded}, time.Now()); !errors.Is(err, ErrNotRunOwner) && !errors.Is(err, ErrRunFinished) {
		t.Fatalf("old run update: %v", err)
	}
	if _, err := s.UpdateAIRun(f.ID, AIRunUpdate{OwnerHash: testOwner, Status: AISucceeded}, time.Now()); err != nil {
		t.Fatalf("new run update after reopen: %v", err)
	}
}

// testOwner is the owner hash the tests' runs are created and updated with.
const testOwner = "test-owner"

// Only the helper that created a run may update it;
// a run with no owner (from before owner_hash) cannot be
// updated.
func TestUpdateAIRunNeedsOwner(t *testing.T) {
	s := openTest(t, t.TempDir())
	now := time.Now()
	run, err := s.CreateAIRun(NewAIRun{OwnerHash: RunTokenHash("token-a"), Created: now, Trigger: "cli", Client: "c", Model: "m", Prompt: "p"})
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{"", RunTokenHash("token-b")} {
		if _, err := s.UpdateAIRun(run.ID, AIRunUpdate{OwnerHash: owner, Status: AISucceeded}, now); !errors.Is(err, ErrNotRunOwner) {
			t.Fatalf("owner %q: %v, want ErrNotRunOwner", owner, err)
		}
	}
	if st, err := s.UpdateAIRun(run.ID, AIRunUpdate{OwnerHash: RunTokenHash("token-a"), Status: AISucceeded}, now); err != nil || st != AISucceeded {
		t.Fatalf("the owner's update: %s %v", st, err)
	}
	old, err := s.CreateAIRun(NewAIRun{Created: now, Trigger: "cli", Client: "c", Model: "m", Prompt: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateAIRun(old.ID, AIRunUpdate{Status: AISucceeded}, now); !errors.Is(err, ErrNotRunOwner) {
		t.Fatalf("a run without owner: %v, want ErrNotRunOwner", err)
	}
	if RunTokenHash("") != "" || RunTokenHash("x") == "x" {
		t.Fatal("RunTokenHash")
	}
}
