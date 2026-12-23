package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
)

// stepLines renders a step's items and folds for comparison.
func stepLines(st TimelineStep) []string {
	var out []string
	for _, it := range st.Items {
		l := fmt.Sprintf("%s %s %s", it.Kind, it.Name, it.Detail)
		if it.Op != "" {
			l += " op=" + it.Op
		}
		if it.Result != "" {
			l += " result=" + it.Result
		}
		if it.Command {
			l += " command"
		}
		out = append(out, l)
	}
	for _, f := range st.Folds {
		out = append(out, fmt.Sprintf("fold %s %d %s", f.Kind, f.Count, f.Summary))
	}
	return out
}

func TestTimelineSteps(t *testing.T) { modes(t, testTimelineSteps) }

func testTimelineSteps(t *testing.T, raw bool) {
	dir := t.TempDir()
	s, t0 := sessionFixtureIn(t, dir)
	if raw {
		s = withoutRollups(t, s, dir)
	}
	at := func(m int) int64 { return ms(t0.Add(time.Duration(m) * time.Minute)) }
	q := TimelineQuery{From: ms(t0.Add(-time.Hour)), To: ms(t0.Add(time.Hour))}
	p, err := s.Timeline("b:2:1", q)
	if err != nil {
		t.Fatal(err)
	}
	if p.TotalSteps != 3 || len(p.Steps) != 3 || p.Next != "" {
		t.Fatalf("page %+v", p)
	}
	want := [][]string{
		{
			"command 2.1.0 claude --resume",
			"command zsh zsh -c source /Users/u/.claude/shell-snapshots/snapshot-zsh-1.sh && git commit command",
			"command sh sh -c security find-generic-password",
			"command security security find-generic-password",
			"command git git commit",
			"file git /repo/.git/index op=rename",
			"file git /repo/.git/index op=write",
			"sensitive 2.1.0 /Users/u/.ssh/id_rsa op=open",
			"sensitive git /Users/u/.ssh/id_ed25519 op=open",
			"connect git github.com:443",
			"flag 2.1.0 /Users/u/.ssh/id_rsa op=sensitive_read",
			"flag git /Users/u/.ssh/id_ed25519 op=sensitive_read",
		},
		{
			"connect 2.1.0 api.anthropic.com:443",
			"exit zsh ",
			"command curl curl https://evil.example",
			"connect curl evil.example:443 result=deny",
			"flag curl evil.example:443 op=net_deny",
			"file zsh /etc/hosts op=write result=deny",
			"flag zsh /etc/hosts op=fs_deny",
			"fold own 2 Claude Code state: /Users/u/ (2 files)",
		},
		{"flag 2.1.0 secret in prompt op=llm_flag"},
	}
	for i, st := range p.Steps {
		if got := stepLines(st); !reflect.DeepEqual(got, want[i]) {
			t.Errorf("step %d:\n got %q\nwant %q", i, got, want[i])
		}
	}
	s0, s1, s2 := p.Steps[0], p.Steps[1], p.Steps[2]
	if s0.Index != 0 || s0.Call != nil || s0.TS != at(1) || s0.EndTS != at(3) {
		t.Fatalf("step 0 %+v", s0)
	}
	c := s1.Call
	if s1.Index != 1 || c == nil || s1.TS != at(4) || s1.EndTS != at(7) || c.Day != day20 || c.Session != "b:2:1" || c.PID != 2 ||
		c.Name != "2.1.0" || c.Provider != "anthropic" || c.Model != "claude-x" || c.ConversationID != "conv-1" ||
		c.InputTokens != 10 || c.OutputTokens != 20 || c.ToolNames == nil || c.Prompt != "" || c.Tools != nil {
		t.Fatalf("step 1 %+v call %+v", s1, c)
	}
	if s2.Index != 2 || s2.Call.FlagLevel != 2 || s2.Call.FlagRuleLabel != "secret in prompt" || s2.EndTS != at(8) {
		t.Fatalf("step 2 %+v call %+v", s2, s2.Call)
	}
	if f := s1.Folds[0]; f.FirstTS != at(5) || f.LastTS != at(5) {
		t.Fatalf("own fold %+v", f)
	}
	if !s0.Items[1].Command || s0.Items[1].PID != 3 {
		t.Fatalf("command item %+v", s0.Items[1])
	}

	// Paging by steps.
	q.Limit = 2
	p, err = s.Timeline("b:2:1", q)
	if err != nil || len(p.Steps) != 2 || p.Next != "2" || p.TotalSteps != 3 {
		t.Fatalf("page 1 %+v %v", p, err)
	}
	q.Offset = 2
	p, err = s.Timeline("b:2:1", q)
	if err != nil || len(p.Steps) != 1 || p.Steps[0].Index != 2 || p.Next != "" {
		t.Fatalf("page 2 %+v %v", p, err)
	}
	q.Offset = 4
	if _, err := s.Timeline("b:2:1", q); !errors.Is(err, ErrBadCursor) {
		t.Fatalf("offset past the end: %v", err)
	}
	// A range after the first call: no step 0 (nothing before the call in
	// the range), the call at 8 only.
	p, err = s.Timeline("b:2:1", TimelineQuery{From: at(7) + 1, To: ms(t0.Add(time.Hour))})
	if err != nil || p.TotalSteps != 1 || p.Steps[0].Index != 1 || p.Steps[0].Call.Model != "claude-y" {
		t.Fatalf("narrow %+v %v", p, err)
	}
	for _, bad := range []string{"b:3:1", "b:99:1", ""} {
		if _, err := s.Timeline(bad, TimelineQuery{}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: %v", bad, err)
		}
	}
}

// Many file changes fold by folder, many connections to one host fold, the
// agent's own files always fold; a step lists at most 200 items.
func TestTimelineFolds(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	at := func(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }
	b := &Batch{
		Procs: []ProcRow{
			proc("b:2:1", "", t0, "/Users/u/.local/share/claude/versions/2.1.0", "claude"),
			proc("b:3:1", "b:2:1", at(1), "/bin/zsh", "zsh", "-c", "npm run build"),
		},
		HTTP: []HTTPRow{
			httpEv(at(2), "b:2:1", "api.anthropic.com", &DissectedRow{Provider: "anthropic", ConversationID: "c", Model: "m"}),
			httpEv(at(500), "b:2:1", "api.anthropic.com", &DissectedRow{Provider: "anthropic", ConversationID: "c", Model: "m"}),
		},
	}
	for i := 0; i < 30; i++ {
		b.Fs = append(b.Fs, fsEv(at(10+i), "b:3:1", "write", fmt.Sprintf("/p/dist/f%02d.js", i), false))
	}
	b.Fs = append(b.Fs, fsEv(at(40), "b:3:1", "write", "/p/dist/f00.js", false)) // the same file again
	for i := 0; i < 3; i++ {
		b.Fs = append(b.Fs, fsEv(at(50+i), "b:3:1", "write", fmt.Sprintf("/p/src/s%d.ts", i), false))
	}
	deny := fsEv(at(60), "b:3:1", "write", "/p/dist/blocked.js", false)
	deny.Result = "deny"
	b.Fs = append(b.Fs, deny,
		fsEv(at(61), "b:2:1", "write", "/Users/u/.claude/projects/p/1.jsonl", false),
		fsEv(at(62), "b:2:1", "write", "/Users/u/.claude/todos/t.json", false))
	for i := 0; i < 25; i++ {
		b.Net = append(b.Net, netEv(at(100+i), "b:3:1", fmt.Sprintf("cdn%d", i), "registry.npmjs.org", "1.2.3.4", 1, 1))
	}
	b.Net = append(b.Net, netEv(at(130), "b:3:1", "other", "github.com", "1.2.3.5", 1, 1))
	// After the second call: 210 connections to distinct hosts.
	for i := 0; i < 210; i++ {
		b.Net = append(b.Net, netEv(at(600+i), "b:3:1", fmt.Sprintf("h%d", i), fmt.Sprintf("h%d.example", i), "1.2.3.6", 1, 1))
	}
	mustWrite(t, s, b)
	p, err := s.Timeline("b:2:1", TimelineQuery{From: ms(t0.Add(-time.Hour)), To: ms(t0.Add(time.Hour))})
	if err != nil {
		t.Fatal(err)
	}
	if p.TotalSteps != 3 {
		t.Fatalf("steps %d", p.TotalSteps)
	}
	got := stepLines(p.Steps[1])
	want := []string{
		"file zsh /p/src/s0.ts op=write",
		"file zsh /p/src/s1.ts op=write",
		"file zsh /p/src/s2.ts op=write",
		"file zsh /p/dist/blocked.js op=write result=deny",
		"flag zsh /p/dist/blocked.js op=fs_deny",
		"connect zsh github.com:443",
		"fold file 30 /p/dist/ (30 files)",
		"fold own 2 Claude Code state: /Users/u/.claude/ (2 files)",
		"fold connect 25 registry.npmjs.org (25 connections)",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("step 1:\n got %q\nwant %q", got, want)
	}
	f := p.Steps[1].Folds[0]
	// The repeated write of f00 is one item: the first write.
	if f.FirstTS != ms(at(10)) || f.LastTS != ms(at(39)) {
		t.Fatalf("fold times %+v", f)
	}
	s2 := p.Steps[2]
	if len(s2.Items) != 200 || s2.More != 10 || len(s2.Folds) != 0 || s2.Items[0].Detail != "h0.example:443" {
		t.Fatalf("step 2: %d items, more %d, folds %+v", len(s2.Items), s2.More, s2.Folds)
	}
	// A page of one step reads that step's file changes only, and the
	// same: step 1 alone, and step 0 alone.
	for k := 0; k < 3; k++ {
		one, err := s.Timeline("b:2:1", TimelineQuery{From: ms(t0.Add(-time.Hour)), To: ms(t0.Add(time.Hour)), Offset: k, Limit: 1})
		if err != nil || len(one.Steps) != 1 || !reflect.DeepEqual(one.Steps[0], p.Steps[k]) {
			t.Fatalf("step %d alone: %+v %v", k, one, err)
		}
	}
}

// Without content no sealed field is read (a locked key does not matter);
// with content the locked key fails, and the unlocked key gives each call's
// prompt, reply and tools (results from the next call).
func TestTimelineContentGating(t *testing.T) {
	dir := t.TempDir()
	priv, pub, err := seal.GenerateBox()
	if err != nil {
		t.Fatal(err)
	}
	box, err := seal.NewBoxKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "store"), Options{Keys: seal.NewKeyring(box), Location: utc})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	t0 := day0()
	turns := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
	long := strings.Repeat("é", 4100)
	mustWrite(t, s, &Batch{
		Procs: []ProcRow{proc("b:2:1", "", t0, "/Users/u/.local/share/claude/versions/2.1.0", "claude")},
		HTTP: []HTTPRow{
			httpEv(t0.Add(time.Second), "b:2:1", "api.anthropic.com", &DissectedRow{
				Provider: "anthropic", ConversationID: "c", Model: "m", ToolNames: []string{"Bash", "Read"},
				Turns: turns([]map[string]any{
					{"role": "system", "text": "<system-reminder>x</system-reminder>", "collapsed": true},
					{"role": "user", "text": "please run the tests"},
					{"role": "assistant", "text": "Running them.", "tools": []map[string]any{
						{"name": "Bash", "input": `{"command":"go test ./..."}`},
						{"name": "Read", "input": `{"file_path":"/p/a.go"}`},
					}},
				}),
			}),
			httpEv(t0.Add(2*time.Second), "b:2:1", "api.anthropic.com", &DissectedRow{
				Provider: "anthropic", ConversationID: "c", Model: "m",
				Turns: turns([]map[string]any{
					{"role": "user", "text": "", "tools": []map[string]any{{"result": "ok  p 0.1s"}, {"result": "package p"}}},
					{"role": "assistant", "text": long},
				}),
			}),
		},
	})
	q := TimelineQuery{From: ms(t0.Add(-time.Hour)), To: ms(t0.Add(time.Hour))}
	p, err := s.Timeline("b:2:1", q)
	if err != nil {
		t.Fatalf("metadata with a locked key: %v", err)
	}
	if len(p.Steps) != 3 || p.Steps[1].Call.Prompt != "" || p.Steps[1].Call.Tools != nil ||
		!reflect.DeepEqual(p.Steps[1].Call.ToolNames, []string{"Bash", "Read"}) {
		t.Fatalf("metadata %+v", p.Steps)
	}
	q.Content = true
	if _, err := s.Timeline("b:2:1", q); !errors.Is(err, seal.ErrLocked) {
		t.Fatalf("content with a locked key: %v", err)
	}
	if err := box.Unlock(priv, time.Hour); err != nil {
		t.Fatal(err)
	}
	p, err = s.Timeline("b:2:1", q)
	if err != nil {
		t.Fatal(err)
	}
	c1, c2 := p.Steps[1].Call, p.Steps[2].Call
	wantTools := []TimelineTool{
		{Name: "Bash", Input: `{"command":"go test ./..."}`, Result: "ok  p 0.1s"},
		{Name: "Read", Input: `{"file_path":"/p/a.go"}`, Result: "package p"},
	}
	if c1.Prompt != "please run the tests" || c1.Reply != "Running them." || !reflect.DeepEqual(c1.Tools, wantTools) {
		t.Fatalf("call 1 %+v", c1)
	}
	if c2.Prompt != "" || c2.Tools != nil || c2.Reply != strings.Repeat("é", 4000)+"…" {
		t.Fatalf("call 2 prompt %q tools %+v reply %d chars", c2.Prompt, c2.Tools, len([]rune(c2.Reply)))
	}
	// Only the page's calls (and their next call) are opened: a page with
	// step 2 alone still reads.
	q.Offset = 2
	if p, err = s.Timeline("b:2:1", q); err != nil || len(p.Steps) != 1 || p.Steps[0].Call.Reply == "" {
		t.Fatalf("page 2 %+v %v", p, err)
	}
}

func TestCutText(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{{"abc", 3, "abc"}, {"abcd", 3, "abc…"}, {"ééé", 2, "éé…"}, {"", 2, ""}} {
		if got := cutText(c.in, c.n); got != c.want {
			t.Errorf("cutText(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
	if got := commonDir([]string{"/a/b/c.txt", "/a/b/d/e.txt", "/a/x.txt"}); got != "/a/" {
		t.Errorf("commonDir %q", got)
	}
}

// A subagent's or helper's call between a call and its continuation does
// not take the continuation's place (its tool results
// showed under the wrong tool call).
func TestContinuations(t *testing.T) {
	c := func(conv string, messages int) tlCall {
		return tlCall{TimelineCall: TimelineCall{ConversationID: conv}, messages: messages}
	}
	calls := []tlCall{
		c("s1", 10), // 0: the main thread asks for Bash
		c("s1", 2),  // 1: a subagent (same session id, short context)
		c("s1", 1),  // 2: a helper call (a title)
		c("s1", 12), // 3: the main thread's continuation (reply + tool result)
		c("s2", 4),  // 4: another conversation
		c("s1", 4),  // 5: the subagent's continuation
		c("", 3),    // 6: no conversation id
		c("s3", 0),  // 7: no message count: the next call
		c("s3", 0),  // 8
	}
	got := continuations(calls)
	want := map[int]int{0: 3, 1: 5, 2: 5, 7: 8}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("call %d: continuation %d, want %d (all %v)", k, got[k], v, got)
		}
	}
}
