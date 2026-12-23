package store

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
)

// TestTimelinePerf times the session timeline and Home. Off by default:
//
//	GW_PERF_DIR=/tmp/x go test ./internal/local/store -run TestTimelinePerf -v
//
// uses the 7-day store of TestProcessesPerf (built when missing) and adds a
// 1-hour Claude Code session with ~2k processes, ~5k file events, ~500
// connections and ~300 LLM calls. GW_PERF_STORE=<a copy of a real store>
// times the largest agent session of the last 24 hours and Home there
// (without content: the copy's key is not available).
func TestTimelinePerf(t *testing.T) {
	dir, real := os.Getenv("GW_PERF_DIR"), os.Getenv("GW_PERF_STORE")
	if dir == "" && real == "" {
		t.Skip("set GW_PERF_DIR or GW_PERF_STORE")
	}
	median := func(fn func() error) time.Duration {
		var ds []time.Duration
		for i := 0; i < 7; i++ {
			start := time.Now()
			if err := fn(); err != nil {
				t.Fatal(err)
			}
			ds = append(ds, time.Since(start))
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		return ds[len(ds)/2].Round(100 * time.Microsecond)
	}
	var s *Store
	var now time.Time
	root := "boot-tl:77777:1"
	if real != "" {
		k, err := seal.LoadOrCreateFileKey(filepath.Join(t.TempDir(), "k"))
		if err != nil {
			t.Fatal(err)
		}
		if s, err = Open(real, Options{Keys: seal.NewKeyring(k)}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		start := time.Now()
		for !s.hostsReady.Load() {
			time.Sleep(10 * time.Millisecond)
		}
		t.Logf("real store: first-seen backfill on open %v", time.Since(start).Round(time.Millisecond))
		ts, err := s.LastEventTS()
		if err != nil {
			t.Fatal(err)
		}
		now = time.UnixMilli(ts)
		rows, _, _, err := s.Sessions(SessionQuery{ListQuery: ListQuery{From: now.Add(-24 * time.Hour).UnixMilli(), To: now.UnixMilli(), Sort: "llm_calls"}})
		if err != nil || len(rows) == 0 {
			t.Fatalf("no agent session in the last 24h: %v", err)
		}
		root = rows[0].Session
		t.Logf("real store: session %s (%s) llm=%d processes=%d changes=%d", root, rows[0].AgentName, rows[0].LLMCalls, rows[0].Processes, rows[0].Changes)
	} else {
		k, err := seal.LoadOrCreateFileKey(filepath.Join(dir, "k"))
		if err != nil {
			t.Fatal(err)
		}
		if s, err = Open(filepath.Join(dir, "store"), Options{Keys: seal.NewKeyring(k), Location: time.UTC}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		now = time.Date(2026, 11, 25, 23, 0, 0, 0, time.UTC)
		if days, _ := s.Days(); len(days) == 0 {
			for d := 6; d >= 0; d-- {
				seedPerfDay(t, s, now.AddDate(0, 0, -d), d)
			}
		}
		if ids, _ := s.identityNodes([]string{"2026-11-25"}, []string{root}); len(ids) == 0 {
			start := time.Now()
			seedTimelineSession(t, s, root, now.Add(-time.Hour))
			t.Logf("seeded the timeline session in %v", time.Since(start).Round(time.Millisecond))
		}
	}
	from, to := now.Add(-time.Hour).UnixMilli(), now.UnixMilli()
	if real != "" {
		from = now.Add(-24 * time.Hour).UnixMilli()
	}
	var p *TimelinePage
	tm := median(func() (err error) { p, err = s.Timeline(root, TimelineQuery{From: from, To: to}); return })
	items, folds := 0, 0
	for _, st := range p.Steps {
		items += len(st.Items)
		folds += len(st.Folds)
	}
	t.Logf("timeline first page (50 steps, metadata): %v; total_steps=%d items=%d folds=%d", tm, p.TotalSteps, items, folds)
	if real == "" {
		tc := median(func() (err error) {
			p, err = s.Timeline(root, TimelineQuery{From: from, To: to, Content: true})
			return
		})
		tl := median(func() (err error) {
			_, err = s.Timeline(root, TimelineQuery{From: from, To: to, Offset: p.TotalSteps - 50})
			return
		})
		t.Logf("timeline first page with content: %v; last page: %v", tc, tl)
	}
	alive := func(string) (bool, bool) { return true, true }
	for _, r := range []struct {
		name string
		from int64
	}{{"1h", now.Add(-time.Hour).UnixMilli()}, {"24h", now.Add(-24 * time.Hour).UnixMilli()}} {
		var h *Home
		th := median(func() (err error) {
			h, err = s.Home(context.Background(), r.from, now.UnixMilli(), alive, now.UnixMilli())
			return
		})
		t.Logf("home %s: %v; sessions=%d running=%d attention=%d new_destinations=%d", r.name, th, h.Totals.Sessions, len(h.Running), len(h.Attention), len(h.NewDestinations))
	}
	if real == "" {
		tb := median(func() error { return s.BackfillHosts() })
		t.Logf("hosts_seen backfill of 7 days: %v", tb)
	}
}

// seedTimelineSession writes a 1-hour Claude Code session from start: 300
// Bash-tool shells with ~6 children each (~2k processes, most exited),
// ~5k file events (sources, a build folder, the agent's own state, a few
// sensitive reads), ~500 connections to 30 hosts and 300 LLM calls with
// sealed turns.
func seedTimelineSession(t *testing.T, s *Store, root string, start time.Time) {
	t.Helper()
	rng := rand.New(rand.NewSource(77))
	at := func(ms int64) time.Time { return start.Add(time.Duration(ms) * time.Millisecond) }
	span := int64(time.Hour / time.Millisecond)
	b := &Batch{Procs: []ProcRow{{
		Session: root, TS: start.UnixMilli(), PID: 77777, UID: 501, Path: "/Users/u/.local/share/claude/versions/2.1.0",
		Args: []string{"claude", "--resume"}, Signature: procinfo.SigSigned, Started: true,
	}}}
	var members []string
	pid := 80000
	for i := 0; i < 300; i++ {
		ts := int64(i) * span / 300
		sh := fmt.Sprintf("boot-tl:%d:1", pid)
		pid++
		b.Procs = append(b.Procs, ProcRow{
			Session: sh, ParentSession: root, TS: at(ts).UnixMilli(), PID: pid, UID: 501, Path: "/bin/zsh",
			Args: []string{"/bin/zsh", "-c", fmt.Sprintf("source /Users/u/.claude/shell-snapshots/snapshot-zsh-1.sh && npm test -- %d", i)}, Started: true,
		})
		members = append(members, sh)
		for j := 0; j < 6; j++ {
			c := fmt.Sprintf("boot-tl:%d:1", pid)
			pid++
			cts := ts + int64(j*100)
			b.Procs = append(b.Procs, ProcRow{
				Session: c, ParentSession: sh, TS: at(cts).UnixMilli(), PID: pid, UID: 501, Path: "/usr/local/bin/node",
				Args: []string{"node", "jest", "--shard", fmt.Sprint(j)}, Started: true,
			})
			b.Procs = append(b.Procs, procinfo.Exit(c, 501, pid, at(cts+2000).UnixMilli()))
			members = append(members, c)
		}
		b.Procs = append(b.Procs, procinfo.Exit(sh, 501, pid, at(ts+3000).UnixMilli()))
	}
	mustWrite(t, s, b)
	b = &Batch{}
	ops := []string{"write", "create", "rename", "unlink", "write", "open"}
	for i := 0; i < 5000; i++ {
		sess := members[rng.Intn(len(members))]
		ts := rng.Int63n(span)
		var p string
		switch r := rng.Intn(10); {
		case r < 6:
			p = fmt.Sprintf("/Users/u/proj/src/m%d/f%d.ts", rng.Intn(40), rng.Intn(30))
		case r < 9:
			p = fmt.Sprintf("/Users/u/proj/dist/c%d.js", rng.Intn(400))
		default:
			sess = root
			p = fmt.Sprintf("/Users/u/.claude/projects/p/%d.jsonl", rng.Intn(20))
		}
		op := ops[rng.Intn(len(ops))]
		sens := false
		if i%250 == 0 {
			op, sens, p = "open", true, "/Users/u/.aws/credentials"
		}
		b.Fs = append(b.Fs, fsEv(at(ts), sess, op, p, sens))
	}
	for c := 0; c < 500; c++ {
		sess := members[rng.Intn(len(members))]
		ts := rng.Int63n(span)
		host := fmt.Sprintf("h%d.example.com", rng.Intn(30))
		for f, ph := range []string{"open", "close"} {
			r := netEv(at(ts+int64(f)*1000), sess, fmt.Sprintf("tl-c%d", c), host, "10.1.0.1", int64(f*500), int64(f*900))
			r.Phase = ph
			if f == 1 {
				r.DurationMs = 1000
			}
			b.Net = append(b.Net, r)
		}
	}
	for i := 0; i < 300; i++ {
		turns, _ := json.Marshal([]map[string]any{
			{"role": "user", "text": "", "tools": []map[string]any{{"result": fmt.Sprintf("PASS test %d\n%0400d", i, 0)}}},
			{"role": "user", "text": fmt.Sprintf("now fix test %d", i)},
			{"role": "assistant", "text": fmt.Sprintf("Running test %d. %0600d", i, 0), "tools": []map[string]any{
				{"name": "Bash", "input": fmt.Sprintf(`{"command":"npm test -- %d"}`, i)},
			}},
		})
		b.HTTP = append(b.HTTP, httpEv(at(int64(i)*span/300+500), root, "api.anthropic.com", &DissectedRow{
			Provider: "anthropic", ConversationID: "tl-conv", Model: "claude-x", InputTokens: 1000, OutputTokens: 200,
			ToolNames: []string{"Bash", "Read", "Edit"}, Turns: turns,
		}))
	}
	mustWrite(t, s, b)
	if err := s.NoteHosts(b); err != nil {
		t.Fatal(err)
	}
}
