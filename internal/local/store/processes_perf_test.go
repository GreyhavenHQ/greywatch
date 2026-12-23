package store

import (
	"context"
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

// TestProcessesPerf times the Processes, Destinations, Summary and Process
// queries. Off by default:
//
//	GW_PERF_DIR=/tmp/x go test ./internal/local/store -run TestProcessesPerf -v
//
// builds (once) a 7-day store with ~100k net events per day in GW_PERF_DIR.
// GW_PERF_STORE=<dir with days/> times a copy of a real store instead
// (counts and timings only are printed).
func TestProcessesPerf(t *testing.T) {
	dir, real := os.Getenv("GW_PERF_DIR"), os.Getenv("GW_PERF_STORE")
	if dir == "" && real == "" {
		t.Skip("set GW_PERF_DIR or GW_PERF_STORE")
	}
	var s *Store
	var now time.Time
	if real != "" {
		k, err := seal.LoadOrCreateFileKey(filepath.Join(t.TempDir(), "k"))
		if err != nil {
			t.Fatal(err)
		}
		if s, err = Open(real, Options{Keys: seal.NewKeyring(k)}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		ts, err := s.LastEventTS()
		if err != nil {
			t.Fatal(err)
		}
		now = time.UnixMilli(ts)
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
			start := time.Now()
			for d := 6; d >= 0; d-- {
				seedPerfDay(t, s, now.AddDate(0, 0, -d), d)
			}
			t.Logf("seeded 7 days in %v", time.Since(start).Round(time.Millisecond))
		}
	}
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	ranges := []struct {
		name     string
		from, to int64
	}{
		{"1h", now.Add(-time.Hour).UnixMilli(), now.UnixMilli()},
		{"24h", now.Add(-24 * time.Hour).UnixMilli(), now.UnixMilli()},
		{"today", day.UnixMilli(), now.UnixMilli()},
		{"week", now.AddDate(0, 0, -7).UnixMilli(), now.UnixMilli()},
	}
	median := func(fn func() error) time.Duration {
		var ds []time.Duration
		for i := 0; i < 5; i++ {
			start := time.Now()
			if err := fn(); err != nil {
				t.Fatal(err)
			}
			ds = append(ds, time.Since(start))
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		return ds[len(ds)/2].Round(100 * time.Microsecond)
	}
	for _, r := range ranges {
		var rows []ProcessRow
		var total, dtotal int
		var sum SummaryCounts
		tp := median(func() (err error) { rows, total, err = s.Processes(ListQuery{From: r.from, To: r.to}); return })
		tq := median(func() (err error) { _, _, err = s.Processes(ListQuery{From: r.from, To: r.to, Q: "node"}); return })
		td := median(func() (err error) { _, dtotal, err = s.Destinations(ListQuery{From: r.from, To: r.to}); return })
		ts := median(func() (err error) { sum, err = s.Summary(context.Background(), r.from, r.to, nil, 0); return })
		var tdet time.Duration
		if len(rows) > 0 {
			tdet = median(func() error { _, err := s.Process(rows[0].Session, r.from, r.to, ""); return err })
		}
		t.Logf("%-5s processes=%d (%v, q %v) destinations=%d (%v) summary flows=%d sensitive=%d (%v) detail %v",
			r.name, total, tp, tq, dtotal, td, sum.Flows, sum.Sensitive, ts, tdet)
		var srows []SessionRow
		var stotal int
		alive := func(string) (bool, bool) { return true, true }
		tsl := median(func() (err error) {
			srows, stotal, _, err = s.Sessions(SessionQuery{ListQuery: ListQuery{From: r.from, To: r.to}, Alive: alive})
			return
		})
		var tsd time.Duration
		var tree, cmds int
		if len(srows) > 0 {
			tsd = median(func() error {
				d, err := s.Session(srows[0].Session, SessionQuery{ListQuery: ListQuery{From: r.from, To: r.to}, Alive: alive})
				if err == nil {
					tree, cmds = len(d.Tree), int(d.Row.Commands)
				}
				return err
			})
		}
		t.Logf("%-5s sessions=%d (%v) detail tree=%d commands=%d (%v) summary agent_sessions=%d",
			r.name, stotal, tsl, tree, cmds, tsd, sum.AgentSessions)
	}
	if real == "" { // a re-tag rewrites the store: not on a copy the user gave
		start := time.Now()
		if err := s.retagAll(s.agents()); err != nil {
			t.Fatal(err)
		}
		t.Logf("re-tag of all days: %v", time.Since(start).Round(time.Millisecond))
	}
}

// seedPerfDay writes one day: ~2000 sessions, ~30k connections with open,
// update and close frames (~100k net events), 20k fs events, 10k http
// requests (2k dissected) and the identities.
func seedPerfDay(t *testing.T, s *Store, now time.Time, seed int) {
	t.Helper()
	rng := rand.New(rand.NewSource(int64(seed)))
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	span := now.Sub(day)
	if span > 24*time.Hour || span <= 0 {
		span = 24 * time.Hour
	}
	at := func() time.Time { return day.Add(time.Duration(rng.Int63n(int64(span)))) }
	const sessions = 2000
	sess := func(i int) string { return fmt.Sprintf("boot-%d:%d:%d", seed, 1000+i, i) }
	domains := make([]string, 300)
	for i := range domains {
		domains[i] = fmt.Sprintf("host%d.example.com", i)
	}
	var b Batch
	flush := func() {
		if err := s.Write(&b); err != nil {
			t.Fatal(err)
		}
		b = Batch{}
	}
	// Agent sessions: four Claude Code roots a day; every tenth session of
	// the activity below is in one of their trees, and 18k short commands
	// (half under the agents, half under a shell; most with an exit) make
	// ~20k identity rows a day.
	const agentRoots = 4
	agent := func(i int) string { return fmt.Sprintf("boot-%d:%d:a%d", seed, 90000+i, i) }
	for i := 0; i < agentRoots; i++ {
		b.Procs = append(b.Procs, ProcRow{
			Session: agent(i), TS: ms(day.Add(time.Duration(i) * time.Hour)), PID: 90000 + i, UID: 501,
			Path: "/Users/u/.local/share/claude/versions/2.1.0", Args: []string{"claude"}, Signature: procinfo.SigSigned, Started: true,
		})
	}
	for i := 0; i < sessions; i++ {
		p := ProcRow{
			Session: sess(i), TS: ms(day), PID: 1000 + i, UID: 501, Path: fmt.Sprintf("/usr/local/bin/tool%d", i%150),
			Args: []string{fmt.Sprintf("tool%d", i%150), "--flag", fmt.Sprint(i)}, Signature: procinfo.SigSigned, Started: i%3 == 0,
		}
		if i%10 == 1 {
			p.ParentSession = agent(i % agentRoots)
		}
		b.Procs = append(b.Procs, p)
	}
	for i := 0; i < 18000; i++ {
		ts := at()
		cs := fmt.Sprintf("boot-%d:%d:c%d", seed, 100000+i, i)
		p := ProcRow{Session: cs, TS: ms(ts), PID: 100000 + i, UID: 501, Path: "/usr/bin/git", Args: []string{"git", "status"}, Started: true}
		if i%2 == 0 {
			p.ParentSession = agent(i % agentRoots)
		} else {
			p.ParentSession = "boot-shell:1:1"
		}
		b.Procs = append(b.Procs, p)
		if i%5 != 0 {
			b.Procs = append(b.Procs, procinfo.Exit(cs, 501, p.PID, ms(ts.Add(time.Second))))
		}
		if len(b.Procs) >= 5000 {
			flush()
		}
	}
	for c := 0; c < 30000; c++ {
		sn := sess(rng.Intn(sessions/4) * 4 % sessions) // a quarter of the sessions have flows
		if c%7 == 0 {
			sn = sess(rng.Intn(sessions))
		}
		dom, ip := domains[rng.Intn(len(domains))], fmt.Sprintf("10.0.%d.%d", rng.Intn(4), rng.Intn(250))
		if c%10 == 0 {
			dom = ""
		}
		t0 := at()
		frames := 2 + rng.Intn(3) // open, 0-2 updates, close
		for f := 0; f < frames; f++ {
			ph := "update"
			switch f {
			case 0:
				ph = "open"
			case frames - 1:
				ph = "close"
			}
			r := netEv(t0.Add(time.Duration(f)*30*time.Second), sn, fmt.Sprintf("c%d-%d", seed, c), dom, ip, int64(f*1000), int64(f*4000))
			r.Phase = ph
			b.Net = append(b.Net, r)
		}
		if len(b.Net) >= 5000 {
			flush()
		}
	}
	ops := []string{"write", "create", "rename", "unlink", "setattr", "open"}
	for i := 0; i < 20000; i++ {
		op := ops[rng.Intn(len(ops))]
		b.Fs = append(b.Fs, fsEv(at(), sess(rng.Intn(sessions)), op, fmt.Sprintf("/Users/u/p%d/f%d", rng.Intn(200), rng.Intn(5000)), op == "open"))
		if len(b.Fs) >= 5000 {
			flush()
		}
	}
	for i := 0; i < 10000; i++ {
		var dis *DissectedRow
		if i%5 == 0 {
			dis = &DissectedRow{Provider: "anthropic", ConversationID: fmt.Sprintf("conv-%d-%d", seed, i/10)}
		}
		b.HTTP = append(b.HTTP, httpEv(at(), sess(rng.Intn(sessions/4)*4%sessions), domains[rng.Intn(50)], dis))
		if len(b.HTTP) >= 2000 {
			flush()
		}
	}
	flush()
}
