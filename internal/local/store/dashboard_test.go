package store

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// The dashboard's parts of Home: the counts by kind add up to the totals'
// flags, the warnings are the red flags only, the lanes hold the range's
// activity, and the agent with red flags is first with its processes to
// review.
func TestHomeDashboard(t *testing.T) {
	s, t0 := sessionFixture(t)
	if err := s.BackfillHosts(); err != nil {
		t.Fatal(err)
	}
	at := func(m int) int64 { return ms(t0.Add(time.Duration(m) * time.Minute)) }
	from, to := ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour))
	alive := func(sess string) (bool, bool) { return sess == "b:2:1", true }
	h, err := s.Home(context.Background(), from, to, alive, at(30))
	if err != nil {
		t.Fatal(err)
	}
	wantCounts := HomeFlagCounts{NetDeny: 1, FsDeny: 1, LLM: 1, SensitiveRead: 2}
	if h.FlagCounts != wantCounts {
		t.Fatalf("flag counts\n got %+v\nwant %+v", h.FlagCounts, wantCounts)
	}
	c := h.FlagCounts
	if sum := c.red() + c.SensitiveRead + c.Outside + c.NotPQ; sum != h.Totals.Flags {
		t.Fatalf("counts add up to %d, the totals' flags are %d", sum, h.Totals.Flags)
	}
	var warn []string
	for _, f := range h.Warnings {
		warn = append(warn, fmt.Sprintf("%s %s root=%s step=%d", f.Kind, f.Name, f.Root, (f.StepTS-at(0))/60000))
	}
	wantWarn := []string{"llm_flag 2.1.0 root=b:2:1 step=8", "fs_deny zsh root=b:2:1 step=4", "net_deny curl root=b:2:1 step=4"}
	if !reflect.DeepEqual(warn, wantWarn) {
		t.Fatalf("warnings\n got %q\nwant %q", warn, wantWarn)
	}
	a := h.Activity
	if a.Start != from || a.End != to || len(a.Lanes.Calls) != homeBuckets || a.BucketMs != (to-from)/homeBuckets {
		t.Fatalf("activity grid %+v", a)
	}
	sum := func(xs []int) (n int) {
		for _, x := range xs {
			n += x
		}
		return n
	}
	got := []int{sum(a.Lanes.Calls), sum(a.Lanes.Commands), sum(a.Lanes.Files), sum(a.Lanes.Network), sum(a.Lanes.Flags)}
	// Network: each process's hosts (3 of Claude Code's tree, 1 of Codex's).
	if want := []int{2, 1, 2, 4, 5}; !reflect.DeepEqual(got, want) {
		t.Fatalf("lane sums %v, want %v", got, want)
	}
	if len(h.Agents) != 2 || h.Agents[0].Row.Session != "b:2:1" || h.Agents[1].Row.Session != "b:7:1" {
		t.Fatalf("agents %+v", h.Agents)
	}
	cc := h.Agents[0]
	if cc.Flags != wantCounts || sum(cc.Strip) != 8 || sum(cc.Marks) != 3 {
		t.Fatalf("card flags %+v strip %d marks %d", cc.Flags, sum(cc.Strip), sum(cc.Marks))
	}
	var review []string
	for _, p := range cc.Review {
		hosts := []string{}
		for _, x := range p.NewHosts {
			hosts = append(hosts, x.Host)
		}
		review = append(review, fmt.Sprintf("%s/%d %v red=%v step=%d hosts=%v changes=%d sens=%v", p.Name, p.PID, p.Kinds, p.Red, (p.StepTS-at(0))/60000, hosts, p.Changes, p.Sensitive))
	}
	wantReview := []string{
		"2.1.0/2 [llm_flag sensitive_read] red=true step=8 hosts=[api.anthropic.com] changes=2 sens=[/Users/u/.ssh/id_rsa]",
		"zsh/3 [fs_deny] red=true step=4 hosts=[] changes=1 sens=[]",
		"curl/5 [net_deny] red=true step=4 hosts=[evil.example] changes=0 sens=[]",
		"git/4 [sensitive_read] red=false step=3 hosts=[github.com] changes=1 sens=[/Users/u/.ssh/id_ed25519]",
	}
	if !reflect.DeepEqual(review, wantReview) {
		t.Fatalf("review\n got %q\nwant %q", review, wantReview)
	}
	// Codex: no flag; its ls reached a new host.
	if cx := h.Agents[1]; cx.Flags != (HomeFlagCounts{}) || len(cx.Review) != 1 || cx.Review[0].Name != "ls" || cx.Review[0].StepTS != 0 {
		t.Fatalf("codex card %+v", cx)
	}
	// The traffic: the agents' processes, and all of them (the login
	// shell's 1 byte to shell.example is not an agent's). The buckets add
	// up to the totals; the deny is red in the health strip, a new host
	// amber.
	traffic := func(x HomeTraffic) string {
		s := fmt.Sprintf("in=%d out=%d ai=%d new=%d other=%d hosts=%d/%d/%d |", x.BytesIn, x.BytesOut, x.AIBytes, x.NewBytes, x.OtherBytes, x.AIHosts, x.NewHosts, x.OtherHosts)
		for _, r := range x.TopHosts {
			s += fmt.Sprintf(" %s=%d", r.Name, r.BytesOut)
		}
		s += " |"
		for _, r := range x.TopProcs {
			s += fmt.Sprintf(" %s=%d", r.Name, r.BytesOut)
		}
		var in, out int64
		red, amber := 0, 0
		for i := range x.In {
			in, out = in+x.In[i], out+x.Out[i]
			switch x.Health[i] {
			case 2:
				red++
			case 1:
				amber++
			}
		}
		return s + fmt.Sprintf(" | buckets in=%d out=%d red=%d amber=%d", in, out, red, amber)
	}
	if got, want := traffic(h.Network.Agents), "in=2205 out=1105 ai=1000 new=105 other=0 hosts=1/3/0 | api.anthropic.com=1000 github.com=100 x.com=5 | b:2:1=1000 b:4:1=100 b:8:1=5 | buckets in=2205 out=1105 red=1 amber=2"; got != want {
		t.Fatalf("agents traffic\n got %s\nwant %s", got, want)
	}
	if got, want := traffic(h.Network.All), "in=2206 out=1106 ai=1000 new=106 other=0 hosts=1/4/0 | api.anthropic.com=1000 github.com=100 x.com=5 shell.example=1 | b:2:1=1000 b:4:1=100 b:8:1=5 b:1:1=1 | buckets in=2206 out=1106 red=1 amber=2"; got != want {
		t.Fatalf("all traffic\n got %s\nwant %s", got, want)
	}
	if top := h.Network.Agents.TopHosts[0]; !top.AI || !top.New {
		t.Fatalf("top host %+v", top)
	}
	// A range after everything: empty lanes of the same length, the
	// running session's card, no warning.
	h, err = s.Home(context.Background(), at(30), at(40), alive, at(40))
	if err != nil || len(h.Warnings) != 0 || len(h.Agents) != 1 || len(h.Activity.Lanes.Flags) != homeBuckets || sum(h.Activity.Lanes.Flags) != 0 {
		t.Fatalf("later %+v %v", h, err)
	}
}

// homeReview is the card's review row of the process named name.
func homeReview(t *testing.T, a HomeAgent, name string) HomeProc {
	t.Helper()
	for _, p := range a.Review {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no %s in the review of %s: %+v", name, a.Row.Session, a.Review)
	return HomeProc{}
}

// A new host that an agent's process and another process both reached:
// the process row shows the bytes that the process sent itself, not the
// host's total. And the agents' new hosts do not depend on the newest 20
// destinations of all processes.
func TestHomeDashboardNewHosts(t *testing.T) {
	s, t0 := sessionFixture(t)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	b := &Batch{Net: []NetRow{
		netEv(at(3), "b:4:1", "s1", "shared.example", "3.3.3.3", 5, 5),
		netEv(at(3), "b:1:1", "s2", "shared.example", "3.3.3.3", 10000, 1),
	}}
	for i := 0; i < 25; i++ {
		b.Net = append(b.Net, netEv(at(14), "b:1:1", fmt.Sprintf("o%d", i), fmt.Sprintf("other%d.example", i), "4.4.4.4", 1, 1))
	}
	mustWrite(t, s, b)
	if err := s.BackfillHosts(); err != nil {
		t.Fatal(err)
	}
	alive := func(sess string) (bool, bool) { return sess == "b:2:1", true }
	h, err := s.Home(context.Background(), ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour)), alive, ms(at(30)))
	if err != nil {
		t.Fatal(err)
	}
	git := homeReview(t, h.Agents[0], "git")
	if want := []HomeProcHost{{Host: "github.com", BytesOut: 100}, {Host: "shared.example", BytesOut: 5}}; !reflect.DeepEqual(git.NewHosts, want) {
		t.Fatalf("git new hosts\n got %+v\nwant %+v", git.NewHosts, want)
	}
	// 25 newer hosts of the login shell: Codex's ls keeps its new host.
	ls := homeReview(t, h.Agents[1], "ls")
	if want := []HomeProcHost{{Host: "x.com", BytesOut: 5}}; !reflect.DeepEqual(ls.NewHosts, want) {
		t.Fatalf("ls new hosts %+v", ls.NewHosts)
	}
}

// More flags than the flag list holds: the lane, the card's red marks, the
// health strip and the process to review still have the older deny.
func TestHomeDashboardManyFlags(t *testing.T) {
	s, t0 := sessionFixture(t)
	b := &Batch{}
	for i := 0; i < homeFlagScan+5; i++ {
		ev := fsEv(t0.Add(20*time.Minute+time.Duration(i)*time.Millisecond), "b:3:1", "write", fmt.Sprintf("/etc/f%d", i), false)
		ev.Result = "deny"
		b.Fs = append(b.Fs, ev)
	}
	mustWrite(t, s, b)
	alive := func(sess string) (bool, bool) { return sess == "b:2:1", true }
	h, err := s.Home(context.Background(), ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour)), alive, ms(t0.Add(30*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	sum := func(xs []int) (n int) {
		for _, x := range xs {
			n += x
		}
		return n
	}
	// The fixture's 5 flags (net deny, file deny, LLM flag, 2 sensitive
	// reads), 3 of them red, and the new denies.
	more := homeFlagScan + 5
	if got := sum(h.Activity.Lanes.Flags); got != 5+more {
		t.Fatalf("flags lane %d, want %d", got, 5+more)
	}
	cc := h.Agents[0]
	if got := sum(cc.Marks); got != 3+more {
		t.Fatalf("red marks %d, want %d", got, 3+more)
	}
	red := 0
	for _, v := range h.Network.Agents.Health {
		if v == 2 {
			red++
		}
	}
	if red != 1 {
		t.Fatalf("health strip: %d red buckets, want 1 (the network deny): %v", red, h.Network.Agents.Health)
	}
	if curl := homeReview(t, cc, "curl"); !curl.Red || !reflect.DeepEqual(curl.Kinds, []string{FlagNetDeny}) || curl.StepTS == 0 {
		t.Fatalf("curl %+v", curl)
	}
	if len(h.Warnings) != homeWarningsMax {
		t.Fatalf("%d warnings", len(h.Warnings))
	}
}

// A red flag that the cut flag list does not hold: the process opens at
// the step of the flag's exact time, not of the start of its bucket.
func TestHomeDashboardStepOfCutFlag(t *testing.T) {
	s, t0 := sessionFixture(t)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	b := &Batch{HTTP: []HTTPRow{
		// A call after the start of the flag's bucket (minute 10) and before the flag.
		httpEv(at(11), "b:2:1", "api.anthropic.com", &DissectedRow{Provider: "anthropic", ConversationID: "conv-1"}),
	}}
	old := fsEv(at(12), "b:5:1", "write", "/etc/passwd", false)
	old.Result = "deny"
	b.Fs = append(b.Fs, old)
	for i := 0; i < homeFlagScan; i++ {
		ev := fsEv(t0.Add(20*time.Minute+time.Duration(i)*time.Millisecond), "b:3:1", "write", fmt.Sprintf("/etc/f%d", i), false)
		ev.Result = "deny"
		b.Fs = append(b.Fs, ev)
	}
	mustWrite(t, s, b)
	alive := func(sess string) (bool, bool) { return sess == "b:2:1", true }
	h, err := s.Home(context.Background(), ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour)), alive, ms(at(30)))
	if err != nil {
		t.Fatal(err)
	}
	curl := homeReview(t, h.Agents[0], "curl")
	if !reflect.DeepEqual(curl.Kinds, []string{FlagFsDeny, FlagNetDeny}) || curl.StepTS != ms(at(11)) {
		t.Fatalf("curl kinds %v, step at minute %d, want 11", curl.Kinds, (curl.StepTS-ms(t0))/60000)
	}
}

// All time: every host was first seen in the range, so none is new. No
// new-host count, no process to review for a host, no health mark.
func TestHomeDashboardAllTimeNewHosts(t *testing.T) {
	s, t0 := sessionFixture(t)
	if err := s.BackfillHosts(); err != nil {
		t.Fatal(err)
	}
	alive := func(sess string) (bool, bool) { return sess == "b:2:1", true }
	now := ms(t0.Add(30 * time.Minute))
	h, err := s.Home(context.Background(), 0, 0, alive, now)
	if err != nil {
		t.Fatal(err)
	}
	n := h.Network
	if n.NewKnown || n.Agents.NewHosts != 0 || n.All.NewHosts != 0 || n.Agents.NewBytes != 0 {
		t.Fatalf("all time: known %v, new hosts %d/%d, bytes %d", n.NewKnown, n.Agents.NewHosts, n.All.NewHosts, n.Agents.NewBytes)
	}
	for _, v := range n.All.Health {
		if v == 1 {
			t.Fatalf("health %v", n.All.Health)
		}
	}
	for _, a := range h.Agents {
		for _, p := range a.Review {
			if len(p.NewHosts) > 0 || len(p.Kinds) == 0 && len(p.Sensitive) == 0 {
				t.Fatalf("review of %s: %+v", a.Row.Session, p)
			}
		}
	}
	// With a lower bound the same hosts are new.
	if h, err = s.Home(context.Background(), ms(t0.Add(-time.Hour)), 0, alive, now); err != nil {
		t.Fatal(err)
	}
	if !h.Network.NewKnown || h.Network.Agents.NewHosts == 0 {
		t.Fatalf("with a bound: known %v, new hosts %d", h.Network.NewKnown, h.Network.Agents.NewHosts)
	}
}

// A connection that is open for 10 hours and a range of its last hour:
// the totals and the chart have all its bytes of the day (an upper limit,
// never a share that can be too low), and they agree.
func TestHomeDashboardLongConnection(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	end := t0.Add(10 * time.Hour)
	mustWrite(t, s, &Batch{Net: []NetRow{
		netEv(t0, "z:1:1", "c1", "a.example", "1.1.1.1", 0, 0),
		netEv(end, "z:1:1", "c1", "a.example", "1.1.1.1", 36000, 72000),
	}})
	sum := func(xs []int64) (n int64) {
		for _, x := range xs {
			n += x
		}
		return n
	}
	for _, c := range []struct {
		from    int64
		out, in int64
	}{{ms(t0.Add(9 * time.Hour)), 36000, 72000}, {ms(t0.Add(-time.Hour)), 36000, 72000}, {0, 36000, 72000}} {
		h, err := s.Home(context.Background(), c.from, 0, nil, ms(end)+1)
		if err != nil {
			t.Fatal(err)
		}
		n := h.Network.All
		if n.BytesOut != c.out || n.BytesIn != c.in || sum(n.Out) != c.out || sum(n.In) != c.in {
			t.Fatalf("from %d: totals %d/%d, chart %d/%d, want %d/%d", c.from, n.BytesOut, n.BytesIn, sum(n.Out), sum(n.In), c.out, c.in)
		}
	}
}

// Two processes reach one new host at different times: the health strip
// has one mark, at the first connection.
func TestHomeDashboardNewHostOneMark(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Net: []NetRow{
		netEv(t0, "z:1:1", "c1", "new.example", "1.1.1.1", 10, 1),
		netEv(t0.Add(3*time.Hour), "z:2:1", "c2", "new.example", "1.1.1.1", 10, 1),
	}})
	if err := s.BackfillHosts(); err != nil {
		t.Fatal(err)
	}
	h, err := s.Home(context.Background(), ms(t0.Add(-time.Hour)), 0, nil, ms(t0.Add(6*time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	var marks []int
	for b, v := range h.Network.All.Health {
		if v == 1 {
			marks = append(marks, b)
		}
	}
	if want := int(time.Hour.Milliseconds() / h.Activity.BucketMs); len(marks) != 1 || marks[0] != want {
		t.Fatalf("marks at %v, want one at %d", marks, want)
	}
}

// A rename between two paths outside the agent's folder: two outside-folder
// flags (the source and the target), but one changed file, and one of the
// changed files is outside. The flags make no process to review.
func TestHomeDashboardOutsideRename(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	claude := proc("b:2:1", "", t0, "/Users/u/.local/share/claude/versions/2.1.0", "claude")
	claude.Cwd = "/Users/u/work/app"
	mv := fsEv(t0.Add(5*time.Second), "b:2:1", "rename", "/Users/u/Desktop/a.txt", false)
	mv.TargetPath = "/Users/u/Desktop/b.txt"
	mustWrite(t, s, &Batch{Procs: []ProcRow{claude}, Fs: []FsRow{
		fsEv(t0.Add(3*time.Second), "b:2:1", "write", "/Users/u/work/app/main.go", false),
		mv,
	}})
	h, err := s.Home(context.Background(), ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour)), nil, ms(t0.Add(time.Minute)))
	if err != nil || len(h.Agents) != 1 {
		t.Fatalf("%+v %v", h, err)
	}
	tt := h.Totals
	if tt.Changes != 2 || tt.OutsideChanges != 1 || tt.UncheckedChanges != 0 || h.FlagCounts.Outside != 2 {
		t.Fatalf("changes %d, outside changes %d, unchecked %d, outside flags %d", tt.Changes, tt.OutsideChanges, tt.UncheckedChanges, h.FlagCounts.Outside)
	}
	if a := h.Agents[0]; a.Flags.Outside != 2 || len(a.Review) != 0 {
		t.Fatalf("card flags %+v, review %+v", a.Flags, a.Review)
	}
}

// A done context stops the dashboard's own reads.
func TestHomeCallTimesContext(t *testing.T) {
	s, t0 := sessionFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	days, err := s.Days()
	if err != nil || len(days) == 0 {
		t.Fatalf("days %v: %v", days, err)
	}
	owner := map[string]*sessTree{"b:2:1": {}}
	if _, _, err := s.homeCallTimes(ctx, days, 0, 0, owner); !errors.Is(err, context.Canceled) {
		t.Fatalf("call times: %v", err)
	}
	g := newHomeGrid(0, 0, ms(t0.Add(time.Hour)), ms(t0))
	st := &treeStats{at: map[string]map[string]map[int]int64{}}
	if err := s.traffic(ctx, &Home{}, g, days, 0, 0, &activity{}, owner, st, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("traffic: %v", err)
	}
}

// All time with traffic and no agent session: the grid starts at the first
// stored event, not one millisecond before its end.
func TestHomeDashboardAllTimeNoAgent(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Net: []NetRow{
		netEv(t0, "z:1:1", "c1", "a.example", "1.1.1.1", 4000, 1),
		netEv(t0.Add(6*time.Hour), "z:1:1", "c2", "b.example", "1.1.1.2", 6000, 1),
	}})
	h, err := s.Home(context.Background(), 0, 0, nil, ms(t0.Add(12*time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	a := h.Activity
	if a.Start != ms(t0) || a.BucketMs != (12*time.Hour).Milliseconds()/homeBuckets || len(a.Lanes.Calls) != homeBuckets {
		t.Fatalf("grid start %d (want %d) bucket %d ms, %d buckets", a.Start, ms(t0), a.BucketMs, len(a.Lanes.Calls))
	}
	out := h.Network.All.Out
	if out[0] != 4000 || out[homeBuckets/2] != 6000 || h.Network.All.BytesOut != 10000 || h.Network.Agents.BytesOut != 0 {
		t.Fatalf("traffic %v (total %d)", out, h.Network.All.BytesOut)
	}
}

// More agents with red flags than cards: the count is of all of them.
func TestHomeDashboardRedAgents(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	b := &Batch{Procs: []ProcRow{proc("r:1:1", "", t0, "/bin/zsh", "-zsh")}}
	const n = homeAgentsMax + 2
	for i := 0; i < n; i++ {
		sess := fmt.Sprintf("r:%d:1", 10+i)
		b.Procs = append(b.Procs, proc(sess, "r:1:1", t0.Add(time.Minute), "/Users/u/.local/share/claude/versions/2.1.0", "claude"))
		deny := netEv(t0.Add(2*time.Minute), sess, fmt.Sprintf("d%d", i), "evil.example", "6.6.6.6", 0, 0)
		deny.Result = "deny"
		b.Net = append(b.Net, deny)
	}
	mustWrite(t, s, b)
	alive := func(string) (bool, bool) { return true, true }
	h, err := s.Home(context.Background(), ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour)), alive, ms(t0.Add(30*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Agents) != homeAgentsMax || h.RedAgents != n || h.FlagCounts.NetDeny != n {
		t.Fatalf("%d cards, %d red agents (want %d), %d denies", len(h.Agents), h.RedAgents, n, h.FlagCounts.NetDeny)
	}
}

// Very many new hosts of other processes (more than the 20,000 that the
// lookup once stopped at): the agents' new hosts are all still found.
func TestHomeDashboardManyNewHosts(t *testing.T) {
	s, t0 := sessionFixture(t)
	b := &Batch{}
	for i := 0; i < 20001; i++ {
		b.Net = append(b.Net, netEv(t0.Add(14*time.Minute), "b:1:1", fmt.Sprintf("m%d", i), fmt.Sprintf("many%d.example", i), "4.4.4.4", 1, 1))
	}
	mustWrite(t, s, b)
	if err := s.BackfillHosts(); err != nil {
		t.Fatal(err)
	}
	alive := func(sess string) (bool, bool) { return sess == "b:2:1", true }
	h, err := s.Home(context.Background(), ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour)), alive, ms(t0.Add(30*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	// The agents' hosts: api.anthropic.com (AI), github.com, evil.example
	// and x.com; all are new.
	if n := h.Network.Agents; n.NewHosts != 3 || n.AIHosts != 1 || n.OtherHosts != 0 || h.Network.All.NewHosts != 3+1+20001 {
		t.Fatalf("agents %d new, %d AI, %d other; all %d new", n.NewHosts, n.AIHosts, n.OtherHosts, h.Network.All.NewHosts)
	}
	if git := homeReview(t, h.Agents[0], "git"); len(git.NewHosts) != 1 || git.NewHosts[0].Host != "github.com" {
		t.Fatalf("git new hosts %+v", git.NewHosts)
	}
	homeReview(t, h.Agents[1], "ls")
}

// A connection that stays open gives "open" and "update" frames before its
// close frame. Its bytes so far are in the totals while it is open, and it
// is one event, one flow and one entry of the minute rollup: those come
// with the close frame.
func TestOpenConnection(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	live := func(ts time.Time, phase string, out, in int64) NetRow {
		r := netEv(ts, "z:1:1", "t1-7", "a.example", "1.1.1.1", out, in)
		r.Phase, r.DurationMs = phase, ts.Sub(t0).Milliseconds()
		return r
	}
	check := func(now time.Time, out, in int64, events int) {
		t.Helper()
		h, err := s.Home(context.Background(), 0, 0, nil, ms(now))
		if err != nil {
			t.Fatal(err)
		}
		if n := h.Network.All; n.BytesOut != out || n.BytesIn != in {
			t.Fatalf("bytes %d/%d, want %d/%d", n.BytesOut, n.BytesIn, out, in)
		}
		ev, _, err := s.Net(Query{})
		if err != nil {
			t.Fatal(err)
		}
		tot, err := s.NetTotals(Query{})
		if err != nil {
			t.Fatal(err)
		}
		if len(ev) != events || len(tot) != events {
			t.Fatalf("%d events, %d rollup hosts, want %d", len(ev), len(tot), events)
		}
		if events == 1 && (ev[0].BytesOut != out || tot[0].N != 1 || tot[0].BytesOut != out) {
			t.Fatalf("event %+v, rollup %+v", ev[0], tot[0])
		}
		a, _, err := s.activity(0, 0, actOpts{})
		if err != nil {
			t.Fatal(err)
		}
		if p := a.procs["z:1:1"]; p == nil || p.flows != 1 {
			t.Fatalf("process %+v, want one flow", p)
		}
	}
	mustWrite(t, s, &Batch{Net: []NetRow{live(t0.Add(10*time.Second), "open", 0, 0)}})
	check(t0.Add(time.Minute), 0, 0, 0)
	mustWrite(t, s, &Batch{Net: []NetRow{live(t0.Add(time.Hour), "update", 1000, 2000)}})
	check(t0.Add(time.Hour), 1000, 2000, 0)
	// A late frame with smaller totals changes nothing.
	mustWrite(t, s, &Batch{Net: []NetRow{live(t0.Add(30*time.Minute), "update", 400, 800)}})
	check(t0.Add(time.Hour), 1000, 2000, 0)
	mustWrite(t, s, &Batch{Net: []NetRow{live(t0.Add(2*time.Hour), "close", 3000, 5000)}})
	check(t0.Add(2*time.Hour), 3000, 5000, 1)
}

// liveEv is a frame of connection conn, opened at opened, that is still
// open at ts.
func liveEv(ts, opened time.Time, session, conn string, out int64) NetRow {
	r := netEv(ts, session, conn, "a.example", "1.1.1.1", out, 0)
	r.Phase, r.DurationMs = "update", ts.Sub(opened).Milliseconds()
	return r
}

func sentBy(t *testing.T, s *Store, session string) int64 {
	t.Helper()
	a, _, err := s.activity(0, 0, actOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if p := a.procs[session]; p != nil {
		return p.bytesOut
	}
	return 0
}

// A connection with a day with no frame between two days with frames (a
// heartbeat sends no frame for an idle connection): its bytes count once.
func TestOpenConnectionIdleDay(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Net: []NetRow{liveEv(t0.Add(time.Hour), t0, "z:1:1", "c1", 100)}})
	mustWrite(t, s, &Batch{Net: []NetRow{liveEv(t0.Add(49*time.Hour), t0, "z:1:1", "c1", 200)}})
	if got := sentBy(t, s, "z:1:1"); got != 200 {
		t.Fatalf("sent %d, want 200", got)
	}
}

// Frames of the two sides of midnight in one batch: the bytes count once,
// in each order of the days.
func TestOpenConnectionMidnightBatch(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := time.Date(2026, 11, 20, 23, 50, 0, 0, utc)
	for i := range 20 {
		sess := fmt.Sprintf("z:%d:1", i)
		mustWrite(t, s, &Batch{Net: []NetRow{
			liveEv(t0.Add(15*time.Minute), t0, sess, "c1", 200),
			liveEv(t0.Add(5*time.Minute), t0, sess, "c1", 100),
		}})
		if got := sentBy(t, s, sess); got != 200 {
			t.Fatalf("batch %d: sent %d, want 200", i, got)
		}
	}
}

// A store with open connections only has a first and a last event time.
func TestOpenConnectionEventTimes(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Net: []NetRow{liveEv(t0.Add(time.Hour), t0, "z:1:1", "c1", 150)}})
	first, err := s.FirstEventTS()
	if err != nil {
		t.Fatal(err)
	}
	last, err := s.LastEventTS()
	if err != nil {
		t.Fatal(err)
	}
	if want := ms(t0.Add(time.Hour)); first != want || last != want {
		t.Fatalf("first %d last %d, want %d", first, last, want)
	}
}

// A frame of the day before that comes after the next day has the
// connection (a heartbeat frame can come after the close frame): the bytes
// count once.
func TestOpenConnectionLateFrame(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := time.Date(2026, 11, 20, 23, 50, 0, 0, utc)
	mustWrite(t, s, &Batch{Net: []NetRow{liveEv(t0.Add(time.Minute), t0, "z:1:1", "c1", 100)}})
	end := liveEv(t0.Add(15*time.Minute), t0, "z:1:1", "c1", 200)
	end.Phase = "close"
	mustWrite(t, s, &Batch{Net: []NetRow{end}})
	mustWrite(t, s, &Batch{Net: []NetRow{liveEv(t0.Add(5*time.Minute), t0, "z:1:1", "c1", 150)}})
	if got := sentBy(t, s, "z:1:1"); got != 200 {
		t.Fatalf("sent %d, want 200", got)
	}
	// A late frame with more bytes than the next day has (out of order
	// totals do not occur, but the next day must not go below 0).
	mustWrite(t, s, &Batch{Net: []NetRow{liveEv(t0.Add(6*time.Minute), t0, "z:1:1", "c1", 260)}})
	if got := sentBy(t, s, "z:1:1"); got != 260 {
		t.Fatalf("sent %d, want 260", got)
	}
	// A connection with no conn_id of the day before does not change a
	// connection of the next day.
	a := netEv(t0.Add(16*time.Minute), "y:1:1", "", "a.example", "1.1.1.1", 70, 0)
	b := netEv(t0.Add(2*time.Minute), "y:1:1", "", "a.example", "1.1.1.1", 500, 0)
	mustWrite(t, s, &Batch{Net: []NetRow{a}})
	mustWrite(t, s, &Batch{Net: []NetRow{b}})
	if got := sentBy(t, s, "y:1:1"); got != 570 {
		t.Fatalf("no conn_id: sent %d, want 570", got)
	}
}
