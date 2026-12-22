package store

import (
	"testing"
	"time"
)

func TestTimelineOverview(t *testing.T) { modes(t, testTimelineOverview) }

func testTimelineOverview(t *testing.T, raw bool) {
	dir := t.TempDir()
	s, t0 := sessionFixtureIn(t, dir)
	if raw {
		s = withoutRollups(t, s, dir)
	}
	from, to := ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour))
	alive := func(sess string) (bool, bool) { return sess == "b:2:1", true }
	now := ms(t0.Add(30 * time.Minute))
	o, err := s.TimelineOverview("b:2:1", from, to, 60, alive, now)
	if err != nil {
		t.Fatal(err)
	}
	// The span: the agent's start to now (it runs).
	if o.Start != ms(t0.Add(time.Minute)) || o.End != now || o.BucketMs <= 0 {
		t.Fatalf("span %+v", o)
	}
	sum := func(l []int) (n int) {
		for _, c := range l {
			n += c
		}
		return n
	}
	ls := o.Lanes
	// The fixture: 2 calls, 1 command (the Bash tool shell), 4 other
	// processes, 2 files changed by the tree (+ 2 own; /dev/null not
	// counted), 1 sensitive read by the agent and 1 by git under the
	// command, 3 connections, flags (llm, fs deny, net deny, 2 reads).
	if sum(ls.Calls) != 2 || sum(ls.Commands) != 1 || sum(ls.Processes) != 4 || sum(ls.Network) != 3 {
		t.Fatalf("lanes %+v", ls)
	}
	if sum(ls.Files) == 0 || sum(ls.Sensitive) != 2 || sum(ls.Flags) != 5 {
		t.Fatalf("lanes %+v", ls)
	}
	for _, l := range [][]int{ls.Calls, ls.Commands, ls.Processes, ls.Files, ls.Sensitive, ls.Network, ls.Flags} {
		if len(l) != len(ls.Calls) || len(l) > 60 {
			t.Fatalf("lane lengths %d %d", len(l), len(ls.Calls))
		}
	}
	// The steps match the timeline's, position by position.
	p, err := s.Timeline("b:2:1", TimelineQuery{From: from, To: to, Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Steps) != p.TotalSteps {
		t.Fatalf("steps %v, timeline %d", o.Steps, p.TotalSteps)
	}
	for i, st := range p.Steps {
		if st.Index > 0 && o.Steps[i] != st.TS {
			t.Fatalf("step %d: overview %d, timeline %d", i, o.Steps[i], st.TS)
		}
	}
	if _, err := s.TimelineOverview("b:3:1", from, to, 0, nil, 0); err == nil {
		t.Fatal("overview of a non-root")
	}
}
