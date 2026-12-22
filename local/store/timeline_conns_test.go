package store

import (
	"strings"
	"testing"
	"time"
)

// The tree's connections through the session index (new day files), and
// from net_conns on files with rollups but no index (from before the
// timeline): same connections, the latter without port and result.
func TestTreeConnsPaths(t *testing.T) {
	dir := t.TempDir()
	s, t0 := sessionFixtureIn(t, dir)
	from, to := ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour))
	tr, days, _, err := s.loadTree("b:2:1", from, to)
	if err != nil {
		t.Fatal(err)
	}
	// The frame query uses the session index (not a range scan).
	f, err := s.acquire(days[0], KindNet, false)
	if err != nil || f == nil || !f.netSessIdx {
		t.Fatalf("index: %v %v", f, err)
	}
	sc, sargs := treeCond("n", tr.members)
	rows, err := f.db.Query(`EXPLAIN QUERY PLAN SELECT n.id FROM events_net n WHERE `+sc+` AND n.ts >= ?`, append(sargs, from)...)
	if err != nil {
		t.Fatal(err)
	}
	var plan []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	_ = rows.Close()
	if !strings.Contains(strings.Join(plan, "; "), "net_session_ts") {
		t.Fatalf("plan does not use the session index: %v", plan)
	}
	withIdx, err := s.treeConns(days, tr.members, from, to)
	if err != nil {
		t.Fatal(err)
	}
	// Drop the index: the net_conns path.
	if _, err := f.db.Exec(`DROP INDEX net_session_ts`); err != nil {
		t.Fatal(err)
	}
	s.release(f)
	_ = s.Close()
	s = openTest(t, dir)
	tr, days, _, _ = s.loadTree("b:2:1", from, to)
	fromConns, err := s.treeConns(days, tr.members, from, to)
	if err != nil {
		t.Fatal(err)
	}
	if len(withIdx) == 0 || len(fromConns) != len(withIdx) {
		t.Fatalf("index %d connections, net_conns %d", len(withIdx), len(fromConns))
	}
	hosts := func(cs []tlConn) map[string]bool {
		m := map[string]bool{}
		for _, c := range cs {
			m[c.session+" "+c.host] = true
		}
		return m
	}
	a, b := hosts(withIdx), hosts(fromConns)
	for k := range a {
		if !b[k] {
			t.Fatalf("net_conns lacks %s (index %v, net_conns %v)", k, a, b)
		}
	}
}
