package store

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// treeNodesDisk is treeNodes before the cache: every rooted row read from
// the day files at each call (the reference the cache must match).
func (s *Store) treeNodesDisk(t *testing.T, days []string) map[string]procNode {
	t.Helper()
	nodes := map[string]*procNode{}
	err := s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		rows, err := f.db.Query(`SELECT ` + treeMemberCols + ` FROM processes WHERE root IS NOT NULL`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var n procNode
			if err := rows.Scan(&n.Session, &n.Root, &n.TS, &n.PID, &n.ParentSession, &n.Path, &n.argsJSON, &n.Thread); err != nil {
				return err
			}
			if o := nodes[n.Session]; o != nil {
				if n.TS > o.TS && n.argsJSON != "" {
					o.Path, o.argsJSON = n.Path, n.argsJSON
				}
				o.TS = minNonZero(o.TS, n.TS)
				if o.ParentSession == "" {
					o.ParentSession = n.ParentSession
				}
				continue
			}
			nodes[n.Session] = &n
		}
		return rows.Err()
	})
	if err == nil {
		err = s.rootedNodes(days, "agent IS NOT NULL AND root = session", nil, nodes)
	}
	if err != nil {
		t.Fatal(err)
	}
	return flatNodes(nodes)
}

func flatNodes(m map[string]*procNode) map[string]procNode {
	out := make(map[string]procNode, len(m))
	for k, n := range m {
		out[k] = *n
	}
	return out
}

func (s *Store) treeNodesCached(t *testing.T, days []string) map[string]procNode {
	t.Helper()
	nodes := map[string]*procNode{}
	if err := s.treeNodes(context.Background(), days, nodes); err != nil {
		t.Fatal(err)
	}
	return flatNodes(nodes)
}

func checkTreeCache(t *testing.T, s *Store, days []string, step string) {
	t.Helper()
	got, want := s.treeNodesCached(t, days), s.treeNodesDisk(t, days)
	if !reflect.DeepEqual(got, want) {
		for k, w := range want {
			if g, ok := got[k]; !ok || !reflect.DeepEqual(g, w) {
				t.Errorf("%s: %s cached %+v, disk %+v", step, k, g, w)
			}
		}
		for k, g := range got {
			if _, ok := want[k]; !ok {
				t.Errorf("%s: %s cached only: %+v", step, k, g)
			}
		}
		t.FailNow()
	}
}

// Random writes over three days (agents, children, parents that arrive
// after their children, exec rows that merge, exits), read after each
// batch: the cache matches the day files every time, and it is read
// incrementally (the day stays the same object).
func TestTreeCacheMatchesDisk(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0() // 2026-11-20 10:00 UTC
	days := []string{"2026-11-21", day20, day19}
	rnd := rand.New(rand.NewSource(1))
	paths := []string{"/Users/u/.local/share/claude/versions/2.1.0", "/opt/homebrew/bin/codex", "/bin/zsh", "/usr/bin/git", "/bin/ls"}
	var sessions []string
	checkTreeCache(t, s, days, "empty")
	for step := 0; step < 300; step++ {
		var b Batch
		for i := 0; i < 1+rnd.Intn(4); i++ {
			at := t0.Add(time.Duration(rnd.Intn(3)-1) * 24 * time.Hour).Add(time.Duration(rnd.Intn(3600)) * time.Second)
			switch r := rnd.Intn(10); {
			case r < 6 || len(sessions) == 0: // a new process under a known one
				sess := fmt.Sprintf("b:%d:1", 100+step*10+i)
				parent := ""
				if len(sessions) > 0 && rnd.Intn(4) > 0 {
					parent = sessions[rnd.Intn(len(sessions))]
				}
				p := paths[rnd.Intn(len(paths))]
				b.Procs = append(b.Procs, proc(sess, parent, at, p, p, fmt.Sprint(step)))
				sessions = append(sessions, sess)
			case r < 8: // the same session again (an exec, another day)
				sess := sessions[rnd.Intn(len(sessions))]
				p := paths[rnd.Intn(len(paths))]
				b.Procs = append(b.Procs, proc(sess, "", at, p, p, "again"))
			default: // an exit
				sess := sessions[rnd.Intn(len(sessions))]
				b.Procs = append(b.Procs, procinfo.Exit(sess, 501, sessionPID(sess), ms(at)))
			}
		}
		mustWrite(t, s, &b)
		checkTreeCache(t, s, days, fmt.Sprintf("step %d", step))
	}
	s.trees.mu.Lock()
	n := len(s.trees.days)
	s.trees.mu.Unlock()
	if n != 3 {
		t.Fatalf("%d days cached, want 3", n)
	}
}

// A re-tag changes agents and roots of rows the writer did not write: the
// whole day is read again.
func TestTreeCacheRetag(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		proc("b:1:1", "", t0, "/opt/bot/mybot", "mybot"),
		proc("b:2:1", "b:1:1", t0.Add(time.Second), "/bin/ls", "ls"),
	}})
	days := []string{day20}
	if got := s.treeNodesCached(t, days); len(got) != 0 {
		t.Fatalf("before: %+v", got)
	}
	if _, err := s.SetAgents([]agents.Def{{Name: "My bot", Match: []string{"mybot"}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.RetagAgents(); err != nil {
		t.Fatal(err)
	}
	checkTreeCache(t, s, days, "after re-tag")
	if got := s.treeNodesCached(t, days); got["b:2:1"].Root != "b:1:1" || got["b:1:1"].Agent != "custom:my-bot" {
		t.Fatalf("after: %+v", got)
	}
}

// More marks than treeDirtyMax between two reads: the day is read whole,
// and the marks do not grow without a bound.
func TestTreeCacheManyMarks(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	days := []string{day20}
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:1:1", "", t0, "/usr/local/bin/claude", "claude")}})
	checkTreeCache(t, s, days, "first")
	var b Batch
	for i := 0; i <= treeDirtyMax; i++ {
		b.Procs = append(b.Procs, proc(fmt.Sprintf("b:%d:1", 10+i), "b:1:1", t0.Add(time.Second), "/bin/ls", "ls"))
	}
	mustWrite(t, s, &b)
	s.trees.dmu.Lock()
	full, marks := s.trees.full[day20], len(s.trees.dirty[day20])
	s.trees.dmu.Unlock()
	if !full || marks != 0 {
		t.Fatalf("full %v, %d marks", full, marks)
	}
	checkTreeCache(t, s, days, "after")
}

// A day that no read used for treeCacheIdle goes at the timer's tick (no
// read or write needed); a removed day file is not read from the cache; a
// day older than the window of a read is read from its file, not kept.
func TestTreeCacheEviction(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	old := t0.AddDate(0, 0, -treeCacheDays)
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		proc("b:1:1", "", t0, "/usr/local/bin/claude", "claude"),
		proc("b:2:1", "", t0.AddDate(0, 0, -1), "/usr/local/bin/claude", "claude"),
		proc("b:9:1", "", old, "/usr/local/bin/claude", "claude"),
	}})
	cached := func() []string {
		s.trees.mu.Lock()
		defer s.trees.mu.Unlock()
		return sortedKeys(s.trees.days)
	}
	both := []string{day20, day19}
	checkTreeCache(t, s, both, "first")
	if got := cached(); !reflect.DeepEqual(got, []string{day19, day20}) {
		t.Fatalf("cached %v", got)
	}
	s.trees.mu.Lock()
	armed := s.trees.timer != nil
	s.trees.mu.Unlock()
	if !armed {
		t.Fatal("no idle timer")
	}

	// Out of the window of this read (8 days before day 20): from the file.
	withOld := []string{day20, day19, old.Format("2006-01-02")}
	checkTreeCache(t, s, withOld, "old day")
	if got := cached(); !reflect.DeepEqual(got, []string{day19, day20}) {
		t.Fatalf("old day kept: cached %v", got)
	}

	clock := treeClock
	t.Cleanup(func() { treeClock = clock })
	base := clock()
	treeClock = func() time.Time { return base.Add(treeCacheIdle / 2) }
	checkTreeCache(t, s, []string{day20}, "day 20 only")
	treeClock = func() time.Time { return base.Add(treeCacheIdle + time.Second) }
	s.trees.tick()
	if got := cached(); !reflect.DeepEqual(got, []string{day20}) {
		t.Fatalf("after a tick: cached %v", got)
	}

	// The day file goes (retention): its rows are not served.
	if _, err := s.removeKind(day20, KindNet); err != nil {
		t.Fatal(err)
	}
	if got := s.treeNodesCached(t, both); len(got) != 1 || got["b:2:1"].Root != "b:2:1" {
		t.Fatalf("after removal: %+v", got)
	}
	if got := cached(); !reflect.DeepEqual(got, []string{day19}) {
		t.Fatalf("after removal: cached %v", got)
	}

	// Close stops the timer and drops the days.
	_ = s.Close()
	s.trees.mu.Lock()
	n, timer := len(s.trees.days), s.trees.timer
	s.trees.mu.Unlock()
	if n != 0 || timer != nil {
		t.Fatalf("after Close: %d days, timer %v", n, timer)
	}
}

// A read that waits for another read's load of the same day stops when its
// context ends (it holds a heavy slot in the API).
func TestTreeCacheWaitCanceled(t *testing.T) {
	s := openTest(t, t.TempDir())
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:1:1", "", day0(), "/usr/local/bin/claude", "claude")}})
	ch := make(chan struct{})
	s.trees.mu.Lock()
	s.trees.loading = map[string]chan struct{}{day20: ch} // another read loads day 20
	s.trees.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- s.treeNodes(ctx, []string{day20}, map[string]*procNode{}) }()
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the wait did not stop")
	}
	// The load ends: the next read goes on.
	s.trees.mu.Lock()
	delete(s.trees.loading, day20)
	close(ch)
	s.trees.mu.Unlock()
	checkTreeCache(t, s, []string{day20}, "after")
}

func sortedKeys[V any](m map[string]V) []string {
	out := keys(m)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// Reads (Home, Summary, the sessions list) while the writer adds rows:
// the race detector checks that the shared nodes are only read.
func TestTreeCacheConcurrent(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:1:1", "", t0, "/usr/local/bin/claude", "claude")}})
	from, to := ms(t0.Add(-time.Hour)), ms(t0.Add(2*time.Hour))
	ctx := context.Background()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for r := 0; r < 3; r++ {
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				var err error
				switch r {
				case 0:
					_, err = s.Home(ctx, from, to, nil, 0)
				case 1:
					_, err = s.Summary(ctx, from, to, nil, 0)
				default:
					_, _, _, err = s.Sessions(SessionQuery{ListQuery: ListQuery{From: from, To: to, Ctx: ctx, Limit: 50}})
				}
				if err != nil {
					errs <- err
					return
				}
			}
		}(r)
	}
	for i := 0; i < 200; i++ {
		mustWrite(t, s, &Batch{Procs: []ProcRow{
			proc(fmt.Sprintf("b:%d:1", 10+i), "b:1:1", t0.Add(time.Duration(i)*time.Second), "/bin/zsh", "zsh", "-c", "git status"),
		}})
	}
	close(stop)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	checkTreeCache(t, s, []string{day20}, "end")
}

// A load that panics (the API recovers it) does not leave its day, or the
// look-back, loading: the next read goes on.
func TestTreeCachePanicLoad(t *testing.T) {
	s := openTest(t, t.TempDir())
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		proc("b:1:1", "", day0(), "/usr/local/bin/claude", "claude"),
		proc("b:2:1", "", day0().AddDate(0, 0, -1), "/usr/local/bin/claude", "claude"),
	}})
	t.Cleanup(func() { treeLoadHook = nil })
	panics := func(f func()) (p any) {
		defer func() { p = recover() }()
		f()
		return nil
	}
	treeLoadHook = func() { panic("load") }
	if p := panics(func() { _ = s.treeNodes(context.Background(), []string{day20}, map[string]*procNode{}) }); p != "load" {
		t.Fatalf("tree cache: recovered %v", p)
	}
	if p := panics(func() { _, _ = s.lookbackTrees(context.Background(), day20) }); p != "load" {
		t.Fatalf("look-back: recovered %v", p)
	}
	treeLoadHook = nil
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	nodes := map[string]*procNode{}
	if err := s.treeNodes(ctx, []string{day20}, nodes); err != nil || nodes["b:1:1"] == nil {
		t.Fatalf("tree cache after the panic: %v %v", keys(nodes), err)
	}
	if lb, err := s.lookbackTrees(ctx, day20); err != nil || lb["b:2:1"] == nil {
		t.Fatalf("look-back after the panic: %v %v", keys(lb), err)
	}
}

// The timer keeps a day that is being read: dropping it would drop its
// marks while the read runs.
func TestTreeCacheKeepsLoadingDay(t *testing.T) {
	s := openTest(t, t.TempDir())
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:1:1", "", day0(), "/usr/local/bin/claude", "claude")}})
	checkTreeCache(t, s, []string{day20}, "first")
	clock := treeClock
	t.Cleanup(func() { treeClock = clock })
	base := clock()
	treeClock = func() time.Time { return base.Add(treeCacheIdle + time.Second) }
	s.trees.mu.Lock()
	s.trees.loading = map[string]chan struct{}{day20: make(chan struct{})}
	s.trees.mu.Unlock()
	s.trees.tick()
	s.trees.mu.Lock()
	kept := s.trees.days[day20] != nil
	delete(s.trees.loading, day20)
	s.trees.mu.Unlock()
	if !kept {
		t.Fatal("a loading day was dropped")
	}
	s.trees.tick()
	s.trees.mu.Lock()
	gone := s.trees.days[day20] == nil
	s.trees.mu.Unlock()
	if !gone {
		t.Fatal("an idle day was kept")
	}
}

// The cache shares repeated strings: members of a tree point at one copy of
// their root id, parent id and path, after a full load and for rows that a
// refresh read one at a time.
func TestTreeCacheSharesStrings(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Procs: []ProcRow{
		proc("b:1:1", "", t0, "/usr/local/bin/claude", "claude"),
		proc("b:2:1", "b:1:1", t0.Add(time.Second), "/bin/zsh", "zsh"),
		proc("b:3:1", "b:2:1", t0.Add(2*time.Second), "/usr/bin/git", "git", "status"),
		proc("b:4:1", "b:2:1", t0.Add(3*time.Second), "/usr/bin/git", "git", "log"),
	}})
	read := func() map[string]*procNode {
		t.Helper()
		nodes := map[string]*procNode{}
		if err := s.treeNodes(context.Background(), []string{day20}, nodes); err != nil {
			t.Fatal(err)
		}
		return nodes
	}
	same := func(what, a, b string) {
		t.Helper()
		if a != b || unsafe.StringData(a) != unsafe.StringData(b) {
			t.Errorf("%s: %q and %q are not one copy", what, a, b)
		}
	}
	n := read() // a full load
	same("root of a member", n["b:3:1"].Root, n["b:1:1"].Session)
	same("parent", n["b:3:1"].ParentSession, n["b:2:1"].Session)
	same("path", n["b:3:1"].Path, n["b:4:1"].Path)
	// Rows that come one per refresh: shared with the day's rows.
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:5:1", "b:2:1", t0.Add(4*time.Second), "/usr/bin/git", "git", "diff")}})
	_ = read()
	mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:6:1", "b:5:1", t0.Add(5*time.Second), "/usr/bin/less", "less")}})
	n = read()
	same("refreshed root", n["b:5:1"].Root, n["b:1:1"].Session)
	same("refreshed parent", n["b:5:1"].ParentSession, n["b:2:1"].Session)
	same("refreshed path", n["b:5:1"].Path, n["b:3:1"].Path)
	same("parent read by an earlier refresh", n["b:6:1"].ParentSession, n["b:5:1"].Session)
	checkTreeCache(t, s, []string{day20}, "values")
}
