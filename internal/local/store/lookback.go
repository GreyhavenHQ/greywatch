package store

import (
	"context"
	"sort"
	"sync"
	"time"
)

// The agent sessions that started before a range's days:
// the roots of up to identityLookbackDays earlier days that had not exited
// by the range's first day, with their members of those days. Older days
// rarely change (new rows and exits go to the day they happen), so the
// result is cached per range start day for lookbackTTL; a re-tag clears it.
//
// Only the members that can matter for the range are kept (the full trees of a few long sessions held 784 MB and were read
// again by each concurrent query):
//   - a member whose exit is in the day file of its row stopped before the
//     range, so no activity of the range is its; it is left out (most
//     members: an agent's commands are short);
//   - the ancestors of the members kept are read too (readEligible walks
//     the parent chain), exited or not;
//   - a member keeps its arguments as JSON (decoded per query by
//     sessTree.info), with the columns of the tree cache's members.
//
// One load runs at a time: other queries wait for it, and stop waiting when
// their context ends. The nodes are shared and read only.

const lookbackTTL = time.Minute

type lookbackCache struct {
	mu    sync.Mutex
	day   string
	gen   uint64
	at    time.Time
	nodes map[string]*procNode
	// loading: a load in flight; it closes when the result is stored.
	loading chan struct{}
}

// lookbackTrees returns the running trees' nodes of the days before
// oldestRange (read only: callers never change a node).
func (s *Store) lookbackTrees(ctx context.Context, oldestRange string) (map[string]*procNode, error) {
	c := &s.lookback
	var done <-chan struct{}
	if ctx != nil {
		done = ctx.Done()
	}
	for {
		gen := s.lookbackGen.Load()
		c.mu.Lock()
		if c.nodes != nil && c.day == oldestRange && c.gen == gen && time.Since(c.at) < lookbackTTL {
			n := c.nodes
			c.mu.Unlock()
			return n, nil
		}
		if ch := c.loading; ch != nil {
			c.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-done:
				return nil, ctx.Err()
			}
		}
		ch := make(chan struct{})
		c.loading = ch
		c.mu.Unlock()

		// A panic in the load (the API recovers it) must not leave the
		// look-back loading: every later read would wait.
		loaded := false
		defer func() {
			if !loaded {
				c.mu.Lock()
				c.loading = nil
				close(ch)
				c.mu.Unlock()
			}
		}()
		if treeLoadHook != nil {
			treeLoadHook()
		}
		nodes, err := s.loadLookback(oldestRange)
		loaded = true

		c.mu.Lock()
		c.loading = nil
		close(ch)
		if err == nil {
			c.day, c.gen, c.at, c.nodes = oldestRange, gen, time.Now(), nodes
		}
		c.mu.Unlock()
		return nodes, err
	}
}

// loadLookback reads the lookback nodes of the days before oldestRange.
func (s *Store) loadLookback(oldestRange string) (map[string]*procNode, error) {
	all, err := s.Days()
	if err != nil {
		return nil, err
	}
	var older []string
	for _, d := range all {
		if d < oldestRange {
			older = append(older, d)
		}
	}
	sort.Strings(older)
	if len(older) > identityLookbackDays {
		older = older[len(older)-identityLookbackDays:]
	}
	nodes := map[string]*procNode{}
	if len(older) == 0 {
		return nodes, nil
	}
	// The roots first (the agent index), then their exits: only the trees
	// still running need their members read.
	roots := map[string]*procNode{}
	if err := s.rootedNodes(older, "agent IS NOT NULL AND root = session", nil, roots); err != nil {
		return nil, err
	}
	ended := map[string]int64{}
	if err := s.exitsOf(older, keys(roots), ended, nil); err != nil {
		return nil, err
	}
	var live []string
	for k := range roots {
		if ended[k] == 0 {
			live = append(live, k)
		}
	}
	sort.Strings(live)
	in := strShare{} // one for the whole load: a tree spans days
	// The members that had not exited on their row's day. Known limit
	// (accepted): a frame dated after an exit (a
	// connection's close, a moment after the process died) is not counted
	// when the exit was just before midnight and the range starts after
	// it: at most one connection of one session.
	const notExited = ` AND NOT EXISTS (SELECT 1 FROM proc_exits e WHERE e.session = processes.session)`
	for i := 0; i < len(live); i += 500 {
		chunk := live[i:min(i+500, len(live))]
		if err := s.memberNodes(older, "root IN "+inList(len(chunk))+notExited, strArgs(chunk), nodes, in); err != nil {
			return nil, err
		}
	}
	// Their ancestors in the tree, exited or not.
	tried := map[string]bool{}
	for depth := 0; depth < propagateMaxDepth; depth++ {
		var want []string
		for _, n := range nodes {
			p := n.ParentSession
			if p != "" && p != n.Session && n.Session != n.Root && nodes[p] == nil && !tried[p] {
				tried[p] = true
				want = append(want, p)
			}
		}
		if len(want) == 0 {
			break
		}
		sort.Strings(want)
		for i := 0; i < len(want); i += 500 {
			chunk := want[i:min(i+500, len(want))]
			if err := s.memberNodes(older, "root IS NOT NULL AND session IN "+inList(len(chunk)), strArgs(chunk), nodes, in); err != nil {
				return nil, err
			}
		}
	}
	// The live roots in full, as treeNodes has them.
	for _, k := range live {
		r := roots[k]
		if o := nodes[k]; o != nil {
			m := mergeNode(*o, *r)
			nodes[k] = &m
			continue
		}
		nodes[k] = r
	}
	return nodes, nil
}

// memberNodes reads rows with a root (the member columns, treeMemberCols)
// from day files into nodes, merged per session as treeNodes merges them,
// with their repeated strings shared through in.
func (s *Store) memberNodes(days []string, cond string, args []any, nodes map[string]*procNode, in strShare) error {
	return s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		rows, err := f.db.Query(`SELECT `+treeMemberCols+` FROM processes WHERE `+cond, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			n := &procNode{}
			if err := rows.Scan(&n.Session, &n.Root, &n.TS, &n.PID, &n.ParentSession, &n.Path, &n.argsJSON, &n.Thread); err != nil {
				return err
			}
			in.node(n)
			if o := nodes[n.Session]; o != nil {
				// One session on two days: the later exec's image (mergeProc).
				if n.TS > o.TS && n.argsJSON != "" {
					o.Path, o.argsJSON = n.Path, n.argsJSON
				}
				o.TS = minNonZero(o.TS, n.TS)
				if o.ParentSession == "" {
					o.ParentSession = n.ParentSession
				}
				continue
			}
			nodes[n.Session] = n
		}
		return rows.Err()
	})
}

func strArgs(v []string) []any {
	out := make([]any, len(v))
	for i, s := range v {
		out[i] = s
	}
	return out
}
