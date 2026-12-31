package store

import (
	"context"
	"runtime/debug"
	"sync"
	"time"
)

// The rows with a root of recent day files, kept between
// reads. The Home page and the sidebar read the agent sessions every few
// seconds while rows arrive, and each read scanned every rooted row of its
// days again. Now the writer marks the sessions it wrote (after the
// commit), and a read re-reads only those; a whole day again after a
// re-tag, a removal, or more marks than treeDirtyMax.
//
// Only the treeCacheDays days up to the newest day a read asks for are
// kept (older days are read as before, and not kept). A timer drops the
// days that no read used for treeCacheIdle, and returns the heap to the OS
// after a large drop.
//
// The files are read outside the lock: one load per day at a time, and a
// read that waits for it stops when its context ends. The lock guards only
// the maps (marks, apply, the merge in treeNodes).
//
// The cached nodes are never changed after they are stored: a refresh puts
// new nodes in the maps, and a reader that merges two days copies first
// (treeNodes). So a query keeps its pointers after the lock is released.

// treeClock is the time the idle checks use (tests set it).
var treeClock = time.Now

// treeLoadHook runs before each file read of the tree cache and the
// look-back (tests make it panic); nil outside tests.
var treeLoadHook func()

const (
	treeCacheDays = 8
	treeCacheIdle = 2 * time.Minute
	treeDirtyMax  = 4096
	// treeFreeRows: a drop of at least this many rows returns the freed
	// heap to the OS at once (Go gives it back slowly by itself).
	treeFreeRows = 10000
)

// dayTrees are one day file's rows with a root.
type dayTrees struct {
	// members: every row with a root, with the columns the sessions list
	// reads (treeMemberCols).
	members map[string]*procNode
	// roots: the agent roots (root = session), all columns.
	roots map[string]*procNode
	used  time.Time
	// paths: the day's program paths (few distinct values), so a row read
	// by a refresh shares its path with the rows already here (adopt).
	paths map[string]string
}

// dayPathsMax bounds a day's path map (paths beyond it are not shared).
const dayPathsMax = 4096

func newDayTrees() *dayTrees {
	return &dayTrees{members: map[string]*procNode{}, roots: map[string]*procNode{}, paths: map[string]string{}}
}

func (dt *dayTrees) node(k string) *procNode {
	if n := dt.members[k]; n != nil {
		return n
	}
	return dt.roots[k]
}

func (dt *dayTrees) sharePath(p string) string {
	if p == "" {
		return p
	}
	if v, ok := dt.paths[p]; ok {
		return v
	}
	if len(dt.paths) < dayPathsMax {
		dt.paths[p] = p
	}
	return p
}

// adopt shares a row read by a refresh with the day's rows (a refresh's own share map saw only its few rows, so on short
// ranges, a row or two per read, the live day lost most of the sharing):
// its root and parent ids are the session strings of rows already here,
// and its path comes from the day's path map. The argument lists stay
// unshared: a map over them costs about what it saves. Call before the row
// is published, under the cache lock.
func (dt *dayTrees) adopt(n *procNode) {
	if r := dt.node(n.Root); r != nil {
		n.Root = r.Session
	}
	if p := dt.node(n.ParentSession); p != nil {
		n.ParentSession = p.Session
	}
	n.Path = dt.sharePath(n.Path)
}

type treeCache struct {
	// mu guards days, loading, timer and closed; it is never held during a
	// file read.
	mu   sync.Mutex
	days map[string]*dayTrees
	// loading: a day being read; it closes when the read is applied.
	loading map[string]chan struct{}
	timer   *time.Timer
	closed  bool

	// dmu guards the writer's marks. loaded: the days a read keeps (a
	// mark for another day is not needed: its next read loads it whole).
	dmu    sync.Mutex
	loaded map[string]bool
	dirty  map[string]map[string]bool
	full   map[string]bool
}

// mark records that sessions of day were written (call after the commit).
func (c *treeCache) mark(day string, sessions []string) {
	if len(sessions) == 0 {
		return
	}
	c.dmu.Lock()
	defer c.dmu.Unlock()
	if !c.loaded[day] || c.full[day] {
		return
	}
	if c.dirty == nil {
		c.dirty = map[string]map[string]bool{}
	}
	d := c.dirty[day]
	if d == nil {
		d = map[string]bool{}
		c.dirty[day] = d
	}
	for _, k := range sessions {
		d[k] = true
	}
	if len(d) > treeDirtyMax {
		c.markDayLocked(day)
	}
}

// markDay records that any row of day may have changed.
func (c *treeCache) markDay(day string) {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	if c.loaded[day] {
		c.markDayLocked(day)
	}
}

func (c *treeCache) markDayLocked(day string) {
	if c.full == nil {
		c.full = map[string]bool{}
	}
	c.full[day] = true
	delete(c.dirty, day)
}

// take returns and clears the marks of day, and keeps marking it.
func (c *treeCache) take(day string) (dirty map[string]bool, full bool) {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	if c.loaded == nil {
		c.loaded = map[string]bool{}
	}
	c.loaded[day] = true
	dirty, full = c.dirty[day], c.full[day]
	delete(c.dirty, day)
	delete(c.full, day)
	return dirty, full
}

// forgetLocked drops a day and its marks. Caller holds mu.
func (c *treeCache) forgetLocked(day string) {
	delete(c.days, day)
	c.dmu.Lock()
	delete(c.loaded, day)
	delete(c.dirty, day)
	delete(c.full, day)
	c.dmu.Unlock()
}

// evictLocked drops the days not read for treeCacheIdle and returns how
// many rows went. A day being read stays: dropping it would drop its marks,
// and the read would then store rows that miss the writes of its time.
// Caller holds mu.
func (c *treeCache) evictLocked(now time.Time) int {
	rows := 0
	for d, dt := range c.days {
		if now.Sub(dt.used) > treeCacheIdle && c.loading[d] == nil {
			rows += len(dt.members)
			c.forgetLocked(d)
		}
	}
	return rows
}

// armLocked starts the idle timer while days are kept. Caller holds mu.
func (c *treeCache) armLocked() {
	if c.timer == nil && !c.closed && len(c.days) > 0 {
		c.timer = time.AfterFunc(treeCacheIdle, c.tick)
	}
}

// tick drops the idle days (a day goes 2 to 4 minutes after its last
// read), also when nothing reads or writes.
func (c *treeCache) tick() {
	c.mu.Lock()
	c.timer = nil
	if c.closed {
		c.mu.Unlock()
		return
	}
	rows := c.evictLocked(treeClock())
	c.armLocked()
	c.mu.Unlock()
	if rows >= treeFreeRows {
		debug.FreeOSMemory()
	}
}

// close stops the timer and drops every day (Store.Close).
func (c *treeCache) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	for d := range c.days {
		c.forgetLocked(d)
	}
}

// strShare shares the equal strings of one load. SQLite returns a new
// string for each column of each row, and a tree's rows repeat the root
// id, the parent ids (a session id again), program paths and many
// identical argument lists: 206 of 282 MB of a 24 h tree cache on a Mac
// were such strings. The map goes with the load; the strings stay shared.
type strShare map[string]string

func (in strShare) of(s string) string {
	if s == "" {
		return s
	}
	if v, ok := in[s]; ok {
		return v
	}
	in[s] = s
	return s
}

// node shares n's repeated strings.
func (in strShare) node(n *procNode) {
	n.Session, n.Root, n.ParentSession = in.of(n.Session), in.of(n.Root), in.of(n.ParentSession)
	n.Path, n.argsJSON, n.Agent = in.of(n.Path), in.of(n.argsJSON), in.of(n.Agent)
	n.Signature, n.SigningID, n.TeamID, n.Exe, n.Cwd = in.of(n.Signature), in.of(n.SigningID), in.of(n.TeamID), in.of(n.Exe), in.of(n.Cwd)
	n.Thread = in.of(n.Thread)
}

// treeMemberCols: the columns of a member row (treeNodes).
const treeMemberCols = `session, root, ts, IFNULL(pid,0), IFNULL(parent_session,''), IFNULL(path,''), IFNULL(args,''), IFNULL(thread,'')`

// readDayTrees reads the rooted rows of one day file, only those of
// sessions when it is not nil, into dt. found is false when the day has no
// net file.
func (s *Store) readDayTrees(day string, sessions []string, dt *dayTrees) (found bool, err error) {
	in := strShare{}
	err = s.eachFile([]string{day}, KindNet, func(_ string, f *dayFile) error {
		found = true
		query := func(cols, cond string, add func(scanner) error) error {
			run := func(cond string, args []any) error {
				rows, err := f.db.Query(`SELECT `+cols+` FROM processes WHERE `+cond, args...)
				if err != nil {
					return err
				}
				defer func() { _ = rows.Close() }()
				for rows.Next() {
					if err := add(rows); err != nil {
						return err
					}
				}
				return rows.Err()
			}
			if sessions == nil {
				return run(cond, nil)
			}
			for i := 0; i < len(sessions); i += 500 {
				chunk := sessions[i:min(i+500, len(sessions))]
				args := make([]any, len(chunk))
				for j, k := range chunk {
					args[j] = k
				}
				if err := run(cond+" AND session IN "+inList(len(chunk)), args); err != nil {
					return err
				}
			}
			return nil
		}
		err := query(treeMemberCols, "root IS NOT NULL", func(r scanner) error {
			n := &procNode{}
			if err := r.Scan(&n.Session, &n.Root, &n.TS, &n.PID, &n.ParentSession, &n.Path, &n.argsJSON, &n.Thread); err != nil {
				return err
			}
			in.node(n)
			dt.members[n.Session] = n
			return nil
		})
		if err != nil {
			return err
		}
		return query(nodeCols, "agent IS NOT NULL AND root = session", func(r scanner) error {
			n, err := scanNode(r)
			if err != nil {
				return err
			}
			in.node(&n)
			dt.roots[n.Session] = &n
			return nil
		})
	})
	return found, err
}

// loadDayTrees reads a whole day (nil when it has no net file).
func (s *Store) loadDayTrees(day string) (*dayTrees, error) {
	dt := newDayTrees()
	found, err := s.readDayTrees(day, nil, dt)
	if err != nil || !found {
		return nil, err
	}
	for _, n := range dt.members {
		dt.sharePath(n.Path) // the refreshes' path map
	}
	return dt, nil
}

// treeDays returns the rooted rows of days (in their order; a day without a
// net file is left out): the treeCacheDays days up to the newest one from
// the cache, older ones from the files. The caller reads the maps under
// s.trees.mu and never changes a node.
func (s *Store) treeDays(ctx context.Context, days []string) ([]*dayTrees, error) {
	newest := ""
	for _, d := range days {
		newest = max(newest, d)
	}
	oldest := ""
	if newest != "" {
		oldest = s.dayShift(newest, -(treeCacheDays - 1))
	}
	out := make([]*dayTrees, 0, len(days))
	for _, d := range days {
		if err := ctxErr(ctx); err != nil {
			return nil, err
		}
		var dt *dayTrees
		var err error
		if d < oldest {
			dt, err = s.loadDayTrees(d)
		} else {
			dt, err = s.cachedDay(ctx, d)
		}
		if err != nil {
			return nil, err
		}
		if dt != nil {
			out = append(out, dt)
		}
	}
	return out, nil
}

// cachedDay returns a day from the cache, read whole or refreshed from its
// marks first. The file is read outside the lock, one read per day at a
// time.
func (s *Store) cachedDay(ctx context.Context, day string) (*dayTrees, error) {
	c := &s.trees
	var done <-chan struct{}
	if ctx != nil {
		done = ctx.Done()
	}
	for {
		c.mu.Lock()
		if ch := c.loading[day]; ch != nil {
			c.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-done:
				return nil, ctx.Err()
			}
		}
		// The marks are taken before the read: a write committed after
		// this point is marked again, and read by the next query.
		dirty, full := c.take(day)
		dt := c.days[day]
		whole := dt == nil || full
		if dt != nil {
			dt.used = treeClock()
		}
		if !whole && len(dirty) == 0 {
			c.mu.Unlock()
			return dt, nil
		}
		ch := make(chan struct{})
		if c.loading == nil {
			c.loading = map[string]chan struct{}{}
		}
		c.loading[day] = ch
		c.mu.Unlock()

		// A panic in the read (the API recovers it) must not leave the day
		// loading: every later read of it would wait.
		read := false
		defer func() {
			if !read {
				c.mu.Lock()
				delete(c.loading, day)
				close(ch)
				c.forgetLocked(day)
				c.mu.Unlock()
			}
		}()
		if treeLoadHook != nil {
			treeLoadHook()
		}
		var nd *dayTrees
		var sessions []string
		var err error
		if whole {
			nd, err = s.loadDayTrees(day)
		} else {
			sessions = keys(dirty)
			nd = newDayTrees()
			_, err = s.readDayTrees(day, sessions, nd)
		}
		read = true

		c.mu.Lock()
		delete(c.loading, day)
		close(ch)
		switch {
		case err != nil || nd == nil:
			c.forgetLocked(day) // read whole next time
			dt = nil
		case whole:
			nd.used = treeClock()
			if c.days == nil {
				c.days = map[string]*dayTrees{}
			}
			c.days[day] = nd
			dt = nd
			c.armLocked()
		default:
			// Also when the day was dropped meanwhile: this read keeps its
			// own copy, and the next read loads the day whole.
			for _, k := range sessions {
				delete(dt.members, k)
				delete(dt.roots, k)
			}
			for k, n := range nd.members {
				dt.members[k] = n
			}
			for k, n := range nd.roots {
				dt.roots[k] = n
			}
			// After all are in: a new row's parent may be new too.
			for _, n := range nd.members {
				dt.adopt(n)
			}
			for _, n := range nd.roots {
				dt.adopt(n)
			}
		}
		c.mu.Unlock()
		return dt, err
	}
}
