package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
)

// Agent sessions, write side: exit records, the agent each
// identity row matches, the root of each row (the agent session it belongs
// to), and the re-tag after the agent list changes.

// ensureProcSchema creates the processes table, adds the tree columns to
// day files written before them, and creates the tree indexes and
// proc_exits.
func ensureProcSchema(db *sql.DB) error {
	if _, err := db.Exec(processesSchema); err != nil {
		return err
	}
	rows, err := db.Query(`SELECT name FROM pragma_table_info('processes')`)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			_ = rows.Close()
			return err
		}
		have[n] = true
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, c := range procTreeCols {
		if !have[c] {
			if _, err := db.Exec(`ALTER TABLE processes ADD COLUMN ` + c + ` TEXT`); err != nil {
				return err
			}
		}
	}
	if _, err := db.Exec(procTreeSchema); err != nil {
		return err
	}
	// proc_exits.inferred (exits.go), added to day files written before it.
	var has bool
	if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('proc_exits') WHERE name = 'inferred')`).Scan(&has); err != nil {
		return err
	}
	if !has {
		_, err = db.Exec(`ALTER TABLE proc_exits ADD COLUMN inferred INTEGER`)
	}
	return err
}

// rootCacheMax bounds the session → root cache; it is emptied when full.
const rootCacheMax = 1 << 17

// cacheRoot remembers a session's root ("" = none). Caller holds procMu.
func (s *Store) cacheRoot(session, root string) {
	if len(s.rootCache) >= rootCacheMax {
		s.rootCache = map[string]string{}
	}
	s.rootCache[session] = root
}

// writeProcBatch stores a batch's identities and exit records. Exit records
// go to proc_exits of the day of their exit time; identities are merged
// per session and day (writeProcs), then new roots reach the rows below
// them (propagateRoots).
func (s *Store) writeProcBatch(rows []ProcRow) error {
	if len(rows) == 0 {
		return nil
	}
	exits, ids := map[string][]int{}, map[string][]int{}
	for i, p := range rows {
		switch {
		case p.Session == "":
		case p.Ended != 0:
			d := s.DayOf(p.Ended)
			exits[d] = append(exits[d], i)
		default:
			d := s.DayOf(p.TS)
			ids[d] = append(ids[d], i)
		}
	}
	for day, idx := range exits {
		if err := s.inTx(day, KindNet, func(_ *dayFile, tx *sql.Tx) error { return writeExits(tx, rows, idx) }); err != nil {
			return err
		}
		for _, i := range idx {
			if s.isRoot(rows[i].Session) {
				s.sessChanges.Add(1) // an agent session ended
			}
			s.clientEnded(rows[i].Session, rows[i].Ended)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	s.procMu.Lock()
	defer s.procMu.Unlock()
	set := s.agents()
	days, err := s.Days()
	if err != nil {
		return err
	}
	s.threadCaches()
	var changes []rootChange
	var pending []ProcRow
	for day, idx := range ids {
		var rooted []string
		newRoots := 0
		at := len(pending)
		err := s.inTx(day, KindNet, func(f *dayFile, tx *sql.Tx) error {
			newRoots, pending = 0, pending[:at]
			return s.writeProcs(f, tx, rows, idx, set, days, &changes, &rooted, &newRoots, &pending)
		})
		if err != nil {
			s.rootCache = map[string]string{} // it may hold roots that were rolled back
			return err
		}
		s.trees.mark(day, rooted) // committed: the tree cache reads them again
		s.sessChanges.Add(int64(newRoots))
	}
	thread := s.linkThreads(set, pending)
	// The rows that got a root from a row above them: a thread row among
	// them was written before its parent and is looked at again. Not the
	// rows below a linked thread row: they follow it.
	moved := s.propagateRoots(changes)
	s.propagateRoots(append(thread, s.relinkThreads(set, moved)...))
	return nil
}

// TakeSessionChanges returns how many agent sessions started or ended
// since the last call, and starts again from 0 (the API adds it to each
// live-stream change, so the pages that list sessions reload at once).
func (s *Store) TakeSessionChanges() int64 { return s.sessChanges.Swap(0) }

// isRoot reports whether session is known as an agent root: the writer's
// root cache, else the tree cache's days. A root not in either (seen before
// this process started and not read since) is missed: its page then
// follows the slow interval.
func (s *Store) isRoot(session string) bool {
	s.procMu.Lock()
	r, ok := s.rootCache[session]
	s.procMu.Unlock()
	if ok {
		return r == session
	}
	s.trees.mu.Lock()
	defer s.trees.mu.Unlock()
	for _, dt := range s.trees.days {
		if dt.roots[session] != nil {
			return true
		}
	}
	return false
}

// writeExits stores exit records; the first exit of a session wins, and a
// recorded exit replaces an inferred one (exits.go).
func writeExits(tx *sql.Tx, rows []ProcRow, idx []int) error {
	st, err := tx.Prepare(`INSERT INTO proc_exits(session, ts) VALUES(?,?) ON CONFLICT(session) DO UPDATE SET
		ts = CASE WHEN IFNULL(inferred,0) = 1 THEN excluded.ts ELSE MIN(ts, excluded.ts) END, inferred = NULL`)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	for _, i := range idx {
		if _, err := st.Exec(rows[i].Session, rows[i].Ended); err != nil {
			return err
		}
	}
	return nil
}

// dayShift is the day n days after day.
func (s *Store) dayShift(day string, n int) string {
	t, _ := time.ParseInLocation("2006-01-02", day, s.loc)
	return t.AddDate(0, 0, n).Format("2006-01-02")
}

// parentRoot is the root of a row's parent ("" when the parent has no root
// or no row). It looks in the cache, the row's own day (in its
// transaction), the next day, then up to identityLookbackDays earlier days.
// Caller holds procMu.
func (s *Store) parentRoot(f *dayFile, tx *sql.Tx, parent string, days []string) (string, error) {
	if parent == "" {
		return "", nil
	}
	if r, ok := s.rootCache[parent]; ok {
		return r, nil
	}
	const q = `SELECT IFNULL(root,'') FROM processes WHERE session = ?`
	var r string
	err := tx.QueryRow(q, parent).Scan(&r)
	if err == nil {
		s.cacheRoot(parent, r)
		return r, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	next, oldest := s.dayShift(f.day, 1), s.dayShift(f.day, -identityLookbackDays)
	for _, d := range days { // newest first
		if d == f.day || d > next || d < oldest {
			continue
		}
		found := false
		err := s.eachFile([]string{d}, KindNet, func(_ string, g *dayFile) error {
			// Only a row with a root matters: skip days without one.
			has, known := s.dayRoots[d]
			if !known {
				if err := g.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM processes WHERE root IS NOT NULL)`).Scan(&has); err != nil {
					return err
				}
				s.dayRoots[d] = has
			}
			if !has {
				return nil
			}
			err := g.db.QueryRow(q, parent).Scan(&r)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			found = err == nil
			return err
		})
		if err != nil {
			continue // an unreadable older day file: no root from it
		}
		if found {
			s.cacheRoot(parent, r)
			return r, nil
		}
	}
	s.cacheRoot(parent, "")
	return "", nil
}

// propagateMaxDepth bounds a propagation (a loop in parent_session can not
// run forever).
const propagateMaxDepth = 256

// propagateRoots gives a changed root to the rows below the changed row, in
// its day file and the days next to it, and then next to each day a row was
// found on (a chain over several days). An unreadable day file is skipped.
// Caller holds procMu.
func (s *Store) propagateRoots(changes []rootChange) (moved []rootChange) {
	for _, c := range changes {
		inDays := map[string]bool{}
		near := func(d string) {
			for _, x := range []string{s.dayShift(d, -1), d, s.dayShift(d, 1)} {
				inDays[x] = true
			}
		}
		near(c.day)
		seen := map[string]bool{c.session: true}
		frontier := []string{c.session}
		for depth := 0; len(frontier) > 0 && depth < propagateMaxDepth; depth++ {
			var next []string
			days := keys(inDays)
			sort.Strings(days)
			for _, day := range days {
				_ = s.eachFile([]string{day}, KindNet, func(d string, f *dayFile) error {
					var changed []string
					// Each UPDATE commits on its own: mark what it changed,
					// also after an error (a mark too many costs a read).
					defer func() { s.trees.mark(d, changed) }()
					for i := 0; i < len(frontier); i += 500 {
						chunk := frontier[i:min(i+500, len(frontier))]
						args := []any{c.root}
						for _, p := range chunk {
							args = append(args, p)
						}
						args = append(args, c.root)
						if err := func() error {
							rows, err := f.db.Query(`UPDATE processes SET root = ? WHERE parent_session IN (?`+strings.Repeat(",?", len(chunk)-1)+`)
							AND IFNULL(root,'') <> ? RETURNING session`, args...)
							if err != nil {
								return err
							}
							defer func() { _ = rows.Close() }()
							for rows.Next() {
								var sess string
								if err := rows.Scan(&sess); err != nil {
									return err
								}
								s.cacheRoot(sess, c.root)
								changed = append(changed, sess)
								moved = append(moved, rootChange{d, sess, c.root})
								s.dayRoots[d] = true
								near(d)
								if !seen[sess] {
									seen[sess] = true
									next = append(next, sess)
								}
							}
							return rows.Err()
						}(); err != nil {
							return err
						}
					}
					return nil
				})
			}
			frontier = next
		}
	}
	return moved
}

// --- the agent list ------------------------------------------------------------------

// agents returns the agent set in force.
func (s *Store) agents() *agents.Set {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.agentSet
}

// openAgents loads the user's agents and starts a re-tag when the rows were
// tagged with another list (an earlier crash, or a new built-in list).
func (s *Store) openAgents() error {
	custom, err := s.loadAgents()
	if err != nil {
		return err
	}
	set := agents.NewSet(custom)
	s.agentSet = set
	var tagged string
	err = s.meta.QueryRow(`SELECT v FROM settings WHERE k='agents_tagged'`).Scan(&tagged)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if tagged == set.Fingerprint() {
		return nil
	}
	days, err := s.Days()
	if err != nil {
		return err
	}
	if len(days) == 0 {
		return s.setMeta("agents_tagged", set.Fingerprint())
	}
	s.retagGen = -1
	s.startRetag()
	return nil
}

func (s *Store) loadAgents() ([]agents.Def, error) {
	var raw string
	err := s.meta.QueryRow(`SELECT v FROM settings WHERE k='agents'`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var custom []agents.Def
	if err := json.Unmarshal([]byte(raw), &custom); err != nil {
		return nil, fmt.Errorf("store: agents: %w", err)
	}
	return agents.Validate(custom)
}

func (s *Store) setMeta(k, v string) error {
	_, err := s.meta.Exec(`INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

// Agents returns the user's agent entries.
func (s *Store) Agents() []agents.Def {
	var out []agents.Def
	for _, d := range s.agents().Defs() {
		if !d.Builtin {
			out = append(out, d)
		}
	}
	return out
}

// AgentName is the display name of an agent id ("" when unknown).
func (s *Store) AgentName(id string) string { return s.agents().Name(id) }

// SetAgents validates and stores the user's agent entries, and re-tags the
// stored rows in the background (RetagAgents). It returns the stored list.
func (s *Store) SetAgents(custom []agents.Def) ([]agents.Def, error) {
	v, err := agents.Validate(custom)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if err := s.setMeta("agents", string(raw)); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.agentSet = agents.NewSet(v)
	s.mu.Unlock()
	s.agentGen.Add(1)
	s.startRetag()
	return v, nil
}

// startRetag runs RetagAgents in the background (Close waits for it).
func (s *Store) startRetag() {
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	select {
	case <-s.closing:
		return
	default:
	}
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		_ = s.RetagAgents()
	}()
}

// errClosing: the store closes; background work stops.
var errClosing = errors.New("store: closing")

// RetagAgents recomputes the agent and root of every identity row in every
// day file with the agent list in force, oldest day first (a parent on an
// earlier day is looked up in Go). It is idempotent; a call while one runs
// waits, and returns at once when that run covered the latest list.
func (s *Store) RetagAgents() error {
	s.retagMu.Lock()
	defer s.retagMu.Unlock()
	gen := s.agentGen.Load()
	if s.retagGen >= gen {
		return nil
	}
	set := s.agents()
	if err := s.retagAll(set); err != nil {
		return err
	}
	s.retagGen = gen
	if s.agents() != set { // changed during the run: its own re-tag follows
		return nil
	}
	return s.setMeta("agents_tagged", set.Fingerprint())
}

// retagAll re-tags every day file with set.
func (s *Store) retagAll(set *agents.Set) error {
	days, err := s.Days()
	if err != nil {
		return err
	}
	sort.Strings(days) // oldest first
	resetCache := func() {
		s.procMu.Lock()
		s.rootCache = map[string]string{}
		s.dayRoots = map[string]bool{}
		s.procMu.Unlock()
	}
	resetCache()
	defer resetCache()
	defer s.lookbackGen.Add(1)
	roots := map[string]string{} // session → root of the days done (rooted rows only)
	for _, d := range days {
		select {
		case <-s.closing:
			return errClosing
		default:
		}
		s.procMu.Lock()
		err := s.eachFile([]string{d}, KindNet, func(_ string, f *dayFile) error { return retagDay(f, set, roots) })
		s.procMu.Unlock()
		s.trees.markDay(d) // any row's agent and root may have changed
		if err != nil {
			return err
		}
	}
	return nil
}

// retagDay recomputes one day file's agents and roots. Within the day the
// order of rows does not matter; parents on earlier days come from roots,
// which it extends with this day's rooted rows.
func retagDay(f *dayFile, set *agents.Set, roots map[string]string) error {
	type row struct {
		parent, agent, root, oldAgent, oldRoot string
		thread                                 bool
	}
	byID := map[string]*row{}
	err := func() error {
		rs, err := f.db.Query(`SELECT ` + nodeCols + ` FROM processes`)
		if err != nil {
			return err
		}
		defer func() { _ = rs.Close() }()
		for rs.Next() {
			n, err := scanNode(rs)
			if err != nil {
				return err
			}
			a, _ := set.Match(n.ProcRow)
			byID[n.Session] = &row{parent: n.ParentSession, agent: a, oldAgent: n.Agent, oldRoot: n.Root, thread: n.Thread != ""}
		}
		return rs.Err()
	}()
	if err != nil {
		return err
	}
	done := map[string]bool{}
	var rootOf func(sess string, depth int) string
	rootOf = func(sess string, depth int) string {
		r := byID[sess]
		if done[sess] || depth > propagateMaxDepth {
			return r.root
		}
		done[sess] = true // also breaks a parent loop
		if p := r.parent; p != "" && p != sess {
			if _, ok := byID[p]; ok {
				r.root = rootOf(p, depth+1)
			} else {
				r.root = roots[p]
			}
		}
		if r.root == "" && r.agent != "" {
			r.root = sess
		}
		// A row of an agent thread that was moved to its client's session
		// (thread_link.go) stays there while that session still is one.
		if o := r.oldRoot; r.thread && o != "" && o != r.root && o != sess {
			still := roots[o] == o
			if x, ok := byID[o]; ok {
				still = rootOf(o, depth+1) == o && x.agent != ""
			}
			if still {
				r.root = o
			}
		}
		return r.root
	}
	for sess := range byID {
		rootOf(sess, 0)
	}
	tx, err := f.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	up, err := tx.Prepare(`UPDATE processes SET agent = ?, root = ? WHERE session = ?`)
	if err != nil {
		return err
	}
	defer func() { _ = up.Close() }()
	for sess, r := range byID {
		if r.root != "" {
			roots[sess] = r.root
		}
		if r.agent == r.oldAgent && r.root == r.oldRoot {
			continue
		}
		if _, err := up.Exec(nullable(r.agent), nullable(r.root), sess); err != nil {
			return err
		}
	}
	return tx.Commit()
}
