package store

import (
	"context"
	"database/sql"
	"sort"
	"sync"
	"time"
)

// Inferred exits. An exit is lost when the capture does not
// see it: the file extension (macOS) or the host's process source restarts
// and forgets the processes it reported, its buffer overflows while the
// host is down, or the machine shuts down. A process without an exit
// record counts as running: an agent root then stays in the look-back for
// identityLookbackDays, and its session shows no end.
//
// FindLostExits lists the processes of agent trees on the look-back days
// that have no exit record and that the host reports gone for sure (the
// session's pid now runs another process, or none, or it is of another
// boot). WriteInferredExits stores each with its last known time as the
// exit time, marked inferred. A recorded exit that comes later replaces it
// (writeExits), and exitsOf prefers a recorded one in another day file.
//
// A root's time is its tree's last known time, not its own (a root quiet since 09:00 whose commands worked until 17:00 would
// end at 09:00, and a 12:00–18:00 range would lose the session). A root
// waits while a process of its tree runs, was seen in the last
// inferMinAge, or cannot be checked. Rows older than the look-back are not
// read (the look-back does not count them as running either).

// InferredExit is a process found gone without an exit record: TS is its
// last known time.
type InferredExit struct {
	Session string
	TS      int64
	Root    string // its tree (the resolved memory keeps the tree's time)
}

// LostExits is one scan's result: Exits to store (oldest first, at most
// inferMaxPerScan), and counts for the log.
type LostExits struct {
	Exits []InferredExit
	// Candidates: rows without an exit record; Gone: of them, gone for
	// sure; Deferred: gone, but left for a later scan (a root whose tree
	// still runs, or over the per-scan limit).
	Candidates, Gone, Deferred int
}

const (
	// inferMinAge leaves a process first seen this recently to its
	// recorded exit (the host drains the capture's buffer when it starts).
	inferMinAge = 10 * time.Minute
	// inferMaxPerScan bounds one scan's activity read and writes; the rest
	// comes in the next scans, oldest first.
	inferMaxPerScan = 5000
)

// lostDone remembers the sessions already resolved (an exit found in a
// later day file, or an inferred exit stored), so later scans do not read
// the day files for them again, and per tree the newest of their times (a
// root inferred in a later scan still counts them). A restart checks them
// once more; when full it is emptied (the next scan reads them again).
type lostDone struct {
	mu       sync.Mutex
	m        map[string]bool
	rootLast map[string]int64
}

const lostDoneMax = 1 << 18

func (d *lostDone) has(k string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.m[k]
}

func (d *lostDone) add(k, root string, ts int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil || len(d.m) >= lostDoneMax {
		d.m, d.rootLast = map[string]bool{}, map[string]int64{}
	}
	d.m[k] = true
	if root != "" {
		d.rootLast[root] = max(d.rootLast[root], ts)
	}
}

func (d *lostDone) treeLast(root string) int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.rootLast[root]
}

type lostCand struct {
	ts   int64
	root string
}

// FindLostExits returns the lost exits of the agent trees of the last
// identityLookbackDays days. It only reads.
func (s *Store) FindLostExits(ctx context.Context, alive AliveFunc, now time.Time) (LostExits, error) {
	var res LostExits
	if alive == nil {
		return res, nil
	}
	all, err := s.Days() // newest first
	if err != nil {
		return res, err
	}
	if len(all) > identityLookbackDays+1 {
		all = all[:identityLookbackDays+1]
	}
	// Rows with a root and no exit in their own day file (most processes
	// exit on the day they start).
	cand := map[string]lostCand{}
	for _, d := range all {
		if err := ctxErr(ctx); err != nil {
			return res, err
		}
		err := s.eachFile([]string{d}, KindNet, func(_ string, f *dayFile) error {
			rows, err := f.db.Query(`SELECT session, ts, root FROM processes WHERE root IS NOT NULL
				AND NOT EXISTS (SELECT 1 FROM proc_exits e WHERE e.session = processes.session)`)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var k, root string
				var ts int64
				if err := rows.Scan(&k, &ts, &root); err != nil {
					return err
				}
				if s.lost.has(k) {
					continue
				}
				c := cand[k]
				c.ts, c.root = minNonZero(c.ts, ts), root
				cand[k] = c
			}
			return rows.Err()
		})
		if err != nil {
			return res, err
		}
	}
	res.Candidates = len(cand)
	// busy: roots whose tree still runs, was seen just now, or cannot be
	// checked: they wait.
	busy := map[string]bool{}
	young := now.Add(-inferMinAge).UnixMilli()
	for k, c := range cand {
		if c.ts > young {
			busy[c.root] = true
			delete(cand, k)
		}
	}
	// An exit in a later day file (a process that ran past midnight): its
	// time still counts for its root.
	ended := map[string]int64{}
	if err := s.exitsOf(all, keys(cand), ended, nil); err != nil {
		return res, err
	}
	treeLast := map[string]int64{} // root → the newest time known of its tree
	for k, c := range cand {
		if e := ended[k]; e != 0 {
			treeLast[c.root] = max(treeLast[c.root], e)
			s.lost.add(k, c.root, e)
			delete(cand, k)
		}
	}
	var gone []string
	for k, c := range cand {
		if running, known := alive(k); known && !running {
			gone = append(gone, k)
		} else {
			busy[c.root] = true
		}
	}
	res.Gone = len(gone)
	// Oldest first, within the per-scan limit; a root only with every gone
	// process of its tree in the same scan (their times make its time).
	sort.Slice(gone, func(i, j int) bool {
		if a, b := cand[gone[i]].ts, cand[gone[j]].ts; a != b {
			return a < b
		}
		return gone[i] < gone[j]
	})
	sel := gone[:min(len(gone), inferMaxPerScan)]
	in := map[string]bool{}
	for _, k := range sel {
		in[k] = true
	}
	for _, k := range gone[len(sel):] {
		busy[cand[k].root] = true // a process of its tree waits
	}
	kept := sel[:0:0]
	for _, k := range sel {
		if r := cand[k].root; r == k && busy[r] {
			continue // a root whose tree is not done
		}
		kept = append(kept, k)
	}
	res.Deferred = res.Gone - len(kept)
	if len(kept) == 0 {
		return res, nil
	}
	// The last activity of each, from the oldest one's row on.
	first := int64(0)
	for _, k := range kept {
		first = minNonZero(first, cand[k].ts)
	}
	last := map[string]int64{}
	for i := 0; i < len(kept); i += maxSessionFilter {
		chunk := kept[i:min(i+maxSessionFilter, len(kept))]
		a, _, err := s.activity(first, now.UnixMilli(), actOpts{sessions: chunk, ctx: ctx})
		if err != nil {
			return res, err
		}
		for _, k := range chunk {
			ts := cand[k].ts
			if p := a.procs[k]; p != nil {
				ts = max(ts, p.last)
			}
			last[k] = ts
			if r := cand[k].root; r != k {
				treeLast[r] = max(treeLast[r], ts)
			}
		}
	}
	// A root: also its tree's newest row and exit in each day file.
	for _, k := range kept {
		if cand[k].root != k {
			continue
		}
		t, err := s.treeLastTS(all, k)
		if err != nil {
			return res, err
		}
		last[k] = max(last[k], t, treeLast[k], s.lost.treeLast(k))
	}
	for _, k := range kept {
		res.Exits = append(res.Exits, InferredExit{Session: k, TS: last[k], Root: cand[k].root})
	}
	return res, nil
}

// treeLastTS is the newest row time and the newest exit, in the same day
// file, of root's tree over days.
func (s *Store) treeLastTS(days []string, root string) (int64, error) {
	var out int64
	err := s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		var row, exit int64
		if err := f.db.QueryRow(`SELECT IFNULL(MAX(ts),0) FROM processes WHERE root = ?`, root).Scan(&row); err != nil {
			return err
		}
		if err := f.db.QueryRow(`SELECT IFNULL(MAX(e.ts),0) FROM proc_exits e JOIN processes p ON p.session = e.session
			WHERE p.root = ?`, root).Scan(&exit); err != nil {
			return err
		}
		out = max(out, row, exit)
		return nil
	})
	return out, err
}

// WriteInferredExits stores lost exits in the day files of their times,
// marked inferred; a session that has an exit there keeps it. Call it from
// the writer's goroutine (day files have one writer).
func (s *Store) WriteInferredExits(exits []InferredExit) error {
	if len(exits) == 0 {
		return nil
	}
	byDay := map[string][]InferredExit{}
	for _, e := range exits {
		if e.Session != "" && e.TS > 0 {
			d := s.DayOf(e.TS)
			byDay[d] = append(byDay[d], e)
		}
	}
	for day, list := range byDay {
		err := s.inTx(day, KindNet, func(_ *dayFile, tx *sql.Tx) error {
			st, err := tx.Prepare(`INSERT INTO proc_exits(session, ts, inferred) VALUES(?,?,1) ON CONFLICT(session) DO NOTHING`)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			for _, e := range list {
				if _, err := st.Exec(e.Session, e.TS); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, e := range list {
			s.lost.add(e.Session, e.Root, e.TS)
			s.clientEnded(e.Session, e.TS)
			if e.Root == e.Session {
				s.sessChanges.Add(1) // an agent session ended (live stream)
			}
		}
	}
	s.lookbackGen.Add(1) // the look-back's running roots changed
	return nil
}
