package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
)

// File rules preview: the stored fs rows a rule chain can
// match, read with SQL that only narrows (folder ranges, file names, ops),
// and the processes of a program and its descendants. The caller decides
// each row with the engine's own matching.

// ProcFilter narrows the identity rows a match rule can match: SigningID or
// TeamID equal, PathFrom ≤ path < PathTo (a literal prefix). Empty fields
// do not narrow; at least one must be set.
type ProcFilter struct {
	SigningID, TeamID string
	PathFrom, PathTo  string
}

// procDays are the days with identity rows for [from, to]: the range
// padded, and lookback days before it (a long-running process has its row
// on the day it was first seen).
func (s *Store) procDays(from, to int64, lookbackDays int) ([]string, error) {
	pad := int64(dayPad) + int64(lookbackDays)*dayPad
	days, err := s.Days()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, d := range days {
		if from > 0 && d < s.DayOf(from-pad) {
			continue
		}
		if to > 0 && d > s.DayOf(to+dayPad) {
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

// FindProcs returns the identity rows (one per session, merged across
// days) that pass one of the filters, from the range's days and
// lookbackDays before them. ctx bounds the reads.
func (s *Store) FindProcs(ctx context.Context, from, to int64, lookbackDays int, filters []ProcFilter) ([]ProcRow, error) {
	var conds []string
	var args []any
	for _, f := range filters {
		var c []string
		if f.SigningID != "" {
			c, args = append(c, "signing_id = ?"), append(args, f.SigningID)
		}
		if f.TeamID != "" {
			c, args = append(c, "team_id = ?"), append(args, f.TeamID)
		}
		if f.PathFrom != "" || f.PathTo != "" {
			c, args = append(c, "path >= ? AND path < ?"), append(args, f.PathFrom, f.PathTo)
		}
		if len(c) == 0 {
			return nil, fmt.Errorf("store: empty process filter")
		}
		conds = append(conds, "("+strings.Join(c, " AND ")+")")
	}
	if len(conds) == 0 {
		return nil, nil
	}
	return s.procRows(ctx, from, to, lookbackDays, "("+strings.Join(conds, " OR ")+")", args)
}

// ChildProcs returns the identity rows whose parent is one of parents.
func (s *Store) ChildProcs(ctx context.Context, from, to int64, lookbackDays int, parents []string) ([]ProcRow, error) {
	var out []ProcRow
	for i := 0; i < len(parents); i += 500 {
		chunk := parents[i:min(i+500, len(parents))]
		args := make([]any, len(chunk))
		for j, p := range chunk {
			args[j] = p
		}
		rows, err := s.procRows(ctx, from, to, lookbackDays, "parent_session IN (?"+strings.Repeat(",?", len(chunk)-1)+")", args)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

func (s *Store) procRows(ctx context.Context, from, to int64, lookbackDays int, where string, args []any) ([]ProcRow, error) {
	days, err := s.procDays(from, to, lookbackDays)
	if err != nil {
		return nil, err
	}
	by := map[string]ProcRow{}
	var order []string
	err = s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		rows, err := f.db.QueryContext(ctx, `SELECT `+procCols+` FROM processes WHERE `+where, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			p, err := scanProc(rows)
			if err != nil {
				return err
			}
			if o, ok := by[p.Session]; ok {
				p = mergeProc(o, p)
			} else {
				order = append(order, p.Session)
			}
			by[p.Session] = p
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	out := make([]ProcRow, 0, len(order))
	for _, k := range order {
		out = append(out, by[k])
	}
	return out, nil
}

// IdentitiesOn returns the identity rows of sessions seen on day: that
// day's rows, then up to identityLookbackDays before it.
func (s *Store) IdentitiesOn(day string, sessions []string) (map[string]ProcRow, error) {
	if !ValidDay(day) {
		return nil, ErrBadDay
	}
	return s.identities([]string{day}, sessions)
}

// FsScanGroup narrows rows to some folders, a file name and some ops:
// rows whose folder is in one of Ranges (from ≤ dir < to; folders end with
// "/"), is one of Dirs, or matches one of Globs (SQL GLOB); Name a SQL GLOB
// on the file name ("" any); Ops wire ops (nil any). No Ranges, Dirs and
// Globs: any folder. With Fold, folders
// and names compare lowercased (the bounds and Name must be lowercase).
type FsScanGroup struct {
	Ranges [][2]string
	Dirs   []string
	Globs  []string
	Name   string
	Ops    []string
}

// FsScan selects the rows of a preview: the range, the groups (any), the
// rows with a rename or link target when Targets (the target can match),
// and the processes: Sessions (nil: every process).
type FsScan struct {
	From, To int64
	Groups   []FsScanGroup
	Targets  bool
	// All: every row in the range (a rule no group can narrow).
	All      bool
	Fold     bool
	Sessions map[string]bool
}

// FsScanRow is one candidate row.
type FsScanRow struct {
	Day     string
	ID, TS  int64
	Session string
	Exe     string
	Op      string
	Access  string
	Path    string
	Target  string
}

// sessionSQL: up to this many sessions are filtered in SQL.
const sessionSQL = 500

// ScanFs calls fn with the candidate rows of q, one day at a time (days in
// no order, rows of a day in no order). Days run on up to 4 goroutines and
// fn is called from them concurrently; it may use the store. checked
// counts the rows of the processes in the range (every row with Sessions
// nil). A false from fn stops the scan.
func (s *Store) ScanFs(ctx context.Context, q FsScan, fn func(day []FsScanRow) bool) (checked int64, err error) {
	days, err := s.dayRange(Query{From: q.From, To: q.To})
	if err != nil {
		return 0, err
	}
	var (
		mu       sync.Mutex
		stopped  bool
		firstErr error
		wg       sync.WaitGroup
		sem      = make(chan struct{}, 4)
	)
	emit := func(rows []FsScanRow, n int64) {
		mu.Lock()
		checked += n
		skip := stopped
		mu.Unlock()
		if !skip && len(rows) > 0 && !fn(rows) {
			mu.Lock()
			stopped = true
			mu.Unlock()
		}
	}
	for _, d := range days {
		wg.Add(1)
		sem <- struct{}{}
		go func(d string) {
			defer wg.Done()
			defer func() { <-sem }()
			mu.Lock()
			skip := stopped || firstErr != nil
			mu.Unlock()
			if skip || ctx.Err() != nil {
				return
			}
			rows, n, err := s.scanDay(ctx, d, q)
			if err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("store: %s/fs: %w", d, err)
				}
				mu.Unlock()
				return
			}
			emit(rows, n)
		}(d)
	}
	wg.Wait()
	if firstErr == nil {
		firstErr = ctx.Err()
	}
	return checked, firstErr
}

func (s *Store) scanDay(ctx context.Context, day string, q FsScan) ([]FsScanRow, int64, error) {
	f, err := s.acquire(day, KindFs, false)
	if err != nil || f == nil {
		return nil, 0, err
	}
	defer s.release(f)
	conn, err := f.db.Conn(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = conn.Close() }()

	// The processes: session string ids (filter in SQL when few).
	var sessIDs map[int64]bool
	if q.Sessions != nil {
		sessIDs = map[int64]bool{}
		keys := make([]string, 0, len(q.Sessions))
		for k := range q.Sessions {
			keys = append(keys, k)
		}
		if err := strIDs(ctx, conn, keys, func(id int64) { sessIDs[id] = true }); err != nil {
			return nil, 0, err
		}
		if len(sessIDs) == 0 {
			return nil, 0, nil
		}
	}
	tw, targs := Query{From: q.From, To: q.To}.where(day, "f")
	procCond := ""
	if sessIDs != nil && len(sessIDs) <= sessionSQL {
		var ids []string
		for id := range sessIDs {
			ids = append(ids, fmt.Sprint(id))
		}
		procCond = "f.session IN (" + strings.Join(ids, ",") + ")"
	}

	// The checked total.
	var checked int64
	cnt := `SELECT COUNT(*) FROM events_fs f` + and(tw, procCond)
	if len(sessIDs) > sessionSQL {
		// Many sessions: count per session in SQL, keep ours in Go.
		rows, err := conn.QueryContext(ctx, `SELECT f.session, COUNT(*) FROM events_fs f INDEXED BY fs_session_ts`+and(tw)+` GROUP BY 1`, targs...)
		if err != nil {
			return nil, 0, err
		}
		for rows.Next() {
			var sid, n int64
			if err := rows.Scan(&sid, &n); err != nil {
				_ = rows.Close()
				return nil, 0, err
			}
			if sessIDs[sid] {
				checked += n
			}
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return nil, 0, err
		}
	} else if err := conn.QueryRowContext(ctx, cnt, targs...).Scan(&checked); err != nil {
		return nil, 0, err
	}
	if checked == 0 {
		return nil, 0, nil
	}

	// The candidates.
	var with []string
	var withArgs, condArgs []any
	var ors []string
	low := func(col string) string {
		if q.Fold {
			return "lower(" + col + ")"
		}
		return col
	}
	dirCTE := func(g FsScanGroup) string {
		name := fmt.Sprintf("d%d", len(with))
		var dc []string
		for _, r := range g.Ranges {
			dc = append(dc, "("+low("s")+" >= ? AND "+low("s")+" < ?)")
			withArgs = append(withArgs, r[0], r[1])
		}
		if len(g.Dirs) > 0 {
			dc = append(dc, low("s")+" IN ("+strings.TrimSuffix(strings.Repeat("?,", len(g.Dirs)), ",")+")")
			for _, d := range g.Dirs {
				withArgs = append(withArgs, d)
			}
		}
		for _, gl := range g.Globs {
			dc = append(dc, low("s")+" GLOB ?")
			withArgs = append(withArgs, gl)
		}
		with = append(with, name+"(id) AS MATERIALIZED (SELECT id FROM strs WHERE "+strings.Join(dc, " OR ")+")")
		return "f.dir IN (SELECT id FROM " + name + ")"
	}
	if !q.All {
		// One term per op set (op ids inline): the folders of its groups
		// without a name in one CTE, its any-folder names as GLOBs, its
		// folder-and-name groups each.
		type opSet struct {
			ops   []string
			dirs  FsScanGroup
			names []string
			both  []FsScanGroup
		}
		var sets []*opSet
		byOps := map[string]*opSet{}
		for _, g := range q.Groups {
			k := strings.Join(g.Ops, ",")
			o := byOps[k]
			if o == nil {
				o = &opSet{ops: g.Ops}
				byOps[k] = o
				sets = append(sets, o)
			}
			hasDir := len(g.Ranges)+len(g.Dirs)+len(g.Globs) > 0
			switch {
			case !hasDir && g.Name == "":
				q.All = true
			case g.Name == "":
				o.dirs.Ranges = append(o.dirs.Ranges, g.Ranges...)
				o.dirs.Dirs = append(o.dirs.Dirs, g.Dirs...)
				o.dirs.Globs = append(o.dirs.Globs, g.Globs...)
			case !hasDir:
				o.names = append(o.names, g.Name)
			default:
				o.both = append(o.both, g)
			}
		}
		opIDs := map[string]int64{}
		if !q.All {
			var all []string
			for _, o := range sets {
				all = append(all, o.ops...)
			}
			if err := strIDsNamed(ctx, conn, all, func(s string, id int64) { opIDs[s] = id }); err != nil {
				return nil, 0, err
			}
		}
		for _, o := range sets {
			if q.All {
				break
			}
			var terms []string
			if len(o.dirs.Ranges)+len(o.dirs.Dirs)+len(o.dirs.Globs) > 0 {
				terms = append(terms, dirCTE(o.dirs))
			}
			for _, n := range o.names {
				terms = append(terms, low("f.name")+" GLOB ?")
				condArgs = append(condArgs, n)
			}
			for _, g := range o.both {
				terms = append(terms, "("+dirCTE(g)+" AND "+low("f.name")+" GLOB ?)")
				condArgs = append(condArgs, g.Name)
			}
			term := "(" + strings.Join(terms, " OR ") + ")"
			if len(o.ops) > 0 {
				var ids []string
				for _, op := range o.ops {
					if id, ok := opIDs[op]; ok {
						ids = append(ids, fmt.Sprint(id))
					}
				}
				if len(ids) == 0 {
					continue // no row has these ops today
				}
				term = "(f.op IN (" + strings.Join(ids, ",") + ") AND " + term + ")"
			}
			ors = append(ors, term)
		}
		if q.Targets {
			ors = append(ors, "(f.target_path <> '')")
		}
	}
	cond := "0"
	if q.All {
		cond = ""
		condArgs = nil
	} else if len(ors) > 0 {
		cond = "(" + strings.Join(ors, " OR ") + ")"
	}
	if cond == "0" {
		return nil, checked, nil
	}
	pre := ""
	if len(with) > 0 {
		pre = "WITH " + strings.Join(with, ", ") + " "
	}
	from := "events_fs f"
	idCond, idArgs := "", []any(nil)
	if procCond == "" {
		// Rows are written in time order: read the table in rowid order
		// over the range's ids (sequential pages), not each row through
		// the time index.
		var lo, hi sql.NullInt64
		if err := conn.QueryRowContext(ctx, `SELECT MIN(f.id), MAX(f.id) FROM events_fs f INDEXED BY fs_ts`+and(tw), targs...).Scan(&lo, &hi); err != nil {
			return nil, 0, err
		}
		if !lo.Valid {
			return nil, checked, nil
		}
		from += " NOT INDEXED"
		idCond, idArgs = "f.id >= ? AND f.id <= ?", []any{lo.Int64, hi.Int64}
	}
	args := append(append(append(append([]any{}, withArgs...), targs...), idArgs...), condArgs...)
	// Ids, not joined strings: each string is read once per day and
	// shared by its rows (fewer lookups and allocations).
	sqlText := pre + `SELECT f.id, f.ts, f.session, IFNULL(f.exe, -1), f.op, IFNULL(f.access, -1), f.dir, IFNULL(f.name,''), IFNULL(f.target_path,'')
		FROM ` + from + and(tw, idCond, cond, procCond)
	rows, err := conn.QueryContext(ctx, sqlText, args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	type rowIDs struct{ sess, exe, op, access, dir int64 }
	names := map[int64]string{}
	var out []FsScanRow
	var refs []rowIDs
	for rows.Next() {
		var r FsScanRow
		var x rowIDs
		if err := rows.Scan(&r.ID, &r.TS, &x.sess, &x.exe, &x.op, &x.access, &x.dir, &r.Path, &r.Target); err != nil {
			return nil, 0, err
		}
		if sessIDs != nil && !sessIDs[x.sess] {
			continue
		}
		r.Day = day
		out = append(out, r)
		refs = append(refs, x)
		for _, id := range []int64{x.sess, x.exe, x.op, x.access, x.dir} {
			if id >= 0 {
				names[id] = ""
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	_ = rows.Close()
	ids := make([]int64, 0, len(names))
	for id := range names {
		ids = append(ids, id)
	}
	for i := 0; i < len(ids); i += 500 {
		chunk := ids[i:min(i+500, len(ids))]
		parts := make([]string, len(chunk))
		for j, id := range chunk {
			parts[j] = fmt.Sprint(id)
		}
		rs, err := conn.QueryContext(ctx, `SELECT id, s FROM strs WHERE id IN (`+strings.Join(parts, ",")+`)`)
		if err != nil {
			return nil, 0, err
		}
		for rs.Next() {
			var id int64
			var v string
			if err := rs.Scan(&id, &v); err != nil {
				_ = rs.Close()
				return nil, 0, err
			}
			names[id] = v
		}
		_ = rs.Close()
		if err := rs.Err(); err != nil {
			return nil, 0, err
		}
	}
	for i := range out {
		x := refs[i]
		r := &out[i]
		r.Session, r.Exe, r.Op, r.Access = names[x.sess], names[x.exe], names[x.op], names[x.access]
		r.Path = names[x.dir] + r.Path
	}
	return out, checked, nil
}

// strIDsNamed calls fn with each of keys that the day file has and its
// strs id.
func strIDsNamed(ctx context.Context, conn *sql.Conn, keys []string, fn func(string, int64)) error {
	for i := 0; i < len(keys); i += 500 {
		chunk := keys[i:min(i+500, len(keys))]
		args := make([]any, len(chunk))
		for j, k := range chunk {
			args[j] = k
		}
		rows, err := conn.QueryContext(ctx, `SELECT s, id FROM strs WHERE s IN (?`+strings.Repeat(",?", len(chunk)-1)+`)`, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var s string
			var id int64
			if err := rows.Scan(&s, &id); err != nil {
				_ = rows.Close()
				return err
			}
			fn(s, id)
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	return nil
}

// strIDs calls fn with the strs id of each of keys that the day file has.
func strIDs(ctx context.Context, conn *sql.Conn, keys []string, fn func(int64)) error {
	for i := 0; i < len(keys); i += 500 {
		chunk := keys[i:min(i+500, len(keys))]
		args := make([]any, len(chunk))
		for j, k := range chunk {
			args[j] = k
		}
		rows, err := conn.QueryContext(ctx, `SELECT id FROM strs WHERE s IN (?`+strings.Repeat(",?", len(chunk)-1)+`)`, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			fn(id)
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	return nil
}

// PrefixEnd is the first string after every string that starts with p.
func PrefixEnd(p string) string { return prefixEnd(p) }

// SessionPID is the pid of a session ("<boot>:<pid>:<version>"), or 0.
func SessionPID(session string) int { return sessionPID(session) }
