package store

import (
	"bytes"
	"fmt"
	"sort"
)

// ReadHit is one answer to "who read this file".
type ReadHit struct {
	Day  string `json:"day"`
	Tier string `json:"tier"` // "index" (tier 1), "burst" (tier 2) or "event" (tier 3 and plain fs events)
	// Exe, Session, Profile: who read it (Session is a sample for the
	// index tier).
	Exe       string `json:"exe"`
	Session   string `json:"session"`
	Profile   string `json:"profile"`
	First     int64  `json:"first"`
	Last      int64  `json:"last"`
	Count     int64  `json:"count"`
	Sensitive bool   `json:"sensitive"`
}

// WhoRead returns every recorded read of path in q's time range, newest
// first: read-index rows, process folder scans that include the file, and
// single read events (sensitive reads, and reads stored before compaction).
func (s *Store) WhoRead(path string, q Query) ([]ReadHit, error) {
	dir, name := splitPath(path)
	days, err := s.dayRange(Query{From: q.From, To: q.To})
	if err != nil {
		return nil, err
	}
	var out []ReadHit
	for _, d := range days {
		f, err := s.acquire(d, KindFs, false)
		if err != nil {
			return nil, err
		}
		if f == nil {
			continue
		}
		hits, err := s.whoReadDay(f, d, dir, name, q)
		s.release(f)
		if err != nil {
			return nil, err
		}
		out = append(out, hits...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	if l := q.limit(); len(out) > l {
		out = out[:l]
	}
	return out, nil
}

func (s *Store) whoReadDay(f *dayFile, day, dir, name string, q Query) ([]ReadHit, error) {
	var dirID int64
	err := f.db.QueryRow(`SELECT id FROM strs WHERE s = ?`, dir).Scan(&dirID)
	if err != nil {
		return nil, nil // folder never seen this day
	}
	str := `IFNULL((SELECT s FROM strs WHERE id=%s),'')`
	sub := func(col string) string { return replace(str, col) }
	var out []ReadHit
	timeCond := func(first, last string) (string, []any) {
		var c string
		var a []any
		if q.From > 0 {
			c += " AND " + last + " >= ?"
			a = append(a, q.From)
		}
		if q.To > 0 {
			c += " AND " + first + " < ?"
			a = append(a, q.To)
		}
		return c, a
	}

	// Tier 1: read index.
	c, a := timeCond("r.first_ts", "r.last_ts")
	rows, err := f.db.Query(`SELECT `+sub("r.exe")+`, `+sub("r.session")+`, `+sub("r.profile")+`,
		r.first_ts, r.last_ts, r.n FROM read_index r WHERE r.dir = ? AND r.name = ?`+c, append([]any{dirID, name}, a...)...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		h := ReadHit{Day: day, Tier: "index"}
		if err := rows.Scan(&h.Exe, &h.Session, &h.Profile, &h.First, &h.Last, &h.Count); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, h)
	}
	_ = rows.Close()

	// Tier 2: folder scans of this folder whose name list has the file.
	c, a = timeCond("b.first_ts", "b.last_ts")
	rows, err = f.db.Query(`SELECT `+sub("b.exe")+`, `+sub("b.session")+`, `+sub("b.profile")+`,
		b.first_ts, b.last_ts, b.names FROM read_bursts b WHERE b.dir = ?`+c, append([]any{dirID}, a...)...)
	if err != nil {
		return nil, err
	}
	want := []byte(name)
	for rows.Next() {
		h := ReadHit{Day: day, Tier: "burst", Count: 1}
		var blob []byte
		if err := rows.Scan(&h.Exe, &h.Session, &h.Profile, &h.First, &h.Last, &blob); err != nil {
			_ = rows.Close()
			return nil, err
		}
		names, err := s.dec.DecodeAll(blob, nil)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		for _, n := range bytes.Split(names, []byte("\n")) {
			if bytes.Equal(n, want) {
				out = append(out, h)
				break
			}
		}
	}
	_ = rows.Close()

	// Tier 3 and single events: read opens stored as events.
	c, a = timeCond("e.ts", "e.ts")
	rows, err = f.db.Query(`SELECT `+sub("e.exe")+`, `+sub("e.session")+`, `+sub("e.profile")+`,
		e.ts, IFNULL(e.sensitive,0) FROM events_fs e
		WHERE e.dir = ? AND e.name = ? AND e.op = (SELECT id FROM strs WHERE s = 'open')`+c, append([]any{dirID, name}, a...)...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		h := ReadHit{Day: day, Tier: "event", Count: 1}
		if err := rows.Scan(&h.Exe, &h.Session, &h.Profile, &h.First, &h.Sensitive); err != nil {
			return nil, err
		}
		h.Last = h.First
		out = append(out, h)
	}
	return out, rows.Err()
}

func replace(format, col string) string {
	return string(bytes.Replace([]byte(format), []byte("%s"), []byte(col), 1))
}

// ReadLogItem is one row of the compact read log: a
// read-index row (tier 1: one file, one program, one hour) or a folder scan
// (tier 2: Count files of the folder Path).
type ReadLogItem struct {
	Day     string `json:"day"`
	Tier    string `json:"tier"` // "index" or "burst"
	Exe     string `json:"exe"`
	Session string `json:"session"` // a sample for the index tier
	PID     int    `json:"pid"`
	Profile string `json:"profile"`
	First   int64  `json:"first"`
	Last    int64  `json:"last"`
	// Path: the file (index), or the folder (burst, with a trailing '/').
	Path string `json:"path"`
	// Count: reads (index) or files read (burst); Procs: processes (index).
	Count int64 `json:"count"`
	Procs int64 `json:"procs"`
}

// ReadCursor marks the last row of a read-log page: rows are ordered by
// day, then last read time (newest first), then index rows before folder
// scans, then their key (newest first). A row updated after a page moves
// up; no other row is skipped or repeated.
type ReadCursor struct {
	Day  string `json:"day"`
	TS   int64  `json:"ts"`
	Tier int    `json:"tier"` // 0 index, 1 burst
	// The row's key: exe, dir, hour, name (index) or id (burst).
	Exe  int64  `json:"exe,omitempty"`
	Dir  int64  `json:"dir,omitempty"`
	Hour int64  `json:"hour,omitempty"`
	Name string `json:"name,omitempty"`
	ID   int64  `json:"id,omitempty"`
}

// readLogRow is a ReadLogItem with its cursor.
type readLogRow struct {
	ReadLogItem
	cur ReadCursor
}

// ReadLog returns the read log in q's range (newest first, see ReadCursor)
// after the cursor: up to q.Limit rows and the cursor of the next page (nil
// at the end). q.Text keeps rows whose path or program (exe) holds
// it (a folder scan matches on its folder, not on the names in it).
func (s *Store) ReadLog(q Query, after *ReadCursor) ([]ReadLogItem, *ReadCursor, error) {
	days, err := s.dayRange(Query{From: q.From, To: q.To})
	if err != nil {
		return nil, nil, err
	}
	limit := q.limit()
	var out []readLogRow
	for _, d := range days {
		if len(out) > limit {
			break
		}
		if after != nil && d > after.Day {
			continue
		}
		f, err := s.acquire(d, KindFs, false)
		if err != nil {
			return nil, nil, err
		}
		if f == nil {
			continue
		}
		var cur *ReadCursor
		if after != nil && after.Day == d {
			cur = after
		}
		rows, err := s.readLogDay(f, d, q, cur, limit+1-len(out))
		s.release(f)
		if err != nil {
			return nil, nil, fmt.Errorf("store: %s/%s: %w", d, KindFs, err)
		}
		out = append(out, rows...)
	}
	var next *ReadCursor
	if len(out) > limit {
		out = out[:limit]
		c := out[limit-1].cur
		next = &c
	}
	items := make([]ReadLogItem, len(out))
	for i, r := range out {
		items[i] = r.ReadLogItem
	}
	return items, next, nil
}

// readLogDay returns up to limit rows of one day after cur, in order.
func (s *Store) readLogDay(f *dayFile, day string, q Query, cur *ReadCursor, limit int) ([]readLogRow, error) {
	var out []readLogRow
	for tier, t := range []struct{ name, table, path, n, procs, key, order, after string }{
		{
			"index", "read_index", "d.s || r.name", "r.n", "r.procs", "r.exe, r.dir, r.hour, r.name, 0",
			"r.last_ts DESC, r.exe DESC, r.dir DESC, r.hour DESC, r.name DESC",
			"(r.last_ts < ? OR (r.last_ts = ? AND ? = 0 AND (r.exe, r.dir, r.hour, r.name) < (?, ?, ?, ?)))",
		},
		{
			"burst", "read_bursts", "d.s", "r.n", "0", "r.exe, r.dir, 0, '', r.id",
			"r.last_ts DESC, r.id DESC",
			"(r.last_ts < ? OR (r.last_ts = ? AND (? = 0 OR r.id < ?)))",
		},
	} {
		var conds []string
		var args []any
		if q.From > 0 {
			conds, args = append(conds, "r.last_ts >= ?"), append(args, q.From)
		}
		if q.To > 0 {
			conds, args = append(conds, "r.first_ts < ?"), append(args, q.To)
		}
		if cur != nil {
			conds = append(conds, t.after)
			if tier == 0 {
				args = append(args, cur.TS, cur.TS, cur.Tier, cur.Exe, cur.Dir, cur.Hour, cur.Name)
			} else {
				args = append(args, cur.TS, cur.TS, cur.Tier, cur.ID)
			}
		}
		if q.Text != "" {
			l := likeArg(q.Text)
			conds = append(conds, `(x.s LIKE ? ESCAPE '\' OR `+t.path+` LIKE ? ESCAPE '\')`)
			args = append(args, l, l)
		}
		rows, err := f.db.Query(`SELECT x.s, IFNULL(se.s,''), IFNULL(p.s,''), r.first_ts, r.last_ts, `+t.path+`, `+t.n+`, `+t.procs+`, `+t.key+`
			FROM `+t.table+` r JOIN strs x ON x.id=r.exe JOIN strs d ON d.id=r.dir
			LEFT JOIN strs se ON se.id=r.session LEFT JOIN strs p ON p.id=r.profile`+
			and(conds...)+` ORDER BY `+t.order+` LIMIT ?`, append(args, limit)...)
		if err != nil {
			return nil, err
		}
		err = func() error {
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				it := readLogRow{ReadLogItem: ReadLogItem{Day: day, Tier: t.name}, cur: ReadCursor{Day: day, Tier: tier}}
				if err := rows.Scan(&it.Exe, &it.Session, &it.Profile, &it.First, &it.Last, &it.Path, &it.Count, &it.Procs,
					&it.cur.Exe, &it.cur.Dir, &it.cur.Hour, &it.cur.Name, &it.cur.ID); err != nil {
					return err
				}
				it.PID = sessionPID(it.Session)
				it.cur.TS = it.Last
				out = append(out, it)
			}
			return rows.Err()
		}()
		if err != nil {
			return nil, err
		}
	}
	// Merge: newest first; at one time index rows first, then by key.
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].cur, out[j].cur
		if a.TS != b.TS {
			return a.TS > b.TS
		}
		return a.Tier < b.Tier // within a tier the SQL order holds (stable)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
