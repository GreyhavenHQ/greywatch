package store

// The Files page: accesses to files of a category (SSH keys,
// credentials, …; package filecat) and the compact read log.
//
// A category row is an events_fs row that is
//   - a sensitive access (sensitive = 1: tier-3 reads and changes under the
//     sensitive paths), a file with a name-only category (env files,
//     password databases), or a rename or link (its target can be in a
//     category): stream A, the partial index fs_files_ts;
//   - any other row in a folder that a category covers (changes, and reads
//     of profiles with file reads on): stream B, the folder index.
//
// SQL only narrows: filecat decides each row's category in Go (the source
// path's, else a rename or link target's). Per day file generation
// (filesDay, each under its own lock) the folders are classified once
// (strs, grown as strings come in) and a row cache holds every category
// row (time, id, and the strings a search reads, interned per day): counts,
// pages and searches are served from it; a refresh reads only the rows
// written since. One worker goroutine warms caches for the sidebar and
// builds the index in older day files.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/filecat"
)

// fsCatIndex serves stream A: sensitive rows, name-only categories (any
// case) and renames and links (the target decides). Its WHERE must stay
// the text of fsCatPred (without the alias); a change needs a new index
// name. fs_cat_ts (an earlier build, case-sensitive names, no targets) is
// dropped where it is found.
const fsCatIndex = `CREATE INDEX IF NOT EXISTS fs_files_ts ON events_fs(ts, dir, name, sensitive) WHERE sensitive = 1 OR name GLOB '[.][eE][nN][vV]*' OR name GLOB '*.[kK][dD][bB][xX]' OR target_path <> '';`

const fsCatPred = `(e.sensitive = 1 OR e.name GLOB '[.][eE][nN][vV]*' OR e.name GLOB '*.[kK][dD][bB][xX]' OR e.target_path <> '')`

// notCatPred is the rows that are not in stream A (NULLs included).
const notCatPred = `NOT (IFNULL(e.sensitive,0) = 1 OR IFNULL(e.name,'') GLOB '[.][eE][nN][vV]*' OR IFNULL(e.name,'') GLOB '*.[kK][dD][bB][xX]' OR IFNULL(e.target_path,'') <> '')`

// New fs day files have the index from the start; older ones get it from
// the worker (not today's file, which the writer holds).
func init() { daySchema[KindFs] += "\n" + fsCatIndex }

// FileAccess is one row of the Files page's Sensitive tab.
type FileAccess struct {
	Day      string `json:"day"`
	ID       int64  `json:"id"`
	TS       int64  `json:"ts"`
	Session  string `json:"session"`
	PID      int    `json:"pid"`
	Exe      string `json:"exe"`
	Op       string `json:"op"`
	Access   string `json:"access"`
	Category string `json:"category"`
	Path     string `json:"path"`
	// TargetPath: the new path of a rename or link.
	TargetPath string `json:"target_path"`
	Result     string `json:"result"`
	Rule       string `json:"rule"`
	// Profile: the local profile that captured it ("default" or a user
	// profile's id). Block this opens its card.
	Profile string `json:"profile"`
	// Sensitive: under a sensitive path (sensitive_paths): its reads are
	// kept for every program.
	Sensitive bool `json:"sensitive"`
}

// FileCategoryCount is one category with its accesses in the range.
type FileCategoryCount struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	N     int64  `json:"n"`
	// ReadsKept: reads of some of the category's files are kept for every
	// program (they are under a default sensitive path).
	ReadsKept bool `json:"reads_kept"`
}

// ErrBadCategory: a category id that filecat does not know.
var ErrBadCategory = errors.New("store: unknown file category")

// FilesQuery selects the Sensitive tab's rows.
type FilesQuery struct {
	From, To int64
	// Q keeps rows whose path (or rename target) or program (exe)
	// holds this text (ASCII case ignored).
	Q string
	// Category keeps the items of one category (counts are for all).
	Category string
	Limit    int
	After    *Cursor
}

func (q FilesQuery) limit() int { return Query{Limit: q.Limit}.limit() }

// dayCats is what the folders of one day file can hold: only folders with a
// category are kept. Immutable once built (a refresh makes a new one).
type dayCats struct {
	maxID int64
	dirs  map[int64]filecat.Dir
}

// category is a row's category ("" = none): its folder's, else its name's,
// else (a rename or link) its target's, else Other for a sensitive row.
func (dc *dayCats) category(dir int64, name string, sensitive bool, target string) string {
	if d, ok := dc.dirs[dir]; ok {
		if c := d.Of(name); c != "" {
			return c
		}
	}
	if c := filecat.NameCategory(name); c != "" {
		return c
	}
	if target != "" {
		if c := filecat.Classify(target); c != "" {
			return c
		}
	}
	if sensitive {
		return filecat.Other
	}
	return ""
}

// filesDay is the Files state of one day file generation: its folder
// classes and its row cache. mu orders its refreshes and reads; SQL of one
// day never holds another day (or a store-wide lock).
type filesDay struct {
	mu   sync.Mutex
	gen  uint64
	cats *dayCats // nil until the first refresh
	rows *dayRows // nil until warm
}

// catRow is one category row in the row cache: time, id, and its search
// key (dayRows.keys).
type catRow struct {
	ts, id int64
	key    uint32
}

// catKey is what a search reads of a row; rows share it (one file read by
// one program many times).
type catKey struct {
	dir, exe     int64
	name, target string
}

// keyText is a catKey's text, lowercased: the path, the rename target, the
// program.
type keyText struct{ path, target, exe string }

// dayRows is the row cache of one day file: every category row up to
// lastID, per category, sorted by (ts, id), and the search keys. 24 bytes a
// row plus the distinct keys (the user's store: about 30,000 rows a day).
type dayRows struct {
	lastID int64
	rows   map[string][]catRow
	keys   []keyText
	keyOf  map[catKey]uint32
}

// matcher returns, per key, whether its path, target or program holds q
// (case ignored); nil for no search.
func (dr *dayRows) matcher(q string) []bool {
	if q == "" {
		return nil
	}
	q = strings.ToLower(q)
	m := make([]bool, len(dr.keys))
	for i, k := range dr.keys {
		m[i] = strings.Contains(k.path, q) || strings.Contains(k.target, q) || strings.Contains(k.exe, q)
	}
	return m
}

func catRowBefore(a, b catRow) bool { return a.ts < b.ts || (a.ts == b.ts && a.id < b.id) }

// filesDayOf returns the Files state of f's generation. A file removed
// since f was opened gets a state that is not kept.
func (s *Store) filesDayOf(f *dayFile) *filesDay {
	s.filesMu.Lock()
	defer s.filesMu.Unlock()
	if e := s.filesDays[f.day]; e != nil && e.gen == f.gen {
		return e
	}
	e := &filesDay{gen: f.gen}
	// Under filesMu: removeKind bumps the generation, then drops the day
	// under filesMu, so a state stored here is either current or dropped.
	s.mu.Lock()
	current := s.fsGen[f.day] == f.gen
	s.mu.Unlock()
	if current {
		if s.filesDays == nil {
			s.filesDays = map[string]*filesDay{}
		}
		s.filesDays[f.day] = e
	}
	return e
}

// dropFiles forgets a day's Files state (its fs file was removed).
func (s *Store) dropFiles(day string) {
	s.filesMu.Lock()
	delete(s.filesDays, day)
	s.filesMu.Unlock()
}

// refresh brings e up to date with f: the last row first (every row up to
// it uses folders the strings refresh then classifies), then the folders,
// then, with rows (or when warm), the row cache. The caller holds e.mu.
func (s *Store) refresh(e *filesDay, f *dayFile, rows bool) (maxRow int64, err error) {
	if err := f.db.QueryRow(`SELECT IFNULL(MAX(id),0) FROM events_fs`).Scan(&maxRow); err != nil {
		return 0, err
	}
	if e.cats, err = refreshCats(e.cats, f); err != nil {
		return 0, err
	}
	if rows || e.rows != nil {
		if err := s.refreshRows(e, f, maxRow); err != nil {
			return 0, err
		}
	}
	return maxRow, nil
}

// refreshCats classifies the strings of f added since dc (nil: all).
func refreshCats(dc *dayCats, f *dayFile) (*dayCats, error) {
	if dc == nil {
		dc = &dayCats{dirs: map[int64]filecat.Dir{}}
	}
	var maxID int64
	if err := f.db.QueryRow(`SELECT IFNULL(MAX(id),0) FROM strs`).Scan(&maxID); err != nil {
		return nil, err
	}
	if maxID <= dc.maxID {
		return dc, nil
	}
	rows, err := f.db.Query(`SELECT id, s FROM strs WHERE id > ? AND id <= ? AND s GLOB '/*/'`, dc.maxID, maxID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	next := &dayCats{maxID: maxID, dirs: dc.dirs}
	copied := false
	for rows.Next() {
		var id int64
		var dir string
		if err := rows.Scan(&id, &dir); err != nil {
			return nil, err
		}
		d := filecat.ClassifyDir(dir)
		if d.Empty() {
			continue
		}
		if !copied {
			next.dirs = make(map[int64]filecat.Dir, len(dc.dirs)+16)
			for k, v := range dc.dirs {
				next.dirs[k] = v
			}
			copied = true
		}
		next.dirs[id] = d
	}
	return next, rows.Err()
}

// refreshRows adds the category rows of f up to maxRow to e's row cache
// (builds it when cold). A reader whose maxRow is older than the cache
// gets the cache as it is. A failed refresh leaves the cache as it was.
// The caller holds e.mu.
func (s *Store) refreshRows(e *filesDay, f *dayFile, maxRow int64) error {
	dr := e.rows
	if dr == nil {
		dr = &dayRows{rows: map[string][]catRow{}, keyOf: map[catKey]uint32{}}
	}
	if maxRow <= dr.lastID {
		e.rows = dr
		return nil
	}
	dc := e.cats
	a, b := dc.streams(f.catIdx.Load())
	next := &dayRows{lastID: maxRow, rows: make(map[string][]catRow, len(dr.rows)), keys: dr.keys, keyOf: dr.keyOf}
	for c, rs := range dr.rows {
		next.rows[c] = rs
	}
	added := map[string]bool{}
	var newKeys []catKey
	for i, st := range []catStream{a, b} {
		if st.cond == "" {
			continue
		}
		from := st.from
		if dr.lastID > 0 {
			from = "events_fs e NOT INDEXED" // the new rows: a rowid range
		}
		rows, err := f.db.Query(`SELECT e.id, e.ts, e.dir, IFNULL(e.name,''), IFNULL(e.sensitive,0) = 1, IFNULL(e.target_path,''),
			IFNULL(e.exe,0) FROM `+from+` WHERE `+st.cond+` AND e.id > ? AND e.id <= ?`,
			append(append([]any{}, st.args...), dr.lastID, maxRow)...)
		if err != nil {
			return err
		}
		err = func() error {
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var r catRow
				var k catKey
				var sensitive bool
				if err := rows.Scan(&r.id, &r.ts, &k.dir, &k.name, &sensitive, &k.target, &k.exe); err != nil {
					return err
				}
				c := dc.category(k.dir, k.name, sensitive && i == 0, k.target)
				if c == "" {
					continue
				}
				idx, ok := next.keyOf[k]
				if !ok {
					if len(newKeys) == 0 { // copy the shared key table on first write
						next.keyOf = make(map[catKey]uint32, len(dr.keyOf)+64)
						for kk, v := range dr.keyOf {
							next.keyOf[kk] = v
						}
					}
					idx = uint32(len(dr.keys) + len(newKeys))
					next.keyOf[k] = idx
					newKeys = append(newKeys, k)
				}
				r.key = idx
				if !added[c] {
					next.rows[c] = append([]catRow(nil), next.rows[c]...) // copy on first write
					added[c] = true
				}
				next.rows[c] = append(next.rows[c], r)
			}
			return rows.Err()
		}()
		if err != nil {
			return err
		}
	}
	if len(newKeys) > 0 {
		texts, err := keyTexts(f, newKeys)
		if err != nil {
			return err
		}
		next.keys = append(append(make([]keyText, 0, len(dr.keys)+len(texts)), dr.keys...), texts...)
	}
	for c := range added {
		rs := next.rows[c]
		sort.Slice(rs, func(i, j int) bool { return catRowBefore(rs[i], rs[j]) })
	}
	e.rows = next
	return nil
}

// keyTexts resolves the strings of keys (one read of the strings used).
func keyTexts(f *dayFile, keys []catKey) ([]keyText, error) {
	want := map[int64]bool{}
	for _, k := range keys {
		want[k.dir], want[k.exe] = true, true
	}
	ids := make([]int64, 0, len(want))
	for id := range want {
		ids = append(ids, id)
	}
	str := map[int64]string{}
	rows, err := f.db.Query(`SELECT id, s FROM strs WHERE id IN (` + idList(ids) + `)`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id int64
		var v string
		if err := rows.Scan(&id, &v); err != nil {
			return nil, err
		}
		str[id] = strings.ToLower(v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]keyText, len(keys))
	for i, k := range keys {
		out[i] = keyText{path: str[k.dir] + strings.ToLower(k.name), target: strings.ToLower(k.target), exe: str[k.exe]}
	}
	return out, nil
}

// span is the part of rs in [from, to) (0 = open) and before cur.
func span(rs []catRow, from, to int64, cur *Cursor) []catRow {
	lo := 0
	if from > 0 {
		lo = sort.Search(len(rs), func(i int) bool { return rs[i].ts >= from })
	}
	hi := len(rs)
	if to > 0 {
		hi = sort.Search(len(rs), func(i int) bool { return rs[i].ts >= to })
	}
	if cur != nil {
		c := catRow{ts: cur.TS, id: cur.ID}
		hi = min(hi, sort.Search(len(rs), func(i int) bool { return !catRowBefore(rs[i], c) }))
	}
	if lo >= hi {
		return nil
	}
	return rs[lo:hi]
}

// cachedDay adds one day's counts to n (when n is not nil) and returns the
// ids (with their category) of its newest rows for the page: up to limit,
// before cur. q.Q keeps the rows whose path, target or program holds it.
// dr is a warm cache.
func cachedDay(dr *dayRows, q FilesQuery, cur *Cursor, limit int, n map[string]int64) ([]catRow, []string) {
	match := dr.matcher(q.Q)
	type pick struct {
		r   catRow
		cat string
	}
	var picks []pick
	for c, rs := range dr.rows {
		if n != nil {
			sp := span(rs, q.From, q.To, nil)
			if match == nil {
				n[c] += int64(len(sp))
			} else {
				for _, r := range sp {
					if match[r.key] {
						n[c]++
					}
				}
			}
		}
		if limit <= 0 || (q.Category != "" && c != q.Category) {
			continue
		}
		sp := span(rs, q.From, q.To, cur)
		got := 0
		for i := len(sp) - 1; i >= 0 && got < limit; i-- {
			if match == nil || match[sp[i].key] {
				picks = append(picks, pick{sp[i], c})
				got++
			}
		}
	}
	sort.Slice(picks, func(i, j int) bool { return catRowBefore(picks[j].r, picks[i].r) })
	if len(picks) > limit {
		picks = picks[:max(limit, 0)]
	}
	ids := make([]catRow, len(picks))
	cats := make([]string, len(picks))
	for i, p := range picks {
		ids[i], cats[i] = p.r, p.cat
	}
	return ids, cats
}

// rowsByID reads the rows of ids (newest first, as given) with their
// categories.
func (s *Store) rowsByID(f *dayFile, day string, ids []catRow, cats []string) ([]FileAccess, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	list := make([]int64, len(ids))
	at := map[int64]int{}
	for i, r := range ids {
		list[i] = r.id
		at[r.id] = i
	}
	rows, err := f.db.Query(`SELECT e.id, e.ts, dr.s || IFNULL(e.name,''), se.s, o.s, IFNULL(ac.s,''), r.s,
		IFNULL(e.rule,''), IFNULL(x.s,''), IFNULL(e.sensitive,0), IFNULL(e.target_path,''), IFNULL(pr.s,'')
		FROM events_fs e JOIN strs dr ON dr.id=e.dir JOIN strs se ON se.id=e.session
		JOIN strs o ON o.id=e.op JOIN strs r ON r.id=e.result LEFT JOIN strs ac ON ac.id=e.access LEFT JOIN strs x ON x.id=e.exe
		LEFT JOIN strs pr ON pr.id=e.profile
		WHERE e.id IN (` + idList(list) + `)`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]FileAccess, 0, len(ids))
	got := make([]*FileAccess, len(ids))
	for rows.Next() {
		r := FileAccess{Day: day}
		if err := rows.Scan(&r.ID, &r.TS, &r.Path, &r.Session, &r.Op, &r.Access, &r.Result,
			&r.Rule, &r.Exe, &r.Sensitive, &r.TargetPath, &r.Profile); err != nil {
			return nil, err
		}
		r.PID = sessionPID(r.Session)
		i := at[r.ID]
		r.Category = cats[i]
		got[i] = &r
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, r := range got {
		if r != nil { // rows are never deleted; a missing one is skipped
			out = append(out, *r)
		}
	}
	return out, nil
}

// Files worker tasks.
const (
	taskWarm  = iota // fill a day's row cache (the sidebar count)
	taskIndex        // build fs_files_ts and fs_target_ts in a day file written before them
)

// filesWorker is one background goroutine with a queue: warm days newest
// first, then index builds oldest first (one at a time: each is a full
// pass over events_fs, about a second for 3 million rows).
type filesWorker struct {
	mu      sync.Mutex
	warm    map[string]bool
	index   map[string]bool
	running bool
}

// scheduleFiles queues a task for day and starts the worker if needed.
func (s *Store) scheduleFiles(day string, task int) {
	w := &s.filesWork
	w.mu.Lock()
	if w.warm == nil {
		w.warm, w.index = map[string]bool{}, map[string]bool{}
	}
	if task == taskWarm {
		w.warm[day] = true
	} else {
		w.index[day] = true
	}
	start := !w.running
	w.running = true
	w.mu.Unlock()
	if !start {
		return
	}
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	if s.closed {
		w.mu.Lock()
		w.running = false
		w.mu.Unlock()
		return
	}
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		for {
			day, task, ok := w.next()
			if !ok {
				return
			}
			select {
			case <-s.closing:
				w.mu.Lock()
				w.running = false
				w.mu.Unlock()
				return
			default:
			}
			s.filesTaskMu.Lock()
			s.runFilesTask(day, task)
			s.filesTaskMu.Unlock()
		}
	}()
}

// next takes the next task; false (and the worker stops) when none is
// left.
func (w *filesWorker) next() (string, int, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	pick := func(m map[string]bool, newest bool) string {
		var d string
		for k := range m {
			if d == "" || (newest && k > d) || (!newest && k < d) {
				d = k
			}
		}
		delete(m, d)
		return d
	}
	if len(w.warm) > 0 {
		return pick(w.warm, true), taskWarm, true
	}
	if len(w.index) > 0 {
		return pick(w.index, false), taskIndex, true
	}
	w.running = false
	return "", 0, false
}

// testHookFilesTask runs before each worker task (tests).
var testHookFilesTask func(day string, task int)

func (s *Store) runFilesTask(day string, task int) {
	if testHookFilesTask != nil {
		testHookFilesTask(day, task)
	}
	// Never today's file: the writer holds it, and an index build would
	// hold its write lock past the writer's busy timeout.
	if task == taskIndex && day >= s.DayOf(time.Now().UnixMilli()) {
		return
	}
	f, err := s.acquire(day, KindFs, false)
	if err != nil || f == nil {
		return // removed, or not there
	}
	defer s.release(f)
	switch task {
	case taskWarm:
		e := s.filesDayOf(f)
		e.mu.Lock()
		_, _ = s.refresh(e, f, true)
		e.mu.Unlock()
	case taskIndex:
		if !fsIndexesMissing(f) {
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-s.closing:
				cancel()
			case <-ctx.Done():
			}
		}()
		if !f.catIdx.Load() || f.oldIdx.Load() {
			if _, err := f.db.ExecContext(ctx, `DROP INDEX IF EXISTS fs_cat_ts; `+fsCatIndex); err == nil {
				f.oldIdx.Store(false)
				f.catIdx.Store(true)
			}
		}
		// A failed build (disk full) leaves the file as it was: the scope
		// check reads it without the index.
		if !f.targetIdx.Load() {
			if _, err := f.db.ExecContext(ctx, fsTargetIndex); err == nil {
				f.targetIdx.Store(true)
			}
		}
	}
}

// fsIndexesMissing reports whether an fs day file lacks an index of this
// build (or keeps the old fs_cat_ts).
func fsIndexesMissing(f *dayFile) bool {
	return !f.catIdx.Load() || f.oldIdx.Load() || !f.targetIdx.Load()
}

// ensureCatIndex queues the index builds of a day file written before
// them.
func (s *Store) ensureCatIndex(f *dayFile) {
	if fsIndexesMissing(f) {
		s.scheduleFiles(f.day, taskIndex)
	}
}

// hasCatIndex reports whether an fs day file has fs_files_ts, and the
// earlier fs_cat_ts.
func hasCatIndex(db *sql.DB) (ok, old bool, err error) {
	ok, old, _, err = hasFsIndexes(db)
	return ok, old, err
}

// hasFsIndexes reports whether an fs day file has fs_files_ts, the
// earlier fs_cat_ts, and fs_target_ts.
func hasFsIndexes(db *sql.DB) (ok, old, target bool, err error) {
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='index' AND name IN ('fs_files_ts','fs_cat_ts','fs_target_ts')`)
	if err != nil {
		return false, false, false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return false, false, false, err
		}
		ok, old, target = ok || n == "fs_files_ts", old || n == "fs_cat_ts", target || n == "fs_target_ts"
	}
	return ok, old, target, rows.Err()
}

// likeArg is v as a LIKE pattern for "contains v" (ESCAPE '\').
func likeArg(v string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(v) + "%"
}

// catStream is one stream's condition for a day ("" = the stream has no
// rows).
type catStream struct {
	from string // the table, with the index to use
	cond string
	args []any
}

// streams returns the conditions of stream A and B. idx: the file has
// fs_files_ts (the planner does not pick it by itself on an analyzed file).
func (dc *dayCats) streams(idx bool) (a, b catStream) {
	var dirs, whole []int64
	globs := map[string]bool{}
	for id, d := range dc.dirs {
		if d.Whole != "" {
			whole = append(whole, id)
		}
		for _, f := range d.Files {
			globs[f.Pat] = true
		}
		dirs = append(dirs, id)
	}
	a.from, b.from = "events_fs e", "events_fs e INDEXED BY fs_dir_ts"
	if idx {
		a.from = "events_fs e INDEXED BY fs_files_ts"
	}
	a.cond = fsCatPred
	if len(dirs) == 0 {
		return a, b
	}
	var or []string
	if len(whole) > 0 {
		or = append(or, "e.dir IN ("+idList(whole)+")")
	}
	// Literal names in one IN (a lookup per row), patterns one by one.
	var lits, pats []string
	for g := range globs {
		if strings.ContainsAny(g, `*?[\`) {
			pats = append(pats, g)
		} else {
			lits = append(lits, g)
		}
	}
	sort.Strings(lits)
	sort.Strings(pats)
	if len(lits) > 0 {
		or = append(or, "lower(IFNULL(e.name,'')) IN (?"+strings.Repeat(",?", len(lits)-1)+")")
		for _, l := range lits {
			b.args = append(b.args, l)
		}
	}
	for _, g := range pats {
		or = append(or, "lower(IFNULL(e.name,'')) GLOB ?")
		b.args = append(b.args, g)
	}
	b.cond = "e.dir IN (" + idList(dirs) + ") AND " + notCatPred + " AND (" + strings.Join(or, " OR ") + ")"
	return a, b
}

func idList(ids []int64) string {
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var b strings.Builder
	for i, id := range ids {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatInt(id, 10))
	}
	return b.String()
}

// FilesResult is the Sensitive tab: the counts per category (for q and the
// range, all categories; nil on a later page), their total, and one page of
// rows.
type FilesResult struct {
	Categories []FileCategoryCount `json:"categories"`
	Total      int64               `json:"total"`
	Items      []FileAccess        `json:"items"`
	Next       *Cursor             `json:"-"`
}

// SensitiveFiles returns the Sensitive tab for q. readsKept marks the
// categories whose reads are kept for every program. noItems: counts only.
// A later page (q.After) has no counts: the first page has them.
func (s *Store) SensitiveFiles(q FilesQuery, readsKept map[string]bool, noItems bool) (FilesResult, error) {
	if q.Category != "" && !filecat.Known(q.Category) {
		return FilesResult{}, fmt.Errorf("%w %q", ErrBadCategory, q.Category)
	}
	days, err := s.dayRange(Query{From: q.From, To: q.To})
	if err != nil {
		return FilesResult{}, err
	}
	var counts map[string]int64
	if q.After == nil {
		counts = map[string]int64{}
	}
	var items []FileAccess
	limit := q.limit()
	for _, d := range days {
		want := !noItems && len(items) < limit && (q.After == nil || d <= q.After.Day)
		if counts == nil && !want {
			continue
		}
		f, err := s.acquire(d, KindFs, false)
		if err != nil {
			return FilesResult{}, err
		}
		if f == nil {
			continue
		}
		err = func() error {
			defer s.release(f)
			s.ensureCatIndex(f)
			e := s.filesDayOf(f)
			e.mu.Lock()
			if _, err := s.refresh(e, f, true); err != nil {
				e.mu.Unlock()
				return err
			}
			var cur *Cursor
			if q.After != nil && q.After.Day == d {
				cur = q.After
			}
			n := 0
			if want {
				n = limit - len(items)
			}
			ids, cats := cachedDay(e.rows, q, cur, n, counts)
			e.mu.Unlock()
			rs, err := s.rowsByID(f, d, ids, cats)
			items = append(items, rs...)
			return err
		}()
		if err != nil {
			return FilesResult{}, fmt.Errorf("store: %s/%s: %w", d, KindFs, err)
		}
	}
	res := FilesResult{Items: items}
	if counts != nil {
		for _, c := range filecat.Categories {
			n := counts[c.ID]
			res.Categories = append(res.Categories, FileCategoryCount{ID: c.ID, Label: c.Label, N: n, ReadsKept: readsKept[c.ID]})
			res.Total += n
		}
	}
	if !noItems {
		if res.Items == nil {
			res.Items = []FileAccess{}
		}
		res.Next = next(items, limit, func(e FileAccess) Cursor { return Cursor{e.Day, e.TS, e.ID} })
	}
	return res, nil
}

// FileAccessTotal is the Sensitive tab's total for a range without a
// search; it fills cold caches first (seconds on a cold store).
func (s *Store) FileAccessTotal(from, to int64) (int64, error) {
	r, err := s.SensitiveFiles(FilesQuery{From: from, To: to}, nil, true)
	return r.Total, err
}

// FileAccessTotalWarm is FileAccessTotal for the sidebar (every 5 s): it
// never builds a cache or waits for a day in use. A cold day is queued for
// the worker and ok is false (no count yet); a warm day gets the rows
// written since (one small read).
func (s *Store) FileAccessTotalWarm(from, to int64) (n int64, ok bool, err error) {
	days, err := s.dayRange(Query{From: from, To: to})
	if err != nil {
		return 0, false, err
	}
	ok = true
	counts := map[string]int64{}
	q := FilesQuery{From: from, To: to}
	// The index builds are queued after all the warm tasks of this call. A
	// build that is queued first starts the worker, which then runs it (a
	// full pass over the day's events) before the warm tasks that the
	// sidebar count waits for.
	var index []string
	defer func() {
		for _, d := range index {
			s.scheduleFiles(d, taskIndex)
		}
	}()
	for _, d := range days {
		f, err := s.acquire(d, KindFs, false)
		if err != nil {
			return 0, false, err
		}
		if f == nil {
			continue
		}
		if fsIndexesMissing(f) {
			index = append(index, d)
		}
		e := s.filesDayOf(f)
		if !e.mu.TryLock() {
			ok = false // a build or a page holds the day
			s.release(f)
			continue
		}
		if e.rows == nil {
			e.mu.Unlock()
			s.release(f)
			s.scheduleFiles(d, taskWarm)
			ok = false
			continue
		}
		_, err = s.refresh(e, f, true)
		if err == nil {
			cachedDay(e.rows, q, nil, 0, counts)
		}
		e.mu.Unlock()
		s.release(f)
		if err != nil {
			return 0, false, fmt.Errorf("store: %s/%s: %w", d, KindFs, err)
		}
	}
	for _, c := range counts {
		n += c
	}
	return n, ok, nil
}

// WaitBackground waits for the background work started so far (tests).
func (s *Store) WaitBackground() { s.bg.Wait() }
