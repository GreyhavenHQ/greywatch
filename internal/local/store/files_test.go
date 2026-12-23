package store

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/filecat"
	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
)

func filesFixture(t *testing.T, s *Store) time.Time {
	t.Helper()
	t0 := day0()
	ev := func(min int, exe, op, path string, sensitive bool) FsRow {
		r := fsEv(t0.Add(time.Duration(min)*time.Minute), "boot:4:1", op, path, sensitive)
		r.Exe = exe
		if exe == "ssh" {
			r.Profile = "rules:ssh"
		}
		if op == "open" {
			r.Access = "read"
		}
		return r
	}
	mustWrite(t, s, &Batch{Fs: []FsRow{
		ev(1, "ssh", "open", "/Users/a/.ssh/id_ed25519", true),                                                    // ssh (A)
		ev(2, "docker", "open", "/Users/a/.docker/config.json", true),                                             // credentials (A)
		ev(3, "vim", "write", "/Users/a/.zshrc", false),                                                           // persistence (B, file rule)
		ev(4, "vim", "write", "/Users/a/notes.txt", false),                                                        // none (home folder, no rule)
		ev(5, "node", "create", "/Users/a/src/app/.env", false),                                                   // env (A, name)
		ev(6, "node", "create", "/Users/a/src/app/.env.example", false),                                           // none (template)
		ev(7, "chrome", "write", "/Users/a/Library/Application Support/Google/Chrome/Default/Login Data", false),  // browser (B)
		ev(8, "chrome", "write", "/Users/a/Library/Application Support/Google/Chrome/Default/Preferences", false), // none
		ev(9, "mail", "write", "/Users/a/Library/Mail/V10/x.emlx", false),                                         // mail (B, tree)
		ev(10, "x", "open", "/opt/custom/secret", true),                                                           // other (sensitive, no category)
		ev(11, "zsh", "write", "/Users/a/.ssh/config", false),                                                     // ssh (B, tree)
		ev(12, "evil", "create", "/Users/a/Library/LaunchAgents/x.plist", false),                                  // persistence (B)
		ev(13, "ssh", "open", "/Users/a/.ssh/id_ed25519", true),                                                   // ssh (A)
	}})
	// The next day: one more.
	mustWrite(t, s, &Batch{Fs: []FsRow{
		fsEv(t0.Add(24*time.Hour), "boot:9:1", "unlink", "/Users/a/.aws/credentials", false),
	}})
	return t0
}

func catCounts(r FilesResult) map[string]int64 {
	m := map[string]int64{}
	for _, c := range r.Categories {
		if c.N > 0 {
			m[c.ID] = c.N
		}
	}
	return m
}

func TestSensitiveFiles(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := filesFixture(t, s)
	from, to := ms(t0.Add(-time.Hour)), ms(t0.Add(48*time.Hour))
	r, err := s.SensitiveFiles(FilesQuery{From: from, To: to}, map[string]bool{filecat.SSH: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{"ssh": 3, "credentials": 2, "persistence": 2, "env": 1, "browser": 1, "mail": 1, "other": 1}
	if got := catCounts(r); !mapsEqual(got, want) {
		t.Fatalf("counts %v, want %v", got, want)
	}
	if r.Total != 11 || len(r.Items) != 11 || r.Next != nil {
		t.Fatalf("total %d items %d next %v", r.Total, len(r.Items), r.Next)
	}
	if len(r.Categories) != len(filecat.Categories) || !r.Categories[0].ReadsKept || r.Categories[1].ReadsKept {
		t.Fatalf("categories %+v", r.Categories)
	}
	// Newest first, across days; fields filled.
	if r.Items[0].Path != "/Users/a/.aws/credentials" || r.Items[0].Category != "credentials" || r.Items[0].PID != 9 {
		t.Fatalf("first %+v", r.Items[0])
	}
	last := r.Items[len(r.Items)-1]
	if last.Path != "/Users/a/.ssh/id_ed25519" || last.Op != "open" || last.Access != "read" || !last.Sensitive || last.Exe != "ssh" || last.PID != 4 || last.Profile != "rules:ssh" {
		t.Fatalf("last %+v", last)
	}
	if r.Items[0].Profile != "" { // no profile stored
		t.Fatalf("first profile %q", r.Items[0].Profile)
	}
	for i := 1; i < len(r.Items); i++ {
		if r.Items[i].TS > r.Items[i-1].TS {
			t.Fatal("not newest first")
		}
	}

	// Category filters items only.
	r, err = s.SensitiveFiles(FilesQuery{From: from, To: to, Category: filecat.SSH}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Items) != 3 || r.Total != 11 {
		t.Fatalf("ssh: %d items, total %d", len(r.Items), r.Total)
	}
	for _, c := range []string{filecat.Env, filecat.Other, filecat.Persistence, filecat.Passwords} {
		r, err = s.SensitiveFiles(FilesQuery{From: from, To: to, Category: c}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(r.Items)) != want[c] {
			t.Errorf("%s: %d items, want %d", c, len(r.Items), want[c])
		}
	}
	if _, err := s.SensitiveFiles(FilesQuery{Category: "nope"}, nil, false); err == nil {
		t.Error("unknown category accepted")
	}

	// q: path or program, case ignored; counts follow it.
	r, err = s.SensitiveFiles(FilesQuery{From: from, To: to, Q: "SSH"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := catCounts(r); !mapsEqual(got, map[string]int64{"ssh": 3}) {
		t.Fatalf("q=SSH counts %v", got)
	}
	r, err = s.SensitiveFiles(FilesQuery{From: from, To: to, Q: "vim"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Total != 1 || len(r.Items) != 1 || r.Items[0].Path != "/Users/a/.zshrc" {
		t.Fatalf("q=vim %+v", r)
	}
	r, err = s.SensitiveFiles(FilesQuery{From: from, To: to, Q: "50%"}, nil, false)
	if err != nil || r.Total != 0 {
		t.Fatalf("q with %%: %v %d", err, r.Total)
	}

	// Range: the first day only.
	r, err = s.SensitiveFiles(FilesQuery{From: from, To: ms(t0.Add(12 * time.Hour))}, nil, false)
	if err != nil || r.Total != 10 {
		t.Fatalf("day 1: %v %d", err, r.Total)
	}
	n, err := s.FileAccessTotal(from, to)
	if err != nil || n != 11 {
		t.Fatalf("FileAccessTotal %d %v", n, err)
	}

	// Paging: pages of 4 give every row once, in order.
	var all []FileAccess
	q := FilesQuery{From: from, To: to, Limit: 4}
	for i := 0; ; i++ {
		r, err := s.SensitiveFiles(q, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, r.Items...)
		if r.Next == nil || i > 10 {
			break
		}
		q.After = r.Next
	}
	if len(all) != 11 {
		t.Fatalf("paged %d rows", len(all))
	}
	seen := map[Ref]bool{}
	for i, it := range all {
		key := Ref{Day: it.Day, ID: it.ID}
		if seen[key] {
			t.Fatalf("row %v twice", key)
		}
		seen[key] = true
		if i > 0 && it.TS > all[i-1].TS {
			t.Fatal("paged rows out of order")
		}
	}
}

// Many rows in one stream and few in the other: pages must not skip or
// repeat rows.
func TestSensitiveFilesMergeBatches(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	var rows []FsRow
	for i := 0; i < 300; i++ {
		// Stream A (sensitive) every second; stream B (Mail) every 7th.
		rows = append(rows, fsEv(t0.Add(time.Duration(i)*time.Second), "b:1:1", "open", "/Users/a/.ssh/k", true))
		if i%7 == 0 {
			rows = append(rows, fsEv(t0.Add(time.Duration(i)*time.Second), "b:2:1", "write", "/Users/a/Library/Mail/m", false))
		}
		// Rows of no category in a covered folder (filtered in Go).
		rows = append(rows, fsEv(t0.Add(time.Duration(i)*time.Second), "b:3:1", "write", "/Users/a/notes", false))
	}
	mustWrite(t, s, &Batch{Fs: rows})
	for _, lim := range []int{1, 7, 50, 1000} {
		q := FilesQuery{Limit: lim}
		var got []FileAccess
		for i := 0; i < 1000; i++ {
			r, err := s.SensitiveFiles(q, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, r.Items...)
			if r.Next == nil {
				break
			}
			q.After = r.Next
		}
		if len(got) != 300+43 {
			t.Fatalf("limit %d: %d rows", lim, len(got))
		}
		seen := map[int64]bool{}
		for _, it := range got {
			if seen[it.ID] {
				t.Fatalf("limit %d: row %d twice", lim, it.ID)
			}
			seen[it.ID] = true
		}
	}
}

// A day file written before fs_cat_ts: queries answer from the table, and
// the index is built in the background.
func TestSensitiveFilesOldDayFile(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	t0 := filesFixture(t, s)
	day := s.DayOf(ms(t0))
	f, err := s.acquire(day, KindFs, false)
	if err != nil {
		t.Fatal(err)
	}
	if !f.catIdx.Load() {
		t.Fatal("new day file without fs_files_ts")
	}
	// As an earlier build left it: the old index, not the new one.
	if _, err := f.db.Exec(`DROP INDEX fs_files_ts; CREATE INDEX fs_cat_ts ON events_fs(ts) WHERE sensitive = 1`); err != nil {
		t.Fatal(err)
	}
	s.release(f)
	_ = s.Close()

	s = openTest(t, dir)
	n, err := s.FileAccessTotal(ms(t0.Add(-time.Hour)), ms(t0.Add(12*time.Hour)))
	if err != nil || n != 10 {
		t.Fatalf("without index: %d %v", n, err)
	}
	s.bg.Wait()
	f, err = s.acquire(day, KindFs, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.release(f)
	if ok, old, err := hasCatIndex(f.db); err != nil || !ok || old || !f.catIdx.Load() {
		t.Fatalf("index not built or old one kept: %v %v %v %v", ok, old, err, f.catIdx.Load())
	}
}

// The new strings of a day file are classified as they come in.
func TestDayCatsGrow(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Fs: []FsRow{fsEv(t0, "b:1:1", "write", "/Users/a/Library/Mail/a", false)}})
	if n, _ := s.FileAccessTotal(0, 0); n != 1 {
		t.Fatalf("first: %d", n)
	}
	mustWrite(t, s, &Batch{Fs: []FsRow{fsEv(t0.Add(time.Minute), "b:1:1", "write", "/Users/a/.kube/config", false)}})
	if n, _ := s.FileAccessTotal(0, 0); n != 2 {
		t.Fatalf("after a new folder: %d", n)
	}
}

func mapsEqual(a, b map[string]int64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestFilesPerf times the Sensitive tab and the sidebar count on a copy of
// a real store (never the live one):
//
//	GW_PERF_STORE=<dir with days/> go test ./internal/local/store -run TestFilesPerf -v
func TestFilesPerf(t *testing.T) {
	real := os.Getenv("GW_PERF_STORE")
	if real == "" {
		t.Skip("set GW_PERF_STORE")
	}
	k, err := seal.LoadOrCreateFileKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(real, Options{Keys: seal.NewKeyring(k)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	// The sidebar on a cold store ("All"): it must not build anything
	// itself; the worker warms the days and builds missing indexes.
	start := time.Now()
	_, ok, err := s.FileAccessTotalWarm(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("cold sidebar All: %v (ok %v)", time.Since(start).Round(time.Millisecond), ok)
	start = time.Now()
	s.WaitBackground()
	t.Logf("worker (warm every day, then index builds): %v", time.Since(start).Round(time.Millisecond))
	start = time.Now()
	n, ok, err := s.FileAccessTotalWarm(0, 0)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	t.Logf("warm sidebar All: %v (total %d)", time.Since(start).Round(time.Millisecond), n)
	days, _ := s.Days()
	rows := 0
	for _, d := range days {
		f, err := s.acquire(d, KindFs, false)
		if err != nil || f == nil {
			t.Fatal(d, err)
		}
		e := s.filesDayOf(f)
		e.mu.Lock()
		if e.rows != nil {
			for _, rs := range e.rows.rows {
				rows += len(rs)
			}
		}
		e.mu.Unlock()
		t.Logf("%s: index %v", d, f.catIdx.Load())
		if os.Getenv("GW_PERF_REINDEX") == "1" && d < s.DayOf(time.Now().UnixMilli()) {
			if _, err := f.db.Exec(`DROP INDEX IF EXISTS fs_cat_ts; DROP INDEX IF EXISTS fs_files_ts`); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if _, err := f.db.Exec(fsCatIndex); err != nil {
				t.Fatal(err)
			}
			t.Logf("%s: fs_files_ts built in %v", d, time.Since(start).Round(time.Millisecond))
		}
		s.release(f)
	}
	t.Logf("row cache: %d rows (%d KB)", rows, rows*16/1024)
	last, err := s.LastEventTS()
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(last)
	median := func(fn func() error) time.Duration {
		var ds []time.Duration
		for i := 0; i < 5; i++ {
			start := time.Now()
			if err := fn(); err != nil {
				t.Fatal(err)
			}
			ds = append(ds, time.Since(start))
		}
		sortDurations(ds)
		return ds[2].Round(time.Millisecond)
	}
	for _, rg := range []struct {
		name string
		from int64
	}{{"1h", now.Add(-time.Hour).UnixMilli()}, {"24h", now.Add(-24 * time.Hour).UnixMilli()}, {"week", now.AddDate(0, 0, -7).UnixMilli()}} {
		var r FilesResult
		d := median(func() error {
			var err error
			r, err = s.SensitiveFiles(FilesQuery{From: rg.from, Limit: 200}, nil, false)
			return err
		})
		t.Logf("%s: counts + first page %v (total %d, %d items) %v", rg.name, d, r.Total, len(r.Items), catCounts(r))
		d = median(func() error { _, err := s.FileAccessTotal(rg.from, 0); return err })
		t.Logf("%s: sidebar count %v", rg.name, d)
		for _, c := range []string{filecat.SSH, filecat.Mail} {
			d = median(func() error {
				_, err := s.SensitiveFiles(FilesQuery{From: rg.from, Limit: 200, Category: c}, nil, false)
				return err
			})
			t.Logf("%s: category %s %v", rg.name, c, d)
		}
		for _, qq := range []string{"docker", "id_ed25519", "zzzz-nomatch"} {
			var r FilesResult
			d = median(func() error {
				var err error
				r, err = s.SensitiveFiles(FilesQuery{From: rg.from, Limit: 200, Q: qq}, nil, false)
				return err
			})
			t.Logf("%s: q=%s %v (total %d)", rg.name, qq, d, r.Total)
			if r.Next != nil {
				d = median(func() error {
					_, err := s.SensitiveFiles(FilesQuery{From: rg.from, Limit: 200, Q: qq, After: r.Next}, nil, false)
					return err
				})
				t.Logf("%s: q=%s next page %v", rg.name, qq, d)
			}
		}
		for _, qq := range []string{"", "docker", "id_ed25519", "zzzz-nomatch"} {
			d = median(func() error {
				_, _, err := s.Fs(Query{From: rg.from, Limit: 200, Text: qq, Changes: true})
				return err
			})
			t.Logf("%s: changes q=%q %v", rg.name, qq, d)
		}
	}
}

func sortDurations(ds []time.Duration) {
	for i := 1; i < len(ds); i++ {
		for j := i; j > 0 && ds[j] < ds[j-1]; j-- {
			ds[j], ds[j-1] = ds[j-1], ds[j]
		}
	}
}

// No search and a search that matches every row give the same counts and
// pages, also after new rows come in (new folders, new search keys).
func TestSensitiveFilesSearchAll(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := filesFixture(t, s)
	check := func(stage string) {
		t.Helper()
		for _, cat := range []string{"", filecat.SSH, filecat.Persistence, filecat.Other} {
			for _, lim := range []int{2, 100} {
				q := FilesQuery{From: ms(t0.Add(-time.Hour)), To: ms(t0.Add(48 * time.Hour)), Category: cat, Limit: lim}
				var a, b []FileAccess
				var ta, tb int64
				for _, qq := range []string{"", "/"} {
					q := q
					q.Q = qq
					for i := 0; i < 20; i++ {
						r, err := s.SensitiveFiles(q, nil, false)
						if err != nil {
							t.Fatal(err)
						}
						if qq == "" {
							a, ta = append(a, r.Items...), r.Total
						} else {
							b, tb = append(b, r.Items...), r.Total
						}
						if r.Next == nil {
							break
						}
						q.After = r.Next
					}
				}
				if ta != tb || len(a) != len(b) {
					t.Fatalf("%s %q/%d: cache %d rows (total %d), SQL %d (total %d)", stage, cat, lim, len(a), ta, len(b), tb)
				}
				for i := range a {
					if a[i] != b[i] {
						t.Fatalf("%s %q/%d: row %d: cache %+v, SQL %+v", stage, cat, lim, i, a[i], b[i])
					}
				}
			}
		}
	}
	check("first")
	mustWrite(t, s, &Batch{Fs: []FsRow{
		fsEv(t0.Add(30*time.Minute), "b:5:1", "write", "/Users/a/.gnupg/pubring.kbx", false), // a new folder
		fsEv(t0.Add(31*time.Minute), "b:5:1", "open", "/Users/a/.ssh/id_rsa", true),
	}})
	check("after new rows")
}

// The Changes tab: Fs with Text (path, target or program) and Changes.
func TestFsTextAndChanges(t *testing.T) {
	s := openTest(t, t.TempDir())
	filesFixture(t, s)
	count := func(q Query) int {
		t.Helper()
		rows, _, err := s.Fs(q)
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	}
	if n := count(Query{Text: "SSH"}); n != 3 { // two id_ed25519 reads, one config write
		t.Errorf("text ssh: %d", n)
	}
	if n := count(Query{Text: "ssh", Changes: true}); n != 1 {
		t.Errorf("text ssh, changes: %d", n)
	}
	if n := count(Query{Text: "vim"}); n != 2 { // program (exe)
		t.Errorf("text vim: %d", n)
	}
	if n := count(Query{Text: ".ssh/id_ed"}); n != 2 { // across the last '/'
		t.Errorf("text across folder and name: %d", n)
	}
	if n := count(Query{Text: "a/.ssh/"}); n != 3 {
		t.Errorf("text in the folder: %d", n)
	}
	if n := count(Query{Text: "%"}); n != 0 {
		t.Errorf("text %%: %d", n)
	}
	if n := count(Query{Changes: true}); n != 10 {
		t.Errorf("changes: %d", n)
	}
}

// A text search with a small scan budget: pages may be short, but paging
// to the end gives every match once, newest first.
func TestFsTextScanBudget(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	var rows []FsRow
	for i := 0; i < 500; i++ {
		p := "/Users/a/src/f.go"
		if i%37 == 0 {
			p = "/Users/a/src/needle.go"
		}
		rows = append(rows, fsEv(t0.Add(time.Duration(i)*time.Second), "b:1:1", "write", p, false))
		rows = append(rows, fsEv(t0.Add(time.Duration(i)*time.Second+24*time.Hour), "b:1:1", "write", p, false))
	}
	mustWrite(t, s, &Batch{Fs: rows})
	old := fsTextScanRows
	fsTextScanRows = 40
	defer func() { fsTextScanRows = old }()
	q := Query{Text: "needle", Limit: 5}
	var got []FsEvent
	calls := 0
	for ; calls < 200; calls++ {
		r, next, err := s.Fs(q)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, r...)
		if next == nil {
			break
		}
		q.After = next
	}
	if len(got) != 28 || calls < 10 {
		t.Fatalf("%d matches in %d calls", len(got), calls)
	}
	seen := map[Ref]bool{}
	for i, e := range got {
		if seen[e.Ref] || (i > 0 && e.TS > got[i-1].TS) {
			t.Fatalf("row %v twice or out of order", e.Ref)
		}
		seen[e.Ref] = true
	}
}

// Rename and link targets, name-only categories in any
// case, /private/etc.
func TestSensitiveFilesTargetsAndCase(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	ren := fsEv(t0.Add(3*time.Minute), "b:1:1", "rename", "/Users/a/.zsh_history.new", false)
	ren.TargetPath = "/Users/a/.zsh_history"
	mv := fsEv(t0.Add(4*time.Minute), "b:1:1", "rename", "/tmp/x.plist", false)
	mv.TargetPath = "/Users/a/Library/LaunchAgents/x.plist"
	out := fsEv(t0.Add(6*time.Minute), "b:1:1", "rename", "/Users/a/.ssh/k", false) // source decides
	out.TargetPath = "/tmp/k"
	plain := fsEv(t0.Add(7*time.Minute), "b:1:1", "rename", "/tmp/a", false) // no category
	plain.TargetPath = "/tmp/b"
	mustWrite(t, s, &Batch{Fs: []FsRow{
		fsEv(t0.Add(time.Minute), "b:1:1", "create", "/Users/a/src/.ENV", false),
		fsEv(t0.Add(2*time.Minute), "b:1:1", "write", "/Users/a/db/Vault.KDBX", false),
		ren, mv, out, plain,
		fsEv(t0.Add(5*time.Minute), "b:1:1", "write", "/private/etc/ssh/ssh_host_ed25519_key", false),
	}})
	want := map[string]int64{"env": 1, "passwords": 1, "history": 1, "persistence": 1, "ssh": 2}
	for _, q := range []string{"", "/"} { // the row cache and the SQL path
		r, err := s.SensitiveFiles(FilesQuery{Q: q}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if got := catCounts(r); !mapsEqual(got, want) || len(r.Items) != 6 {
			t.Fatalf("q=%q: %v, %d items", q, got, len(r.Items))
		}
		for _, c := range []string{filecat.History, filecat.Persistence} {
			r, err := s.SensitiveFiles(FilesQuery{Q: q, Category: c}, nil, false)
			if err != nil || len(r.Items) != 1 || r.Items[0].TargetPath == "" {
				t.Fatalf("q=%q %s: %+v %v", q, c, r.Items, err)
			}
		}
	}
}

// A reader with an older last row keeps the cache.
func TestFilesStaleReaderKeepsCache(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	var rows []FsRow
	for i := 0; i < 100; i++ {
		rows = append(rows, fsEv(t0.Add(time.Duration(i)*time.Second), "b:1:1", "open", "/Users/a/.ssh/id_rsa", true))
	}
	mustWrite(t, s, &Batch{Fs: rows})
	f, err := s.acquire(s.DayOf(ms(t0)), KindFs, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.release(f)
	e := s.filesDayOf(f)
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, err := s.refresh(e, f, true); err != nil {
		t.Fatal(err)
	}
	before := e.rows
	if err := s.refreshRows(e, f, 50); err != nil {
		t.Fatal(err)
	}
	if e.rows != before || e.rows.lastID != 100 || len(e.rows.rows[filecat.SSH]) != 100 {
		t.Fatalf("cache replaced or cut: lastID %d", e.rows.lastID)
	}
}

// A query that holds a day file while Prune removes it does not
// put the day's state back, and a new file of the day starts clean.
func TestFilesPruneDropsState(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Fs: []FsRow{fsEv(t0, "b:1:1", "open", "/Users/a/.ssh/id_rsa", true)}})
	day := s.DayOf(ms(t0))
	f, err := s.acquire(day, KindFs, false)
	if err != nil {
		t.Fatal(err)
	}
	_, rmErr := s.removeKind(day, KindFs)
	if rmErr != nil {
		t.Fatal(rmErr)
	}
	e := s.filesDayOf(f)
	e.mu.Lock()
	_, err = s.refresh(e, f, true)
	e.mu.Unlock()
	s.release(f)
	if err != nil {
		t.Fatal(err)
	}
	s.filesMu.Lock()
	kept := s.filesDays[day]
	s.filesMu.Unlock()
	if kept != nil {
		t.Fatal("a removed day's state was kept")
	}
	// The day again: another file, other ids.
	mustWrite(t, s, &Batch{Fs: []FsRow{
		fsEv(t0, "b:2:1", "write", "/Users/a/notes", false),
		fsEv(t0.Add(time.Second), "b:2:1", "write", "/Users/a/.zshrc", false),
	}})
	r, err := s.SensitiveFiles(FilesQuery{}, nil, false)
	if err != nil || r.Total != 1 || len(r.Items) != 1 || r.Items[0].Category != filecat.Persistence {
		t.Fatalf("new file of the day: %+v %v", r, err)
	}
}

// The sidebar total never builds a cache: a cold day queues
// a warm task and answers "not yet"; one worker runs the tasks, warm first,
// index builds oldest first, never on today's file.
func TestFilesWarmTotalAndWorker(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	var rows []FsRow
	for d := 0; d < 3; d++ {
		rows = append(rows, fsEv(t0.AddDate(0, 0, d), "b:1:1", "open", "/Users/a/.ssh/id_rsa", true))
	}
	mustWrite(t, s, &Batch{Fs: rows})
	var mu sync.Mutex
	var order []string
	running, maxRunning := 0, 0
	testHookFilesTask = func(day string, task int) {
		mu.Lock()
		running++
		maxRunning = max(maxRunning, running)
		order = append(order, fmt.Sprintf("%d:%s", task, day))
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		mu.Lock()
		running--
		mu.Unlock()
	}
	defer func() { testHookFilesTask = nil }()
	// Old day files: drop their index so the worker builds it.
	for d := 0; d < 3; d++ {
		f, _ := s.acquire(s.DayOf(ms(t0.AddDate(0, 0, d))), KindFs, false)
		if _, err := f.db.Exec(`DROP INDEX fs_files_ts`); err != nil {
			t.Fatal(err)
		}
		f.catIdx.Store(false)
		s.release(f)
	}
	n, ok, err := s.FileAccessTotalWarm(0, 0)
	if err != nil || ok {
		t.Fatalf("cold: %d %v %v", n, ok, err)
	}
	s.bg.Wait()
	n, ok, err = s.FileAccessTotalWarm(0, 0)
	if err != nil || !ok || n != 3 {
		t.Fatalf("warm: %d %v %v", n, ok, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if maxRunning != 1 {
		t.Fatalf("%d tasks at once", maxRunning)
	}
	d0, d1, d2 := s.DayOf(ms(t0)), s.DayOf(ms(t0.AddDate(0, 0, 1))), s.DayOf(ms(t0.AddDate(0, 0, 2)))
	want := []string{"0:" + d2, "0:" + d1, "0:" + d0, "1:" + d0, "1:" + d1, "1:" + d2}
	if fmt.Sprint(order[:6]) != fmt.Sprint(want) {
		t.Fatalf("order %v, want %v", order, want)
	}
	// Today's file is never indexed by the worker.
	today := s.DayOf(time.Now().UnixMilli())
	mustWrite(t, s, &Batch{Fs: []FsRow{fsEv(time.Now(), "b:1:1", "write", "/x/y", false)}})
	f, _ := s.acquire(today, KindFs, false)
	defer s.release(f)
	if _, err := f.db.Exec(`DROP INDEX fs_files_ts`); err != nil {
		t.Fatal(err)
	}
	f.catIdx.Store(false)
	mu.Unlock()
	s.scheduleFiles(today, taskIndex)
	s.bg.Wait()
	mu.Lock()
	if ok, _, _ := hasCatIndex(f.db); ok {
		t.Fatal("today's file was indexed")
	}
}

// The scan budget counts across days: many small days stop at
// the budget too.
func TestFsTextBudgetAcrossDays(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	var rows []FsRow
	for d := 0; d < 4; d++ {
		for i := 0; i < 30; i++ {
			rows = append(rows, fsEv(t0.AddDate(0, 0, -d).Add(time.Duration(i)*time.Second), "b:1:1", "write", "/Users/a/f", false))
		}
	}
	mustWrite(t, s, &Batch{Fs: rows})
	old := fsTextScanRows
	fsTextScanRows = 50
	defer func() { fsTextScanRows = old }()
	r, next, err := s.Fs(Query{Text: "nomatch"})
	if err != nil || len(r) != 0 || next == nil || next.Day != s.DayOf(ms(t0.AddDate(0, 0, -1))) {
		t.Fatalf("first call: %d rows, next %+v, %v", len(r), next, err)
	}
	calls := 1
	for q := (Query{Text: "nomatch", After: next}); next != nil && calls < 20; calls++ {
		_, next, err = s.Fs(q)
		if err != nil {
			t.Fatal(err)
		}
		q.After = next
	}
	if calls != 3 { // 120 rows, 50 a call
		t.Fatalf("%d calls", calls)
	}
}
