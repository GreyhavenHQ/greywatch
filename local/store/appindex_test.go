package store

import (
	"testing"
)

// A day file written with the (app, ts) index loses it at the next open,
// and its rows stay readable. A new file never has it.
func TestAppIndexDropped(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	day := s.DayOf(ms(day0()))
	mustWrite(t, s, &Batch{
		Net:  []NetRow{{TS: ms(day0()), Session: "s", Domain: "a.example", Result: "observe"}},
		Fs:   []FsRow{{TS: ms(day0()), Session: "s", Op: "write", Path: "/p/q", Result: "observe"}},
		HTTP: []HTTPRow{{TS: ms(day0()), Session: "s", Host: "a.example", Method: "GET"}},
	})
	indexes := func(kind string) int {
		t.Helper()
		db, err := openSQLite(s.filePath(day, kind), cacheRead)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, appIndex[kind]).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	tables := map[string]string{KindNet: "events_net", KindFs: "events_fs", KindHTTP: "events_http"}
	_ = s.Close()
	for kind, table := range tables {
		if n := indexes(kind); n != 0 {
			t.Fatalf("new %s file has the index", kind)
		}
		// The file as an earlier build wrote it.
		db, err := openSQLite(s.filePath(day, kind), cacheWrite)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`CREATE INDEX ` + appIndex[kind] + ` ON ` + table + `(app, ts)`); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		if n := indexes(kind); n != 1 {
			t.Fatalf("%s: index not created", kind)
		}
	}

	s2 := openTest(t, dir)
	nets, _, err := s2.Net(Query{})
	if err != nil || len(nets) != 1 {
		t.Fatalf("net after reopen = %+v, %v", nets, err)
	}
	fss, _, err := s2.Fs(Query{})
	if err != nil || len(fss) != 1 {
		t.Fatalf("fs after reopen = %+v, %v", fss, err)
	}
	https, _, err := s2.HTTP(Query{})
	if err != nil || len(https) != 1 {
		t.Fatalf("http after reopen = %+v, %v", https, err)
	}
	_ = s2.Close()
	for kind := range tables {
		if n := indexes(kind); n != 0 {
			t.Fatalf("%s: index still there after the open", kind)
		}
	}
}
