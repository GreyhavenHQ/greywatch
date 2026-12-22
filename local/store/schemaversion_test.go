package store

import (
	"database/sql"
	"strings"
	"testing"
)

func userVersion(t *testing.T, path string) int {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func execAll(t *testing.T, path string, queries ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for _, q := range queries {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

// A new day file has the version that an older build refuses (it reads two
// columns that a new file does not have).
func TestNewDayFileVersion(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	mustWrite(t, s, &Batch{Fs: []FsRow{{TS: ms(day0()), Session: "s", Op: "write", Path: "/x/y", Result: "observe"}}})
	path := s.filePath(s.DayOf(ms(day0())), KindFs)
	_ = s.Close()
	if v := userVersion(t, path); v != schemaVersion || schemaVersion <= schemaV3 {
		t.Fatalf("new file has version %d, want %d (above %d)", v, schemaVersion, schemaV3)
	}
}

// A day file of version 3, with a column that this build does not know, is
// read and written as it is, and keeps its version: the older build can
// still read it.
func TestDayFileOfVersion3(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	mustWrite(t, s, &Batch{Fs: []FsRow{{TS: ms(day0()), Session: "s", Op: "write", Path: "/x/y", Result: "observe"}}})
	path := s.filePath(s.DayOf(ms(day0())), KindFs)
	_ = s.Close()
	execAll(t, path, `ALTER TABLE events_fs ADD COLUMN old_flag INTEGER`, `PRAGMA user_version = 3`)

	s2 := openTest(t, dir)
	mustWrite(t, s2, &Batch{Fs: []FsRow{{TS: ms(day0()) + 1, Session: "s", Op: "write", Path: "/x/z", Result: "observe"}}})
	evs, _, err := s2.Fs(Query{})
	if err != nil || len(evs) != 2 {
		t.Fatalf("read %d rows, err %v; want 2", len(evs), err)
	}
	_ = s2.Close()
	if v := userVersion(t, path); v != schemaV3 {
		t.Fatalf("version %d after the open, want %d", v, schemaV3)
	}
}

// A file of a later version is refused, with both versions in the error.
func TestDayFileOfALaterVersion(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	mustWrite(t, s, &Batch{Fs: []FsRow{{TS: ms(day0()), Session: "s", Op: "write", Path: "/x/y", Result: "observe"}}})
	path := s.filePath(s.DayOf(ms(day0())), KindFs)
	_ = s.Close()
	execAll(t, path, `PRAGMA user_version = 99`)

	s2 := openTest(t, dir)
	_, _, err := s2.Fs(Query{})
	if err == nil || !strings.Contains(err.Error(), "has schema 99") {
		t.Fatalf("err %v, want the schema versions", err)
	}
}
