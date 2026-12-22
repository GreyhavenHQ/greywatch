package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestOriginRoundTrip(t *testing.T) {
	s := openTest(t, t.TempDir())
	ts := ms(day0())
	o := Origin{Profile: "default", Exe: "com.apple.Safari"}
	mustWrite(t, s, &Batch{
		Net:  []NetRow{{TS: ts, Session: "s", Domain: "example.com", Protocol: "tcp", Result: "observe", Phase: "close", Origin: o}},
		Fs:   []FsRow{{TS: ts, Session: "s", Op: "write", Path: "/Users/me/a.txt", Result: "observe", Origin: o}},
		HTTP: []HTTPRow{{TS: ts, Session: "s", Method: "POST", Host: "api.anthropic.com", URI: "/v1/messages", Origin: Origin{Profile: "default", Exe: "claude"}}},
	})
	n, _, _ := s.Net(Query{})
	f, _, _ := s.Fs(Query{})
	h, _, _ := s.HTTP(Query{})
	if n[0].Origin != o || f[0].Origin != o {
		t.Fatalf("net %+v fs %+v", n[0].Origin, f[0].Origin)
	}
	if h[0].Profile != "default" || h[0].Exe != "claude" {
		t.Fatalf("http %+v", h[0].Origin)
	}
}

// A day file written by schema v1 is upgraded in place and
// keeps its rows; the new columns read as empty.
func TestDayFileMigratesFromV1(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	mustWrite(t, s, &Batch{Fs: []FsRow{{TS: ms(day0()), Session: "s", Op: "write", Path: "/x/y", Result: "observe"}}})
	_ = s.Close()

	// Rebuild the file as v1: drop the v2 columns, set user_version 1.
	p := filepath.Join(dir, "store", "days", "2026-11-20", "fs.db")
	db, err := sql.Open("sqlite", "file:"+p)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DROP INDEX fs_files_ts`, // v1 had no Files index (it covers sensitive)
		`ALTER TABLE events_fs DROP COLUMN profile`, `ALTER TABLE events_fs DROP COLUMN exe`,
		`ALTER TABLE events_fs DROP COLUMN sensitive`,
		`DROP TABLE read_index`, `DROP TABLE read_bursts`, `PRAGMA user_version = 1`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}

	s2 := openTest(t, dir)
	evs, _, err := s2.Fs(Query{})
	if err != nil || len(evs) != 1 || evs[0].Path != "/x/y" || evs[0].Profile != "" {
		t.Fatalf("after migration: %+v, %v", evs, err)
	}
	mustWrite(t, s2, &Batch{Fs: []FsRow{{
		TS: ms(day0()) + 1, Session: "s", Op: "write", Path: "/x/z", Result: "observe",
		Origin: Origin{Profile: "default"},
	}}})
	evs, _, _ = s2.Fs(Query{})
	if len(evs) != 2 || evs[0].Profile != "default" {
		t.Fatalf("write after migration: %+v", evs)
	}
}

func TestHitsFilter(t *testing.T) {
	s := openTest(t, t.TempDir())
	ts := ms(day0())
	mustWrite(t, s, &Batch{
		Fs: []FsRow{
			{TS: ts, Session: "s", Op: "write", Path: "/x/a", Result: "observe"},
			{TS: ts + 1, Session: "s", Op: "write", Path: "/x/b", Result: "deny"},
		},
		Net: []NetRow{{TS: ts, Session: "s", Domain: "d", Protocol: "tcp", Result: "would_deny", Phase: "close"}},
	})
	fs, _, _ := s.Fs(Query{Hits: true})
	net, _, _ := s.Net(Query{Hits: true})
	if len(fs) != 1 || fs[0].Result != "deny" || len(net) != 1 {
		t.Fatalf("fs=%+v net=%+v", fs, net)
	}
}
