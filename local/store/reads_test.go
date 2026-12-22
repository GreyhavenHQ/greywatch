package store

import (
	"fmt"
	"testing"
)

func TestWhoReadAcrossTiers(t *testing.T) {
	s := openTest(t, t.TempDir())
	ts := ms(day0())
	hour := ts / 3_600_000
	mustWrite(t, s, &Batch{
		Reads: []ReadRow{
			{Exe: "rg", Path: "/Users/me/src/a.go", Hour: hour, First: ts, Last: ts + 10, N: 3, Procs: 2, Session: "s1", Profile: "p"},
			{Exe: "rg", Path: "/Users/me/src/a.go", Hour: hour, First: ts + 20, Last: ts + 30, N: 2, Procs: 1, Session: "s9"},
			{Exe: "cat", Path: "/Users/me/src/b.go", Hour: hour, First: ts, Last: ts, N: 1, Procs: 1, Session: "s2"},
		},
		Bursts: []BurstRow{{Session: "s3", Exe: "git", Dir: "/Users/me/src/", First: ts, Last: ts + 5, Names: []string{"a.go", "c.go"}}},
		Fs: []FsRow{{
			TS: ts + 40, Session: "s4", Op: "open", Access: "read", Path: "/Users/me/.ssh/id_ed25519",
			Result: "observe", Sensitive: true, Origin: Origin{Exe: "curl", Profile: "default"},
		}},
	})
	hits, err := s.WhoRead("/Users/me/src/a.go", Query{})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("hits = %+v", hits)
	}
	byTier := map[string]ReadHit{}
	for _, h := range hits {
		byTier[h.Tier] = h
	}
	// Two index batches for the same key merged into one row.
	if ix := byTier["index"]; ix.Exe != "rg" || ix.Count != 5 || ix.First != ts || ix.Last != ts+30 {
		t.Fatalf("index = %+v", ix)
	}
	if b := byTier["burst"]; b.Exe != "git" || b.Session != "s3" {
		t.Fatalf("burst = %+v", b)
	}
	// A file only in another burst's folder but not its list: no hit.
	if hits, _ := s.WhoRead("/Users/me/src/zzz.go", Query{}); len(hits) != 0 {
		t.Fatalf("false hit: %+v", hits)
	}
	sens, _ := s.WhoRead("/Users/me/.ssh/id_ed25519", Query{})
	if len(sens) != 1 || !sens[0].Sensitive || sens[0].Exe != "curl" || sens[0].First != ts+40 {
		t.Fatalf("sensitive = %+v", sens)
	}
	// Time range excludes the index row's span end before From.
	if hits, _ := s.WhoRead("/Users/me/src/a.go", Query{From: ts + 31}); len(hits) != 0 {
		t.Fatalf("time range: %+v", hits)
	}
}

func TestReadLog(t *testing.T) {
	s := openTest(t, t.TempDir())
	ts := ms(day0())
	hour := ts / 3_600_000
	mustWrite(t, s, &Batch{
		Reads: []ReadRow{
			{Exe: "rg", Path: "/Users/me/src/a.go", Hour: hour, First: ts, Last: ts + 10, N: 3, Procs: 2, Session: "b:7:1"},
			{Exe: "cat", Path: "/Users/me/src/b.go", Hour: hour, First: ts, Last: ts + 30, N: 1, Procs: 1, Session: "s2"},
		},
		Bursts: []BurstRow{{Session: "s3", Exe: "git", Dir: "/Users/me/lib/", First: ts, Last: ts + 20, Names: []string{"x", "y"}}},
	})
	items, next, err := s.ReadLog(Query{}, nil)
	if err != nil || next != nil || len(items) != 3 {
		t.Fatalf("%+v %v %v", items, next, err)
	}
	if items[0].Path != "/Users/me/src/b.go" || items[1].Tier != "burst" || items[1].Path != "/Users/me/lib/" || items[1].Count != 2 {
		t.Fatalf("order or fields: %+v", items)
	}
	if it := items[2]; it.Exe != "rg" || it.Count != 3 || it.Procs != 2 || it.PID != 7 {
		t.Fatalf("index row %+v", it)
	}
	// Keyset paging.
	p1, next, _ := s.ReadLog(Query{Limit: 2}, nil)
	p2, next2, _ := s.ReadLog(Query{Limit: 2}, next)
	if len(p1) != 2 || next == nil || len(p2) != 1 || next2 != nil || p2[0].Exe != "rg" {
		t.Fatalf("pages %+v %v %+v %v", p1, next, p2, next2)
	}
	// Text: path or program; a burst matches on its folder.
	for text, want := range map[string]int{"A.GO": 1, "lib": 1, "git": 1, "src": 2, "nope": 0} {
		got, _, err := s.ReadLog(Query{Text: text}, nil)
		if err != nil || len(got) != want {
			t.Errorf("text %q: %d rows (%v), want %d", text, len(got), err, want)
		}
	}
	// Range: rows whose read span overlaps it.
	if got, _, _ := s.ReadLog(Query{From: ts + 25}, nil); len(got) != 1 {
		t.Errorf("from: %d rows", len(got))
	}
}

// Rows with one last-read time page without gaps or repeats,
// across index rows and folder scans, also while rows are updated.
func TestReadLogTies(t *testing.T) {
	s := openTest(t, t.TempDir())
	ts := ms(day0())
	h := ts / 3_600_000
	var rr []ReadRow
	for i := 0; i < 50; i++ {
		rr = append(rr, ReadRow{Exe: "rg", Path: fmt.Sprintf("/Users/a/src/f%02d", i), Hour: h, First: ts, Last: ts, N: 1, Procs: 1, Session: "b:1:1"})
	}
	var bb []BurstRow
	for i := 0; i < 7; i++ {
		bb = append(bb, BurstRow{Session: "b:2:1", Exe: "git", Dir: fmt.Sprintf("/Users/a/d%d/", i), First: ts, Last: ts, Names: []string{"x"}})
	}
	mustWrite(t, s, &Batch{Reads: rr, Bursts: bb})
	seen := map[string]int{}
	var after *ReadCursor
	for i := 0; i < 20; i++ {
		items, next, err := s.ReadLog(Query{Limit: 6}, after)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			seen[it.Tier+it.Path]++
		}
		if i == 1 { // an update moves a row up: the rest still page in full
			mustWrite(t, s, &Batch{Reads: []ReadRow{{Exe: "rg", Path: "/Users/a/src/f00", Hour: h, First: ts, Last: ts + 1, N: 1, Procs: 1}}})
		}
		if next == nil {
			break
		}
		after = next
	}
	if len(seen) < 56 {
		t.Fatalf("%d distinct rows of 57", len(seen))
	}
	for k, n := range seen {
		if n > 1 {
			t.Fatalf("%s %d times", k, n)
		}
	}
}
