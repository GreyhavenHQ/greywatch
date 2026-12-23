package store

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A day file's interned-string cache is bounded, long
// strings are not cached, and ids stay right after the cache is emptied.
func TestStringCacheBounded(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	day := s.DayOf(ms(t0))

	// Long host names (a sniffed SNI can be 16 KiB): not cached.
	long := make([]NetRow, 0, 2000)
	for i := 0; i < 2000; i++ {
		long = append(long, netEv(t0.Add(time.Duration(i)*time.Millisecond), "s:1:1", fmt.Sprint("l", i),
			fmt.Sprintf("%05d.%s.example", i, strings.Repeat("x", 3000)), "1.1.1.1", 1, 1))
	}
	if err := s.Write(&Batch{Net: long}); err != nil {
		t.Fatal(err)
	}
	f, err := s.acquire(day, KindNet, false)
	if err != nil {
		t.Fatal(err)
	}
	for k := range f.strs {
		if len(k) > strCacheMaxLen {
			s.release(f)
			t.Fatalf("a %d-byte string was cached", len(k))
		}
	}
	s.release(f)

	// Many short unique names: more than the budget holds, so the cache is
	// emptied at least once.
	const n = 20000
	short := make([]NetRow, 0, n)
	for i := 0; i < n; i++ {
		short = append(short, netEv(t0.Add(time.Second+time.Duration(i)*time.Millisecond), "s:1:1", fmt.Sprint("c", i),
			fmt.Sprintf("%06d.%s.example", i, strings.Repeat("y", 200)), "1.1.1.1", 1, 1))
	}
	for i := 0; i < n; i += 1000 {
		if err := s.Write(&Batch{Net: short[i : i+1000]}); err != nil {
			t.Fatal(err)
		}
	}
	f, err = s.acquire(day, KindNet, false)
	if err != nil {
		t.Fatal(err)
	}
	bytes, entries := f.strsBytes, len(f.strs)
	sum := 0
	for k := range f.strs {
		sum += strCacheEntryBytes(k)
	}
	s.release(f)
	if bytes > strCacheMaxBytes || sum != bytes {
		t.Fatalf("cache holds %d bytes (counted %d), budget %d", sum, bytes, strCacheMaxBytes)
	}
	if entries >= n {
		t.Fatalf("cache holds %d entries: never emptied", entries)
	}

	// Ids stay right across the emptied cache: every row reads back with
	// its own host, and a host written again gets its first id.
	again := netEv(t0.Add(time.Minute), "s:1:1", "again", short[0].Domain, "1.1.1.1", 1, 1)
	if err := s.Write(&Batch{Net: []NetRow{again}}); err != nil {
		t.Fatal(err)
	}
	f, err = s.acquire(day, KindNet, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.release(f)
	var distinct, rows int
	if err := f.db.QueryRow(`SELECT COUNT(DISTINCT domain), COUNT(*) FROM events_net`).Scan(&distinct, &rows); err != nil {
		t.Fatal(err)
	}
	if rows != 2000+n+1 || distinct != 2000+n {
		t.Fatalf("rows %d distinct domains %d, want %d and %d", rows, distinct, 2000+n+1, 2000+n)
	}
	var bad int
	if err := f.db.QueryRow(`SELECT COUNT(*) FROM events_net e JOIN strs d ON d.id = e.domain
		WHERE e.conn_id LIKE 'c%' AND substr(d.s, 1, 6) <> printf('%06d', CAST(substr(e.conn_id, 2) AS INTEGER))`).Scan(&bad); err != nil {
		t.Fatal(err)
	}
	if bad != 0 {
		t.Fatalf("%d rows point at another row's host", bad)
	}
}
