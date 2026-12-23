package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
)

var utc = time.UTC

func ms(t time.Time) int64 { return t.UnixMilli() }

func day0() time.Time { return time.Date(2026, 11, 20, 10, 0, 0, 0, utc) }

func openTest(t *testing.T, dir string) *Store {
	t.Helper()
	k, err := seal.LoadOrCreateFileKey(filepath.Join(dir, "local.key"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "store"), Options{Keys: seal.NewKeyring(k), Location: utc})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func mustWrite(t *testing.T, s *Store, b *Batch) {
	t.Helper()
	if err := s.Write(b); err != nil {
		t.Fatal(err)
	}
}

func TestNetWriteQueryAcrossDays(t *testing.T) {
	s := openTest(t, t.TempDir())
	var b Batch
	// 3 days x 50 events, two domains.
	for d := 0; d < 3; d++ {
		for i := 0; i < 50; i++ {
			ts := day0().AddDate(0, 0, d).Add(time.Duration(i) * time.Minute)
			b.Net = append(b.Net, NetRow{
				TS: ms(ts), Session: "s1", Domain: []string{"api.anthropic.com", "chatgpt.com"}[i%2],
				Protocol: "tcp", BytesIn: 100, BytesOut: 10, Result: "observe", Phase: "close", DestIP: "1.2.3.4", DestPort: 443,
			})
		}
	}
	mustWrite(t, s, &b)
	days, _ := s.Days()
	if len(days) != 3 || days[0] != "2026-11-22" {
		t.Fatalf("days = %v", days)
	}

	// Page through everything, newest first, 40 at a time.
	var all []NetEvent
	q := Query{Limit: 40}
	for {
		page, cur, err := s.Net(q)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, page...)
		if cur == nil {
			break
		}
		q.After = cur
	}
	if len(all) != 150 {
		t.Fatalf("paged %d rows, want 150", len(all))
	}
	for i := 1; i < len(all); i++ {
		if all[i].TS > all[i-1].TS {
			t.Fatalf("not newest first at %d", i)
		}
	}
	if e := all[0]; e.Domain != "chatgpt.com" || e.Result != "observe" || e.BytesIn != 100 {
		t.Fatalf("row = %+v", e)
	}

	got, _, err := s.Net(Query{Domain: "api.anthropic.com", Limit: 500})
	if err != nil || len(got) != 75 {
		t.Fatalf("filtered = %d, %v", len(got), err)
	}
	// Time range inside one day.
	from := ms(day0().AddDate(0, 0, 1))
	got, _, _ = s.Net(Query{From: from, To: from + 10*60000, Limit: 500})
	if len(got) != 10 {
		t.Fatalf("range = %d, want 10", len(got))
	}

	tot, err := s.NetTotals(Query{})
	if err != nil || len(tot) != 2 || tot[0].N != 75 || tot[0].BytesIn != 7500 {
		t.Fatalf("totals = %+v, %v", tot, err)
	}
}

func TestFsPrefixBothPlans(t *testing.T) {
	s := openTest(t, t.TempDir())
	var b Batch
	ts := ms(day0())
	// Narrow: 3 folders under /home/u/proj/. Broad: 100 folders under /home/u/.
	for i := 0; i < 300; i++ {
		b.Fs = append(b.Fs, FsRow{
			TS: ts + int64(i), Session: "s", Op: "write", Result: "observe",
			Path: fmt.Sprintf("/home/u/proj/d%d/f%d.go", i%3, i),
		})
		b.Fs = append(b.Fs, FsRow{
			TS: ts + int64(i), Session: "s", Op: "create", Result: "observe",
			Path: fmt.Sprintf("/home/u/other/d%d/x%d", i%100, i),
		})
	}
	b.Fs = append(b.Fs, FsRow{
		TS: ts, Session: "s", Op: "rename", Result: "observe", Path: "/home/u/proj/a",
		TargetPath: "/home/u/proj/b", IsDir: true,
	})
	mustWrite(t, s, &b)

	narrow, _, err := s.Fs(Query{PathPrefix: "/home/u/proj", Limit: 1000})
	if err != nil || len(narrow) != 301 {
		t.Fatalf("narrow = %d, %v", len(narrow), err)
	}
	broad, _, err := s.Fs(Query{PathPrefix: "/home/u/", Limit: 1000})
	if err != nil || len(broad) != 601 {
		t.Fatalf("broad = %d, %v", len(broad), err)
	}
	none, _, _ := s.Fs(Query{PathPrefix: "/nowhere/"})
	if len(none) != 0 {
		t.Fatal("matched an empty prefix")
	}
	// Paths round-trip through folder + name.
	for _, e := range narrow {
		if e.Op == "rename" && (e.Path != "/home/u/proj/a" || e.TargetPath != "/home/u/proj/b" || !e.IsDir) {
			t.Fatalf("rename row = %+v", e)
		}
	}
	tot, err := s.FsTotals(Query{})
	if err != nil || len(tot) != 3 {
		t.Fatalf("fs totals = %+v, %v", tot, err)
	}
}

func TestHTTPContentIsSealed(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	secret := "very-secret-request-body"
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{{
		TS: ms(day0()), Session: "s", Method: "POST", Host: "api.anthropic.com", URI: "/v1/messages",
		Proto: "HTTP/2.0", Status: 200, ReqBodyLen: len(secret),
		Content: &HTTPContent{
			RequestHeaders: map[string][]string{"Content-Type": {"application/json"}},
			RequestBody:    []byte(secret),
			ResponseBody:   []byte("hello back"),
		},
	}}})
	evs, _, err := s.HTTP(Query{})
	if err != nil || len(evs) != 1 || !evs[0].HasContent || evs[0].Host != "api.anthropic.com" {
		t.Fatalf("http = %+v, %v", evs, err)
	}
	c, err := s.HTTPContent(evs[0].Ref)
	if err != nil {
		t.Fatal(err)
	}
	if string(c.RequestBody) != secret || string(c.ResponseBody) != "hello back" || c.RequestHeaders["Content-Type"][0] != "application/json" {
		t.Fatalf("content = %+v", c)
	}
	// Nothing readable on disk.
	_ = s.Close()
	filepath.WalkDir(filepath.Join(dir, "store"), func(p string, d os.DirEntry, _ error) error { //nolint:errcheck
		if d.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(p)
		if bytes.Contains(b, []byte("very-secret")) || bytes.Contains(b, []byte("hello back")) {
			t.Errorf("plaintext content in %s", p)
		}
		return nil
	})
}

func TestWrongKeyCannotOpen(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{{
		TS: ms(day0()), Session: "s", Method: "GET", Host: "h", URI: "/",
		Content: &HTTPContent{ResponseBody: []byte("x")},
	}}})
	evs, _, _ := s.HTTP(Query{})
	_ = s.Close()
	other, _ := seal.LoadOrCreateFileKey(filepath.Join(dir, "other.key"))
	s2, err := Open(filepath.Join(dir, "store"), Options{Keys: seal.NewKeyring(other), Location: utc})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	if _, err := s2.HTTPContent(evs[0].Ref); !errors.Is(err, seal.ErrUnknownKey) {
		t.Fatalf("err = %v, want ErrUnknownKey", err)
	}
	// Metadata still reads without the key.
	if evs2, _, err := s2.HTTP(Query{}); err != nil || len(evs2) != 1 {
		t.Fatalf("metadata = %d, %v", len(evs2), err)
	}
}

func dissected(conv, text string) *DissectedRow {
	turns, _ := json.Marshal([]map[string]string{{"role": "user", "text": text}})
	return &DissectedRow{
		Provider: "anthropic", ConversationID: conv, Model: "claude", InputTokens: 10, OutputTokens: 5,
		SystemText: "be nice", Turns: turns, SearchText: text, ToolNames: []string{"Read", "Bash"},
	}
}

func TestConversationsAndSearchSwitch(t *testing.T) {
	s := openTest(t, t.TempDir())
	var b Batch
	for i := 0; i < 4; i++ {
		b.HTTP = append(b.HTTP, HTTPRow{
			TS: ms(day0().AddDate(0, 0, i/2)) + int64(i), Session: "s",
			Method: "POST", Host: "api.anthropic.com", URI: "/v1/messages",
			Dissected: dissected("conv-1", fmt.Sprintf("please fix the flaky test number %d", i)),
		})
	}
	b.HTTP = append(b.HTTP, HTTPRow{
		TS: ms(day0()), Session: "s2", Method: "POST", Host: "chatgpt.com", URI: "/r",
		Dissected: dissected("conv-2", "write a haiku"),
	})
	// Search is off by default: nothing is indexed.
	mustWrite(t, s, &b)
	if _, err := s.Search("flaky", Query{}); !errors.Is(err, ErrSearchOff) {
		t.Fatalf("search while off: %v", err)
	}

	convs, err := s.Conversations(Query{})
	if err != nil || len(convs) != 2 || convs[0].ConversationID != "conv-1" || convs[0].Calls != 4 || convs[0].InputTokens != 40 {
		t.Fatalf("conversations = %+v, %v", convs, err)
	}
	calls, err := s.ConversationCalls("conv-1", Query{}, true)
	if err != nil || len(calls) != 4 || calls[0].SystemText != "be nice" || !bytes.Contains(calls[3].Turns, []byte("number 3")) {
		t.Fatalf("calls = %+v, %v", calls, err)
	}
	if calls[0].ToolNames != "Bash,Read" {
		t.Fatalf("tools = %q", calls[0].ToolNames)
	}
	closed, _ := s.ConversationCalls("conv-1", Query{}, false)
	if closed[0].SystemText != "" || closed[0].Turns != nil {
		t.Fatal("content returned without open")
	}

	// Turn search on: new rows are indexed.
	st := s.Settings()
	st.ConversationSearch = true
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{{
		TS: ms(day0()) + 99, Session: "s2", Method: "POST", Host: "chatgpt.com",
		URI: "/r", Dissected: dissected("conv-2", "fix the flaky deploy"),
	}}})
	hits, err := s.Search("flaky", Query{})
	if err != nil || len(hits) != 1 || hits[0].ConversationID != "conv-2" {
		t.Fatalf("hits = %+v, %v", hits, err)
	}
	// Turn it off: the index is emptied.
	st.ConversationSearch = false
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	st.ConversationSearch = true
	_ = s.SetSettings(st)
	if hits, _ := s.Search("flaky", Query{}); len(hits) != 0 {
		t.Fatalf("index kept %d hits after search was turned off", len(hits))
	}
}

func TestRetentionPerKindAndDiskCap(t *testing.T) {
	s := openTest(t, t.TempDir())
	now := day0().AddDate(0, 0, 20)
	var b Batch
	for d := 0; d <= 20; d++ {
		ts := ms(day0().AddDate(0, 0, d))
		b.Net = append(b.Net, NetRow{TS: ts, Session: "s", Domain: "d", Protocol: "tcp", Result: "observe", Phase: "close"})
		b.Fs = append(b.Fs, FsRow{TS: ts, Session: "s", Op: "write", Path: "/x/y", Result: "observe"})
	}
	mustWrite(t, s, &b)
	st := s.Settings()
	st.RetentionDays = map[string]int{KindNet: 10, KindFs: 3}
	st.DiskCapBytes = 0
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Prune(now); err != nil {
		t.Fatal(err)
	}
	fs, _, _ := s.Fs(Query{Limit: 100})
	net, _, _ := s.Net(Query{Limit: 100})
	if len(fs) != 4 || len(net) != 11 {
		t.Fatalf("after retention: fs=%d (want 4) net=%d (want 11)", len(fs), len(net))
	}

	// Disk cap: drop whole days, oldest first, never today.
	st.RetentionDays = map[string]int{}
	size, _ := s.Size()
	st.DiskCapBytes = size / 2
	_ = s.SetSettings(st)
	res, err := s.Prune(now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Bytes > st.DiskCapBytes {
		t.Fatalf("still %d bytes over a %d cap", res.Bytes, st.DiskCapBytes)
	}
	days, _ := s.Days()
	if days[0] != now.Format("2006-01-02") {
		t.Fatalf("today removed: %v", days)
	}
	st.DiskCapBytes = 1
	_ = s.SetSettings(st)
	_, _ = s.Prune(now)
	if days, _ := s.Days(); len(days) != 1 {
		t.Fatalf("cap 1 byte should keep only today, got %v", days)
	}
}

func TestReopenKeepsInterningAndSettings(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	mustWrite(t, s, &Batch{Fs: []FsRow{{TS: ms(day0()), Session: "s", Op: "write", Path: "/p/q", Result: "observe"}}})
	st := s.Settings()
	st.ConversationSearch = true
	_ = s.SetSettings(st)
	_ = s.Close()

	s2 := openTest(t, dir)
	if !s2.Settings().ConversationSearch {
		t.Fatal("settings lost")
	}
	// Same strings after reopen: the interner must find the existing ids.
	mustWrite(t, s2, &Batch{Fs: []FsRow{{TS: ms(day0()) + 1, Session: "s", Op: "write", Path: "/p/r", Result: "observe"}}})
	evs, _, err := s2.Fs(Query{})
	if err != nil || len(evs) != 2 || evs[0].Path != "/p/r" || evs[1].Path != "/p/q" {
		t.Fatalf("after reopen = %+v, %v", evs, err)
	}
	tot, _ := s2.FsTotals(Query{})
	if len(tot) != 1 || tot[0].N != 2 {
		t.Fatalf("rollup after reopen = %+v", tot)
	}
}

// Readers run while the writer writes and while handles are evicted.
func TestConcurrentReadWrite(t *testing.T) {
	dir := t.TempDir()
	k, _ := seal.LoadOrCreateFileKey(filepath.Join(dir, "k"))
	s, err := Open(filepath.Join(dir, "store"), Options{Keys: seal.NewKeyring(k), Location: utc, MaxOpenFiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for r := 0; r < 3; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, _, err := s.Net(Query{Limit: 20}); err != nil {
					t.Error(err)
					return
				}
				if _, err := s.FsTotals(Query{}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	for i := 0; i < 60; i++ {
		ts := ms(day0().AddDate(0, 0, i%5)) + int64(i)
		mustWrite(t, s, &Batch{
			Net: []NetRow{{TS: ts, Session: "s", Domain: "d", Protocol: "tcp", Result: "observe", Phase: "close"}},
			Fs:  []FsRow{{TS: ts, Session: "s", Op: "write", Path: "/a/b", Result: "observe"}},
		})
	}
	close(stop)
	wg.Wait()
	got, _, _ := s.Net(Query{Limit: 100})
	if len(got) != 60 {
		t.Fatalf("got %d rows, want 60", len(got))
	}
}

func TestPrefixEnd(t *testing.T) {
	if prefixEnd("/a/") != "/a0" || prefixEnd("ab\xff") != "ac" {
		t.Fatal("prefixEnd")
	}
}

// H1: a day reaches a file path and the SQLite DSN; only YYYY-MM-DD may.
func TestAcquireRefusesBadDay(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	planted := filepath.Join(dir, "evil", KindHTTP+".db")
	if err := os.MkdirAll(filepath.Dir(planted), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(planted, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"../../evil", "2026-11-20/../../../evil", "2026-11-20?_pragma=x", "2026-1-2", ""} {
		if _, err := s.HTTPContent(Ref{Day: d, ID: 1}); !errors.Is(err, ErrBadDay) {
			t.Errorf("day %q: err = %v", d, err)
		}
		if f, err := s.acquire(d, KindHTTP, true); !errors.Is(err, ErrBadDay) || f != nil {
			t.Errorf("acquire(%q, create): %v", d, err)
		}
	}
	if fi, _ := os.Stat(planted); fi.Size() != 0 {
		t.Fatal("planted file was opened")
	}
	if !ValidDay("2026-11-20") {
		t.Fatal("good day refused")
	}
}

// Low: reads over more days than the handle cache holds do not evict the
// files of the day being written.
func TestReadsKeepWriterFiles(t *testing.T) {
	dir := t.TempDir()
	k, _ := seal.LoadOrCreateFileKey(filepath.Join(dir, "local.key"))
	s, err := Open(filepath.Join(dir, "store"), Options{Keys: seal.NewKeyring(k), Location: utc, MaxOpenFiles: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for d := 0; d < 8; d++ {
		ts := ms(day0().AddDate(0, 0, d))
		mustWrite(t, s, &Batch{
			Net: []NetRow{{TS: ts, Session: "s", Protocol: "tcp", Result: "observe", Phase: "close"}},
			Fs:  []FsRow{{TS: ts, Session: "s", Op: "write", Path: "/x/y", Result: "observe"}},
		})
	}
	today := s.DayOf(ms(day0().AddDate(0, 0, 7)))
	s.mu.Lock()
	net, fs := s.files[today+"/"+KindNet], s.files[today+"/"+KindFs]
	s.mu.Unlock()
	if net == nil || fs == nil {
		t.Fatal("today's files not open")
	}
	if _, _, err := s.Net(Query{Limit: 1000}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Fs(Query{Limit: 1000}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.files[today+"/"+KindNet] != net || s.files[today+"/"+KindFs] != fs {
		t.Fatal("reads evicted the writer's files")
	}
	if len(s.files) > 4 {
		t.Fatalf("%d files open, cap 4", len(s.files))
	}
}

// Low: day files are named in the zone of the time they were written. After
// a zone change a file can hold rows of the neighbour day in the new zone;
// a time-range query must still find them.
func TestZoneChangeKeepsRowsInRange(t *testing.T) {
	dir := t.TempDir()
	k, _ := seal.LoadOrCreateFileKey(filepath.Join(dir, "local.key"))
	open := func(loc *time.Location) *Store {
		s, err := Open(filepath.Join(dir, "store"), Options{Keys: seal.NewKeyring(k), Location: loc})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open(utc)
	at := time.Date(2026, 11, 20, 23, 30, 0, 0, utc) // day 2026-11-20 in UTC
	mustWrite(t, s, &Batch{Net: []NetRow{{TS: ms(at), Session: "s", Protocol: "tcp", Result: "observe", Phase: "close"}}})
	_ = s.Close()

	east := time.FixedZone("UTC+5", 5*3600) // 2026-11-21 04:30 there
	s = open(east)
	defer func() { _ = s.Close() }()
	from := time.Date(2026, 11, 21, 0, 0, 0, 0, east)
	evs, _, err := s.Net(Query{From: ms(from), To: ms(from.Add(24 * time.Hour))})
	if err != nil || len(evs) != 1 {
		t.Fatalf("rows after the zone change: %d, %v", len(evs), err)
	}
	west := time.FixedZone("UTC-5", -5*3600) // 2026-11-20 18:30 there
	_ = s.Close()
	s = open(west)
	from = time.Date(2026, 11, 20, 0, 0, 0, 0, west)
	if evs, _, err := s.Net(Query{From: ms(from), To: ms(from.Add(24 * time.Hour))}); err != nil || len(evs) != 1 {
		t.Fatalf("rows after the zone change west: %d, %v", len(evs), err)
	}
}

// Search keeps to the time range (the day range is padded, so the rows
// must be filtered by time).
func TestSearchTimeRange(t *testing.T) {
	s := openTest(t, t.TempDir())
	st := s.Settings()
	st.ConversationSearch = true
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{{
		TS: ms(day0()), Session: "s", Method: "POST", Host: "h", URI: "/",
		Dissected: dissected("c", "rangeword"),
	}}})
	next := day0().AddDate(0, 0, 1)
	if hits, err := s.Search("rangeword", Query{From: ms(next), To: ms(next.Add(time.Hour))}); err != nil || len(hits) != 0 {
		t.Fatalf("hits out of range: %d %v", len(hits), err)
	}
	if hits, err := s.Search("rangeword", Query{From: ms(day0().Add(-time.Hour))}); err != nil || len(hits) != 1 {
		t.Fatalf("hits in range: %d %v", len(hits), err)
	}
}

// A file Prune cannot remove (a query still holds it) does not
// stop the pass: the other old days go, the busy one is tried again next
// time; the disk cap never removes a newer day in its place.
func TestPruneSkipsBusyFile(t *testing.T) {
	s := openTest(t, t.TempDir())
	now := day0().AddDate(0, 0, 5)
	var b Batch
	for d := 0; d <= 5; d++ {
		b.Net = append(b.Net, NetRow{TS: ms(day0().AddDate(0, 0, d)), Session: "s", Domain: "d", Protocol: "tcp", Result: "observe", Phase: "close"})
	}
	mustWrite(t, s, &b)
	busy := s.filePath(day0().Format("2006-01-02"), KindNet)
	defer func(f func(string) error) { removeFile = f }(removeFile)
	removeFile = func(p string) error {
		if p == busy {
			return errors.New("in use")
		}
		return os.Remove(p)
	}
	st := s.Settings()
	st.RetentionDays = map[string]int{KindNet: 2}
	st.DiskCapBytes = 0
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	res, err := s.Prune(now)
	if err == nil {
		t.Fatal("no error for the busy file")
	}
	// Days 1 and 2 are removed although day 0 (older) is busy.
	if len(res.Removed) != 2 {
		t.Fatalf("removed %v", res.Removed)
	}
	if net, _, _ := s.Net(Query{Limit: 100}); len(net) != 4 {
		t.Fatalf("net rows %d, want 4 (busy day 0 + days 3..5)", len(net))
	}
	// Disk cap of 1 byte: the busy oldest day stops the pass; no newer
	// day goes in its place.
	st.RetentionDays = map[string]int{}
	st.DiskCapBytes = 1
	_ = s.SetSettings(st)
	if _, err := s.Prune(now); err == nil {
		t.Fatal("no error for the busy file (cap)")
	}
	if net, _, _ := s.Net(Query{Limit: 100}); len(net) != 4 {
		t.Fatalf("cap removed a newer day: %d rows", len(net))
	}
	// Free again: the next pass goes on.
	removeFile = os.Remove
	if _, err := s.Prune(now); err != nil {
		t.Fatal(err)
	}
	if days, _ := s.Days(); len(days) != 1 {
		t.Fatalf("days %v, want only today", days)
	}
}
