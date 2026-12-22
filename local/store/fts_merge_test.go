package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Search off after many batches: FTS5 rewrote and merged their segments
// while search was on, on connections without secure_delete, and old words
// stayed in the unused space of pages. One whole word remained in 2 of 6
// runs (the rest of the November M11).
func TestSearchOffAfterMergesLeavesNoClearText(t *testing.T) {
	s := openTest(t, t.TempDir())
	st := s.Settings()
	st.ConversationSearch = true
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	// Random words: FTS5 stores a term as a suffix after the prefix it
	// shares with the term before it, so the test looks for each word's
	// last 9 letters.
	rng := rand.New(rand.NewPCG(1, 2))
	words := make([]string, 1200)
	for i := range words {
		b := make([]byte, 12)
		for j := range b {
			b[j] = byte('a' + rng.IntN(26))
		}
		words[i] = string(b)
	}
	word := func(i int) string { return words[i] }
	n := 0
	for batch := 0; batch < 60; batch++ {
		var b Batch
		for i := 0; i < 20; i++ {
			b.HTTP = append(b.HTTP, HTTPRow{
				TS: ms(day0()) + int64(n), Session: "s", Method: "POST", Host: "h", URI: "/",
				Dissected: dissected("c", word(n)+" and more text"),
			})
			n++
		}
		mustWrite(t, s, &b)
	}
	st.ConversationSearch = false
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	p := s.filePath(s.DayOf(ms(day0())), KindHTTP)
	left := 0
	for _, f := range []string{p, p + "-wal"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for i := 0; i < n; i++ {
			if bytes.Contains(raw, []byte(word(i)[3:])) {
				left++
				if left <= 3 {
					t.Errorf("%s still holds %s", filepath.Base(f), word(i))
				}
			}
		}
	}
	if left > 0 {
		t.Errorf("%d of %d words left", left, n)
	}
}

// fillWords writes n HTTP rows of random 12-letter words on day0, per rows
// a batch, from TS base on; it returns the words. A test looks for each
// word's last 9 letters (FTS5 stores shared prefixes once).
func fillWords(t *testing.T, s *Store, seed uint64, base int64, n, per int) []string {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed, 2))
	var words []string
	for len(words) < n {
		var b Batch
		for i := 0; i < per && len(words) < n; i++ {
			w := make([]byte, 12)
			for j := range w {
				w[j] = byte('a' + rng.IntN(26))
			}
			b.HTTP = append(b.HTTP, HTTPRow{
				TS: ms(day0()) + base + int64(len(words)), Session: "s", Method: "POST", Host: "h", URI: "/",
				Dissected: dissected("c", string(w)+" and more text"),
			})
			words = append(words, string(w))
		}
		mustWrite(t, s, &b)
	}
	return words
}

// wordsLeft counts the words still in day0's HTTP file or its WAL.
func wordsLeft(s *Store, words []string) int {
	p := s.filePath(s.DayOf(ms(day0())), KindHTTP)
	left := 0
	for _, f := range []string{p, p + "-wal"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, w := range words {
			if bytes.Contains(raw, []byte(w[3:])) {
				left++
			}
		}
	}
	return left
}

func setSearch(t *testing.T, s *Store, on bool) {
	t.Helper()
	st := s.Settings()
	st.ConversationSearch = on
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
}

// freePages is day0's HTTP free-list length.
func freePages(t *testing.T, s *Store) int {
	t.Helper()
	f, err := s.acquire(s.DayOf(ms(day0())), KindHTTP, false)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	defer s.release(f)
	var n int
	if err := f.db.QueryRow(`PRAGMA freelist_count`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A VACUUM that fails leaves the index rows, so the retry finds them and
// runs it again, even after new rows reused the free pages (with VACUUM after delete-all, the retry saw no rows and no free
// pages and skipped the day).
func TestSearchOffRetryAfterFailedVacuum(t *testing.T) {
	s := openTest(t, t.TempDir())
	setSearch(t, s, true)
	words := fillWords(t, s, 1, 0, 2000, 20)
	testHookVacuum = func() error { return errors.New("disk full") }
	t.Cleanup(func() { testHookVacuum = nil })
	st := s.Settings()
	st.ConversationSearch = false
	if err := s.SetSettings(st); err == nil {
		t.Fatal("clear did not fail")
	}
	testHookVacuum = nil
	// Search is off: new rows reuse whatever pages are free.
	for i := 0; i < 50 && freePages(t, s) > 0; i++ {
		fillWords(t, s, uint64(100+i), int64(10000+100*i), 20, 20)
	}
	if _, err := s.Prune(day0()); err != nil {
		t.Fatal(err)
	}
	s.ftsWG.Wait()
	if s.ftsClear {
		t.Fatal("the retry did not finish")
	}
	if n := wordsLeft(s, words); n > 0 {
		t.Fatalf("%d of %d words left after the retry", n, len(words))
	}
}

// The writer goes on between the day files of a clear: it waits for one
// file, not for the whole store.
func TestSearchOffLetsWriterGoOnBetweenDays(t *testing.T) {
	s := openTest(t, t.TempDir())
	setSearch(t, s, true)
	fillWords(t, s, 1, 0, 20, 20)
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{{
		TS: ms(day0()) - 86400000, Session: "s", Method: "POST", Host: "h", URI: "/",
		Dissected: dissected("c", "otherday"),
	}}})
	wrote := make(chan error, 1)
	var once sync.Once
	testHookClearedDay = func(string) {
		once.Do(func() {
			go func() {
				wrote <- s.Write(&Batch{HTTP: []HTTPRow{{
					TS: ms(day0()) + 5000, Session: "s", Method: "POST", Host: "h", URI: "/",
					Dissected: dissected("c", "between"),
				}}})
			}()
			select {
			case err := <-wrote:
				wrote <- err
			case <-time.After(5 * time.Second):
				wrote <- errors.New("the writer waited for the whole clear")
			}
		})
	}
	t.Cleanup(func() { testHookClearedDay = nil })
	setSearch(t, s, false)
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
}

// A store that an older version cleared (no VACUUM) still held words in
// pages in use, and new rows had reused its free pages: the one-time
// rebuild after the upgrade removes them.
func TestOldClearIsRebuiltOnce(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	setSearch(t, s, true)
	words := fillWords(t, s, 1, 0, 2000, 20)
	// The old clear: setting off, delete-all with secure_delete, no VACUUM.
	st := s.Settings()
	st.ConversationSearch = false
	s.mu.Lock()
	s.settings = st
	s.mu.Unlock()
	if err := s.onDayHTTP(s.DayOf(ms(day0())), func(db *sql.DB) error {
		ctx := context.Background()
		c, err := db.Conn(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		if _, err := c.ExecContext(ctx, `PRAGMA secure_delete = ON`); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO conv_fts(conv_fts) VALUES('delete-all')`); err != nil {
			return err
		}
		return checkpointTruncate(ctx, c)
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50 && freePages(t, s) > 0; i++ {
		fillWords(t, s, uint64(100+i), int64(10000+100*i), 20, 20)
	}
	if n := wordsLeft(s, words); n == 0 {
		t.Fatal("the old clear left no words: the test shows nothing")
	}
	// A clear now finds no index rows and no free pages: it skips the day.
	setSearch(t, s, true)
	setSearch(t, s, false)
	if n := wordsLeft(s, words); n == 0 {
		t.Fatal("a clear removed them: the test shows nothing")
	}
	// The version before the rebuild had no mark.
	if _, err := s.meta.Exec(`DELETE FROM settings WHERE k='fts_vacuum'`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, dir)
	s.ftsWG.Wait()
	if n := wordsLeft(s, words); n > 0 {
		t.Fatalf("%d words left after the rebuild", n)
	}
	var done string
	if err := s.meta.QueryRow(`SELECT v FROM settings WHERE k='fts_vacuum'`).Scan(&done); err != nil || done != "1" {
		t.Fatalf("rebuild not marked done: %q %v", done, err)
	}
	// Done once: the next open starts no rebuild.
	_ = s.Close()
	s = openTest(t, dir)
	if s.vacuumOld {
		t.Fatal("rebuild pending again")
	}
}

// SQLite's temporary files (VACUUM's copy of a day file) go to the
// store's tmp folder, set once per process by the first store.
func TestTempDirIsInStore(t *testing.T) {
	s := openTest(t, t.TempDir())
	var dir string
	if err := s.meta.QueryRow(`PRAGMA temp_store_directory`).Scan(&dir); err != nil {
		t.Fatal(err)
	}
	if filepath.Base(dir) != "tmp" {
		t.Fatalf("temp_store_directory %q", dir)
	}
}
