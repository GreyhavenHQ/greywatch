package store

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// M11: turning search off must not leave the indexed words on disk (freed
// pages, WAL frames).
func TestSearchOffLeavesNoClearText(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	st := s.Settings()
	st.ConversationSearch = true
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	const word = "qzxvsecretword"
	var b Batch
	for i := 0; i < 200; i++ {
		b.HTTP = append(b.HTTP, HTTPRow{
			TS: ms(day0()) + int64(i), Session: "s", Method: "POST", Host: "h", URI: "/",
			Dissected: dissected("c", fmt.Sprintf("%s%03d and more text %d", word, i, i)),
		})
	}
	mustWrite(t, s, &b)
	if hits, err := s.Search(word+"*", Query{}); err != nil || len(hits) == 0 {
		t.Fatalf("indexed: %d %v", len(hits), err)
	}
	st.ConversationSearch = false
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	p := s.filePath(s.DayOf(ms(day0())), KindHTTP)
	for _, f := range []string{p, p + "-wal"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if bytes.Contains(raw, []byte(word)) {
			t.Errorf("%s still holds the indexed word", filepath.Base(f))
		}
	}
}

// M11: a batch that saw "search on" must not commit index rows after
// search off emptied the index.
func TestSearchOffWaitsForBatch(t *testing.T) {
	s := openTest(t, t.TempDir())
	st := s.Settings()
	st.ConversationSearch = true
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	checked, resume := make(chan struct{}), make(chan struct{})
	testHookFTSChecked = func() { close(checked); <-resume }
	t.Cleanup(func() { testHookFTSChecked = nil })
	wrote := make(chan error, 1)
	go func() {
		wrote <- s.Write(&Batch{HTTP: []HTTPRow{{
			TS: ms(day0()), Session: "s", Method: "POST", Host: "h", URI: "/",
			Dissected: dissected("c", "racyword"),
		}}})
	}()
	<-checked // the batch read "search on" and has not written yet
	off := make(chan error, 1)
	go func() {
		st.ConversationSearch = false
		off <- s.SetSettings(st)
	}()
	select {
	case err := <-off: // without the lock the clear finishes first
		if err != nil {
			t.Fatal(err)
		}
		off <- nil
	case <-time.After(200 * time.Millisecond):
	}
	close(resume)
	testHookFTSChecked = nil
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	if err := <-off; err != nil {
		t.Fatal(err)
	}
	f, err := s.acquire(s.DayOf(ms(day0())), KindHTTP, false)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	defer s.release(f)
	var n int
	if err := f.db.QueryRow(`SELECT count(*) FROM conv_fts WHERE conv_fts MATCH 'racyword'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d index rows after search off", n)
	}
}

// M11: a clear that failed stays pending, survives a restart, and Prune
// finishes it.
func TestFailedClearIsRetried(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	st := s.Settings()
	st.ConversationSearch = true
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{{
		TS: ms(day0()), Session: "s", Method: "POST", Host: "h", URI: "/",
		Dissected: dissected("c", "pendingword"),
	}}})
	// A day folder that cannot be opened makes the clear fail.
	bad := filepath.Join(dir, "store", "days", "2026-11-21")
	if err := os.MkdirAll(filepath.Join(bad, KindHTTP+".db"), 0o700); err != nil {
		t.Fatal(err)
	}
	st.ConversationSearch = false
	if err := s.SetSettings(st); err == nil {
		t.Fatal("clear did not fail")
	}
	if s.Settings().ConversationSearch {
		t.Fatal("search still on after a failed clear")
	}
	_ = s.Close()
	s = openTest(t, dir)
	if !s.ftsClear {
		t.Fatal("pending clear lost on restart")
	}
	_ = os.RemoveAll(bad)
	if _, err := s.Prune(day0()); err != nil {
		t.Fatal(err)
	}
	s.ftsWG.Wait() // the clear runs outside Prune (the writer's goroutine)
	if s.ftsClear {
		t.Fatal("Prune did not finish the clear")
	}
	st.ConversationSearch = true
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	if hits, _ := s.Search("pendingword", Query{}); len(hits) != 0 {
		t.Fatalf("index kept %d hits", len(hits))
	}
}
