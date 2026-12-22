package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// The prompt-cache split of a call's input tokens is stored and summed per
// conversation, returned per call; a day file written before the columns
// gains them when it opens, and its rows read as 0.
func TestCachedTokens(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	ts := ms(day0())
	call := func(id int64, read, write uint32) HTTPRow {
		return HTTPRow{
			TS: ts + id, Session: "s", Method: "POST", Host: "api.anthropic.com", URI: "/v1/messages", Proto: "HTTP/2.0",
			Dissected: &DissectedRow{
				Provider: "anthropic", ConversationID: "c1", Model: "m", InputTokens: 13816, OutputTokens: 22,
				CacheReadTokens: read, CacheWriteTokens: write,
			},
		}
	}
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{call(1, 12933, 588), call(2, 13521, 300)}})
	convs, err := s.Conversations(Query{})
	if err != nil || len(convs) != 1 {
		t.Fatalf("%+v %v", convs, err)
	}
	if c := convs[0]; c.InputTokens != 2*13816 || c.CacheReadTokens != 12933+13521 || c.CacheWriteTokens != 588+300 {
		t.Fatalf("conversation %+v", c)
	}
	calls, err := s.ConversationCalls("c1", Query{}, false)
	if err != nil || len(calls) != 2 || calls[0].CacheReadTokens != 12933 || calls[0].CacheWriteTokens != 588 {
		t.Fatalf("calls %+v %v", calls, err)
	}
	_ = s.Close()

	// An HTTP day file from before the columns.
	p := filepath.Join(dir, "store", "days", "2026-11-20", "http.db")
	db, err := sql.Open("sqlite", "file:"+p)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`ALTER TABLE events_http_dissected DROP COLUMN cache_read_tokens`,
		`ALTER TABLE events_http_dissected DROP COLUMN cache_write_tokens`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()
	s2 := openTest(t, dir)
	convs, err = s2.Conversations(Query{})
	if err != nil || len(convs) != 1 || convs[0].CacheReadTokens != 0 || convs[0].InputTokens != 2*13816 {
		t.Fatalf("after open: %+v %v", convs, err)
	}
	mustWrite(t, s2, &Batch{HTTP: []HTTPRow{call(3, 100, 0)}})
	if convs, _ = s2.Conversations(Query{}); convs[0].CacheReadTokens != 100 {
		t.Fatalf("write after open: %+v", convs)
	}
}
