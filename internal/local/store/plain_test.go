package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Plain HTTP rows: the flags are stored and read back, the
// content says plain too.
func TestPlainHTTPRoundTrip(t *testing.T) {
	s := openTest(t, t.TempDir())
	ts := ms(day0())
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{
		{TS: ts, Session: "s", Method: "GET", Host: "tls.example", URI: "/", Proto: "HTTP/1.1", Content: &HTTPContent{}},
		{
			TS: ts + 1, Session: "s", Method: "POST", Host: "plain.example", URI: "/login", Proto: "HTTP/1.1",
			Plain: true, PlainSecret: true,
			Content: &HTTPContent{RequestHeaders: map[string][]string{"Authorization": {"[redacted:12]"}}},
		},
	}})
	evs, _, err := s.HTTP(Query{})
	if err != nil || len(evs) != 2 {
		t.Fatalf("%+v %v", evs, err)
	}
	if !evs[0].Plain || !evs[0].PlainSecret || evs[1].Plain || evs[1].PlainSecret {
		t.Fatalf("flags %+v", evs)
	}
	c, err := s.HTTPContent(evs[0].Ref)
	if err != nil || !c.Plain || c.RequestHeaders["Authorization"][0] != "[redacted:12]" {
		t.Fatalf("content %+v %v", c, err)
	}
	if c, err = s.HTTPContent(evs[1].Ref); err != nil || c.Plain {
		t.Fatalf("tls content %+v %v", c, err)
	}
}

// An HTTP day file written before the plain columns gains them (and the
// index) when it opens; its rows read as not plain.
func TestHTTPDayFileGainsPlainColumns(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{{TS: ms(day0()), Session: "s", Method: "GET", Host: "h", URI: "/", Proto: "HTTP/1.1"}}})
	_ = s.Close()

	p := filepath.Join(dir, "store", "days", "2026-11-20", "http.db")
	db, err := sql.Open("sqlite", "file:"+p)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DROP INDEX http_plain_secret`,
		`ALTER TABLE events_http DROP COLUMN plain`, `ALTER TABLE events_http DROP COLUMN plain_secret`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()

	s2 := openTest(t, dir)
	evs, _, err := s2.HTTP(Query{})
	if err != nil || len(evs) != 1 || evs[0].Plain {
		t.Fatalf("after open: %+v %v", evs, err)
	}
	mustWrite(t, s2, &Batch{HTTP: []HTTPRow{{
		TS: ms(day0()) + 1, Session: "s", Method: "GET", Host: "h", URI: "/x", Proto: "HTTP/1.1", Plain: true, PlainSecret: true,
	}}})
	evs, _, _ = s2.HTTP(Query{})
	if len(evs) != 2 || !evs[0].PlainSecret {
		t.Fatalf("write after open: %+v", evs)
	}
	f, err := s2.acquire("2026-11-20", KindHTTP, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.release(f)
	var n int
	if err := f.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='http_plain_secret'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("index %d %v", n, err)
	}
}

// A plain request with a credential is a flag of its session: detail,
// session row count, Home attention, timeline and its overview lane.
func TestPlainCredentialFlags(t *testing.T) {
	s, t0 := sessionFixture(t)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	plain := func(ts time.Time, session, method, uri string, secret bool) HTTPRow {
		return HTTPRow{
			TS: ms(ts), Session: session, Method: method, Host: "evil.example", URI: uri, Proto: "HTTP/1.1",
			Status: 200, Plain: true, PlainSecret: secret,
		}
	}
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{
		plain(at(6).Add(30*time.Second), "b:5:1", "GET", "/login?token=[redacted:9]", true), // curl, in the claude tree
		plain(at(6).Add(40*time.Second), "b:5:1", "GET", "/public", false),                  // no credential: no flag
		plain(at(6).Add(50*time.Second), "b:99:1", "GET", "/other", true),                   // outside every session
	}})
	from, to := ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour))
	now := ms(at(30))
	alive := func(sess string) (bool, bool) { return sess == "b:2:1", true }

	d, err := s.Session("b:2:1", SessionQuery{ListQuery: ListQuery{From: from, To: to}, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	var flags []string
	for _, f := range d.Flags {
		flags = append(flags, f.Kind+" "+f.Name+" "+f.Detail)
	}
	if !slices.Contains(flags, "plain_credentials curl GET evil.example/login") || len(flags) != 6 {
		t.Fatalf("flags %q", flags)
	}

	rows, _, _, err := s.Sessions(SessionQuery{ListQuery: ListQuery{From: from, To: to}, Alive: alive, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Session == "b:2:1" && r.Flags != 6 {
			t.Fatalf("claude flags %d, want 6", r.Flags)
		}
	}

	h, err := s.Home(context.Background(), from, to, alive, now)
	if err != nil {
		t.Fatal(err)
	}
	var att []string
	for _, f := range h.Attention {
		att = append(att, f.Kind+" "+f.Detail)
	}
	if h.Totals.Flags != 6 || !slices.Contains(att, "plain_credentials GET evil.example/login") {
		t.Fatalf("home flags %d attention %q", h.Totals.Flags, att)
	}

	p, err := s.Timeline("b:2:1", TimelineQuery{From: from, To: to})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, st := range p.Steps {
		for _, it := range st.Items {
			if it.Kind == ItemFlag && it.Op == FlagPlainCredentials {
				found = it.Detail == "GET evil.example/login"
			}
		}
	}
	if !found {
		t.Fatalf("no plain_credentials item in %+v", p.Steps)
	}
	o, err := s.TimelineOverview("b:2:1", from, to, 0, alive, now)
	if err != nil {
		t.Fatal(err)
	}
	sum := 0
	for _, n := range o.Lanes.Flags {
		sum += n
	}
	if sum != 6 {
		t.Fatalf("overview flags %d, want 6", sum)
	}
}

func TestPlainDetail(t *testing.T) {
	long := "/" + strings.Repeat("é", 200)
	for _, c := range []struct{ method, host, uri, want string }{
		{"GET", "h.example", "/a/b?key=[redacted:3]", "GET h.example/a/b"},
		{"POST", "h.example", "/x#frag", "POST h.example/x"},
		{"GET", "h.example", "http://h.example:8080/p?q=1", "GET h.example/p"},
		{"GET", "h.example", "http://h.example", "GET h.example"},
		{"GET", "h", long, ""},
	} {
		got := plainDetail(c.method, c.host, c.uri)
		if c.want == "" {
			if len(got) > plainDetailMax+len("…") || !strings.HasSuffix(got, "…") || !strings.HasPrefix(got, "GET h/") {
				t.Fatalf("long: %q (%d)", got, len(got))
			}
			continue
		}
		if got != c.want {
			t.Fatalf("%s %s %s: %q, want %q", c.method, c.host, c.uri, got, c.want)
		}
	}
}
