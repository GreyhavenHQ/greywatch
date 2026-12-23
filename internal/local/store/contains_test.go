package store

import "testing"

// The search boxes: Contains matches text in the app, domain or host (case
// ignored, % and _ literal); without it the match stays exact.
func TestContainsFilters(t *testing.T) {
	s := openTest(t, t.TempDir())
	var b Batch
	for i, d := range []string{"api.anthropic.com", "statsig.anthropic.com", "chatgpt.com", "a_b.example", "axb.example"} {
		b.Net = append(b.Net, NetRow{
			TS: ms(day0()) + int64(i), Session: "s", Domain: d,
			Protocol: "tcp", Result: "observe", Phase: "close",
		})
		b.HTTP = append(b.HTTP, HTTPRow{
			TS: ms(day0()) + int64(i), Session: "s", Method: "GET", Host: d, URI: "/",
		})
	}
	mustWrite(t, s, &b)
	for _, c := range []struct {
		q    Query
		want int
	}{
		{Query{Domain: "anthropic", Contains: true}, 2},
		{Query{Domain: "ANTHROPIC.COM", Contains: true}, 2},
		{Query{Domain: "anthropic"}, 0}, // exact by default (AI tools, links)
		{Query{Domain: "chatgpt.com"}, 1},
		{Query{Domain: "a_b", Contains: true}, 1}, // _ is not a wildcard
		{Query{Domain: "%", Contains: true}, 0},
	} {
		c.q.Limit = 100
		got, _, err := s.Net(c.q)
		if err != nil || len(got) != c.want {
			t.Fatalf("net %+v: %d rows, want %d (%v)", c.q, len(got), c.want, err)
		}
	}
	got, _, err := s.HTTP(Query{Host: "Anthropic", Contains: true, Limit: 100})
	if err != nil || len(got) != 2 {
		t.Fatalf("http: %d rows (%v)", len(got), err)
	}
	if got, _, _ := s.Fs(Query{Contains: true, Limit: 100}); len(got) != 0 {
		t.Fatalf("fs: %d rows", len(got))
	}
}

// Host and Domain also match the destination IP (the Activity search boxes:
// an IP-only connection has no host to search), exact or as a part.
func TestFilterMatchesIP(t *testing.T) {
	s := openTest(t, t.TempDir())
	var b Batch
	for i, r := range []struct{ ip, host string }{
		{"160.79.104.10", "api.anthropic.com"},
		{"160.79.104.10", ""}, // no host: the ClientHello came too late
		{"2607:6bc0::10", "claude.ai"},
		{"104.18.32.47", "chatgpt.com"},
		{"10.0.0.1", "add.example"}, // "add" is hex: matches its name too
	} {
		b.Net = append(b.Net, NetRow{
			TS: ms(day0()) + int64(i), Session: "s", DestIP: r.ip, DestPort: 443, Domain: r.host,
			Protocol: "tcp", Result: "observe", Phase: "close",
		})
		if r.host != "" {
			b.HTTP = append(b.HTTP, HTTPRow{
				TS: ms(day0()) + int64(i), Session: "s", Method: "GET", Host: r.host, URI: "/",
				DestIP: r.ip, DestPort: 443,
			})
		}
	}
	mustWrite(t, s, &b)
	for _, c := range []struct {
		q         Query
		net, http int
	}{
		{Query{Domain: "160.79.104.10", Host: "160.79.104.10"}, 2, 1}, // exact (AI tools)
		{Query{Domain: "160.79", Host: "160.79", Contains: true}, 2, 1},
		{Query{Domain: "160.79", Host: "160.79"}, 0, 0}, // exact is the whole IP
		{Query{Domain: "2607:6BC0", Host: "2607:6BC0", Contains: true}, 1, 1},
		{Query{Domain: "10", Host: "10", Contains: true}, 5, 4}, // a part: every IP here holds "10"
		{Query{Domain: "add", Host: "add", Contains: true}, 1, 1},
		{Query{Domain: "anthropic", Host: "anthropic", Contains: true}, 1, 1}, // a name: no IP match
		{Query{Domain: "chatgpt.com", Host: "chatgpt.com"}, 1, 1},
	} {
		c.q.Limit = 100
		q := c.q
		q.Host = ""
		got, _, err := s.Net(q)
		if err != nil || len(got) != c.net {
			t.Fatalf("net %+v: %d rows, want %d (%v)", q, len(got), c.net, err)
		}
		q = c.q
		q.Domain = ""
		hg, _, err := s.HTTP(q)
		if err != nil || len(hg) != c.http {
			t.Fatalf("http %+v: %d rows, want %d (%v)", q, len(hg), c.http, err)
		}
	}
}
