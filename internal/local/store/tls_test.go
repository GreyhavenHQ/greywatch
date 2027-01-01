package store

import (
	"strings"
	"testing"
)

func tlsRowFor(posture string, version, group uint16, ai bool) *TLSRow {
	return &TLSRow{Posture: posture, Version: version, Group: group, Summary: posture, Info: `{"posture":"` + posture + `"}`, AIHost: ai}
}

// Key exchanges: one row per connection, upgraded once from
// unknown; notpq stored for AI hosts only; one flag per process, host and
// posture in a day, read.
func TestNetTLS(t *testing.T) {
	s := openTest(t, t.TempDir())
	ts := ms(day0())
	net := func(ts int64, sess, conn, domain string, tls *TLSRow) NetRow {
		return NetRow{TS: ts, Session: sess, ConnID: conn, DestIP: "10.0.0.1", DestPort: 443, Domain: domain, Protocol: "tcp", Result: "observe", Phase: "close", TLS: tls}
	}
	live := func(r NetRow, phase string) NetRow { r.Phase = phase; return r }
	mustWrite(t, s, &Batch{Net: []NetRow{
		// c1: the offer first (unknown, while the connection is open), then
		// the server's choice.
		live(net(ts, "s1", "c1", "api.anthropic.com", tlsRowFor("unknown", 0, 0, true)), "open"),
		live(net(ts+1, "s1", "c1", "api.anthropic.com", tlsRowFor("classical", 0x0304, 0x001d, true)), "update"),
		net(ts+2, "s1", "c1", "api.anthropic.com", tlsRowFor("classical", 0x0304, 0x001d, true)),
		// c2: same app, host and posture: no second alert.
		net(ts+3, "s1", "c2", "api.anthropic.com", tlsRowFor("classical", 0x0304, 0x001d, true)),
		// c3: post-quantum: no alert.
		net(ts+4, "s2", "c3", "api.anthropic.com", tlsRowFor("pq", 0x0304, 0x11ec, true)),
		// c4: not an AI host: recorded, no alert.
		net(ts+5, "s2", "c4", "example.com", tlsRowFor("legacy", 0x0303, 0x0017, false)),
		// No TLS on the frame: no row.
		net(ts+6, "s2", "c5", "plain.example", nil),
	}})
	var n, notpq int
	f, err := s.acquire(s.DayOf(ts), KindNet, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.release(f)
	if err := f.db.QueryRow(`SELECT COUNT(*), SUM(notpq) FROM net_tls`).Scan(&n, &notpq); err != nil {
		t.Fatal(err)
	}
	if n != 4 || notpq != 2 { // c1, c2
		t.Fatalf("rows %d notpq %d", n, notpq)
	}

	flags, err := s.rangeFlags([]string{s.DayOf(ts)}, ts-1, ts+100, []string{"s1", "s2"}, 10)
	if err != nil || len(flags) != 1 {
		t.Fatalf("flags %+v %v", flags, err)
	}
	fl := flags[0]
	if fl.Kind != FlagNotPQ || fl.Session != "s1" || fl.Conn != "c1" || !strings.HasPrefix(fl.Detail, "api.anthropic.com: ") {
		t.Fatalf("flag %+v", fl)
	}

	hosts, err := s.TLSHosts(TLSQuery{From: ts - 1, To: ts + 100})
	if err != nil || len(hosts) != 2 {
		t.Fatalf("hosts %+v %v", hosts, err)
	}
	byHost := map[string]TLSHost{}
	for _, h := range hosts {
		byHost[h.Host] = h
	}
	if h := byHost["api.anthropic.com"]; h.Posture != "mixed" || h.Conns != 3 || len(h.Apps) != 2 {
		t.Fatalf("anthropic %+v", h)
	}
	if h := byHost["example.com"]; h.Posture != "legacy" || h.Conns != 1 {
		t.Fatalf("example %+v", h)
	}
	if only, err := s.TLSHosts(TLSQuery{From: ts - 1, To: ts + 100, Posture: "legacy"}); err != nil || len(only) != 1 {
		t.Fatalf("filter %+v %v", only, err)
	}

	c, err := s.TLSConnAt(fl.TS, fl.Session, fl.Conn)
	if err != nil || c == nil || c.Posture != "classical" || !c.Alert || c.Host != "api.anthropic.com" || c.Port != 443 || string(c.Info) != `{"posture":"classical"}` {
		t.Fatalf("conn %+v %v", c, err)
	}
	if c, err := s.TLSConnAt(ts, "s1", "nope"); err != nil || c != nil {
		t.Fatalf("missing %+v %v", c, err)
	}

	// Network events carry their connection's key exchange.
	evs, _, err := s.Net(Query{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range evs {
		got[e.ConnID] = e.KeyExchange
		if e.ConnID == "c1" && (e.TLSConn != "c1" || e.KeyExchangeSummary != "classical") {
			t.Fatalf("c1 event %+v", e)
		}
	}
	if got["c1"] != "classical" || got["c3"] != "pq" || got["c4"] != "legacy" || got["c5"] != "" {
		t.Fatalf("events %v", got)
	}

	// HTTP requests carry their connection's key exchange from the capture:
	// two requests on one connection share one stored string; a plain one
	// and one without a record have none.
	pq := `{"posture":"pq","leg":"mitm","version":772,"group":4588}`
	mustWrite(t, s, &Batch{HTTP: []HTTPRow{
		{TS: ts + 50, Session: "s1", Method: "GET", Host: "api.anthropic.com", URI: "/a", Proto: "HTTP/2.0", DestIP: "10.0.0.1", DestPort: 443, TLSInfo: pq},
		{TS: ts + 51, Session: "s1", Method: "GET", Host: "api.anthropic.com", URI: "/b", Proto: "HTTP/2.0", DestIP: "10.0.0.1", DestPort: 443, TLSInfo: pq},
		{TS: ts + 70, Session: "s1", Method: "GET", Host: "plain.example", URI: "/p", Proto: "HTTP/1.1", Plain: true},
		{TS: ts + 80, Session: "s9", Method: "GET", Host: "other", URI: "/n", Proto: "HTTP/1.1", DestIP: "10.0.0.1", DestPort: 443},
	}})
	hevs, _, err := s.HTTP(Query{})
	if err != nil {
		t.Fatal(err)
	}
	hk := map[string]HTTPEvent{}
	for _, e := range hevs {
		hk[e.URI] = e
	}
	for _, u := range []string{"/a", "/b"} {
		if e := hk[u]; e.KeyExchange != "pq" || e.KeyExchangeSummary != "TLS 1.3, X25519MLKEM768 (post-quantum)" {
			t.Fatalf("%s %+v", u, e)
		}
	}
	if hk["/p"].KeyExchange != "" || hk["/n"].KeyExchange != "" {
		t.Fatalf("plain / none %+v %+v", hk["/p"], hk["/n"])
	}
	hf, err := s.acquire(s.DayOf(ts), KindHTTP, false)
	if err != nil || hf == nil {
		t.Fatal(err)
	}
	var shared int
	err = hf.db.QueryRow(`SELECT COUNT(DISTINCT tls_info) FROM events_http WHERE tls_info IS NOT NULL`).Scan(&shared)
	s.release(hf)
	if err != nil || shared != 1 {
		t.Fatalf("one string per connection: %d %v", shared, err)
	}
	if c, err := s.HTTPTLS(hk["/a"].Ref); err != nil || c == nil || c.Posture != "pq" || c.Risk != nil || c.Host != "api.anthropic.com" || c.Protocol != "tcp" {
		t.Fatalf("detail %+v %v", c, err)
	}
	if c, err := s.HTTPTLS(hk["/n"].Ref); err != nil || c != nil {
		t.Fatalf("no record %+v %v", c, err)
	}
	if _, err := s.HTTPTLS(Ref{Day: hk["/a"].Day, ID: 99999}); err != ErrNotFound {
		t.Fatalf("missing row %v", err)
	}

	// An accepted host does not flag: its stored rows, and a row written
	// after it was accepted (a batch the writer prepared before). Removing
	// it brings the flag back.
	accept := func(hosts ...string) {
		st := s.Settings()
		st.PQIgnoreHosts = hosts
		if err := s.SetSettings(st); err != nil {
			t.Fatal(err)
		}
	}
	flagsNow := func() []SessionFlag {
		fl, err := s.rangeFlags([]string{s.DayOf(ts)}, ts-1, ts+1000, []string{"s1", "s2", "s7"}, 10)
		if err != nil {
			t.Fatal(err)
		}
		return fl
	}
	accept("api.anthropic.com")
	mustWrite(t, s, &Batch{Net: []NetRow{net(ts+500, "s7", "c7", "api.anthropic.com", tlsRowFor("classical", 0x0304, 0x001d, true))}})
	if fl := flagsNow(); len(fl) != 0 {
		t.Fatalf("flags of an accepted host %+v", fl)
	}
	if c, err := s.TLSConnAt(ts+500, "s7", "c7"); err != nil || c == nil || c.Alert {
		t.Fatalf("accepted conn %+v %v", c, err)
	}
	accept()
	if fl := flagsNow(); len(fl) != 2 { // s1 and s7
		t.Fatalf("flags after removing the host %+v", fl)
	}
}

// The at-risk window of a close-only connection, the day of
// a repeated "#<rowid>" key, one alert per process, host forms, and one
// "mixed" rule.
func TestNetTLSReview(t *testing.T) {
	s := openTest(t, t.TempDir())
	ts := ms(day0())
	ai := func(p string) *TLSRow { return tlsRowFor(p, 0x0304, 0x001d, true) }

	// M2: a 60 s close-only connection (no conn id) that carried a request
	// at +10 s.
	mustWrite(t, s, &Batch{
		Net: []NetRow{{
			TS: ts + 60_000, Session: "s", DestIP: "10.0.0.1", DestPort: 443, Domain: "api.anthropic.com",
			Protocol: "tcp", Result: "observe", DurationMs: 60_000, TLS: ai("classical"),
		}},
		HTTP: []HTTPRow{{TS: ts + 10_000, Session: "s", Method: "POST", Host: "api.anthropic.com", URI: "/v1/messages", Proto: "HTTP/2.0", DestIP: "10.0.0.1", DestPort: 443}},
	})
	c, err := s.TLSConnAt(ts+60_000, "s", "#1")
	if err != nil || c == nil || c.Risk.FirstTS != ts || c.Risk.HTTPCalls != 1 {
		t.Fatalf("close-only risk %+v %v", c, err)
	}

	// M3: the same "#1" key on the next day, another host: each day's
	// time opens its own row.
	next := ts + 24*3600*1000
	mustWrite(t, s, &Batch{Net: []NetRow{{
		TS: next, Session: "s", DestIP: "10.0.0.2", DestPort: 443, Domain: "chatgpt.com",
		Protocol: "tcp", Result: "observe", TLS: ai("classical"),
	}}})
	for _, tc := range []struct {
		ts   int64
		host string
	}{{ts + 60_000, "api.anthropic.com"}, {next, "chatgpt.com"}} {
		if c, err := s.TLSConnAt(tc.ts, "s", "#1"); err != nil || c == nil || c.Host != tc.host {
			t.Fatalf("day of %d: %+v %v", tc.ts, c, err)
		}
	}

	// M4: one alert per process, not per app: a Terminal curl (s-term)
	// does not use up the agent's curl's (s-agent) alert.
	mustWrite(t, s, &Batch{Net: []NetRow{
		{TS: ts + 100_000, Session: "s-term", ConnID: "t1", DestIP: "10.0.0.1", DestPort: 443, Domain: "api.anthropic.com", Protocol: "tcp", Result: "observe", TLS: ai("classical")},
		{TS: ts + 100_001, Session: "s-agent", ConnID: "g1", DestIP: "10.0.0.1", DestPort: 443, Domain: "api.anthropic.com", Protocol: "tcp", Result: "observe", TLS: ai("classical")},
		{TS: ts + 100_002, Session: "s-agent", ConnID: "g2", DestIP: "10.0.0.1", DestPort: 443, Domain: "api.anthropic.com", Protocol: "tcp", Result: "observe", TLS: ai("classical")},
	}})
	flags, err := s.rangeFlags([]string{s.DayOf(ts)}, ts+99_000, ts+101_000, []string{"s-term", "s-agent"}, 10)
	if err != nil || len(flags) != 2 {
		t.Fatalf("per-process alerts %+v %v", flags, err)
	}

	// M5: a host stored as API.OpenAI.com. is api.openai.com everywhere.
	mustWrite(t, s, &Batch{Net: []NetRow{
		{TS: ts + 200_000, Session: "s5", ConnID: "o1", DestIP: "10.0.0.5", DestPort: 443, Domain: "API.OpenAI.com.", Protocol: "tcp", Result: "observe", TLS: ai("classical")},
		{TS: ts + 200_001, Session: "s6", ConnID: "o2", DestIP: "10.0.0.5", DestPort: 443, Domain: "api.openai.com", Protocol: "tcp", Result: "observe", TLS: ai("unknown")},
	}})
	hosts, err := s.TLSHosts(TLSQuery{From: ts + 199_000, To: ts + 201_000, Host: "api.openai.com"})
	if err != nil || len(hosts) != 1 || hosts[0].Host != "api.openai.com" || hosts[0].Conns != 2 {
		t.Fatalf("host forms %+v %v", hosts, err)
	}
	// One "mixed" rule: an unknown connection does not make a host mixed.
	if hosts[0].Posture != "classical" {
		t.Fatalf("mixed rule %+v", hosts[0])
	}
	kex, err := s.hostPostures(ts+199_000, ts+201_000)
	if err != nil || kex["api.openai.com"] != "classical" {
		t.Fatalf("destinations %+v %v", kex, err)
	}
	st := s.Settings()
	st.PQIgnoreHosts = []string{"API.OPENAI.COM."}
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	if fl, err := s.rangeFlags([]string{s.DayOf(ts)}, ts+199_000, ts+201_000, []string{"s5"}, 10); err != nil || len(fl) != 0 {
		t.Fatalf("accepted in another form %+v %v", fl, err)
	}
}
