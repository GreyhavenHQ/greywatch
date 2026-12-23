package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

func netEv(ts time.Time, session, conn, domain, ip string, out, in int64) NetRow {
	return NetRow{
		TS: ms(ts), Session: session, ConnID: conn, Domain: domain, DestIP: ip, DestPort: 443,
		Protocol: "tcp", BytesOut: out, BytesIn: in, Result: "observe", Phase: "close",
		Origin: Origin{Exe: "/exe/" + session},
	}
}

func fsEv(ts time.Time, session, op, path string, sensitive bool) FsRow {
	return FsRow{TS: ms(ts), Session: session, Op: op, Path: path, Result: "observe", Sensitive: sensitive}
}

func httpEv(ts time.Time, session, host string, dis *DissectedRow) HTTPRow {
	return HTTPRow{TS: ms(ts), Session: session, Method: "POST", Host: host, URI: "/v1/x", Proto: "HTTP/2.0", Status: 200, Dissected: dis}
}

func TestProcUpsert(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	first := ProcRow{Session: "b:1:1", TS: ms(t0.Add(2 * time.Minute)), PID: 1, Path: "/bin/first", Signature: procinfo.SigUnknown}
	exec := ProcRow{
		Session: "b:1:1", TS: ms(t0.Add(3 * time.Minute)), PID: 1, PPID: 9, UID: 501, Path: "/bin/real",
		Args: []string{"real", "-v"}, SigningID: "com.x.real", Signature: procinfo.SigSigned, Started: true,
	}
	later := ProcRow{Session: "b:1:1", TS: ms(t0.Add(time.Minute)), Path: "/bin/later", TeamID: "TEAM1", Hash: "abc", Args: []string{"later"}}
	mustWrite(t, s, &Batch{Procs: []ProcRow{first}})
	mustWrite(t, s, &Batch{Procs: []ProcRow{exec, later}}) // two rows of one session in one batch
	// Another session; empty sessions are skipped.
	mustWrite(t, s, &Batch{Procs: []ProcRow{{Session: "b:2:1", TS: ms(t0), PID: 2}, {TS: ms(t0)}}})

	got, err := s.identities([]string{"2026-11-20"}, []string{"b:1:1", "b:2:1"})
	if err != nil {
		t.Fatal(err)
	}
	want := ProcRow{
		Session: "b:1:1", TS: ms(t0.Add(time.Minute)), PID: 1, PPID: 9, UID: 501, Path: "/bin/real",
		Args: []string{"real", "-v"}, SigningID: "com.x.real", TeamID: "TEAM1", Signature: procinfo.SigSigned, Hash: "abc", Started: true,
	}
	if !reflect.DeepEqual(got["b:1:1"], want) {
		t.Fatalf("merged\n got %+v\nwant %+v", got["b:1:1"], want)
	}
	if p := got["b:2:1"]; p.Signature != procinfo.SigUnknown || p.PID != 2 {
		t.Fatalf("b:2:1 = %+v", p)
	}
	// The same through one pass over the table (many sessions).
	defer func(n int) { scanIdentities = n }(scanIdentities)
	scanIdentities = 0
	scanned, err := s.identities([]string{"2026-11-20"}, []string{"b:1:1", "b:9:9"})
	if err != nil || len(scanned) != 1 || !reflect.DeepEqual(scanned["b:1:1"], want) {
		t.Fatalf("scan: %+v %v", scanned, err)
	}
	scanIdentities = 5000
	// A first-sight row does not replace a started row's arguments.
	mustWrite(t, s, &Batch{Procs: []ProcRow{{Session: "b:1:1", TS: ms(t0.Add(time.Hour)), Path: "/bin/other", Args: []string{"other"}}}})
	got, _ = s.identities([]string{"2026-11-20"}, []string{"b:1:1"})
	if p := got["b:1:1"]; p.Path != "/bin/real" || !reflect.DeepEqual(p.Args, []string{"real", "-v"}) {
		t.Fatalf("after first-sight: %+v", p)
	}
	// One row per session per day.
	f, _ := s.acquire("2026-11-20", KindNet, false)
	var n int
	if err := f.db.QueryRow(`SELECT COUNT(*) FROM processes`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("rows %d %v", n, err)
	}
	s.release(f)
}

// A net day file written before the processes table gains it when opened.
func TestProcessesTableMigration(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	mustWrite(t, s, &Batch{Net: []NetRow{netEv(day0(), "b:1:1", "c", "h.example", "1.1.1.1", 1, 1)}})
	f, _ := s.acquire("2026-11-20", KindNet, false)
	if _, err := f.db.Exec(`DROP TABLE processes`); err != nil {
		t.Fatal(err)
	}
	s.release(f)
	_ = s.Close()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "store", "days", "2026-11-20", "net.db"))
	if err != nil {
		t.Fatal(err)
	}
	var name string
	if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE name='processes'`).Scan(&name); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("table still there: %v", err)
	}
	_ = db.Close()
	s = openTest(t, dir)
	rows, total, err := s.Processes(ListQuery{})
	if err != nil || total != 1 || rows[0].Session != "b:1:1" {
		t.Fatalf("%v %d %v", rows, total, err)
	}
	mustWrite(t, s, &Batch{Procs: []ProcRow{{Session: "b:1:1", TS: ms(day0()), Path: "/x/y"}}})
	rows, _, _ = s.Processes(ListQuery{})
	if rows[0].Name != "y" {
		t.Fatalf("%+v", rows[0])
	}
}

// withoutRollups turns a store's day files into files written before the
// per-process rollups (net_conns, fs_sess), and reopens the store.
func withoutRollups(t *testing.T, s *Store, dir string) *Store {
	t.Helper()
	days, _ := s.Days()
	for _, d := range days {
		for kind, table := range rollupTable {
			f, err := s.acquire(d, kind, false)
			if err != nil {
				t.Fatal(err)
			}
			if f == nil {
				continue
			}
			if _, err := f.db.Exec(`DROP TABLE ` + table); err != nil {
				t.Fatal(err)
			}
			s.release(f)
		}
	}
	_ = s.Close()
	return openTest(t, dir)
}

// modes runs a test on new day files (rollups) and on older ones (events).
func modes(t *testing.T, fn func(t *testing.T, raw bool)) {
	for _, raw := range []bool{false, true} {
		name := "rollups"
		if raw {
			name = "events"
		}
		t.Run(name, func(t *testing.T) { fn(t, raw) })
	}
}

// fixture: session A (net, fs, http), B (fs changes only), C (http only),
// D (non-change fs only), and A's events outside the range.
func fixture(t *testing.T, raw bool) (*Store, int64, int64) {
	dir := t.TempDir()
	s := openTest(t, dir)
	t0 := day0()
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	b := Batch{
		Net: []NetRow{
			// One connection: open, update, close (bytes are running totals).
			netEv(at(1), "b:10:1", "c1", "API.Anthropic.com", "160.79.104.10", 0, 0),
			netEv(at(2), "b:10:1", "c1", "api.anthropic.com", "160.79.104.10", 100, 200),
			netEv(at(3), "b:10:1", "c1", "api.anthropic.com", "160.79.104.10", 300, 500),
			netEv(at(4), "b:10:1", "c2", "github.com", "140.82.1.1", 10, 20),
			// Legacy close-only frames without conn_id: one flow each, IP only.
			netEv(at(5), "b:10:1", "", "", "1.2.3.4", 5, 5),
			netEv(at(6), "b:10:1", "", "", "1.2.3.4", 5, 5),
			// Outside the range.
			netEv(at(-30), "b:10:1", "c0", "old.example", "9.9.9.9", 1000, 1000),
		},
		Fs: []FsRow{
			fsEv(at(1), "b:10:1", "write", "/u/p/a.go", false),
			fsEv(at(2), "b:10:1", "write", "/u/p/a.go", false),
			fsEv(at(3), "b:10:1", "create", "/u/p/b.go", false),
			fsEv(at(4), "b:10:1", "open", "/u/.ssh/id_ed25519", true),
			fsEv(at(5), "b:10:1", "setattr", "/u/p/a.go", false),
			fsEv(at(7), "b:20:1", "rename", "/u/q/x", false),
			fsEv(at(8), "b:40:1", "setattr", "/u/q/y", false),
		},
		HTTP: []HTTPRow{
			httpEv(at(2), "b:10:1", "api.anthropic.com", &DissectedRow{Provider: "anthropic", ConversationID: "conv-1"}),
			httpEv(at(3), "b:10:1", "api.anthropic.com", &DissectedRow{Provider: "anthropic", ConversationID: "conv-1"}),
			httpEv(at(3), "b:10:1", "api.anthropic.com:443", nil),
			httpEv(at(9), "b:30:1", "api.anthropic.com", &DissectedRow{Provider: "anthropic", ConversationID: "conv-2"}),
		},
		Procs: []ProcRow{
			{Session: "b:10:1", TS: ms(at(0)), PID: 10, Path: "/usr/local/bin/claude", Args: []string{"claude", "--api-key", "[redacted:3]"}, Signature: procinfo.SigSigned, TeamID: "T1", Started: true},
			{Session: "b:20:1", TS: ms(at(0)), PID: 20, Path: "/bin/mv", Signature: procinfo.SigApple},
		},
	}
	mustWrite(t, s, &b)
	if raw {
		s = withoutRollups(t, s, dir)
	}
	return s, ms(t0), ms(t0.Add(time.Hour))
}

func TestProcessesAggregation(t *testing.T) { modes(t, testProcessesAggregation) }

func testProcessesAggregation(t *testing.T, raw bool) {
	s, from, to := fixture(t, raw)
	rows, total, err := s.Processes(ListQuery{From: from, To: to})
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(rows) != 2 {
		t.Fatalf("rows %d total %d: %+v", len(rows), total, rows)
	}
	a := rows[0] // sensitive 1 first
	want := ProcessRow{
		Session: "b:10:1", PID: 10, Path: "/usr/local/bin/claude", Name: "claude", Args: []string{"claude", "--api-key", "[redacted:3]"},
		Signature: procinfo.SigSigned, TeamID: "T1", Exe: "/exe/b:10:1",
		Flows: 4, Hosts: 3, BytesOut: 320, BytesIn: 530, Changes: 3, Sensitive: 1, HTTP: 3,
		FirstTS: from + 60000, LastTS: from + 6*60000,
	}
	if !reflect.DeepEqual(a, want) {
		t.Fatalf("A\n got %+v\nwant %+v", a, want)
	}
	b := rows[1]
	if b.Session != "b:20:1" || b.Name != "mv" || b.Changes != 1 || b.Flows != 0 || b.Signature != procinfo.SigApple || b.Args == nil {
		t.Fatalf("B %+v", b)
	}

	// A long range (the other fs_sess plan) holds the same, plus A's
	// earlier flow.
	rows, total, err = s.Processes(ListQuery{From: from - 86400000, To: to + 86400000})
	if err != nil || total != 2 || rows[0].Flows != 5 || rows[0].Changes != 3 || rows[1].Changes != 1 {
		t.Fatalf("long range: %d %+v %v", total, rows, err)
	}

	// Search: name, path, args, exe, exact pid.
	for q, want := range map[string]string{
		"CLAUDE": "b:10:1", "/usr/local": "b:10:1", "--api-key": "b:10:1", "/exe/b:10": "b:10:1", "20": "b:20:1", "mv": "b:20:1",
	} {
		rows, total, err := s.Processes(ListQuery{From: from, To: to, Q: q})
		if err != nil || total != 1 || rows[0].Session != want {
			t.Fatalf("q=%q: %d %v %v", q, total, rows, err)
		}
	}
	if _, total, _ := s.Processes(ListQuery{From: from, To: to, Q: "nothing"}); total != 0 {
		t.Fatal("q nothing matched")
	}

	// Sort, order, paging.
	rows, _, _ = s.Processes(ListQuery{From: from, To: to, Sort: "name"})
	if rows[0].Name != "claude" {
		t.Fatalf("name asc: %s", rows[0].Name)
	}
	rows, _, _ = s.Processes(ListQuery{From: from, To: to, Sort: "pid", Order: "desc"})
	if rows[0].PID != 20 {
		t.Fatalf("pid desc: %d", rows[0].PID)
	}
	rows, _, _ = s.Processes(ListQuery{From: from, To: to, Sort: "changes", Order: "asc"})
	if rows[0].Session != "b:20:1" {
		t.Fatalf("changes asc: %s", rows[0].Session)
	}
	rows, total, _ = s.Processes(ListQuery{From: from, To: to, Limit: 1, Offset: 1})
	if total != 2 || len(rows) != 1 || rows[0].Session != "b:20:1" {
		t.Fatalf("page 2: %d %+v", total, rows)
	}
	rows, total, _ = s.Processes(ListQuery{From: from, To: to, Offset: 5})
	if total != 2 || len(rows) != 0 {
		t.Fatalf("past the end: %d %+v", total, rows)
	}
	for _, q := range []ListQuery{{Sort: "bogus"}, {Order: "up"}} {
		if _, _, err := s.Processes(q); !errors.Is(err, ErrBadSort) {
			t.Fatalf("%+v: %v", q, err)
		}
	}

	// Summary.
	sum, err := s.Summary(context.Background(), from, to, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if sum.StoreBytes <= 0 || sum.Since <= 0 || sum.Since > from {
		t.Fatalf("summary store %+v", sum)
	}
	sum.StoreBytes, sum.Since = 0, 0
	if want := (SummaryCounts{Processes: 2, Destinations: 3, AgentSessions: 1, Flows: 4, Sensitive: 1}); sum != want {
		t.Fatalf("summary %+v", sum)
	}
}

func TestDestinations(t *testing.T) { modes(t, testDestinations) }

func testDestinations(t *testing.T, raw bool) {
	s, from, to := fixture(t, raw)
	rows, total, err := s.Destinations(ListQuery{From: from, To: to})
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 {
		t.Fatalf("total %d: %+v", total, rows)
	}
	byHost := map[string]DestinationRow{}
	for _, r := range rows {
		byHost[r.Host] = r
	}
	if rows[0].Host != "1.2.3.4" { // 2 flows, then the 1-flow hosts
		t.Fatalf("order %+v", rows)
	}
	want := DestinationRow{
		Host: "api.anthropic.com", Processes: 2, Flows: 1, BytesOut: 300, BytesIn: 500, HTTP: 4,
		FirstTS: from + 60000, LastTS: from + 9*60000, AIProvider: "anthropic",
	}
	if got := byHost["api.anthropic.com"]; got != want {
		t.Fatalf("anthropic\n got %+v\nwant %+v", got, want)
	}
	if ip := byHost["1.2.3.4"]; !ip.IPOnly || ip.Flows != 2 || ip.Processes != 1 || ip.AIProvider != "" {
		t.Fatalf("ip %+v", ip)
	}
	if gh := byHost["github.com"]; gh.IPOnly || gh.Flows != 1 {
		t.Fatalf("github %+v", gh)
	}
	rows, total, _ = s.Destinations(ListQuery{From: from, To: to, Q: "anthropic"})
	if total != 1 || rows[0].Host != "api.anthropic.com" {
		t.Fatalf("q: %+v", rows)
	}
	rows, _, _ = s.Destinations(ListQuery{From: from, To: to, Sort: "host"})
	if rows[0].Host != "1.2.3.4" || rows[2].Host != "github.com" {
		t.Fatalf("host asc %+v", rows)
	}
	rows, _, _ = s.Destinations(ListQuery{From: from, To: to, Sort: "http", Limit: 1})
	if len(rows) != 1 || rows[0].Host != "api.anthropic.com" {
		t.Fatalf("http desc %+v", rows)
	}
}

func TestProcessDetail(t *testing.T) { modes(t, testProcessDetail) }

func testProcessDetail(t *testing.T, raw bool) {
	s, from, to := fixture(t, raw)
	t0 := day0()
	var b Batch
	for i := 0; i < 250; i++ {
		ts := t0.Add(10*time.Minute + time.Duration(i)*time.Second)
		b.Fs = append(b.Fs, fsEv(ts, "b:10:1", "write", fmt.Sprintf("/u/p/f%d", i), false))
		b.Fs = append(b.Fs, fsEv(ts, "b:10:1", "open", fmt.Sprintf("/u/.aws/c%d", i), true))
		b.HTTP = append(b.HTTP, httpEv(ts, "b:10:1", "api.anthropic.com", nil))
	}
	b.Fs = append(b.Fs, fsEv(t0.Add(20*time.Minute), "b:99:1", "write", "/other", false)) // another session
	mustWrite(t, s, &b)

	d, err := s.Process("b:10:1", from, to, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Changes) != DetailFsMax || len(d.Sensitive) != DetailFsMax || len(d.HTTP) != DetailHTTPMax {
		t.Fatalf("caps: %d %d %d", len(d.Changes), len(d.Sensitive), len(d.HTTP))
	}
	if d.Changes[0].Path != "/u/p/f249" || d.Changes[0].Op != "write" || d.Changes[0].Result != "observe" || d.Changes[0].TS < d.Changes[1].TS {
		t.Fatalf("changes newest first: %+v", d.Changes[:2])
	}
	if d.Sensitive[0].Path != "/u/.aws/c249" {
		t.Fatalf("sensitive %+v", d.Sensitive[0])
	}
	if h := d.HTTP[0]; h.Day != "2026-11-20" || h.ID == 0 || h.Method != "POST" || h.Host != "api.anthropic.com" || h.Status != 200 {
		t.Fatalf("http %+v", h)
	}
	if d.Row.Changes != 253 || d.Row.Sensitive != 251 || d.Row.Flows != 4 {
		t.Fatalf("row %+v", d.Row)
	}
	if d.Info == nil || !d.Info.Started {
		t.Fatalf("info %+v", d.Info)
	}
	want := []ProcessHost{
		{Host: "1.2.3.4", Flows: 2, BytesOut: 10, BytesIn: 10, LastTS: from + 6*60000},
		{Host: "api.anthropic.com", Flows: 1, BytesOut: 300, BytesIn: 500, LastTS: from + 3*60000},
		{Host: "github.com", Flows: 1, BytesOut: 10, BytesIn: 20, LastTS: from + 4*60000},
	}
	if !reflect.DeepEqual(d.Hosts, want) {
		t.Fatalf("hosts\n got %+v\nwant %+v", d.Hosts, want)
	}
	// One file: only its events are in the file lists, also one that is
	// older than the newest DetailFsMax of the process; the rest is the same.
	d, err = s.Process("b:10:1", from, to, "/u/p/f3")
	if err != nil || len(d.Changes) != 1 || d.Changes[0].Path != "/u/p/f3" || len(d.Sensitive) != 0 || d.FilePath != "/u/p/f3" {
		t.Fatalf("one file: %+v %v", d, err)
	}
	if d.Row.Changes != 253 || d.HTTP == nil || len(d.HTTP) != DetailHTTPMax {
		t.Fatalf("one file: row %+v, http %d", d.Row, len(d.HTTP))
	}
	d, err = s.Process("b:10:1", from, to, "/u/.aws/c3")
	if err != nil || len(d.Changes) != 0 || len(d.Sensitive) != 1 || d.Sensitive[0].Path != "/u/.aws/c3" {
		t.Fatalf("one sensitive file: %+v %v", d, err)
	}
	// A file of another session, and a folder no row has: empty lists.
	for _, p := range []string{"/other", "/no/such/f"} {
		if d, err = s.Process("b:10:1", from, to, p); err != nil || len(d.Changes) != 0 || len(d.Sensitive) != 0 {
			t.Fatalf("%s: %+v %v", p, d, err)
		}
	}
	// Identity only (no activity in the range): found; unknown: not found.
	d, err = s.Process("b:10:1", to, to+1000, "")
	if err != nil || d.Row.Flows != 0 || d.Row.Name != "claude" || len(d.Hosts) != 0 {
		t.Fatalf("identity only: %+v %v", d, err)
	}
	if _, err := s.Process("b:77:1", from, to, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
}

// A connection across midnight is one flow; an identity written on an
// earlier day is found by a later range.
func TestProcessesAcrossDays(t *testing.T) { modes(t, testProcessesAcrossDays) }

func testProcessesAcrossDays(t *testing.T, raw bool) {
	dir := t.TempDir()
	s := openTest(t, dir)
	mid := time.Date(2026, 11, 21, 0, 0, 0, 0, utc)
	day2 := netEv(mid.Add(time.Minute), "b:5:1", "c", "h.example", "1.1.1.1", 250, 300)
	day2.DurationMs = 2 * 60000 // opened at 23:59
	mustWrite(t, s, &Batch{
		Procs: []ProcRow{{Session: "b:5:1", TS: ms(mid.AddDate(0, 0, -3)), PID: 5, Path: "/app/long", Started: true}},
		Net:   []NetRow{netEv(mid.Add(-time.Minute), "b:5:1", "c", "h.example", "1.1.1.1", 100, 100)},
	})
	mustWrite(t, s, &Batch{Net: []NetRow{day2}}) // the second day's row looks up the first day's totals
	if raw {
		s = withoutRollups(t, s, dir)
	}
	rows, total, err := s.Processes(ListQuery{From: ms(mid.Add(-time.Hour)), To: ms(mid.Add(time.Hour))})
	if err != nil || total != 1 {
		t.Fatal(total, err)
	}
	if r := rows[0]; r.Flows != 1 || r.BytesOut != 250 || r.BytesIn != 300 || r.Name != "long" {
		t.Fatalf("%+v", r)
	}
	// Only the second day in range: the identity is three days back. New
	// day files hold the second day's own bytes; older files the totals.
	rows, _, _ = s.Processes(ListQuery{From: ms(mid), To: ms(mid.Add(time.Hour))})
	wantOut := int64(150)
	if raw {
		wantOut = 250
	}
	if len(rows) != 1 || rows[0].Path != "/app/long" || rows[0].Flows != 1 || rows[0].BytesOut != wantOut {
		t.Fatalf("second day: %+v", rows)
	}
	// Without an identity, the name and pid come from the frames.
	mustWrite(t, s, &Batch{Net: []NetRow{netEv(mid.Add(2*time.Minute), "b:6:2", "d", "h.example", "1.1.1.1", 1, 1)}})
	rows, _, _ = s.Processes(ListQuery{From: ms(mid), To: ms(mid.Add(time.Hour)), Q: "6"})
	if len(rows) != 1 || rows[0].PID != 6 || rows[0].Name != "b:6:2" || rows[0].Signature != procinfo.SigUnknown {
		t.Fatalf("no identity: %+v", rows)
	}
}

func TestLastEventTS(t *testing.T) {
	s := openTest(t, t.TempDir())
	if ts, err := s.LastEventTS(); err != nil || ts != 0 {
		t.Fatal(ts, err)
	}
	mustWrite(t, s, &Batch{Fs: []FsRow{fsEv(day0(), "b:1:1", "write", "/a", false)}, Net: []NetRow{netEv(day0().Add(-time.Hour), "b:1:1", "c", "h", "1.1.1.1", 1, 1)}})
	if ts, err := s.LastEventTS(); err != nil || ts != ms(day0()) {
		t.Fatal(ts, err)
	}
}
