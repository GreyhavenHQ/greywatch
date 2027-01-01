package store

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"
)

type seenRow struct {
	host    string
	ts      int64
	session string
}

func hostsSeen(t *testing.T, s *Store) map[string]seenRow {
	t.Helper()
	rows, err := s.meta.Query(`SELECT host, first_ts, IFNULL(session,'') FROM hosts_seen`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]seenRow{}
	for rows.Next() {
		var r seenRow
		if err := rows.Scan(&r.host, &r.ts, &r.session); err != nil {
			t.Fatal(err)
		}
		out[r.host] = r
	}
	return out
}

// NoteHosts keeps each host's earliest sighting (domain else IP, lower
// case, no port; HTTP hosts too).
func TestNoteHostsKeepsEarliest(t *testing.T) {
	s := openTest(t, t.TempDir())
	if !s.hostsReady.Load() {
		t.Fatal("an empty store needs no backfill")
	}
	t0 := day0()
	b1 := &Batch{
		Net:  []NetRow{netEv(t0.Add(time.Minute), "b:1:1", "c1", "GitHub.com.", "1.1.1.1", 1, 1), netEv(t0, "b:9:1", "c2", "", "9.9.9.9", 1, 1)},
		HTTP: []HTTPRow{httpEv(t0.Add(2*time.Minute), "b:2:1", "api.example:8443", nil)},
	}
	b2 := &Batch{Net: []NetRow{netEv(t0.Add(-time.Minute), "b:3:1", "c3", "github.com", "1.1.1.1", 1, 1)}}
	b3 := &Batch{Net: []NetRow{netEv(t0.Add(time.Hour), "b:4:1", "c4", "github.com", "1.1.1.1", 1, 1)}}
	for _, b := range []*Batch{b1, b2, b3} {
		if err := s.NoteHosts(b); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]seenRow{
		"github.com":  {"github.com", ms(t0.Add(-time.Minute)), "b:3:1"},
		"9.9.9.9":     {"9.9.9.9", ms(t0), "b:9:1"},
		"api.example": {"api.example", ms(t0.Add(2 * time.Minute)), "b:2:1"},
	}
	if got := hostsSeen(t, s); !reflect.DeepEqual(got, want) {
		t.Fatalf("hosts_seen\n got %+v\nwant %+v", got, want)
	}
}

// The backfill fills the index from the day files (with and without the
// net_conns rollup), keeps earlier writer rows, and is idempotent.
func TestBackfillHosts(t *testing.T) { modes(t, testBackfillHosts) }

func testBackfillHosts(t *testing.T, raw bool) {
	dir := t.TempDir()
	s := openTest(t, dir)
	t0 := day0()
	mustWrite(t, s, &Batch{
		Net: []NetRow{
			netEv(t0.Add(-24*time.Hour), "b:1:1", "c1", "github.com", "1.1.1.1", 1, 1),
			netEv(t0, "b:2:1", "c2", "github.com", "1.1.1.1", 1, 1),
			netEv(t0.Add(time.Minute), "b:2:1", "c3", "", "8.8.8.8", 1, 1),
		},
		HTTP: []HTTPRow{httpEv(t0.Add(2*time.Minute), "b:2:1", "API.example:443", nil)},
	})
	if raw {
		s = withoutRollups(t, s, dir)
	}
	// A writer row earlier than the files (an event of a pruned day).
	if err := s.upsertHosts(hostSet{"api.example": {ms(t0.Add(-48 * time.Hour)), "b:0:1"}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := s.BackfillHosts(); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]seenRow{
		"github.com":  {"github.com", ms(t0.Add(-24 * time.Hour)), "b:1:1"},
		"8.8.8.8":     {"8.8.8.8", ms(t0.Add(time.Minute)), "b:2:1"},
		"api.example": {"api.example", ms(t0.Add(-48 * time.Hour)), "b:0:1"},
	}
	if got := hostsSeen(t, s); !reflect.DeepEqual(got, want) {
		t.Fatalf("hosts_seen\n got %+v\nwant %+v", got, want)
	}
}

// A store opened with day files and no finished backfill fills the index
// in the background; Close stops it between days, and the next open
// finishes it.
func TestBackfillOnOpenAndClose(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	t0 := day0()
	var b Batch
	for d := 0; d < 3; d++ {
		b.Net = append(b.Net, netEv(t0.AddDate(0, 0, -d), "b:1:1", fmt.Sprint("c", d), fmt.Sprintf("d%d.example", d), "1.1.1.1", 1, 1))
	}
	mustWrite(t, s, &b)
	if _, err := s.meta.Exec(`DELETE FROM settings WHERE k = 'hosts_seen_backfilled'`); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	started := make(chan struct{})
	testHookBackfillDay = func(s *Store) {
		select {
		case <-started:
		default:
			close(started)
			<-s.closing // hold the first day until Close
		}
	}
	defer func() { testHookBackfillDay = nil }()
	s = openTest(t, dir)
	<-started
	if s.hostsReady.Load() {
		t.Fatal("ready before the backfill")
	}
	if h, err := s.Home(context.Background(), 0, 0, nil, 0); err != nil || len(h.NewDestinations) != 0 {
		t.Fatalf("new destinations before the backfill: %+v %v", h, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var done string
	_ = s.meta.QueryRow(`SELECT v FROM settings WHERE k = 'hosts_seen_backfilled'`).Scan(&done)
	if done == "1" {
		t.Fatal("an interrupted backfill is marked done")
	}
	testHookBackfillDay = nil
	s = openTest(t, dir)
	deadline := time.Now().Add(10 * time.Second)
	for !s.hostsReady.Load() {
		if time.Now().After(deadline) {
			t.Fatal("backfill did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := hostsSeen(t, s); len(got) != 3 || got["d2.example"].ts != ms(t0.AddDate(0, 0, -2)) {
		t.Fatalf("hosts_seen %+v", got)
	}
}

func TestHome(t *testing.T) {
	s, t0 := sessionFixture(t)
	if err := s.BackfillHosts(); err != nil {
		t.Fatal(err)
	}
	at := func(m int) int64 { return ms(t0.Add(time.Duration(m) * time.Minute)) }
	from, to := ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour))
	alive := func(sess string) (bool, bool) { return sess == "b:2:1", true }
	h, err := s.Home(context.Background(), from, to, alive, at(30))
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Running) != 1 || h.Running[0].Session != "b:2:1" {
		t.Fatalf("running %+v", h.Running)
	}
	want := HomeTotals{Sessions: 2, Running: 1, Commands: 1, Processes: 5, Changes: 2, OwnChanges: 2, UncheckedChanges: 2, Hosts: 4, LLMCalls: 2, InputTokens: 11, OutputTokens: 22, Flags: 5}
	if h.Totals != want {
		t.Fatalf("totals\n got %+v\nwant %+v", h.Totals, want)
	}
	var att []string
	for _, f := range h.Attention {
		att = append(att, fmt.Sprintf("%s %s %s root=%s %s step=%d", f.Kind, f.Name, f.Detail, f.Root, f.AgentName, (f.StepTS-at(0))/60000))
	}
	wantAtt := []string{
		"llm_flag 2.1.0 secret in prompt root=b:2:1 Claude Code step=8",
		"fs_deny zsh /etc/hosts root=b:2:1 Claude Code step=4",
		"net_deny curl evil.example:443 root=b:2:1 Claude Code step=4",
		"sensitive_read git /Users/u/.ssh/id_ed25519 root=b:2:1 Claude Code step=3",
		"sensitive_read 2.1.0 /Users/u/.ssh/id_rsa root=b:2:1 Claude Code step=3",
	}
	if !reflect.DeepEqual(att, wantAtt) {
		t.Fatalf("attention\n got %q\nwant %q", att, wantAtt)
	}
	var dests []string
	for _, d := range h.NewDestinations {
		dests = append(dests, fmt.Sprintf("%s %d %s/%d root=%s %s flows=%d", d.Host, (d.FirstTS-at(0))/60000, d.Name, d.PID, d.Root, d.AgentName, d.Flows))
	}
	// By first time, newest first; equal times by host.
	wantDests := []string{
		"x.com 12 ls/8 root=b:7:1 Codex flows=1",
		"api.openai.com 9 zsh/1 root=  flows=0",
		"evil.example 6 curl/5 root=b:2:1 Claude Code flows=1",
		"api.anthropic.com 4 2.1.0/2 root=b:2:1 Claude Code flows=1",
		"shell.example 4 zsh/1 root=  flows=1",
		"github.com 3 git/4 root=b:2:1 Claude Code flows=1",
	}
	if !reflect.DeepEqual(dests, wantDests) {
		t.Fatalf("new destinations\n got %q\nwant %q", dests, wantDests)
	}
	if len(h.Recent) != 2 || h.Recent[0].Session != "b:7:1" || h.Health.Since != at(3) || h.Health.StoreBytes <= 0 {
		t.Fatalf("recent %+v health %+v", h.Recent, h.Health)
	}
	// Newer denies of a process outside every session do not crowd out
	// the sessions' flags.
	var noise Batch
	for i := 0; i < 30; i++ {
		d := netEv(t0.Add(time.Duration(50+i)*time.Second), "b:99:1", fmt.Sprint("n", i), "noise.example", "5.5.5.5", 0, 0)
		d.Result = "deny"
		noise.Net = append(noise.Net, d)
	}
	mustWrite(t, s, &noise)
	if h, err = s.Home(context.Background(), from, to, alive, at(30)); err != nil || len(h.Attention) != 5 {
		t.Fatalf("attention with noise: %+v %v", h.Attention, err)
	}
	// A range after everything: no destinations are new, no sessions but
	// the running one.
	h, err = s.Home(context.Background(), at(30), at(40), alive, at(40))
	if err != nil || len(h.NewDestinations) != 0 || h.Totals.Sessions != 1 || len(h.Attention) != 0 {
		t.Fatalf("later %+v %v", h, err)
	}
}

// Pruning drops sightings older than the oldest stored event (the domain history outlived the retention); a pruned host is new
// again on its next sighting (the cache is cleared).
func TestPruneHostsSeen(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	mustWrite(t, s, &Batch{Net: []NetRow{netEv(t0, "b:1:1", "c1", "kept.example", "1.1.1.1", 1, 1)}})
	old := &Batch{Net: []NetRow{netEv(t0.AddDate(0, 0, -30), "b:2:1", "c2", "gone.example", "2.2.2.2", 1, 1)}}
	cur := &Batch{Net: []NetRow{netEv(t0, "b:1:1", "c1", "kept.example", "1.1.1.1", 1, 1)}}
	for _, b := range []*Batch{old, cur} {
		if err := s.NoteHosts(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.pruneHostsSeen(); err != nil {
		t.Fatal(err)
	}
	got := hostsSeen(t, s)
	if _, ok := got["gone.example"]; ok || got["kept.example"].ts != ms(t0) {
		t.Fatalf("after prune %+v", got)
	}
	again := &Batch{Net: []NetRow{netEv(t0.Add(time.Hour), "b:3:1", "c3", "gone.example", "2.2.2.2", 1, 1)}}
	if err := s.NoteHosts(again); err != nil {
		t.Fatal(err)
	}
	if got := hostsSeen(t, s)["gone.example"]; got.ts != ms(t0.Add(time.Hour)) {
		t.Fatalf("seen again: %+v", got)
	}
}
