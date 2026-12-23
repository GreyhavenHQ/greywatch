package store

import (
	"errors"
	"os"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
)

func TestAuditCountsAndSampleCap(t *testing.T) {
	s := openTest(t, t.TempDir())
	ts := ms(day0())
	var evs []audit.Event
	// A storm: 50 bypass hits for one host in one hour.
	for i := 0; i < 50; i++ {
		evs = append(evs, audit.Event{TS: ts + int64(i), Reason: audit.BypassStatic, Host: "pinned.example", Exe: "com.x"})
	}
	// A counter delta standing for 1,000 kernel drops.
	evs = append(evs, audit.Event{TS: ts, Reason: audit.ESDropped, Count: 1000, Detail: "global_seq_num gap"})
	// Same host, next hour: a new sample window.
	evs = append(evs, audit.Event{TS: ts + 3_600_000, Reason: audit.BypassStatic, Host: "pinned.example"})
	// Invalid reason: skipped, not an error.
	evs = append(evs, audit.Event{TS: ts, Reason: "nonsense"})
	if err := s.WriteAudit(evs); err != nil {
		t.Fatal(err)
	}

	counts, err := s.AuditCounts(Query{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, c := range counts {
		got[c.Kind+"/"+c.Reason+"/"+c.Host] = c.N
	}
	if got["fs/es_dropped/"] != 1000 || got["net/bypass_static/pinned.example"] != 51 || len(got) != 2 {
		t.Fatalf("counts = %v", got)
	}

	samples, _, err := s.AuditSamples(AuditQuery{Reason: string(audit.BypassStatic), Query: Query{Limit: 500}})
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != auditSamplesPerHour+1 { // 20 in the first hour, 1 in the next
		t.Fatalf("samples = %d, want %d", len(samples), auditSamplesPerHour+1)
	}
	if samples[0].Host != "pinned.example" || samples[0].Kind != "net" {
		t.Fatalf("sample = %+v", samples[0])
	}

	// Time range: only the second hour.
	counts, _ = s.AuditCounts(Query{From: ts + 3_600_000})
	if len(counts) != 1 || counts[0].N != 1 {
		t.Fatalf("ranged counts = %+v", counts)
	}
	// Filter by kind.
	fs, _, _ := s.AuditSamples(AuditQuery{Kind: "fs"})
	if len(fs) != 1 || fs[0].Count != 1000 || fs[0].Detail != "global_seq_num gap" {
		t.Fatalf("fs samples = %+v", fs)
	}
}

// Writes across calls keep counting into the same counter, and the sample
// cap holds across batches.
func TestAuditCapAcrossBatches(t *testing.T) {
	s := openTest(t, t.TempDir())
	ts := ms(day0())
	for b := 0; b < 5; b++ {
		var evs []audit.Event
		for i := 0; i < 10; i++ {
			evs = append(evs, audit.Event{TS: ts + int64(b*10+i), Reason: audit.NoCA, Host: "api.anthropic.com"})
		}
		if err := s.WriteAudit(evs); err != nil {
			t.Fatal(err)
		}
	}
	counts, _ := s.AuditCounts(Query{})
	samples, _, _ := s.AuditSamples(AuditQuery{Query: Query{Limit: 500}})
	if len(counts) != 1 || counts[0].N != 50 || len(samples) != auditSamplesPerHour {
		t.Fatalf("counts=%+v samples=%d", counts, len(samples))
	}
}

// An applied change keeps a sample for every event (audit.EverySample); a
// refused one is bounded as the capture failures are.
func TestAuditEverySample(t *testing.T) {
	s := openTest(t, t.TempDir())
	var evs []audit.Event
	for i := range 3 * auditSamplesPerHour {
		ts := ms(day0()) + int64(i)
		evs = append(evs, audit.Event{TS: ts, Reason: audit.ChangeApplied, Path: "PUT /v1/settings"},
			audit.Event{TS: ts, Reason: audit.ChangeRefused, Path: "PUT /v1/settings"})
	}
	if err := s.WriteAudit(evs); err != nil {
		t.Fatal(err)
	}
	for reason, want := range map[audit.Reason]int{audit.ChangeApplied: 3 * auditSamplesPerHour, audit.ChangeRefused: auditSamplesPerHour} {
		got, _, err := s.AuditSamples(AuditQuery{Reason: string(reason), Query: Query{Limit: 500}})
		if err != nil || len(got) != want {
			t.Fatalf("%s: %d samples, want %d (%v)", reason, len(got), want, err)
		}
		if got[0].Kind != "change" {
			t.Fatalf("kind %q", got[0].Kind)
		}
	}
}

// The change records have their own, fixed retention: the audit retention
// and the disk limit remove a day's capture audit, with its strings, and
// keep its change records for ChangeRetentionDays.
func TestChangeRecordsOutliveAuditRetention(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	now := day0().AddDate(0, 0, ChangeRetentionDays+30)
	at := func(daysAgo int) int64 { return ms(now.AddDate(0, 0, -daysAgo)) }
	var evs []audit.Event
	for _, ago := range []int{ChangeRetentionDays + 20, 200, 40, 2, 0} {
		evs = append(evs,
			audit.Event{TS: at(ago), Reason: audit.BypassStatic, Host: "pinned.example", Exe: "/opt/tool"},
			audit.Event{TS: at(ago), Reason: audit.ChangeApplied, Path: "PUT /v1/settings", Detail: "retention days"})
	}
	evs = append(evs, audit.Event{TS: at(100), Reason: audit.BypassStatic, Host: "only-capture.example"}) // a day with no change
	if err := s.WriteAudit(evs); err != nil {
		t.Fatal(err)
	}
	st := s.Settings()
	st.RetentionDays = map[string]int{KindNet: 30, KindHTTP: 30, KindFs: 14, KindAudit: 1}
	st.DiskCapBytes = 0
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	count := func(reason audit.Reason) int {
		t.Helper()
		got, _, err := s.AuditSamples(AuditQuery{Reason: string(reason), Query: Query{Limit: 500}})
		if err != nil {
			t.Fatal(err)
		}
		return len(got)
	}
	check := func(step string, capture, changes int) {
		t.Helper()
		if c, ch := count(audit.BypassStatic), count(audit.ChangeApplied); c != capture || ch != changes {
			t.Fatalf("%s: %d capture samples (want %d), %d changes (want %d)", step, c, capture, ch, changes)
		}
		counts, err := s.AuditCounts(Query{})
		if err != nil {
			t.Fatal(err)
		}
		n := map[string]int64{}
		for _, c := range counts {
			n[c.Reason] += c.N
		}
		if n["bypass_static"] != int64(capture) || n["change_applied"] != int64(changes) {
			t.Fatalf("%s: counts %v", step, n)
		}
	}
	check("before", 6, 5)

	// Audit retention 1 day: the capture audit of the old days goes (today
	// and yesterday stay; here: today). The change records stay, but the
	// one older than ChangeRetentionDays.
	if _, err := s.Prune(now); err != nil {
		t.Fatal(err)
	}
	check("retention", 1, 4)
	// The strings of the removed rows are not left in the file.
	old := now.AddDate(0, 0, -200).Format("2006-01-02")
	f, err := s.acquire(old, KindAudit, false)
	if err != nil || f == nil {
		t.Fatalf("the day with a change record is gone: %v", err)
	}
	var left int
	err = f.db.QueryRow(`SELECT COUNT(*) FROM strs WHERE s IN ('pinned.example', '/opt/tool', 'bypass_static', 'net')`).Scan(&left)
	s.release(f)
	if err != nil || left != 0 {
		t.Fatalf("%d strings of removed rows left (%v)", left, err)
	}
	// A day with no change record is removed whole.
	if _, err := os.Stat(s.filePath(now.AddDate(0, 0, -100).Format("2006-01-02"), KindAudit)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a day with no change record was kept: %v", err)
	}
	// A second pass changes nothing, and a new change on a stripped day is
	// written (the string cache was reset).
	if _, err := s.Prune(now); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteAudit([]audit.Event{{TS: at(200) + 1, Reason: audit.ChangeRefused, Path: "PUT /v1/profiles"}}); err != nil {
		t.Fatal(err)
	}
	check("second pass", 1, 4)
	if count(audit.ChangeRefused) != 1 {
		t.Fatal("a write to a stripped day failed")
	}

	// The disk limit removes days, oldest first, but not their change
	// records.
	st.RetentionDays[KindAudit] = 0
	st.DiskCapBytes = 1
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Prune(now); err != nil {
		t.Fatal(err)
	}
	check("disk limit", 1, 4)
}
