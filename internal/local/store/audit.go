package store

import (
	"database/sql"
	"fmt"
	"sort"

	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
)

// auditSamplesPerHour bounds the sample rows per (hour, kind, reason,
// host): a storm still counts every occurrence, but keeps only the first
// details.
const auditSamplesPerHour = 20

// WriteAudit stores audit events: each adds to its hourly counter, and the
// first auditSamplesPerHour of a counter key also keep a sample row (every
// event of a reason with audit.EverySample does). Events with an unknown
// reason are skipped.
func (s *Store) WriteAudit(events []audit.Event) error {
	byDay := map[string][]audit.Event{}
	for _, e := range events {
		if e.Normalize() != nil {
			continue
		}
		d := s.DayOf(e.TS)
		byDay[d] = append(byDay[d], e)
	}
	for day, evs := range byDay {
		if err := s.inTx(day, KindAudit, func(f *dayFile, tx *sql.Tx) error { return writeAudit(f, tx, evs) }); err != nil {
			return err
		}
	}
	return nil
}

func writeAudit(f *dayFile, tx *sql.Tx, evs []audit.Event) error {
	in, err := newInterner(f, tx)
	if err != nil {
		return err
	}
	defer func() { _ = in.stmt.Close() }()
	count, err := tx.Prepare(`INSERT INTO audit_counts(hour,kind,reason,app,host,n) VALUES(?,?,?,?,?,?)
		ON CONFLICT DO UPDATE SET n=n+excluded.n RETURNING n`)
	if err != nil {
		return err
	}
	defer func() { _ = count.Close() }()
	sample, err := tx.Prepare(`INSERT INTO audit_samples(ts,kind,reason,app,profile,exe,host,path,code,count,detail) VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = sample.Close() }()
	for _, e := range evs {
		ids, err := in.ids(string(e.Kind()), string(e.Reason), noApp, e.Host, e.Profile, e.Exe)
		if err != nil {
			return err
		}
		var total int64
		if err := count.QueryRow(e.TS/3_600_000, ids[0], ids[1], ids[2], ids[3], e.Count).Scan(&total); err != nil {
			return err
		}
		if total-e.Count >= auditSamplesPerHour && !audit.EverySample(e.Reason) {
			continue
		}
		if _, err := sample.Exec(e.TS, ids[0], ids[1], ids[2], ids[4], ids[5], ids[3], nullable(e.Path),
			e.Code, e.Count, nullable(e.Detail)); err != nil {
			return err
		}
	}
	return nil
}

// AuditCount is one counter summed over a time range.
type AuditCount struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
	Host   string `json:"host"`
	N      int64  `json:"n"`
}

// AuditCounts sums the audit counters over q's time range (hour resolution),
// largest first. q.Host filters when set.
func (s *Store) AuditCounts(q Query) ([]AuditCount, error) {
	days, err := s.dayRange(Query{From: q.From, To: q.To})
	if err != nil {
		return nil, err
	}
	sum := map[[3]string]int64{}
	for _, d := range days {
		f, err := s.acquire(d, KindAudit, false)
		if err != nil {
			return nil, err
		}
		if f == nil {
			continue
		}
		err = func() error {
			var conds []string
			var args []any
			if q.From > 0 {
				conds = append(conds, "c.hour >= ?")
				args = append(args, q.From/3_600_000)
			}
			if q.To > 0 {
				conds = append(conds, "c.hour <= ?")
				args = append(args, q.To/3_600_000)
			}
			rows, err := f.db.Query(`SELECT k.s, r.s, h.s, SUM(c.n) FROM audit_counts c
				JOIN strs k ON k.id=c.kind JOIN strs r ON r.id=c.reason JOIN strs h ON h.id=c.host`+
				and(conds...)+` GROUP BY c.kind, c.reason, c.host`, args...)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var k [3]string
				var n int64
				if err := rows.Scan(&k[0], &k[1], &k[2], &n); err != nil {
					return err
				}
				if q.Host != "" && k[2] != q.Host {
					continue
				}
				sum[k] += n
			}
			return rows.Err()
		}()
		s.release(f)
		if err != nil {
			return nil, err
		}
	}
	out := make([]AuditCount, 0, len(sum))
	for k, n := range sum {
		out = append(out, AuditCount{Kind: k[0], Reason: k[1], Host: k[2], N: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Reason < out[j].Reason
	})
	return out, nil
}

// AuditSample is one stored audit occurrence with its detail.
type AuditSample struct {
	Ref
	TS      int64  `json:"ts"`
	Kind    string `json:"kind"`
	Reason  string `json:"reason"`
	Profile string `json:"profile"`
	Exe     string `json:"exe"`
	Host    string `json:"host"`
	Path    string `json:"path"`
	Detail  string `json:"detail"`
	Code    int64  `json:"code"`
	Count   int64  `json:"count"`
}

// AuditQuery selects audit samples, newest first.
type AuditQuery struct {
	Query
	Kind   string
	Reason string
}

// AuditSamples returns sample rows, newest first, and the next-page cursor.
func (s *Store) AuditSamples(q AuditQuery) ([]AuditSample, *Cursor, error) {
	var out []AuditSample
	err := s.eachDay(q.Query, KindAudit, func(day string, f *dayFile, need int) (int, error) {
		w, args := q.where(day, "x")
		var extra []string
		for col, v := range map[string]string{"kind": q.Kind, "reason": q.Reason, "host": q.Host} {
			if v != "" {
				extra = append(extra, fmt.Sprintf("x.%s = (SELECT id FROM strs WHERE s = ?)", col))
				args = append(args, v)
			}
		}
		args = append(args, need)
		rows, err := f.db.Query(`SELECT x.id, x.ts, k.s, r.s,
			IFNULL((SELECT s FROM strs WHERE id=x.profile),''),
			IFNULL((SELECT s FROM strs WHERE id=x.exe),''), IFNULL((SELECT s FROM strs WHERE id=x.host),''),
			IFNULL(x.path,''), IFNULL(x.detail,''), IFNULL(x.code,0), x.count
			FROM audit_samples x JOIN strs k ON k.id=x.kind JOIN strs r ON r.id=x.reason`+
			and(append([]string{w}, extra...)...)+` ORDER BY x.ts DESC, x.id DESC LIMIT ?`, args...)
		if err != nil {
			return 0, err
		}
		defer func() { _ = rows.Close() }()
		n := 0
		for rows.Next() {
			e := AuditSample{Ref: Ref{Day: day}}
			if err := rows.Scan(&e.ID, &e.TS, &e.Kind, &e.Reason, &e.Profile, &e.Exe, &e.Host,
				&e.Path, &e.Detail, &e.Code, &e.Count); err != nil {
				return n, err
			}
			out = append(out, e)
			n++
		}
		return n, rows.Err()
	})
	return out, next(out, q.limit(), func(e AuditSample) Cursor { return Cursor{e.Day, e.TS, e.ID} }), err
}
