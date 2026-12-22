package store

import (
	"database/sql"
	"sort"
)

// The session timeline's activity bar: the whole session
// at a glance, one lane per kind of activity, and the start of each step so
// a point on the bar maps to the step to show.

// Overview bucket bounds.
const (
	OverviewBucketsDefault = 200
	OverviewBucketsMax     = 1000
)

// TimelineOverview is a session's activity per time bucket.
type TimelineOverview struct {
	// Start and End: the bar's span, the session's life in the range
	// (End: its exit, else now while it runs, else its last activity).
	Start    int64 `json:"start"`
	End      int64 `json:"end"`
	BucketMs int64 `json:"bucket_ms"`
	// Lanes: counts per bucket (len = buckets).
	Lanes OverviewLanes `json:"lanes"`
	// Steps: the start of each listed step, by position (position p is
	// the step at TimelinePage offset p).
	Steps []int64 `json:"steps"`
}

// OverviewLanes are the bar's lanes.
type OverviewLanes struct {
	Calls     []int `json:"calls"`     // LLM calls
	Commands  []int `json:"commands"`  // commands the agent ran for the user
	Processes []int `json:"processes"` // every other process started
	Files     []int `json:"files"`     // file changes (not /dev)
	Sensitive []int `json:"sensitive"` // sensitive reads by the agent or its commands
	Network   []int `json:"network"`   // connections opened
	Flags     []int `json:"flags"`     // denied operations, flagged calls, plain credentials, sensitive reads
}

// TimelineOverview returns the activity of session in the range in
// buckets (0: OverviewBucketsDefault). now is the time for a running
// session's end (0: the clock).
func (s *Store) TimelineOverview(session string, from, to int64, buckets int, alive AliveFunc, now int64) (*TimelineOverview, error) {
	if buckets <= 0 {
		buckets = OverviewBucketsDefault
	}
	buckets = min(buckets, OverviewBucketsMax)
	t, days, exits, err := s.loadTree(session, from, to)
	if err != nil {
		return nil, err
	}
	nodes := t.members
	calls, err := s.treeCalls(days, nodes, from, to)
	if err != nil {
		return nil, err
	}
	items, _, _, err := s.tlBaseItems(t, days, exits, from, to)
	if err != nil {
		return nil, err
	}

	// The span: from the session's start (or its first activity, when the
	// process was first seen after it was busy: a first-sight row) to its
	// end, within the range.
	begin, last := t.root.TS, t.root.TS
	for _, c := range calls {
		begin, last = min(begin, c.ts), max(last, c.ts)
	}
	for _, it := range items {
		begin, last = min(begin, it.TS), max(last, it.TS)
	}
	// The tree's earliest file change counts too (the bulk is counted in
	// SQL below, per bucket).
	err = s.eachFile(days, KindFs, func(_ string, f *dayFile) error {
		sc, sargs := treeCond("e", nodes)
		w, args := tsCond("e", from, to)
		var lo, hi sql.NullInt64
		if err := f.db.QueryRow(`SELECT MIN(e.ts), MAX(e.ts) FROM events_fs e`+and(w, sc, fsChanges), append(args, sargs...)...).Scan(&lo, &hi); err != nil {
			return err
		}
		if lo.Valid {
			begin = min(begin, lo.Int64)
		}
		if hi.Valid {
			last = max(last, hi.Int64)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	start := max(begin, from)
	last = max(last, start)
	// The end: the agent's exit, else now while it runs, else the last
	// activity; never before the last activity (its children can outlive
	// it), so no lane loses events past the end.
	end := exits[t.root.Session]
	if end == 0 && alive != nil {
		if up, known := alive(t.root.Session); known && up {
			end = SessionQuery{Now: now}.now()
		}
	}
	end = max(end, last)
	if to > 0 {
		end = min(end, to)
	}
	if end <= start {
		end = start + 1
	}
	span := end - start
	bucketMs := max((span+int64(buckets)-1)/int64(buckets), 1)
	n := int((span + bucketMs - 1) / bucketMs)
	o := &TimelineOverview{
		Start: start, End: end, BucketMs: bucketMs,
		Lanes: OverviewLanes{
			Calls: make([]int, n), Commands: make([]int, n), Processes: make([]int, n),
			Files: make([]int, n), Sensitive: make([]int, n), Network: make([]int, n), Flags: make([]int, n),
		},
		Steps: []int64{},
	}
	bucket := func(ts int64) int {
		if ts < start || ts >= end+1 {
			return -1
		}
		return min(int((ts-start)/bucketMs), n-1)
	}
	inc := func(lane []int, ts int64, k int) {
		if b := bucket(ts); b >= 0 {
			lane[b] += k
		}
	}
	for _, c := range calls {
		inc(o.Lanes.Calls, c.ts, 1)
	}
	for _, it := range items {
		switch it.Kind {
		case ItemCommand:
			switch {
			case it.Session == t.root.Session: // the agent's own start
			case it.Command:
				inc(o.Lanes.Commands, it.TS, 1)
			default:
				inc(o.Lanes.Processes, it.TS, 1)
			}
		case ItemSensitive:
			inc(o.Lanes.Sensitive, it.TS, 1)
		case ItemConnect:
			inc(o.Lanes.Network, it.TS, 1)
		case ItemFlag:
			inc(o.Lanes.Flags, it.TS, 1)
		}
	}
	// File changes: counted in SQL per bucket (a long session has many).
	firstCall := int64(0)
	if len(calls) > 0 {
		firstCall = calls[0].ts
	}
	before := 0
	err = s.eachFile(days, KindFs, func(_ string, f *dayFile) error {
		sc, sargs := treeCond("e", nodes)
		w, args := tsCond("e", from, to)
		args = append([]any{start, bucketMs, firstCall}, append(args, sargs...)...)
		rows, err := f.db.Query(`SELECT (e.ts - ?) / ?, e.ts < ?, COUNT(*) FROM events_fs e JOIN strs dr ON dr.id = e.dir`+
			and(w, sc, fsChanges, "dr.s NOT LIKE '/dev/%'")+` GROUP BY 1, 2`, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var b int64
			var pre bool
			var c int
			if err := rows.Scan(&b, &pre, &c); err != nil {
				return err
			}
			if pre && firstCall > 0 {
				before += c
			}
			if b >= 0 && b < int64(n) {
				o.Lanes.Files[b] += c
			} else if b >= int64(n) {
				o.Lanes.Files[n-1] += c
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}

	// The steps, as Timeline lists them: step 0 only when something came
	// before the first call.
	first := 1
	if before > 0 {
		first = 0
	}
	if firstCall == 0 {
		// No call: one step 0 when there is any activity.
		for _, c := range o.Lanes.Files {
			if c > 0 {
				first = 0
				break
			}
		}
	}
	var step0 int64
	for _, it := range items {
		if firstCall == 0 || it.TS < firstCall {
			first = 0
			if step0 == 0 || it.TS < step0 {
				step0 = it.TS
			}
		}
	}
	if first == 0 {
		if step0 == 0 {
			step0 = start
		}
		o.Steps = append(o.Steps, step0)
	}
	for _, c := range calls {
		o.Steps = append(o.Steps, c.ts)
	}
	sort.Slice(o.Steps, func(i, j int) bool { return o.Steps[i] < o.Steps[j] })
	return o, nil
}
