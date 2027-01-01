package store

import (
	"context"
	"encoding/json"
	"sort"
)

// The dashboard's parts of Home: the flag counts and warnings, the
// activity lanes, the agent cards with their processes to review, and the
// network traffic. It is computed from what Home has already read (the
// activity, the trees and their stats, the range's flags and call times),
// plus the set of new hosts and, for the traffic over time, one grouped
// read of each day's connection table.

// Dashboard caps.
const (
	homeBuckets     = 48
	homeFlagScan    = 500 // the newest flags read (rangeFlags' limit)
	homeWarningsMax = 5
	homeAgentsMax   = 12
	homeReviewMax   = 6
	homeReviewItems = 3 // new hosts and sensitive paths listed per process
	homeTopMax      = 6
)

// HomeFlagCounts are flags by kind.
type HomeFlagCounts struct {
	NetDeny          int64 `json:"net_deny"`
	FsDeny           int64 `json:"fs_deny"`
	LLM              int64 `json:"llm_flag"`
	PlainCredentials int64 `json:"plain_credentials"`
	SensitiveRead    int64 `json:"sensitive_read"`
	Outside          int64 `json:"outside_folder"`
	NotPQ            int64 `json:"not_pq"`
}

// red: the flags of the security warning.
func (c HomeFlagCounts) red() int64 { return c.NetDeny + c.FsDeny + c.LLM + c.PlainCredentials }

func (c *HomeFlagCounts) add(o HomeFlagCounts) {
	c.NetDeny += o.NetDeny
	c.FsDeny += o.FsDeny
	c.LLM += o.LLM
	c.PlainCredentials += o.PlainCredentials
	c.SensitiveRead += o.SensitiveRead
	c.Outside += o.Outside
	c.NotPQ += o.NotPQ
}

// redFlag reports whether a flag kind is in the security warning.
func redFlag(kind string) bool {
	switch kind {
	case FlagNetDeny, FlagFsDeny, FlagLLM, FlagPlainCredentials:
		return true
	}
	return false
}

// HomeActivity is the agent sessions' activity per time bucket.
type HomeActivity struct {
	Start    int64     `json:"start"`
	End      int64     `json:"end"`
	BucketMs int64     `json:"bucket_ms"`
	Lanes    HomeLanes `json:"lanes"`
}

// HomeLanes are counts per bucket.
type HomeLanes struct {
	Calls    []int `json:"calls"`    // LLM calls
	Commands []int `json:"commands"` // commands the agents ran for the user
	// Files: files changed (not the agents' own), each at its last change.
	Files []int `json:"files"`
	// Network: hosts a process reached, each at its first connection.
	Network []int `json:"network"`
	Flags   []int `json:"flags"`
}

// HomeAgent is one agent session's card.
type HomeAgent struct {
	Row   SessionRow     `json:"row"`
	Flags HomeFlagCounts `json:"flags"`
	// Strip: the session's activity per bucket of HomeActivity (calls,
	// commands, files and hosts); Marks: its red flags per bucket.
	Strip []int `json:"strip"`
	Marks []int `json:"marks"`
	// Review: the processes with a flag, a sensitive read or a new host,
	// those with red flags first.
	Review     []HomeProc `json:"review"`
	ReviewMore int        `json:"review_more"`
}

// HomeProc is one process to review.
type HomeProc struct {
	Session string   `json:"session"`
	PID     int      `json:"pid"`
	Name    string   `json:"name"`
	Args    []string `json:"args"`
	// Kinds: its flag kinds (red ones and sensitive_read), sorted. Red:
	// one of them is in the security warning.
	Kinds []string `json:"kinds"`
	Red   bool     `json:"red"`
	// StepTS: where to open the session's timeline (its newest flag's
	// step), 0 without a flag.
	StepTS int64 `json:"step_ts"`
	// NewHosts: hosts first seen in the range that this process reached,
	// with the bytes it sent there, the largest first; Sensitive: the sensitive files it read. At most
	// homeReviewItems each; the More counts are the rest.
	NewHosts      []HomeProcHost `json:"new_hosts"`
	NewHostsMore  int            `json:"new_hosts_more"`
	Changes       int64          `json:"changes"` // files it changed
	Sensitive     []string       `json:"sensitive"`
	SensitiveMore int            `json:"sensitive_more"`

	flagTS int64
}

// HomeProcHost is a new host of a process.
type HomeProcHost struct {
	Host     string `json:"host"`
	BytesOut int64  `json:"bytes_out"`
}

// HomeNetwork is the traffic of the range: of the agent sessions'
// processes, and of all monitored processes.
type HomeNetwork struct {
	Agents HomeTraffic `json:"agents"`
	All    HomeTraffic `json:"all"`
	// NewKnown: the new hosts are known. Not without a lower bound (every
	// host was first seen in "all time") and not until the first-seen
	// index is filled; the new-host counts and lists are then empty.
	NewKnown bool `json:"new_known"`
	// Partial: day files from before the connection table are in the
	// totals but not in the buckets of In and Out.
	Partial bool `json:"partial"`
}

// HomeTraffic is one scope's traffic.
type HomeTraffic struct {
	BytesIn  int64 `json:"bytes_in"`
	BytesOut int64 `json:"bytes_out"`
	// In, Out: bytes per bucket of HomeActivity. A connection's bytes of
	// the day (all of them, as the totals: an upper limit, see netConns)
	// are spread evenly over the buckets from its first to its last frame. Day files from
	// before the connection table are not in the buckets.
	In  []int64 `json:"in"`
	Out []int64 `json:"out"`
	// Health per bucket: 2 = an agent's connection was denied or sent
	// credentials over plain HTTP, 1 = a new host was first reached (one
	// mark for each new host, at the scope's first connection to it),
	// 0 = neither.
	Health []int `json:"health"`
	// The bytes sent by host type: AI providers, hosts first seen in the
	// range, and the rest; and the hosts of each type.
	AIBytes    int64 `json:"ai_bytes"`
	NewBytes   int64 `json:"new_bytes"`
	OtherBytes int64 `json:"other_bytes"`
	AIHosts    int64 `json:"ai_hosts"`
	NewHosts   int64 `json:"new_hosts"`
	OtherHosts int64 `json:"other_hosts"`
	// The hosts and the programs that sent the most (homeTopMax each).
	TopHosts []HomeTrafficRow `json:"top_hosts"`
	TopProcs []HomeTrafficRow `json:"top_procs"`
}

// HomeTrafficRow is a host or a program (by name) in a top list.
type HomeTrafficRow struct {
	Name     string `json:"name"`
	BytesOut int64  `json:"bytes_out"`
	BytesIn  int64  `json:"bytes_in"`
	AI       bool   `json:"ai"`  // hosts: an AI provider
	New      bool   `json:"new"` // hosts: first seen in the range
}

// homeGrid maps times to the dashboard's buckets.
type homeGrid struct {
	start, end, bucketMs int64
	n                    int
}

// newHomeGrid is the grid of a range. Without a lower bound it starts at
// the first stored event (since; 0 = nothing stored).
func newHomeGrid(from, to, now, since int64) homeGrid {
	start, end := from, to
	if end <= 0 {
		end = now
	}
	if start <= 0 {
		start = end
		if since > 0 {
			start = min(since, end)
		}
	}
	if end <= start {
		end = start + 1
	}
	span := end - start
	bucketMs := max((span+homeBuckets-1)/homeBuckets, 1)
	return homeGrid{start: start, end: end, bucketMs: bucketMs, n: int((span + bucketMs - 1) / bucketMs)}
}

// sqlBucket is the SQL of col's bucket (a time outside the grid counts in
// the first or the last one) and its arguments; "0" without a grid.
func (g *homeGrid) sqlBucket(col string) (string, []any) {
	if g == nil {
		return "0", nil
	}
	last := g.start + int64(g.n)*g.bucketMs - 1
	return "(MIN(MAX(" + col + ", ?), ?) - ?) / ?", []any{g.start, last, g.start, g.bucketMs}
}

// inc adds k at ts (a time before the start counts in the first bucket,
// one after the end in the last: a connection opened before the range).
func (g homeGrid) inc(lane []int, ts int64, k int) {
	b := 0
	if ts > g.start {
		b = min(int((ts-g.start)/g.bucketMs), g.n-1)
	}
	lane[b] += k
}

func (s *Store) dashboard(ctx context.Context, h *Home, g homeGrid, from, to int64, a *activity, trees []*sessTree, owner map[string]*sessTree,
	st *treeStats, flags []SessionFlag, calls map[*sessTree][]int64, flagged map[string][]int64, days []string,
) error {
	lanes := HomeLanes{
		Calls: make([]int, g.n), Commands: make([]int, g.n), Files: make([]int, g.n),
		Network: make([]int, g.n), Flags: make([]int, g.n),
	}
	h.Activity = HomeActivity{Start: g.start, End: g.end, BucketMs: g.bucketMs, Lanes: lanes}
	fresh, known, err := s.newHosts(from, to, a)
	if err != nil {
		return err
	}
	h.Network.NewKnown = known
	if err := s.traffic(ctx, h, g, days, from, to, a, owner, st, fresh); err != nil {
		return err
	}
	if len(trees) == 0 {
		return nil
	}
	cards := make(map[*sessTree]*HomeAgent, len(trees))
	procs := map[*sessTree]map[string]*HomeProc{}
	proc := func(t *sessTree, k string) *HomeProc {
		m := procs[t]
		if m == nil {
			m = map[string]*HomeProc{}
			procs[t] = m
		}
		p := m[k]
		if p == nil {
			p = &HomeProc{Session: k, Kinds: []string{}, NewHosts: []HomeProcHost{}, Sensitive: []string{}}
			m[k] = p
		}
		return p
	}
	note := func(t *sessTree, session, kind string, ts int64) {
		p := proc(t, session)
		if !contains(p.Kinds, kind) {
			p.Kinds = append(p.Kinds, kind)
		}
		p.Red = p.Red || redFlag(kind)
		p.flagTS = max(p.flagTS, ts)
	}
	for _, t := range trees {
		c := &HomeAgent{Row: t.row, Strip: make([]int, g.n), Marks: make([]int, g.n), Review: []HomeProc{}}
		cards[t] = c
		for _, ts := range calls[t] {
			g.inc(lanes.Calls, ts, 1)
			g.inc(c.Strip, ts, 1)
		}
		for _, ts := range t.cmds {
			g.inc(lanes.Commands, ts, 1)
			g.inc(c.Strip, ts, 1)
		}
		for k := range t.members {
			for kind, n := range st.kinds[k] {
				switch kind {
				case FlagNetDeny:
					c.Flags.NetDeny += n
				case FlagFsDeny:
					c.Flags.FsDeny += n
				case FlagPlainCredentials:
					c.Flags.PlainCredentials += n
				case FlagNotPQ:
					c.Flags.NotPQ += n
				}
			}
			if l := st.llm[k]; l != nil {
				c.Flags.LLM += l.flagged
			}
			// The flags over time, from the complete counts per bucket
			// (not from the flag list, which is cut): the lane, the card's
			// red marks and the processes to review (each at the exact
			// time of its newest red flag, which the cut list may not hold).
			for kind, at := range st.at[k] {
				for b, n := range at {
					lanes.Flags[b] += int(n)
					if redFlag(kind) {
						c.Marks[b] += int(n)
					}
				}
				if redFlag(kind) {
					note(t, k, kind, st.newest[k][kind])
				}
			}
			for _, ts := range flagged[k] {
				g.inc(lanes.Flags, ts, 1)
				g.inc(c.Marks, ts, 1)
				note(t, k, FlagLLM, ts)
			}
		}
		// Files as the row's Changes: distinct paths, not the agent's own.
		for _, ts := range t.files {
			g.inc(lanes.Files, ts, 1)
			g.inc(c.Strip, ts, 1)
		}
		reads := s.flaggedReads(t, st)
		c.Flags.SensitiveRead = int64(len(reads))
		c.Flags.Outside = t.row.Outside
		h.FlagCounts.add(c.Flags)
		for _, f := range reads {
			g.inc(lanes.Flags, f.TS, 1)
			note(t, f.Session, f.Kind, f.TS)
			p := proc(t, f.Session)
			if len(p.Sensitive) < homeReviewItems {
				p.Sensitive = append(p.Sensitive, f.Detail)
			} else {
				p.SensitiveMore++
			}
		}
		for _, f := range s.outsideFlags(t, st) {
			g.inc(lanes.Flags, f.TS, 1)
		}
	}
	// The flag list (the newest homeFlagScan of each kind per day): the
	// warnings.
	var red []SessionFlag
	for _, f := range flags {
		t := owner[f.Session]
		if t == nil || !redFlag(f.Kind) {
			continue
		}
		note(t, f.Session, f.Kind, f.TS)
		red = append(red, f)
	}
	sort.SliceStable(red, func(i, j int) bool { return red[i].TS > red[j].TS })
	h.Warnings = homeFlags(red[:min(len(red), homeWarningsMax)], owner, calls)
	for _, c := range cards {
		if c.Flags.red() > 0 {
			h.RedAgents++
		}
	}

	// The network lane: each process's first connection to a host. The
	// new hosts of a process: every host first seen in the range that it
	// reached, with the bytes that it sent there itself.
	newOf := map[*HomeProc][]HomeProcHost{}
	for k, grp := range a.groups {
		t := owner[k.session]
		if t == nil || k.host == "" {
			continue
		}
		g.inc(lanes.Network, grp.first, 1)
		g.inc(cards[t].Strip, grp.first, 1)
		if fresh[k.host] {
			p := proc(t, k.session)
			newOf[p] = append(newOf[p], HomeProcHost{Host: k.host, BytesOut: grp.bytesOut})
		}
	}
	for p, hosts := range newOf {
		sort.Slice(hosts, func(i, j int) bool {
			if hosts[i].BytesOut != hosts[j].BytesOut {
				return hosts[i].BytesOut > hosts[j].BytesOut
			}
			return hosts[i].Host < hosts[j].Host
		})
		p.NewHosts = hosts[:min(len(hosts), homeReviewItems)]
		p.NewHostsMore = len(hosts) - len(p.NewHosts)
	}

	// The cards: red flags first, then the running sessions, then the
	// newest activity.
	order := append([]*sessTree(nil), trees...)
	sort.SliceStable(order, func(i, j int) bool {
		x, y := cards[order[i]], cards[order[j]]
		if rx, ry := x.Flags.red(), y.Flags.red(); (rx > 0) != (ry > 0) {
			return rx > 0
		}
		if rx, ry := x.Row.State == StateRunning, y.Row.State == StateRunning; rx != ry {
			return rx
		}
		if x.Row.LastTS != y.Row.LastTS {
			return x.Row.LastTS > y.Row.LastTS
		}
		return x.Row.Session < y.Row.Session
	})
	for _, t := range order[:min(len(order), homeAgentsMax)] {
		c := cards[t]
		review := make([]*HomeProc, 0, len(procs[t]))
		for k, p := range procs[t] {
			n := t.members[k]
			if n != nil {
				p.Name, p.PID, p.Args = procName(n), n.PID, t.info(k, n).Args
			}
			if p.PID == 0 {
				p.PID = sessionPID(k)
			}
			if p.Args == nil {
				p.Args = []string{}
			}
			sort.Strings(p.Kinds)
			if p.flagTS > 0 {
				p.StepTS = stepTS(calls[t], p.flagTS)
			}
			p.Changes = int64(len(st.changed[k]))
			review = append(review, p)
		}
		sort.Slice(review, func(i, j int) bool {
			x, y := review[i], review[j]
			if x.Red != y.Red {
				return x.Red
			}
			if (len(x.Kinds) > 0) != (len(y.Kinds) > 0) {
				return len(x.Kinds) > 0
			}
			if x.flagTS != y.flagTS {
				return x.flagTS > y.flagTS
			}
			return x.Session < y.Session
		})
		for i, p := range review {
			if i >= homeReviewMax {
				c.ReviewMore = len(review) - homeReviewMax
				break
			}
			c.Review = append(c.Review, *p)
		}
		h.Agents = append(h.Agents, *c)
	}
	return nil
}

// traffic fills h.Network: the bytes over time, the top hosts and
// programs and the host types, of the agent sessions and of all processes.
// The totals and the lists come from the activity; the buckets are one
// grouped read of each day's connection table.
func (s *Store) traffic(ctx context.Context, h *Home, g homeGrid, days []string, from, to int64, a *activity, owner map[string]*sessTree,
	st *treeStats, fresh map[string]bool,
) error {
	type acc struct {
		t     *HomeTraffic
		hosts map[string]*HomeTrafficRow
		procs map[string]*HomeTrafficRow
		// newAt: the first connection to each new host that is not an AI
		// host.
		newAt map[string]int64
	}
	mk := func(t *HomeTraffic) *acc {
		t.In, t.Out, t.Health = make([]int64, g.n), make([]int64, g.n), make([]int, g.n)
		return &acc{t: t, hosts: map[string]*HomeTrafficRow{}, procs: map[string]*HomeTrafficRow{}, newAt: map[string]int64{}}
	}
	all, agents := mk(&h.Network.All), mk(&h.Network.Agents)
	row := func(m map[string]*HomeTrafficRow, name string) *HomeTrafficRow {
		r := m[name]
		if r == nil {
			r = &HomeTrafficRow{Name: name}
			m[name] = r
		}
		return r
	}
	for k, v := range a.groups {
		scopes := []*acc{all}
		if owner[k.session] != nil {
			scopes = append(scopes, agents)
		}
		ai := false
		if x := a.hosts[k.host]; x != nil && len(x.providers) > 0 {
			ai = true
		}
		isNew := k.host != "" && fresh[k.host]
		name := baseName(v.exe)
		for _, c := range scopes {
			c.t.BytesIn += v.bytesIn
			c.t.BytesOut += v.bytesOut
			if name != "" {
				p := row(c.procs, name)
				p.BytesOut += v.bytesOut
				p.BytesIn += v.bytesIn
			}
			if k.host == "" {
				c.t.OtherBytes += v.bytesOut
				continue
			}
			r := row(c.hosts, k.host)
			r.BytesOut += v.bytesOut
			r.BytesIn += v.bytesIn
			r.AI, r.New = ai, isNew
			switch {
			case ai:
				c.t.AIBytes += v.bytesOut
			case isNew:
				c.t.NewBytes += v.bytesOut
				if at, ok := c.newAt[k.host]; !ok || v.first < at {
					c.newAt[k.host] = v.first
				}
			default:
				c.t.OtherBytes += v.bytesOut
			}
		}
	}
	for _, c := range []*acc{all, agents} {
		for _, at := range c.newAt {
			g.mark(c.t.Health, at, 1)
		}
	}
	// Red: from the complete counts per bucket (the agents' sessions).
	for sess, kinds := range st.at {
		if owner[sess] == nil {
			continue
		}
		for _, kind := range []string{FlagNetDeny, FlagPlainCredentials} {
			for b := range kinds[kind] {
				all.t.Health[b], agents.t.Health[b] = 2, 2
			}
		}
	}
	top := func(m map[string]*HomeTrafficRow) []HomeTrafficRow {
		out := make([]HomeTrafficRow, 0, len(m))
		for _, r := range m {
			if r.BytesOut > 0 {
				out = append(out, *r)
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].BytesOut != out[j].BytesOut {
				return out[i].BytesOut > out[j].BytesOut
			}
			return out[i].Name < out[j].Name
		})
		return out[:min(len(out), homeTopMax)]
	}
	for _, c := range []*acc{all, agents} {
		for _, r := range c.hosts {
			switch {
			case r.AI:
				c.t.AIHosts++
			case r.New:
				c.t.NewHosts++
			default:
				c.t.OtherHosts++
			}
		}
		c.t.TopHosts, c.t.TopProcs = top(c.hosts), top(c.procs)
	}

	// The buckets. The rows are grouped by session and by first and last
	// bucket, so a day gives at most sessions x buckets^2 / 2 rows and
	// usually far fewer than it has connections.
	var conds []string
	var args []any
	if from > 0 {
		conds, args = append(conds, "c.last_ts >= ?"), append(args, from)
	}
	if to > 0 {
		conds, args = append(conds, "c.first_ts < ?"), append(args, to)
	}
	last := g.start + int64(g.n)*g.bucketMs - 1
	return s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		if err := ctxErr(ctx); err != nil {
			return err
		}
		if !f.rollups {
			h.Network.Partial = true
			return nil
		}
		rows, err := f.db.Query(`SELECT se.s, b.fb, b.lb, b.bo, b.bi
			FROM (SELECT c.session, (MIN(MAX(c.first_ts, ?), ?) - ?) / ? AS fb, (MIN(MAX(c.last_ts, ?), ?) - ?) / ? AS lb,
				SUM(c.bytes_out - c.base_out) AS bo, SUM(c.bytes_in - c.base_in) AS bi
				FROM net_conns c`+and(conds...)+` GROUP BY c.session, fb, lb) b
			JOIN strs se ON se.id = b.session`,
			append([]any{g.start, last, g.start, g.bucketMs, g.start, last, g.start, g.bucketMs}, args...)...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var sess string
			var fb, lb, out, in int64
			if err := rows.Scan(&sess, &fb, &lb, &out, &in); err != nil {
				return err
			}
			spread(all.t.Out, fb, lb, out)
			spread(all.t.In, fb, lb, in)
			if owner[sess] != nil {
				spread(agents.t.Out, fb, lb, out)
				spread(agents.t.In, fb, lb, in)
			}
		}
		return rows.Err()
	})
}

// spread adds v evenly to the buckets fb..lb (the rest of the division
// goes to the last one).
func spread(lane []int64, fb, lb, v int64) {
	fb, lb = max(fb, 0), min(lb, int64(len(lane))-1)
	if lb < fb || v <= 0 {
		return
	}
	n := lb - fb + 1
	for i := fb; i <= lb; i++ {
		lane[i] += v / n
	}
	lane[lb] += v % n
}

// mark raises the bucket of ts to at least level.
func (g homeGrid) mark(lane []int, ts int64, level int) {
	b := 0
	if ts > g.start {
		b = min(int((ts-g.start)/g.bucketMs), g.n-1)
	}
	lane[b] = max(lane[b], level)
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// newHosts is the set of the activity's hosts that were first seen ever
// in the range, and whether that is known: not until the first-seen index
// is filled (as newDestinations), and not without a lower bound (every
// host was first seen in "all time", so none is new). It asks the index
// about the range's own hosts, so no limit can leave one out.
func (s *Store) newHosts(from, to int64, a *activity) (map[string]bool, bool, error) {
	out := map[string]bool{}
	if from <= 0 || !s.hostsReady.Load() {
		return out, false, nil
	}
	seen := map[string]bool{}
	hosts := []string{}
	for k := range a.groups {
		if k.host != "" && !seen[k.host] {
			seen[k.host] = true
			hosts = append(hosts, k.host)
		}
	}
	if len(hosts) == 0 {
		return out, true, nil
	}
	b, err := json.Marshal(hosts)
	if err != nil {
		return nil, false, err
	}
	conds, args := []string{"host IN (SELECT value FROM json_each(?))", "first_ts >= ?"}, []any{string(b), from}
	if to > 0 {
		conds, args = append(conds, "first_ts < ?"), append(args, to)
	}
	rows, err := s.meta.Query(`SELECT host FROM hosts_seen`+and(conds...), args...)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, false, err
		}
		out[host] = true
	}
	return out, true, rows.Err()
}
