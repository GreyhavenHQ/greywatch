package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
)

// Home: the start page's cards for a range, and the
// first-seen index of hosts (hosts_seen in meta.db) behind "new
// destinations".

// Home card caps.
const (
	homeRunningMax   = 10
	homeAttentionMax = 10
	homeNewDestMax   = 20
	homeRecentMax    = 5
)

// Home is the start page for a range.
type Home struct {
	// Running: running agent sessions, newest first.
	Running []SessionRow `json:"running"`
	// Totals over the agent sessions whose life overlaps the range.
	Totals HomeTotals `json:"totals"`
	// Attention: the newest flags of those sessions.
	Attention []HomeFlag `json:"attention"`
	// NewDestinations: hosts first seen ever in the range, newest first.
	// Empty until the first-seen index is filled from the day files.
	NewDestinations []NewDestination `json:"new_destinations"`
	// Recent: agent sessions by their last activity, newest first.
	Recent []SessionRow `json:"recent"`
	Health HomeHealth   `json:"health"`
	// The dashboard (dashboard.go). FlagCounts: every flag of the agent
	// sessions, by kind. Warnings: the newest red flags (denied
	// operations, flagged LLM calls, credentials over plain HTTP).
	FlagCounts HomeFlagCounts `json:"flag_counts"`
	Warnings   []HomeFlag     `json:"warnings"`
	// Activity: the agent sessions' activity per time bucket.
	Activity HomeActivity `json:"activity"`
	// Agents: the agent sessions, those with red flags first.
	Agents []HomeAgent `json:"agents"`
	// RedAgents: the agent sessions with a red flag (all of them, also
	// those without a card).
	RedAgents int         `json:"red_agents"`
	Network   HomeNetwork `json:"network"`
}

// HomeTotals sums the agent sessions of a range (hosts: distinct).
type HomeTotals struct {
	Sessions  int64 `json:"sessions"`
	Running   int64 `json:"running"`
	Commands  int64 `json:"commands"`
	Processes int64 `json:"processes"`
	Changes   int64 `json:"changes"`
	// OwnChanges: files of the agents' own state changed (not in Changes).
	OwnChanges int64 `json:"own_changes"`
	// UncheckedChanges: the part of Changes of sessions whose folder is
	// not checked (so not known to be in or outside it).
	UncheckedChanges int64 `json:"unchecked_changes"`
	// OutsideChanges: the part of Changes outside the sessions' folders.
	// Not the outside-folder flags: those count a rename's or a link's
	// target too, which is not a changed file of Changes.
	OutsideChanges int64 `json:"outside_changes"`
	Hosts          int64 `json:"hosts"`
	LLMCalls       int64 `json:"llm_calls"`
	InputTokens    int64 `json:"input_tokens"`
	OutputTokens   int64 `json:"output_tokens"`
	// CacheReadTokens: the part of InputTokens served from prompt caches.
	CacheReadTokens int64 `json:"cache_read_tokens"`
	Flags           int64 `json:"flags"`
}

// HomeFlag is a flag with its agent session.
type HomeFlag struct {
	SessionFlag
	Root      string `json:"root"` // the agent session
	AgentName string `json:"agent_name"`
	// StepTS: where to open the session's timeline (the time of the LLM
	// call the flag follows, else the flag's own).
	StepTS int64 `json:"step_ts"`
}

// NewDestination is a host first seen in the range, with the process that
// reached it first.
type NewDestination struct {
	Host    string `json:"host"`
	FirstTS int64  `json:"first_ts"`
	Session string `json:"session"`
	PID     int    `json:"pid"`
	Name    string `json:"name"`
	// Root is the process's agent session ("" if none).
	Root      string `json:"root"`
	AgentName string `json:"agent_name"`
	// Flows and BytesOut to the host in the range.
	Flows    int64 `json:"flows"`
	BytesOut int64 `json:"bytes_out"`
}

// HomeHealth is the capture state. The store fills Since (the oldest
// stored event) and StoreBytes; the API the rest.
type HomeHealth struct {
	Recording bool   `json:"recording"`
	Reason    string `json:"reason"`
	// Starting: not recording yet, and nothing failed (api.Recording).
	Starting   bool   `json:"starting,omitempty"`
	Locked     bool   `json:"locked"`
	Dropped    uint64 `json:"dropped"`
	Failed     uint64 `json:"failed"`
	Since      int64  `json:"since"`
	StoreBytes int64  `json:"store_bytes"`
}

// Home computes the start page for a range (alive and now as in
// SessionQuery).
func (s *Store) Home(ctx context.Context, from, to int64, alive AliveFunc, now int64) (*Home, error) {
	a, days, err := s.activity(from, to, actOpts{hosts: true, ctx: ctx})
	if err != nil {
		return nil, err
	}
	since, err := s.FirstEventTS()
	if err != nil {
		return nil, err
	}
	g := newHomeGrid(from, to, SessionQuery{Now: now}.now(), since)
	trees, st, err := s.sessionTrees(SessionQuery{ListQuery: ListQuery{From: from, To: to, Ctx: ctx}, Alive: alive, Now: now, grid: &g}, a, days)
	if err != nil {
		return nil, err
	}
	h := &Home{
		Running: []SessionRow{}, Attention: []HomeFlag{}, NewDestinations: []NewDestination{}, Recent: []SessionRow{},
		Warnings: []HomeFlag{}, Agents: []HomeAgent{},
	}
	owner := map[string]*sessTree{}
	hosts := map[string]bool{}
	rows := make([]SessionRow, 0, len(trees))
	for _, t := range trees {
		r := t.row
		rows = append(rows, r)
		tt := &h.Totals
		tt.Sessions++
		if r.State == StateRunning {
			tt.Running++
		}
		tt.Commands += r.Commands
		tt.Processes += r.Processes
		tt.Changes += r.Changes
		tt.OwnChanges += r.OwnChanges
		if r.FolderState != FolderChecked {
			tt.UncheckedChanges += r.Changes
		}
		for _, f := range s.outsideFlags(t, st) {
			if _, ok := t.files[f.Detail]; ok {
				tt.OutsideChanges++
			}
		}
		tt.LLMCalls += r.LLMCalls
		tt.InputTokens += r.InputTokens
		tt.OutputTokens += r.OutputTokens
		tt.CacheReadTokens += r.CacheReadTokens
		tt.Flags += r.Flags
		for k := range t.members {
			owner[k] = t
			if p := a.procs[k]; p != nil {
				for host := range p.hosts {
					hosts[host] = true
				}
			}
		}
	}
	h.Totals.Hosts = int64(len(hosts))
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Started != rows[j].Started {
			return rows[i].Started > rows[j].Started
		}
		return rows[i].Session < rows[j].Session
	})
	for _, r := range rows {
		if r.State == StateRunning && len(h.Running) < homeRunningMax {
			h.Running = append(h.Running, r)
		}
	}
	recent := append([]SessionRow(nil), rows...)
	sort.SliceStable(recent, func(i, j int) bool { return recent[i].LastTS > recent[j].LastTS })
	h.Recent = append(h.Recent, recent[:min(len(recent), homeRecentMax)]...)

	// The range's flags, read once: the attention list, the warnings, the
	// flags lane and the processes to review all come from them.
	flags, err := s.rangeFlagsPerKind(days, from, to, keys(owner), homeFlagScan)
	if err != nil {
		return nil, err
	}
	calls, flagged, err := s.homeCallTimes(ctx, days, from, to, owner)
	if err != nil {
		return nil, err
	}
	h.Attention = s.homeAttention(flags[:min(len(flags), homeFlagScan)], trees, owner, st, calls)
	if h.NewDestinations, err = s.newDestinations(days, from, to, a, owner); err != nil {
		return nil, err
	}
	if err := s.dashboard(ctx, h, g, from, to, a, trees, owner, st, flags, calls, flagged, days); err != nil {
		return nil, err
	}
	h.Health.Since = since
	if h.Health.StoreBytes, err = s.Size(); err != nil {
		return nil, err
	}
	return h, nil
}

// homeAttention is the newest flags of the trees (flags: rangeFlags of
// them), each with the timeline step it belongs to.
func (s *Store) homeAttention(flags []SessionFlag, trees []*sessTree, owner map[string]*sessTree, st *treeStats, calls map[*sessTree][]int64) []HomeFlag {
	flags = append([]SessionFlag(nil), flags...)
	// Outside-folder flags: one per session (the newest file), and only in
	// the places the other flags leave.
	var outside []SessionFlag
	for _, t := range trees {
		flags = append(flags, s.flaggedReads(t, st)...)
		if o := s.outsideFlags(t, st); len(o) > 0 {
			outside = append(outside, o[0])
		}
	}
	sort.SliceStable(outside, func(i, j int) bool { return outside[i].TS > outside[j].TS })
	return homeFlags(mergeOutside(flags, outside, homeAttentionMax), owner, calls)
}

// homeCallTimes are the times of the LLM calls of each tree in the range,
// oldest first: a flag's step is the latest call at or before it (as the
// timeline), and the calls lane counts them.
func (s *Store) homeCallTimes(ctx context.Context, days []string, from, to int64, owner map[string]*sessTree) (map[*sessTree][]int64, map[string][]int64, error) {
	calls, flagged := map[*sessTree][]int64{}, map[string][]int64{}
	if len(owner) == 0 {
		return calls, flagged, nil
	}
	// Only the trees' sessions (as treeStats: up to maxSessionFilter).
	sc, sargs := "", []any(nil)
	if len(owner) <= maxSessionFilter {
		sc, sargs = sessionsIn("x", keys(owner))
	}
	err := s.eachFile(days, KindHTTP, func(_ string, f *dayFile) error {
		if err := ctxErr(ctx); err != nil {
			return err
		}
		w, args := tsCond("x", from, to)
		rows, err := f.db.Query(`SELECT x.ts, se.s, IFNULL(x.flag_level,0) > 0 FROM events_http_dissected x JOIN strs se ON se.id = x.session`+and(w, sc),
			append(args, sargs...)...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var ts int64
			var sess string
			var fl bool
			if err := rows.Scan(&ts, &sess, &fl); err != nil {
				return err
			}
			if t := owner[sess]; t != nil {
				calls[t] = append(calls[t], ts)
				if fl {
					flagged[sess] = append(flagged[sess], ts)
				}
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, nil, err
	}
	for _, c := range calls {
		sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	}
	return calls, flagged, nil
}

// stepTS is where to open a tree's timeline for an event at ts: the
// latest call at or before it, else ts.
func stepTS(calls []int64, ts int64) int64 {
	if k := sort.Search(len(calls), func(i int) bool { return calls[i] > ts }); k > 0 {
		return calls[k-1]
	}
	return ts
}

// homeFlags are flags with their agent session and timeline step.
func homeFlags(flags []SessionFlag, owner map[string]*sessTree, calls map[*sessTree][]int64) []HomeFlag {
	out := []HomeFlag{}
	for _, f := range flags {
		t := owner[f.Session]
		if t == nil {
			continue
		}
		n := t.members[f.Session]
		if f.Name == "" {
			f.Name = procName(n)
		}
		if f.PID == 0 && n != nil {
			f.PID = n.PID
		}
		if f.PID == 0 {
			f.PID = sessionPID(f.Session)
		}
		out = append(out, HomeFlag{SessionFlag: f, Root: t.root.Session, AgentName: t.row.AgentName, StepTS: stepTS(calls[t], f.TS)})
	}
	return out
}

// newDestinations lists the hosts first seen in the range.
func (s *Store) newDestinations(days []string, from, to int64, a *activity, owner map[string]*sessTree) ([]NewDestination, error) {
	out := []NewDestination{}
	if !s.hostsReady.Load() {
		return out, nil // until the backfill is done every host looks new
	}
	conds, args := []string{"first_ts >= ?"}, []any{from}
	if to > 0 {
		conds, args = append(conds, "first_ts < ?"), append(args, to)
	}
	rows, err := s.meta.Query(`SELECT host, first_ts, IFNULL(session,'') FROM hosts_seen`+and(conds...)+
		` ORDER BY first_ts DESC, host LIMIT ?`, append(args, homeNewDestMax)...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var d NewDestination
		if err := rows.Scan(&d.Host, &d.FirstTS, &d.Session); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, d)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var lookup []string
	for _, d := range out {
		if d.Session != "" && owner[d.Session] == nil {
			lookup = append(lookup, d.Session)
		}
	}
	ids, err := s.identityNodes(days, lookup)
	if err != nil {
		return nil, err
	}
	// Agent names of roots that are not sessions of the range.
	var roots []string
	for _, n := range ids {
		if n.Root != "" && owner[n.Root] == nil {
			roots = append(roots, n.Root)
		}
	}
	rootIDs, err := s.identityNodes(days, roots)
	if err != nil {
		return nil, err
	}
	for i := range out {
		d := &out[i]
		if g := a.hosts[d.Host]; g != nil {
			d.Flows, d.BytesOut = g.flows, g.bytesOut
		}
		if d.Session == "" {
			continue
		}
		if t := owner[d.Session]; t != nil {
			n := t.members[d.Session]
			d.Name, d.PID = procName(n), n.PID
			d.Root, d.AgentName = t.root.Session, t.row.AgentName
		} else if n, ok := ids[d.Session]; ok {
			d.Name, d.PID, d.Root = procName(&n), n.PID, n.Root
			if r, ok := rootIDs[n.Root]; ok {
				d.AgentName = s.AgentName(r.Agent)
				if d.AgentName == "" {
					d.AgentName = r.Agent
				}
			}
		}
		if d.PID == 0 {
			d.PID = sessionPID(d.Session)
		}
	}
	return out, nil
}

// --- hosts_seen ------------------------------------------------------------------------

// hostsCacheMax bounds the known-hosts cache; it is emptied when full.
const hostsCacheMax = 1 << 16

type hostSeen struct {
	ts      int64
	session string
}

// hostSet is hosts with their earliest sighting.
type hostSet map[string]hostSeen

// netHost is a net event's host: the domain (lower case, no port), else
// the IP.
func netHost(domain, ip string) string {
	if h := normHost(domain); h != "" {
		return h
	}
	return strings.TrimSpace(ip)
}

func (m hostSet) add(host string, ts int64, session string) {
	if host == "" {
		return
	}
	if o, ok := m[host]; ok && o.ts <= ts {
		return
	}
	m[host] = hostSeen{ts, session}
}

// NoteHosts adds a batch's hosts (net and HTTP) to the first-seen index,
// keeping the earliest time of each. The writer calls it after Write.
func (s *Store) NoteHosts(b *Batch) error {
	m := hostSet{}
	for i := range b.Net {
		r := &b.Net[i]
		m.add(netHost(r.Domain, r.DestIP), r.TS, r.Session)
	}
	for i := range b.HTTP {
		r := &b.HTTP[i]
		m.add(normHost(r.Host), r.TS, r.Session)
	}
	s.hostsMu.Lock()
	for h, v := range m {
		if t, ok := s.hostsCache[h]; ok && t <= v.ts {
			delete(m, h)
		}
	}
	s.hostsMu.Unlock()
	if len(m) == 0 {
		return nil
	}
	if err := s.upsertHosts(m); err != nil {
		return err
	}
	s.hostsMu.Lock()
	if s.hostsCache == nil || len(s.hostsCache)+len(m) > hostsCacheMax {
		s.hostsCache = map[string]int64{}
	}
	for h, v := range m {
		if t, ok := s.hostsCache[h]; !ok || v.ts < t {
			s.hostsCache[h] = v.ts
		}
	}
	s.hostsMu.Unlock()
	return nil
}

// upsertHosts stores hosts, keeping each host's earliest time (and the
// session of that time). The app column is not used and stays NULL.
func (s *Store) upsertHosts(m hostSet) error {
	tx, err := s.meta.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	st, err := tx.Prepare(`INSERT INTO hosts_seen(host, first_ts, session, app) VALUES(?,?,?,?)
		ON CONFLICT(host) DO UPDATE SET first_ts = excluded.first_ts, session = excluded.session, app = excluded.app
		WHERE excluded.first_ts < hosts_seen.first_ts`)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	for h, v := range m {
		if _, err := st.Exec(h, v.ts, nullable(v.session), nullable(noApp)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// openHostsSeen starts the backfill of the first-seen index from the day
// files when it has not finished before.
func (s *Store) openHostsSeen() error {
	var done string
	err := s.meta.QueryRow(`SELECT v FROM settings WHERE k='hosts_seen_backfilled'`).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "1" {
		s.hostsReady.Store(true)
		return nil
	}
	days, err := s.Days()
	if err != nil {
		return err
	}
	if len(days) == 0 {
		if err := s.setMeta("hosts_seen_backfilled", "1"); err != nil {
			return err
		}
		s.hostsReady.Store(true)
		return nil
	}
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		_ = s.BackfillHosts()
	}()
	return nil
}

// testHookBackfillDay runs before each day of the backfill (tests).
var testHookBackfillDay func(*Store)

// BackfillHosts fills the first-seen index from every day file, oldest
// first (net_conns where a day has it, else events_net; HTTP hosts too),
// and marks it done. It is idempotent; it stops with errClosing when the
// store closes.
func (s *Store) BackfillHosts() error {
	days, err := s.Days()
	if err != nil {
		return err
	}
	sort.Strings(days)
	for _, d := range days {
		select {
		case <-s.closing:
			return errClosing
		default:
		}
		if testHookBackfillDay != nil {
			testHookBackfillDay(s)
		}
		m := hostSet{}
		if err := s.eachFile([]string{d}, KindNet, func(_ string, f *dayFile) error { return dayNetHosts(f, m) }); err != nil {
			return err
		}
		if err := s.eachFile([]string{d}, KindHTTP, func(_ string, f *dayFile) error { return dayHTTPHosts(f, m) }); err != nil {
			return err
		}
		if len(m) > 0 {
			if err := s.upsertHosts(m); err != nil {
				return err
			}
		}
	}
	if err := s.setMeta("hosts_seen_backfilled", "1"); err != nil {
		return err
	}
	s.hostsReady.Store(true)
	return nil
}

// dayNetHosts adds a net day file's hosts with their first time.
func dayNetHosts(f *dayFile, m hostSet) error {
	q := `SELECT IFNULL(dm.s,''), IFNULL(e.dest_ip,''), MIN(e.ts), se.s FROM events_net e
		JOIN strs se ON se.id = e.session LEFT JOIN strs dm ON dm.id = e.domain
		GROUP BY e.domain, CASE WHEN IFNULL(dm.s,'') = '' THEN e.dest_ip ELSE '' END`
	if f.rollups {
		// One row per connection.
		q = `SELECT IFNULL(dm.s,''), IFNULL(c.ip,''), MIN(c.first_ts), se.s FROM net_conns c
			JOIN strs se ON se.id = c.session LEFT JOIN strs dm ON dm.id = c.domain
			GROUP BY c.domain, CASE WHEN c.domain IS NULL THEN c.ip ELSE '' END`
	}
	rows, err := f.db.Query(q)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var domain, ip, sess string
		var ts int64
		if err := rows.Scan(&domain, &ip, &ts, &sess); err != nil {
			return err
		}
		m.add(netHost(domain, ip), ts, sess)
	}
	return rows.Err()
}

// dayHTTPHosts adds an HTTP day file's hosts with their first time.
func dayHTTPHosts(f *dayFile, m hostSet) error {
	rows, err := f.db.Query(`SELECT ho.s, MIN(h.ts), se.s FROM events_http h
		JOIN strs ho ON ho.id = h.host JOIN strs se ON se.id = h.session GROUP BY h.host`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var host, sess string
		var ts int64
		if err := rows.Scan(&host, &ts, &sess); err != nil {
			return err
		}
		m.add(normHost(host), ts, sess)
	}
	return rows.Err()
}

// pruneHostsSeen drops the first sightings older than the oldest stored
// event (retention and the disk cap remove days). A host seen again later
// is then new again.
func (s *Store) pruneHostsSeen() error {
	since, err := s.FirstEventTS()
	if err != nil {
		return err
	}
	q, args := `DELETE FROM hosts_seen`, []any{}
	if since > 0 {
		q, args = q+` WHERE first_ts < ?`, []any{since}
	}
	res, err := s.meta.Exec(q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		// The cache may hold a pruned host: it would skip its next sighting.
		s.hostsMu.Lock()
		s.hostsCache = map[string]int64{}
		s.hostsMu.Unlock()
	}
	return nil
}
