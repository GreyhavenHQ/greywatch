package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// Processes and destinations: per-process and per-host
// aggregates of the net, fs and http day files, joined on the session in Go.

// ProcRow is one process identity to store. Args must already be redacted
// (procinfo.Redact; the writer does it).
type ProcRow = procinfo.Info

// identityLookbackDays bounds how many days before a query's range are
// searched for the identity of a process that was first seen earlier (a
// long-running process has its row on the day it was first seen).
const identityLookbackDays = 31

// changeOps are the fs ops counted as changes: creates, writes, renames,
// deletes and truncates (wire op names, engine.FsOpClass).
var changeOps = []string{"create", "mkdir", "symlink", "link", "write", "truncate", "rename", "unlink", "delete"}

// isChange is changeOps as a set.
var isChange = func() map[string]bool {
	m := map[string]bool{}
	for _, o := range changeOps {
		m[o] = true
	}
	return m
}()

// changeOpsSQL is the strs ids of changeOps, for "op IN ...".
var changeOpsSQL = `(SELECT id FROM strs WHERE s IN ('` + strings.Join(changeOps, "','") + `'))`

// --- write -------------------------------------------------------------------------

const procCols = `session, ts, IFNULL(pid,0), IFNULL(ppid,0), IFNULL(uid,0), IFNULL(path,''), IFNULL(args,''),
	IFNULL(signing_id,''), IFNULL(team_id,''), IFNULL(signature,''), IFNULL(hash,''), IFNULL(exe,''), IFNULL(started,0),
	IFNULL(parent_session,''), IFNULL(cwd,'')`

// nodeCols are procCols and the row's agent and root (procNode).
const nodeCols = procCols + `, IFNULL(agent,''), IFNULL(root,'')`

type scanner interface{ Scan(dest ...any) error }

func scanProc(r scanner, extra ...any) (ProcRow, error) {
	var p ProcRow
	var args string
	if err := r.Scan(append([]any{
		&p.Session, &p.TS, &p.PID, &p.PPID, &p.UID, &p.Path, &args, &p.SigningID, &p.TeamID,
		&p.Signature, &p.Hash, &p.Exe, &p.Started, &p.ParentSession, &p.Cwd,
	}, extra...)...); err != nil {
		return p, err
	}
	if args != "" {
		_ = json.Unmarshal([]byte(args), &p.Args)
	}
	return p, nil
}

// procNode is an identity row with its agent and root.
type procNode struct {
	ProcRow
	Agent, Root string
	// argsJSON: the stored arguments not decoded yet (the sessions list).
	argsJSON string
}

// withArgs is the row with its arguments decoded. It does not change n: a
// node may be the tree cache's (treecache.go), read by other queries.
func (n *procNode) withArgs() procinfo.Info {
	p := n.ProcRow
	if len(p.Args) == 0 && n.argsJSON != "" {
		_ = json.Unmarshal([]byte(n.argsJSON), &p.Args)
	}
	return p
}

func scanNode(r scanner) (procNode, error) {
	var n procNode
	var err error
	n.ProcRow, err = scanProc(r, &n.Agent, &n.Root)
	return n, err
}

// rootChange: a row's root was set or changed; rows below it follow
// (propagateRoots).
type rootChange struct{ day, session, root string }

// writeProcs upserts identities: one row per session per day (mergeProc),
// with the agent the row matches and its root: the parent's root, else the
// row itself when it is an agent. rooted gets the sessions written with a
// root (the tree cache's rows; a row never loses its root here); newRoots
// counts the rows that became a root (new agent sessions). Caller holds
// procMu.
func (s *Store) writeProcs(f *dayFile, tx *sql.Tx, rows []ProcRow, idx []int, set *agents.Set, days []string, changes *[]rootChange, rooted *[]string, newRoots *int) error {
	get, err := tx.Prepare(`SELECT ` + nodeCols + ` FROM processes WHERE session = ?`)
	if err != nil {
		return err
	}
	defer func() { _ = get.Close() }()
	put, err := tx.Prepare(`INSERT OR REPLACE INTO processes(session,ts,pid,ppid,uid,path,args,signing_id,team_id,signature,hash,exe,started,
		parent_session,agent,root,cwd) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = put.Close() }()
	for _, i := range idx {
		p := rows[i]
		if p.Session == "" || p.Ended != 0 {
			continue
		}
		var oldRoot string
		old, err := scanNode(get.QueryRow(p.Session))
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		default:
			p = mergeProc(old.ProcRow, p)
			oldRoot = old.Root
		}
		if p.Signature == "" {
			p.Signature = procinfo.SigUnknown
		}
		agent, _ := set.Match(p)
		parent := p.ParentSession
		if parent == p.Session {
			parent = ""
		}
		root, err := s.parentRoot(f, tx, parent, days)
		if err != nil {
			return err
		}
		if root == "" && agent != "" {
			root = p.Session
		}
		if root == "" {
			root = oldRoot // roots only change through RetagAgents
		}
		var args any
		if len(p.Args) > 0 {
			b, err := json.Marshal(p.Args)
			if err != nil {
				return err
			}
			args = string(b)
		}
		if _, err := put.Exec(p.Session, p.TS, p.PID, p.PPID, p.UID, nullable(p.Path), args, nullable(p.SigningID),
			nullable(p.TeamID), p.Signature, nullable(p.Hash), nullable(p.Exe), p.Started,
			nullable(p.ParentSession), nullable(agent), nullable(root), nullable(p.Cwd)); err != nil {
			return err
		}
		s.cacheRoot(p.Session, root)
		if root != "" {
			s.dayRoots[f.day] = true
			*rooted = append(*rooted, p.Session)
		}
		if root == p.Session && oldRoot != p.Session {
			*newRoots++ // a new agent session
		}
		if root != "" && root != oldRoot {
			*changes = append(*changes, rootChange{f.day, p.Session, root})
		}
	}
	return nil
}

// mergeProc combines two rows of one session: the earliest ts; a row seen at
// exec (Started, complete arguments) wins over a first-sight row; empty
// fields are filled from the other row.
//
// Two exec rows of one session (Linux keeps the session across an exec:
// `#!/usr/bin/env node` gives env, then node): the later one (by ts; b on
// a tie) is the image the process runs, so its path, arguments, signature,
// signing and team id, hash and exe win as they are, not filled from the
// earlier image.
func mergeProc(a, b ProcRow) ProcRow {
	pri, sec := a, b
	if b.Started && !a.Started {
		pri, sec = b, a
	}
	if a.Started && b.Started {
		if a.TS > b.TS {
			pri, sec = a, b
		} else {
			pri, sec = b, a
		}
		// The earlier image's identity fields must not fill the later's.
		sec.Path, sec.Args, sec.Signature, sec.SigningID, sec.TeamID, sec.Hash, sec.Exe = "", nil, "", "", "", "", ""
	}
	out := pri
	out.TS = minNonZero(a.TS, b.TS)
	out.Started = a.Started || b.Started
	for _, f := range []struct {
		dst *string
		src string
	}{
		{&out.Path, sec.Path},
		{&out.SigningID, sec.SigningID},
		{&out.TeamID, sec.TeamID},
		{&out.Hash, sec.Hash},
		{&out.Exe, sec.Exe},
		{&out.Cwd, sec.Cwd},
	} {
		if *f.dst == "" {
			*f.dst = f.src
		}
	}
	if (out.Signature == "" || out.Signature == procinfo.SigUnknown) && sec.Signature != "" {
		out.Signature = sec.Signature
	}
	if out.PID == 0 {
		out.PID = sec.PID
	}
	if out.PPID == 0 {
		out.PPID = sec.PPID
	}
	if out.UID == 0 {
		out.UID = sec.UID
	}
	if len(out.Args) == 0 {
		out.Args = sec.Args
	}
	if out.ParentSession == "" {
		out.ParentSession = sec.ParentSession
	}
	return out
}

func minNonZero(a, b int64) int64 {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	}
	return min(a, b)
}

// --- rollups (new day files: net_conns, fs_sess) -------------------------------------

type connKey struct {
	session int64
	conn    string
}

type connVal struct {
	session                                string
	domain, exe                            int64 // 0: none
	ip                                     string
	first, last, opened, bytesOut, bytesIn int64
}

// connRollup folds one batch's net frames per connection.
type connRollup map[connKey]*connVal

func (c connRollup) add(sessionID int64, session, conn string, domain int64, ip string, exe, ts, opened, out, in int64) {
	k := connKey{sessionID, conn}
	v := c[k]
	if v == nil {
		c[k] = &connVal{session: session, domain: domain, exe: exe, ip: ip, first: ts, last: ts, opened: opened, bytesOut: out, bytesIn: in}
		return
	}
	v.first, v.last, v.opened = min(v.first, ts), max(v.last, ts), min(v.opened, opened)
	v.bytesOut, v.bytesIn = max(v.bytesOut, out), max(v.bytesIn, in)
	if domain != 0 {
		v.domain = domain
	}
	if ip != "" {
		v.ip = ip
	}
}

func nz(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

// dayStart is the start of a day file's day (unix ms).
func (s *Store) dayStart(day string) int64 {
	t, _ := time.ParseInLocation("2006-01-02", day, s.loc)
	return t.UnixMilli()
}

// writeConns upserts a batch's connections into net_conns. A connection
// opened before this day that is new in this file starts from its totals
// in the newest earlier day that has it (base_*). That is not always the
// day before: an idle connection gives no frame, so a day can have no row
// of it.
func (s *Store) writeConns(f *dayFile, tx *sql.Tx, c connRollup) error {
	if len(c) == 0 {
		return nil
	}
	start := s.dayStart(f.day)
	// The days before this one, newest first, read when first needed.
	var earlier []string
	var listed bool
	up, err := tx.Prepare(`INSERT INTO net_conns(session,conn,domain,ip,exe,first_ts,last_ts,opened_ts,bytes_out,bytes_in,base_out,base_in)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT DO UPDATE SET domain=COALESCE(excluded.domain,domain), ip=COALESCE(excluded.ip,ip), exe=COALESCE(excluded.exe,exe),
		first_ts=MIN(first_ts,excluded.first_ts), last_ts=MAX(last_ts,excluded.last_ts), opened_ts=MIN(opened_ts,excluded.opened_ts),
		bytes_out=MAX(bytes_out,excluded.bytes_out), bytes_in=MAX(bytes_in,excluded.bytes_in)`)
	if err != nil {
		return err
	}
	defer func() { _ = up.Close() }()
	for k, v := range c {
		var baseOut, baseIn int64
		if v.opened < start {
			var n int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM net_conns WHERE session = ? AND conn = ?`, k.session, k.conn).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				if !listed {
					days, err := s.Days()
					if err != nil {
						return err
					}
					for _, d := range days {
						if d < f.day {
							earlier = append(earlier, d)
						}
					}
					listed = true
				}
				// Not before the day the connection opened.
				first := s.DayOf(v.opened)
				for _, d := range earlier {
					if d < first {
						break
					}
					var ok bool
					if baseOut, baseIn, ok, err = s.connTotals(d, v.session, k.conn); err != nil {
						return err
					}
					if ok {
						break
					}
				}
			}
		}
		if _, err := up.Exec(k.session, k.conn, nz(v.domain), nullable(v.ip), nz(v.exe), v.first, v.last, v.opened,
			max(v.bytesOut, baseOut), max(v.bytesIn, baseIn), baseOut, baseIn); err != nil {
			return err
		}
	}
	return nil
}

// connRef names a connection with a conn_id: its session and the id.
type connRef struct{ session, conn string }

// rebaseConns corrects the rows of later days after conns got frames in
// day. A connection's row of a day starts from its totals of the newest
// earlier day that has it (base_*, see writeConns). When a frame of that
// earlier day comes after the later row exists (a frame of the day before
// midnight in a later batch, or a heartbeat frame after the close frame),
// those totals grew and the later row's start is too low: the difference
// counted in the two days. The start of the first later row of each
// connection goes up to the new totals, not above the row's own totals.
//
// Usual writes are for the newest day and read nothing here.
func (s *Store) rebaseConns(day string, conns []connRef) error {
	if len(conns) == 0 || day >= s.DayOf(time.Now().UnixMilli()) {
		return nil
	}
	days, err := s.Days()
	if err != nil {
		return err
	}
	slices.Sort(days)
	left := map[connRef][2]int64{}
	for _, d := range days {
		if d <= day {
			continue
		}
		if len(left) == 0 { // the first later day: now read the totals
			for _, c := range conns {
				out, in, ok, err := s.connTotals(day, c.session, c.conn)
				if err != nil {
					return err
				}
				if ok {
					left[c] = [2]int64{out, in}
				}
			}
			if len(left) == 0 {
				return nil
			}
		}
		var have []connRef
		for c := range left {
			if _, _, ok, err := s.connTotals(d, c.session, c.conn); err != nil {
				return err
			} else if ok {
				have = append(have, c)
			}
		}
		if len(have) > 0 {
			err := s.inTx(d, KindNet, func(_ *dayFile, tx *sql.Tx) error {
				for _, c := range have {
					t := left[c]
					if _, err := tx.Exec(`UPDATE net_conns SET base_out = MIN(bytes_out, MAX(base_out, ?)), base_in = MIN(bytes_in, MAX(base_in, ?))
						WHERE session = (SELECT id FROM strs WHERE s = ?) AND conn = ?`, t[0], t[1], c.session, c.conn); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				return err
			}
			for _, c := range have {
				delete(left, c)
			}
			if len(left) == 0 {
				return nil
			}
		}
	}
	return nil
}

// connTotals is a connection's running totals in a day's net_conns, and
// whether the day has the connection (not when the file, the table or the
// row is missing).
func (s *Store) connTotals(day, session, conn string) (int64, int64, bool, error) {
	f, err := s.acquire(day, KindNet, false)
	if err != nil || f == nil || !f.rollups {
		s.release(f)
		return 0, 0, false, err
	}
	defer s.release(f)
	var out, in int64
	err = f.db.QueryRow(`SELECT bytes_out, bytes_in FROM net_conns WHERE session = (SELECT id FROM strs WHERE s = ?) AND conn = ?`,
		session, conn).Scan(&out, &in)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false, nil
	}
	return out, in, err == nil, err
}

type sessKey struct{ session, minute int64 }

type sessVal struct{ changes, sensitive, first, last, exe int64 }

// sessRollup folds one batch's fs events per session and minute.
type sessRollup map[sessKey]*sessVal

func (r sessRollup) add(session, exe, ts int64, change, sensitive bool) {
	k := sessKey{session, ts / 60000}
	v := r[k]
	if v == nil {
		v = &sessVal{first: ts, last: ts, exe: exe}
		r[k] = v
	}
	v.first, v.last = min(v.first, ts), max(v.last, ts)
	if change {
		v.changes++
	}
	if sensitive {
		v.sensitive++
	}
}

func (r sessRollup) write(tx *sql.Tx) error {
	if len(r) == 0 {
		return nil
	}
	up, err := tx.Prepare(`INSERT INTO fs_sess(session,minute,changes,sensitive,first_ts,last_ts,exe) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT DO UPDATE SET changes=changes+excluded.changes, sensitive=sensitive+excluded.sensitive,
		first_ts=MIN(first_ts,excluded.first_ts), last_ts=MAX(last_ts,excluded.last_ts), exe=COALESCE(exe,excluded.exe)`)
	if err != nil {
		return err
	}
	defer func() { _ = up.Close() }()
	for k, v := range r {
		if _, err := up.Exec(k.session, k.minute, v.changes, v.sensitive, v.first, v.last, nz(v.exe)); err != nil {
			return err
		}
	}
	return nil
}

// --- wire types --------------------------------------------------------------------

// ProcessRow is one process instance (session) with its activity in a range.
type ProcessRow struct {
	Session   string   `json:"session"`
	PID       int      `json:"pid"`
	Path      string   `json:"path"`
	Name      string   `json:"name"`
	Args      []string `json:"args"`
	Signature string   `json:"signature"`
	SigningID string   `json:"signing_id"`
	TeamID    string   `json:"team_id"`
	Exe       string   `json:"exe"`
	Flows     int64    `json:"flows"`
	Hosts     int64    `json:"hosts"`
	BytesOut  int64    `json:"bytes_out"`
	BytesIn   int64    `json:"bytes_in"`
	Changes   int64    `json:"changes"`
	Sensitive int64    `json:"sensitive"`
	HTTP      int64    `json:"http"`
	FirstTS   int64    `json:"first_ts"`
	LastTS    int64    `json:"last_ts"`
}

// ProcessIdentity is the rest of a process's identity (ProcessDetail.Info).
type ProcessIdentity struct {
	PPID    int    `json:"ppid"`
	UID     uint32 `json:"uid"`
	Hash    string `json:"hash"`
	Started bool   `json:"started"`
	TS      int64  `json:"ts"`
}

// ProcessHost is one host a process talked to.
type ProcessHost struct {
	Host     string `json:"host"`
	Flows    int64  `json:"flows"`
	BytesOut int64  `json:"bytes_out"`
	BytesIn  int64  `json:"bytes_in"`
	LastTS   int64  `json:"last_ts"`
}

// ProcessFsItem is one file change or sensitive access of a process.
type ProcessFsItem struct {
	TS     int64  `json:"ts"`
	Op     string `json:"op"`
	Path   string `json:"path"`
	Result string `json:"result"`
}

// ProcessHTTPItem is one HTTP request of a process.
type ProcessHTTPItem struct {
	TS     int64  `json:"ts"`
	Method string `json:"method"`
	Host   string `json:"host"`
	URI    string `json:"uri"`
	Status int    `json:"status"`
	Day    string `json:"day"`
	ID     int64  `json:"id"`
}

// ProcessDetail is one process: its row, identity, hosts, file changes,
// sensitive accesses and HTTP requests in the range.
type ProcessDetail struct {
	Row       ProcessRow        `json:"row"`
	Info      *ProcessIdentity  `json:"info,omitempty"`
	Hosts     []ProcessHost     `json:"hosts"`
	Changes   []ProcessFsItem   `json:"changes"`
	Sensitive []ProcessFsItem   `json:"sensitive"`
	HTTP      []ProcessHTTPItem `json:"http"`
	// FilePath is the file the two file lists are for (Process's path), so
	// a client sees that the filter was applied (an older service has no
	// filter and gives the lists of all files).
	FilePath string `json:"file_path,omitempty"`
}

// Detail list caps.
const (
	DetailFsMax   = 200
	DetailHTTPMax = 100
)

// DestinationRow is one host (domain, else IP) with its activity in a range.
type DestinationRow struct {
	Host       string `json:"host"`
	IPOnly     bool   `json:"ip_only"`
	Processes  int64  `json:"processes"`
	Flows      int64  `json:"flows"`
	BytesOut   int64  `json:"bytes_out"`
	BytesIn    int64  `json:"bytes_in"`
	HTTP       int64  `json:"http"`
	FirstTS    int64  `json:"first_ts"`
	LastTS     int64  `json:"last_ts"`
	AIProvider string `json:"ai_provider"`
	// KeyExchange is the host's post-quantum posture in the range: pq, classical, legacy, mixed, resumed or unknown; "" when no
	// TLS or QUIC connection to it was read.
	KeyExchange string `json:"key_exchange" ts:"\"pq\" | \"classical\" | \"legacy\" | \"mixed\" | \"resumed\" | \"unknown\" | \"\""`
}

// SummaryCounts are the sidebar counts for a range.
type SummaryCounts struct {
	Processes     int64 `json:"processes"`
	Destinations  int64 `json:"destinations"`
	AgentSessions int64 `json:"agent_sessions"` // agent sessions whose life overlaps the range
	AgentRunning  int64 `json:"agent_running"`  // of those, the running ones
	Flows         int64 `json:"flows"`
	Sensitive     int64 `json:"sensitive"`
	// Since is the oldest stored event (unix ms, 0 = none); StoreBytes the
	// store's size on disk.
	Since      int64 `json:"since"`
	StoreBytes int64 `json:"store_bytes"`
}

// ListQuery selects processes or destinations.
type ListQuery struct {
	From, To int64
	// Q filters: processes by name, path, arguments, exe or exact pid;
	// destinations by host or AI provider. Case-insensitive.
	Q string
	// Sort is a column name; Order "asc" or "desc" ("" = the column's
	// default).
	Sort, Order string
	Limit       int // default 100
	Offset      int
	// Posture filters destinations by KeyExchange ("" all).
	Posture string
	// Ctx stops the query between day files when it is done (the API
	// passes the request's context; nil = never). Not part of the query's
	// meaning.
	Ctx context.Context `json:"-"`
}

// ctxErr is ctx's error; nil for a nil ctx.
func ctxErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

// ErrBadSort is returned for an unknown sort column or order.
var ErrBadSort = errors.New("store: unknown sort or order")

// --- aggregation -------------------------------------------------------------------

type procAgg struct {
	flows, bytesOut, bytesIn, changes, sensitive, http int64
	hosts                                              map[string]bool
	first, last                                        int64
	exe                                                string
}

func (a *procAgg) seen(f, l int64) {
	a.first = minNonZero(a.first, f)
	a.last = max(a.last, l)
}

type hostAgg struct {
	flows, bytesOut, bytesIn, http int64
	sessions                       map[string]bool
	first, last                    int64
	ipOnly                         bool
	providers                      map[string]int64
}

type connAgg struct {
	session, host                  string
	ipOnly                         bool
	bytesOut, bytesIn, first, last int64
	exe                            string
}

// grpKey is one (session, host) pair: a process's traffic to one host.
type grpKey struct{ session, host string }

type grpAgg struct {
	ipOnly                                bool
	flows, bytesOut, bytesIn, first, last int64
	exe                                   string
}

// activity is everything a range holds, per session and per host.
type activity struct {
	procs     map[string]*procAgg
	hosts     map[string]*hostAgg
	groups    map[grpKey]*grpAgg
	flows     int64
	sensitive int64
}

type actOpts struct {
	session string // "" = all
	// sessions narrows the SQL to these sessions (an agent session's tree);
	// above maxSessionFilter the SQL reads all and the caller filters.
	sessions []string
	hosts    bool // per-host aggregates and AI providers
	noFs     bool // skip file events (destinations)
	// ctx stops the scan before each day file (nil = never).
	ctx context.Context
}

// maxSessionFilter bounds a session IN (...) list in SQL.
const maxSessionFilter = 5000

// sessionsIn is "alias.session IN (strs ids of sessions)" and its args.
func sessionsIn(alias string, sessions []string) (string, []any) {
	args := make([]any, len(sessions))
	for i, s := range sessions {
		args[i] = s
	}
	return alias + ".session IN (SELECT id FROM strs WHERE s IN (?" + strings.Repeat(",?", len(sessions)-1) + "))", args
}

func (a *activity) proc(session string) *procAgg {
	p := a.procs[session]
	if p == nil {
		p = &procAgg{hosts: map[string]bool{}}
		a.procs[session] = p
	}
	return p
}

func (a *activity) host(h string, ipOnly bool) *hostAgg {
	x := a.hosts[h]
	if x == nil {
		x = &hostAgg{sessions: map[string]bool{}, providers: map[string]int64{}, ipOnly: ipOnly}
		a.hosts[h] = x
	}
	return x
}

// addGroup adds flows of one session to one host.
func (a *activity) addGroup(session, host string, ipOnly bool, flows, out, in, first, last int64, exe string) {
	k := grpKey{session, host}
	g := a.groups[k]
	if g == nil {
		g = &grpAgg{ipOnly: ipOnly, first: first, exe: exe}
		a.groups[k] = g
	}
	g.flows += flows
	g.bytesOut += out
	g.bytesIn += in
	g.first, g.last = min(g.first, first), max(g.last, last)
}

// tsCond is the time condition on alias.ts.
func tsCond(alias string, from, to int64) (string, []any) {
	var conds []string
	var args []any
	if from > 0 {
		conds = append(conds, alias+".ts >= ?")
		args = append(args, from)
	}
	if to > 0 {
		conds = append(conds, alias+".ts < ?")
		args = append(args, to)
	}
	return strings.Join(conds, " AND "), args
}

// normHost is the host key: lower case, without a port.
func normHost(h string) string {
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// eachFile runs fn on each day's kind file that exists.
func (s *Store) eachFile(days []string, kind string, fn func(day string, f *dayFile) error) error {
	for _, d := range days {
		f, err := s.acquire(d, kind, false)
		if err != nil {
			return err
		}
		if f == nil {
			continue
		}
		err = fn(d, f)
		s.release(f)
		if err != nil {
			return fmt.Errorf("store: %s/%s: %w", d, kind, err)
		}
	}
	return nil
}

// shortRange is where the fs_sess query switches plans: up to this span,
// the minute index; above it, one pass over the session-ordered table
// (grouping without a sort).
const shortRange = 6 * 60 * 60 * 1000

func (s *Store) activity(from, to int64, o actOpts) (*activity, []string, error) {
	days, err := s.dayRange(Query{From: from, To: to})
	if err != nil {
		return nil, nil, err
	}
	a := &activity{procs: map[string]*procAgg{}, hosts: map[string]*hostAgg{}, groups: map[grpKey]*grpAgg{}}
	filtered := o.session != "" || (len(o.sessions) > 0 && len(o.sessions) <= maxSessionFilter)
	sessCond := func(alias string) (string, []any) {
		switch {
		case o.session != "":
			return alias + ".session = (SELECT id FROM strs WHERE s = ?)", []any{o.session}
		case filtered:
			return sessionsIn(alias, o.sessions)
		}
		return "", nil
	}
	// Net. A connection's open, update and close frames share a conn_id;
	// bytes are running totals, so a connection's bytes are its largest.
	// New day files have the connections (net_conns): a connection counts
	// when it was active in the range. Older files are grouped from their
	// frames; there a connection that spans midnight is merged across days.
	conns := map[string]*connAgg{}
	err = s.eachFile(days, KindNet, func(day string, f *dayFile) error {
		if err := ctxErr(o.ctx); err != nil {
			return err
		}
		if f.rollups {
			return a.netConns(f, s.dayStart(day), from, to, sessCond)
		}
		return netFrames(f, day, from, to, sessCond, conns)
	})
	if err != nil {
		return nil, nil, err
	}
	for _, c := range conns {
		a.addGroup(c.session, c.host, c.ipOnly, 1, c.bytesOut, c.bytesIn, c.first, c.last, c.exe)
	}
	for k, g := range a.groups {
		a.flows += g.flows
		p := a.proc(k.session)
		p.flows += g.flows
		p.bytesOut += g.bytesOut
		p.bytesIn += g.bytesIn
		p.seen(g.first, g.last)
		if p.exe == "" {
			p.exe = g.exe
		}
		if k.host == "" {
			continue
		}
		p.hosts[k.host] = true
		if o.hosts {
			h := a.host(k.host, g.ipOnly)
			h.flows += g.flows
			h.bytesOut += g.bytesOut
			h.bytesIn += g.bytesIn
			h.first, h.last = minNonZero(h.first, g.first), max(h.last, g.last)
			if k.session != "" {
				h.sessions[k.session] = true
			}
		}
	}
	// Fs: changes and sensitive accesses per session.
	fsDays := days
	if o.noFs {
		fsDays = nil
	}
	err = s.eachFile(fsDays, KindFs, func(_ string, f *dayFile) error {
		if err := ctxErr(o.ctx); err != nil {
			return err
		}
		var q string
		var args []any
		sc, sargs := sessCond("e")
		if f.rollups {
			// A long range scans the table in session order ("+" keeps the
			// planner off the minute index, whose rows need a sort to group).
			plan, col := "", "+e.minute"
			if !filtered && from > 0 && to > 0 && to-from <= shortRange {
				plan, col = " INDEXED BY fs_sess_minute", "e.minute"
			}
			var conds []string
			if from > 0 {
				conds = append(conds, col+" >= ?")
				args = append(args, from/60000)
			}
			if to > 0 {
				conds = append(conds, col+" < ?")
				args = append(args, (to+59999)/60000)
			}
			q = `SELECT e.session, SUM(e.changes) AS ch, SUM(e.sensitive) AS sens, MIN(e.first_ts) AS f, MAX(e.last_ts) AS l, MAX(e.exe) AS exe
				FROM fs_sess e` + plan + and(append(conds, sc)...) + ` GROUP BY e.session`
		} else {
			var w string
			w, args = tsCond("e", from, to)
			q = `SELECT e.session, SUM(e.op IN ` + changeOpsSQL + `) AS ch, SUM(IFNULL(e.sensitive,0) = 1) AS sens,
				MIN(e.ts) AS f, MAX(e.ts) AS l, MAX(e.exe) AS exe
				FROM events_fs e` + and(w, sc) + ` GROUP BY e.session`
		}
		rows, err := f.db.Query(`SELECT se.s, g.ch, g.sens, g.f, g.l, IFNULL(x.s,'')
			FROM (`+q+`) g JOIN strs se ON se.id = g.session LEFT JOIN strs x ON x.id = g.exe`, append(args, sargs...)...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var sess, exe string
			var ch, sens, first, last int64
			if err := rows.Scan(&sess, &ch, &sens, &first, &last, &exe); err != nil {
				return err
			}
			// Minute buckets: keep the times inside the range.
			if from > 0 {
				first = max(first, from)
			}
			if to > 0 {
				last = min(last, to-1)
			}
			a.sensitive += sens
			p := a.proc(sess)
			p.changes += ch
			p.sensitive += sens
			p.seen(first, last)
			if p.exe == "" {
				p.exe = exe
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, nil, err
	}
	// HTTP: requests per session and host; AI providers per host.
	err = s.eachFile(days, KindHTTP, func(_ string, f *dayFile) error {
		if err := ctxErr(o.ctx); err != nil {
			return err
		}
		w, args := tsCond("h", from, to)
		sc, sargs := sessCond("h")
		if err := func() error {
			rows, err := f.db.Query(`SELECT se.s, ho.s, g.n, g.f, g.l
				FROM (SELECT h.session, h.host, COUNT(*) AS n, MIN(h.ts) AS f, MAX(h.ts) AS l
					FROM events_http h`+and(w, sc)+` GROUP BY h.session, h.host) g
				JOIN strs se ON se.id = g.session JOIN strs ho ON ho.id = g.host`, append(args, sargs...)...)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var sess, host string
				var n, first, last int64
				if err := rows.Scan(&sess, &host, &n, &first, &last); err != nil {
					return err
				}
				p := a.proc(sess)
				p.http += n
				p.seen(first, last)
				if host = normHost(host); o.hosts && host != "" {
					h := a.host(host, net.ParseIP(host) != nil)
					h.http += n
					h.first, h.last = minNonZero(h.first, first), max(h.last, last)
					if sess != "" {
						h.sessions[sess] = true
					}
				}
			}
			return rows.Err()
		}(); err != nil {
			return err
		}
		if o.hosts {
			xw, xargs := tsCond("x", from, to)
			rows, err := f.db.Query(`SELECT ho.s, x.provider, COUNT(*) FROM events_http_dissected x
				JOIN events_http h ON h.id = x.id JOIN strs ho ON ho.id = h.host`+
				and(xw, "x.provider IS NOT NULL AND x.provider <> ''")+` GROUP BY h.host, x.provider`, xargs...)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var host, prov string
				var n int64
				if err := rows.Scan(&host, &prov, &n); err != nil {
					return err
				}
				if h := a.hosts[normHost(host)]; h != nil {
					h.providers[prov] += n
				}
			}
			if err := rows.Err(); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return a, days, nil
}

// netConns adds a new day file's connections (net_conns) active in the
// range, grouped by session and host. A connection gives all its bytes of
// the day, also when it is only partly in the range: the store keeps a
// connection's totals, not when each byte moved (the frames of an open
// connection update the totals, they are not a record of each interval),
// so the bytes of a range are an upper limit. A share by time can be too
// low (an idle connection that sends at its end), and that is the worse
// error here. An open connection is in the table from its "open" frame,
// with its totals at its newest frame.
//
// A connection opened on an earlier day counts as a flow on its first day
// when the range reaches back before this day, so a connection across
// midnight is one flow; its bytes are split by day (base_*).
func (a *activity) netConns(f *dayFile, dayStart, from, to int64, sessCond func(string) (string, []any)) error {
	threshold := int64(math.MinInt64)
	if from < dayStart {
		threshold = dayStart
	}
	var conds []string
	var args []any
	if from > 0 {
		conds = append(conds, "c.last_ts >= ?")
		args = append(args, from)
	}
	if to > 0 {
		conds = append(conds, "c.first_ts < ?")
		args = append(args, to)
	}
	sc, sargs := sessCond("c")
	rows, err := f.db.Query(`SELECT se.s, IFNULL(dm.s,''), g.ip, g.n, g.bo, g.bi, g.f, g.l, IFNULL(x.s,'')
		FROM (SELECT c.session, c.domain, CASE WHEN c.domain IS NULL THEN IFNULL(c.ip,'') ELSE '' END AS ip, SUM(c.opened_ts >= ?) AS n,
			SUM(c.bytes_out - c.base_out) AS bo, SUM(c.bytes_in - c.base_in) AS bi, MIN(c.first_ts) AS f, MAX(c.last_ts) AS l, MAX(c.exe) AS exe
			FROM net_conns c`+and(append(conds, sc)...)+` GROUP BY c.session, c.domain, 3) g
		JOIN strs se ON se.id = g.session LEFT JOIN strs dm ON dm.id = g.domain LEFT JOIN strs x ON x.id = g.exe`,
		append(append([]any{threshold}, args...), sargs...)...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var sess, domain, ip, exe string
		var n, out, in, first, last int64
		if err := rows.Scan(&sess, &domain, &ip, &n, &out, &in, &first, &last, &exe); err != nil {
			return err
		}
		host, ipOnly := normHost(domain), false
		if host == "" {
			host, ipOnly = ip, true
		}
		a.addGroup(sess, host, ipOnly, n, out, in, first, last, exe)
	}
	return rows.Err()
}

// netFrames folds an older day file's frames into connections.
func netFrames(f *dayFile, day string, from, to int64, sessCond func(string) (string, []any), conns map[string]*connAgg) error {
	w, args := tsCond("n", from, to)
	sc, sargs := sessCond("n")
	rows, err := f.db.Query(`SELECT se.s, IFNULL(c.conn,''), c.rid, IFNULL(dm.s,''), c.ip, c.bo, c.bi, c.f, c.l, IFNULL(x.s,'')
		FROM (SELECT n.session, n.conn_id AS conn, CASE WHEN IFNULL(n.conn_id,'') = '' THEN n.id ELSE 0 END AS rid,
			MAX(n.domain) AS domain, MAX(IFNULL(n.dest_ip,'')) AS ip, MAX(n.bytes_out) AS bo, MAX(n.bytes_in) AS bi,
			MIN(n.ts) AS f, MAX(n.ts) AS l, MAX(n.exe) AS exe
			FROM events_net n`+and(w, sc)+` GROUP BY n.session, n.conn_id, rid) c
		JOIN strs se ON se.id = c.session LEFT JOIN strs dm ON dm.id = c.domain LEFT JOIN strs x ON x.id = c.exe`,
		append(args, sargs...)...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var c connAgg
		var conn, domain, ip string
		var rid int64
		if err := rows.Scan(&c.session, &conn, &rid, &domain, &ip, &c.bytesOut, &c.bytesIn, &c.first, &c.last, &c.exe); err != nil {
			return err
		}
		c.host, c.ipOnly = normHost(domain), false
		if c.host == "" {
			c.host, c.ipOnly = ip, true
		}
		key := c.session + "\x00" + conn
		if rid != 0 {
			key = c.session + "\x00#" + day + "#" + strconv.FormatInt(rid, 10)
		}
		if o := conns[key]; o != nil {
			o.bytesOut, o.bytesIn = max(o.bytesOut, c.bytesOut), max(o.bytesIn, c.bytesIn)
			o.first, o.last = min(o.first, c.first), max(o.last, c.last)
			if o.ipOnly && !c.ipOnly {
				o.host, o.ipOnly = c.host, false
			}
			continue
		}
		conns[key] = &c
	}
	return rows.Err()
}

// active reports whether a session is a Processes row: a flow, a change or
// a sensitive access in the range.
func (p *procAgg) active() bool { return p.flows > 0 || p.changes > 0 || p.sensitive > 0 }

// --- identities --------------------------------------------------------------------

// scanIdentities: above this many sessions, identities are read with one
// pass over a day's processes table instead of key lookups.
var scanIdentities = 5000

// scanProcs reads every identity row of a day file and keeps the wanted ones.
func scanProcs(f *dayFile, want []string, into map[string]procNode) error {
	set := make(map[string]bool, len(want))
	for _, w := range want {
		set[w] = true
	}
	rows, err := f.db.Query(`SELECT ` + nodeCols + ` FROM processes`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		p, err := scanNode(rows)
		if err != nil {
			return err
		}
		if !set[p.Session] {
			continue
		}
		if o, ok := into[p.Session]; ok {
			p = mergeNode(o, p)
		}
		into[p.Session] = p
	}
	return rows.Err()
}

// mergeNode merges two rows of one session (mergeProc); the first agent and
// root win.
func mergeNode(a, b procNode) procNode {
	out := procNode{ProcRow: mergeProc(a.ProcRow, b.ProcRow), Agent: a.Agent, Root: a.Root}
	if out.Agent == "" {
		out.Agent = b.Agent
	}
	if out.Root == "" {
		out.Root = b.Root
	}
	return out
}

// identities loads the identity rows of sessions from the range's days, then
// from up to identityLookbackDays earlier days for the ones still missing.
func (s *Store) identities(rangeDays []string, sessions []string) (map[string]ProcRow, error) {
	nodes, err := s.identityNodes(rangeDays, sessions)
	if err != nil {
		return nil, err
	}
	out := make(map[string]ProcRow, len(nodes))
	for k, n := range nodes {
		out[k] = n.ProcRow
	}
	return out, nil
}

// identityNodes is identities with each row's agent and root.
func (s *Store) identityNodes(rangeDays []string, sessions []string) (map[string]procNode, error) {
	out := map[string]procNode{}
	if len(sessions) == 0 {
		return out, nil
	}
	load := func(days []string, want []string, into map[string]procNode) error {
		return s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
			if len(want) > scanIdentities {
				return scanProcs(f, want, into)
			}
			for i := 0; i < len(want); i += 500 {
				chunk := want[i:min(i+500, len(want))]
				args := make([]any, len(chunk))
				for j, v := range chunk {
					args[j] = v
				}
				err := func() error {
					rows, err := f.db.Query(`SELECT `+nodeCols+` FROM processes WHERE session IN (?`+
						strings.Repeat(",?", len(chunk)-1)+`)`, args...)
					if err != nil {
						return err
					}
					defer func() { _ = rows.Close() }()
					for rows.Next() {
						p, err := scanNode(rows)
						if err != nil {
							return err
						}
						if o, ok := into[p.Session]; ok {
							p = mergeNode(o, p)
						}
						into[p.Session] = p
					}
					return rows.Err()
				}()
				if err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err := load(rangeDays, sessions, out); err != nil {
		return nil, err
	}
	var missing []string
	for _, sess := range sessions {
		if _, ok := out[sess]; !ok {
			missing = append(missing, sess)
		}
	}
	if len(missing) == 0 || len(rangeDays) == 0 {
		return out, nil
	}
	all, err := s.Days()
	if err != nil {
		return nil, err
	}
	oldest := rangeDays[len(rangeDays)-1]
	n := 0
	for _, d := range all {
		if d >= oldest {
			continue
		}
		if n++; n > identityLookbackDays || len(missing) == 0 {
			break
		}
		var empty bool
		if err := s.eachFile([]string{d}, KindNet, func(_ string, f *dayFile) error {
			var x int
			err := f.db.QueryRow(`SELECT 1 FROM processes LIMIT 1`).Scan(&x)
			empty = errors.Is(err, sql.ErrNoRows)
			if empty {
				return nil
			}
			return err
		}); err != nil {
			return nil, err
		}
		if empty {
			continue
		}
		// Older days only fill sessions not found yet: the newest row wins.
		found := map[string]procNode{}
		if err := load([]string{d}, missing, found); err != nil {
			return nil, err
		}
		left := missing[:0]
		for _, sess := range missing {
			if p, ok := found[sess]; ok {
				out[sess] = p
			} else {
				left = append(left, sess)
			}
		}
		missing = left
	}
	return out, nil
}

// --- rows --------------------------------------------------------------------------

// baseName is the last element of a / or \ path.
func baseName(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

// sessionPID is the pid field of "<boot>:<pid>:<version>", or 0.
func sessionPID(session string) int {
	parts := strings.Split(session, ":")
	if len(parts) < 3 {
		return 0
	}
	n, err := strconv.Atoi(parts[len(parts)-2])
	if err != nil {
		return 0
	}
	return n
}

func makeRow(session string, a *procAgg, id *ProcRow) ProcessRow {
	r := ProcessRow{
		Session: session, Exe: a.exe, Args: []string{}, Signature: procinfo.SigUnknown,
		Flows: a.flows, Hosts: int64(len(a.hosts)), BytesOut: a.bytesOut, BytesIn: a.bytesIn,
		Changes: a.changes, Sensitive: a.sensitive, HTTP: a.http, FirstTS: a.first, LastTS: a.last,
	}
	if id != nil {
		r.PID, r.Path, r.SigningID, r.TeamID = id.PID, id.Path, id.SigningID, id.TeamID
		if id.Signature != "" {
			r.Signature = id.Signature
		}
		if id.Exe != "" {
			r.Exe = id.Exe
		}
		if len(id.Args) > 0 {
			r.Args = id.Args
		}
	}
	if r.PID == 0 {
		r.PID = sessionPID(session)
	}
	switch {
	case r.Path != "":
		r.Name = baseName(r.Path)
	case r.Exe != "":
		r.Name = baseName(r.Exe)
	}
	return r
}

func (r *ProcessRow) matches(q string, pid int) bool {
	if pid > 0 && r.PID == pid {
		return true
	}
	for _, f := range []string{r.Name, r.Path, r.Exe, strings.Join(r.Args, " ")} {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

// order resolves a sort order: "" takes def.
func order(o string, def bool) (desc bool, err error) {
	switch o {
	case "":
		return def, nil
	case "desc":
		return true, nil
	case "asc":
		return false, nil
	}
	return false, ErrBadSort
}

func cmpInt(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// processKeys are the process sort columns; the bool is "descending by
// default".
var processKeys = map[string]struct {
	cmp  func(a, b *ProcessRow) int
	desc bool
}{
	"sensitive": {func(a, b *ProcessRow) int { return cmpInt(a.Sensitive, b.Sensitive) }, true},
	"flows":     {func(a, b *ProcessRow) int { return cmpInt(a.Flows, b.Flows) }, true},
	"hosts":     {func(a, b *ProcessRow) int { return cmpInt(a.Hosts, b.Hosts) }, true},
	"bytes_out": {func(a, b *ProcessRow) int { return cmpInt(a.BytesOut, b.BytesOut) }, true},
	"bytes_in":  {func(a, b *ProcessRow) int { return cmpInt(a.BytesIn, b.BytesIn) }, true},
	"changes":   {func(a, b *ProcessRow) int { return cmpInt(a.Changes, b.Changes) }, true},
	"name": {func(a, b *ProcessRow) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	}, false},
	"pid":     {func(a, b *ProcessRow) int { return cmpInt(int64(a.PID), int64(b.PID)) }, false},
	"last_ts": {func(a, b *ProcessRow) int { return cmpInt(a.LastTS, b.LastTS) }, true},
}

// Processes lists the process instances with a flow, a file change or a
// sensitive access in the range, sorted (default: sensitive, then flows,
// descending), and the total count before paging.
func (s *Store) Processes(q ListQuery) ([]ProcessRow, int, error) {
	if q.Sort == "" {
		q.Sort = "sensitive"
	}
	key, ok := processKeys[q.Sort]
	if !ok {
		return nil, 0, ErrBadSort
	}
	desc, err := order(q.Order, key.desc)
	if err != nil {
		return nil, 0, err
	}
	a, days, err := s.activity(q.From, q.To, actOpts{ctx: q.Ctx})
	if err != nil {
		return nil, 0, err
	}
	sessions := make([]string, 0, len(a.procs))
	for sess, p := range a.procs {
		if sess != "" && p.active() {
			sessions = append(sessions, sess)
		}
	}
	needle := strings.ToLower(strings.TrimSpace(q.Q))
	pid, _ := strconv.Atoi(needle)
	// Identities are needed up front only to search or sort by name; else
	// only for the page (a day can hold 100k+ short-lived processes).
	early := needle != "" || q.Sort == "name"
	var ids map[string]ProcRow
	if early {
		if ids, err = s.identities(days, sessions); err != nil {
			return nil, 0, err
		}
	}
	rows := make([]ProcessRow, 0, len(sessions))
	for _, sess := range sessions {
		var id *ProcRow
		if p, ok := ids[sess]; ok {
			id = &p
		}
		r := makeRow(sess, a.procs[sess], id)
		if needle != "" && !r.matches(needle, pid) {
			continue
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		x, y := &rows[i], &rows[j]
		c := key.cmp(x, y)
		if c == 0 && q.Sort == "sensitive" {
			c = cmpInt(x.Flows, y.Flows)
		}
		if c != 0 {
			return (c > 0) == desc
		}
		if c = cmpInt(x.LastTS, y.LastTS); c != 0 {
			return c > 0
		}
		return x.Session < y.Session
	})
	page := pageOf(rows, q)
	if !early && len(page) > 0 {
		want := make([]string, len(page))
		for i, r := range page {
			want[i] = r.Session
		}
		if ids, err = s.identities(days, want); err != nil {
			return nil, 0, err
		}
		for i, r := range page {
			if p, ok := ids[r.Session]; ok {
				page[i] = makeRow(r.Session, a.procs[r.Session], &p)
			}
		}
	}
	return page, len(rows), nil
}

func pageOf[T any](rows []T, q ListQuery) []T {
	lim := q.Limit
	if lim <= 0 {
		lim = 100
	}
	off := min(max(q.Offset, 0), len(rows))
	return rows[off:min(off+lim, len(rows))]
}

// Identity returns the identity row of a session from the newest day and
// up to identityLookbackDays before it; ErrNotFound when there is none.
func (s *Store) Identity(session string) (ProcRow, error) {
	if session == "" {
		return ProcRow{}, ErrNotFound
	}
	days, err := s.Days()
	if err != nil {
		return ProcRow{}, err
	}
	if len(days) == 0 {
		return ProcRow{}, ErrNotFound
	}
	ids, err := s.identities(days[:1], []string{session})
	if err != nil {
		return ProcRow{}, err
	}
	id, ok := ids[session]
	if !ok {
		return ProcRow{}, ErrNotFound
	}
	return id, nil
}

// Process returns one process with its activity in the range; ErrNotFound
// when the range has neither activity nor an identity for it. path, when
// set, keeps in the two file lists only the events of that file (its exact
// path): a busy process has more events than the lists hold, and the
// events of one file are then not in them.
func (s *Store) Process(session string, from, to int64, path string) (*ProcessDetail, error) {
	if session == "" {
		return nil, ErrNotFound
	}
	a, days, err := s.activity(from, to, actOpts{session: session})
	if err != nil {
		return nil, err
	}
	ids, err := s.identities(days, []string{session})
	if err != nil {
		return nil, err
	}
	p := a.procs[session]
	id, hasID := ids[session]
	if p == nil && !hasID {
		return nil, ErrNotFound
	}
	if p == nil {
		p = &procAgg{hosts: map[string]bool{}}
	}
	d := &ProcessDetail{Hosts: []ProcessHost{}, Changes: []ProcessFsItem{}, Sensitive: []ProcessFsItem{}, HTTP: []ProcessHTTPItem{}, FilePath: path}
	if hasID {
		d.Row = makeRow(session, p, &id)
		d.Info = &ProcessIdentity{PPID: id.PPID, UID: id.UID, Hash: id.Hash, Started: id.Started, TS: id.TS}
	} else {
		d.Row = makeRow(session, p, nil)
	}
	byHost := map[string]*ProcessHost{}
	for k, g := range a.groups {
		if k.session != session || k.host == "" {
			continue
		}
		h := byHost[k.host]
		if h == nil {
			h = &ProcessHost{Host: k.host}
			byHost[k.host] = h
		}
		h.Flows += g.flows
		h.BytesOut += g.bytesOut
		h.BytesIn += g.bytesIn
		h.LastTS = max(h.LastTS, g.last)
	}
	for _, h := range byHost {
		d.Hosts = append(d.Hosts, *h)
	}
	sort.Slice(d.Hosts, func(i, j int) bool {
		if d.Hosts[i].Flows != d.Hosts[j].Flows {
			return d.Hosts[i].Flows > d.Hosts[j].Flows
		}
		return d.Hosts[i].Host < d.Hosts[j].Host
	})
	if d.Changes, err = s.processFs(days, session, from, to, path, "e.op IN "+changeOpsSQL); err != nil {
		return nil, err
	}
	if d.Sensitive, err = s.processFs(days, session, from, to, path, "e.sensitive = 1"); err != nil {
		return nil, err
	}
	if d.HTTP, err = s.processHTTP(days, session, from, to); err != nil {
		return nil, err
	}
	return d, nil
}

// processFs lists one session's fs events matching cond, newest first, at
// most DetailFsMax; with path, only the events of that file.
func (s *Store) processFs(days []string, session string, from, to int64, path, cond string) ([]ProcessFsItem, error) {
	out := []ProcessFsItem{}
	var fileCond string
	var fileArgs []any
	if path != "" {
		// As the rows are written (splitPath): the folder interned, the
		// name inline. A folder with no row in a day file matches nothing.
		dir, name := splitPath(path)
		fileCond = "e.dir = (SELECT id FROM strs WHERE s = ?) AND IFNULL(e.name,'') = ?"
		fileArgs = []any{dir, name}
	}
	err := s.eachFile(days, KindFs, func(_ string, f *dayFile) error {
		need := DetailFsMax - len(out)
		if need <= 0 {
			return nil
		}
		w, args := tsCond("e", from, to)
		args = append(args, session)
		args = append(args, fileArgs...)
		args = append(args, need)
		rows, err := f.db.Query(`SELECT e.ts, o.s, dr.s || e.name, r.s FROM events_fs e
			JOIN strs o ON o.id = e.op JOIN strs dr ON dr.id = e.dir JOIN strs r ON r.id = e.result`+
			and(w, "e.session = (SELECT id FROM strs WHERE s = ?)", fileCond, cond)+` ORDER BY e.ts DESC, e.id DESC LIMIT ?`, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var it ProcessFsItem
			if err := rows.Scan(&it.TS, &it.Op, &it.Path, &it.Result); err != nil {
				return err
			}
			out = append(out, it)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) processHTTP(days []string, session string, from, to int64) ([]ProcessHTTPItem, error) {
	out := []ProcessHTTPItem{}
	err := s.eachFile(days, KindHTTP, func(day string, f *dayFile) error {
		need := DetailHTTPMax - len(out)
		if need <= 0 {
			return nil
		}
		w, args := tsCond("h", from, to)
		args = append(args, session, need)
		rows, err := f.db.Query(`SELECT h.id, h.ts, m.s, ho.s, h.uri, h.status_code FROM events_http h
			JOIN strs m ON m.id = h.method JOIN strs ho ON ho.id = h.host`+
			and(w, "h.session = (SELECT id FROM strs WHERE s = ?)")+` ORDER BY h.ts DESC, h.id DESC LIMIT ?`, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			it := ProcessHTTPItem{Day: day}
			if err := rows.Scan(&it.ID, &it.TS, &it.Method, &it.Host, &it.URI, &it.Status); err != nil {
				return err
			}
			out = append(out, it)
		}
		return rows.Err()
	})
	return out, err
}

// destinationKeys are the destination sort columns.
var destinationKeys = map[string]struct {
	cmp  func(a, b *DestinationRow) int
	desc bool
}{
	"flows":     {func(a, b *DestinationRow) int { return cmpInt(a.Flows, b.Flows) }, true},
	"processes": {func(a, b *DestinationRow) int { return cmpInt(a.Processes, b.Processes) }, true},
	"bytes_out": {func(a, b *DestinationRow) int { return cmpInt(a.BytesOut, b.BytesOut) }, true},
	"bytes_in":  {func(a, b *DestinationRow) int { return cmpInt(a.BytesIn, b.BytesIn) }, true},
	"http":      {func(a, b *DestinationRow) int { return cmpInt(a.HTTP, b.HTTP) }, true},
	"first_ts":  {func(a, b *DestinationRow) int { return cmpInt(a.FirstTS, b.FirstTS) }, true},
	"last_ts":   {func(a, b *DestinationRow) int { return cmpInt(a.LastTS, b.LastTS) }, true},
	"host":      {func(a, b *DestinationRow) int { return strings.Compare(a.Host, b.Host) }, false},
	"key_exchange": {func(a, b *DestinationRow) int {
		return cmpInt(int64(postureRank[a.KeyExchange]), int64(postureRank[b.KeyExchange]))
	}, false},
}

// Destinations lists the hosts (domain, else IP) with a flow or an HTTP
// request in the range, sorted (default: flows, descending), and the total.
func (s *Store) Destinations(q ListQuery) ([]DestinationRow, int, error) {
	if q.Sort == "" {
		q.Sort = "flows"
	}
	key, ok := destinationKeys[q.Sort]
	if !ok {
		return nil, 0, ErrBadSort
	}
	desc, err := order(q.Order, key.desc)
	if err != nil {
		return nil, 0, err
	}
	a, _, err := s.activity(q.From, q.To, actOpts{hosts: true, noFs: true, ctx: q.Ctx})
	if err != nil {
		return nil, 0, err
	}
	kex, err := s.hostPostures(q.From, q.To)
	if err != nil {
		return nil, 0, err
	}
	needle := strings.ToLower(strings.TrimSpace(q.Q))
	rows := make([]DestinationRow, 0, len(a.hosts))
	for host, h := range a.hosts {
		r := DestinationRow{
			Host: host, IPOnly: h.ipOnly, Processes: int64(len(h.sessions)), Flows: h.flows,
			BytesOut: h.bytesOut, BytesIn: h.bytesIn, HTTP: h.http, FirstTS: h.first, LastTS: h.last,
			AIProvider: topProvider(h.providers), KeyExchange: kex[host],
		}
		if needle != "" && !strings.Contains(r.Host, needle) && !strings.Contains(r.AIProvider, needle) {
			continue
		}
		if q.Posture != "" && r.KeyExchange != q.Posture {
			continue
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		x, y := &rows[i], &rows[j]
		if c := key.cmp(x, y); c != 0 {
			return (c > 0) == desc
		}
		return x.Host < y.Host
	})
	return pageOf(rows, q), len(rows), nil
}

// topProvider is the provider with the most calls ("" when none).
func topProvider(m map[string]int64) string {
	best, n := "", int64(0)
	for p, c := range m {
		if c > n || c == n && p < best {
			best, n = p, c
		}
	}
	return best
}

// Summary counts the range's processes, destinations, agent sessions (and
// the running ones; alive and now as in SessionQuery), flows and sensitive
// accesses, and gives the time on record and the store size.
func (s *Store) Summary(ctx context.Context, from, to int64, alive AliveFunc, now int64) (SummaryCounts, error) {
	a, days, err := s.activity(from, to, actOpts{hosts: true, ctx: ctx})
	if err != nil {
		return SummaryCounts{}, err
	}
	out := SummaryCounts{Destinations: int64(len(a.hosts)), Flows: a.flows, Sensitive: a.sensitive}
	for sess, p := range a.procs {
		if sess != "" && p.active() {
			out.Processes++
		}
	}
	trees, _, err := s.sessionTrees(SessionQuery{ListQuery: ListQuery{From: from, To: to, Ctx: ctx}, Alive: alive, Now: now, noStats: true}, a, days)
	if err != nil {
		return SummaryCounts{}, err
	}
	for _, t := range trees {
		out.AgentSessions++
		if t.row.State == StateRunning {
			out.AgentRunning++
		}
	}
	if out.Since, err = s.FirstEventTS(); err != nil {
		return SummaryCounts{}, err
	}
	if out.StoreBytes, err = s.Size(); err != nil {
		return SummaryCounts{}, err
	}
	return out, nil
}

// FirstEventTS is the time of the oldest stored event (net, fs or http), 0
// when there is none.
func (s *Store) FirstEventTS() (int64, error) {
	days, err := s.Days()
	if err != nil {
		return 0, err
	}
	for i := len(days) - 1; i >= 0; i-- {
		var first int64
		for _, k := range []struct{ kind, table string }{{KindNet, "events_net"}, {KindFs, "events_fs"}, {KindHTTP, "events_http"}} {
			err := s.eachFile([]string{days[i]}, k.kind, func(_ string, f *dayFile) error {
				var v sql.NullInt64
				if err := f.db.QueryRow(`SELECT MIN(ts) FROM ` + k.table).Scan(&v); err != nil {
					return err
				}
				if v.Valid {
					first = minNonZero(first, v.Int64)
				}
				// A connection that is still open has no event yet.
				if k.kind == KindNet && f.rollups {
					if err := f.db.QueryRow(`SELECT MIN(first_ts) FROM net_conns`).Scan(&v); err != nil {
						return err
					}
					if v.Valid {
						first = minNonZero(first, v.Int64)
					}
				}
				return nil
			})
			if err != nil {
				return 0, err
			}
		}
		if first > 0 {
			return first, nil
		}
	}
	return 0, nil
}

// LastEventTS is the time of the newest stored event (net, fs or http), 0
// when there is none.
func (s *Store) LastEventTS() (int64, error) {
	days, err := s.Days()
	if err != nil {
		return 0, err
	}
	for _, d := range days {
		var last int64
		for _, k := range []struct{ kind, table string }{{KindNet, "events_net"}, {KindFs, "events_fs"}, {KindHTTP, "events_http"}} {
			err := s.eachFile([]string{d}, k.kind, func(_ string, f *dayFile) error {
				var v sql.NullInt64
				if err := f.db.QueryRow(`SELECT MAX(ts) FROM ` + k.table).Scan(&v); err != nil {
					return err
				}
				last = max(last, v.Int64)
				// A connection that is still open has no event yet.
				if k.kind == KindNet && f.rollups {
					if err := f.db.QueryRow(`SELECT MAX(last_ts) FROM net_conns`).Scan(&v); err != nil {
						return err
					}
					last = max(last, v.Int64)
				}
				return nil
			})
			if err != nil {
				return 0, err
			}
		}
		if last > 0 {
			return last, nil
		}
	}
	return 0, nil
}
