package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// Agent sessions, read side: one row per agent session (an
// agent process and every process below it: the identity rows with one
// root), with the activity of the whole tree in a range.

// Session states.
const (
	StateRunning = "running"
	StateEnded   = "ended"
	StateUnknown = "unknown"
)

// AliveFunc reports whether the process of a session runs now; known false
// when the host cannot tell.
type AliveFunc func(session string) (alive, known bool)

// SessionQuery selects agent sessions.
type SessionQuery struct {
	ListQuery
	// State: "" (all), StateRunning or StateEnded.
	State string
	// Alive asks the host about a session without an exit record; nil: the
	// host can never tell.
	Alive AliveFunc
	// Now (unix ms) for a running session's duration; 0 = the clock.
	Now int64
	// noStats skips the per-session counts (files, LLM calls, flags):
	// Summary needs only which sessions are in the range and running,
	// which come from the identities, the activity and the exits. The
	// counts scan every file change of the range (distinctFiles), the
	// slowest part (about 90 s on a 6 GB store).
	noStats bool
}

// SessionRow is one agent session with its tree's activity in the range.
type SessionRow struct {
	Session   string   `json:"session"` // the root process's session
	Agent     string   `json:"agent"`   // agents.Def.ID
	AgentName string   `json:"agent_name"`
	PID       int      `json:"pid"`
	Path      string   `json:"path"`
	Name      string   `json:"name"`
	Args      []string `json:"args"`
	Signature string   `json:"signature"`
	SigningID string   `json:"signing_id"`
	TeamID    string   `json:"team_id"`
	// Folder: the root's working folder, the session's start folder;
	// "" when unknown. FolderState says whether its scope
	// is checked.
	Folder      string `json:"folder"`
	FolderState string `json:"folder_state" ts:"\"checked\" | \"unknown\" | \"wide\" | \"off\""`
	Started     int64  `json:"started"` // root row ts (ms)
	Ended       int64  `json:"ended"`   // 0 = no exit known
	// EndedInferred: the exit was not recorded (the capture was not
	// running); Ended is the last activity seen before the process was
	// found gone.
	EndedInferred bool   `json:"ended_inferred"`
	State         string `json:"state" ts:"\"running\" | \"ended\" | \"unknown\""`
	// LastedMs: (ended, else now while running, else last_ts) - started.
	LastedMs int64 `json:"lasted_ms"`
	// LastTS: the last activity in the tree (any event, a process start or
	// exit), 0 if none.
	LastTS int64 `json:"last_ts"`
	// Commands: the commands the agent ran for the user (agents.Set
	// IsCommand), started in the range, one per process.
	Commands int64 `json:"commands"`
	// Processes: the processes of the tree (root excluded) started in the
	// range, one per pid (an exec chain such as /usr/bin/git → Xcode's git
	// is one).
	Processes int64 `json:"processes"`
	// Changes: files changed in the range (created, written, renamed,
	// deleted…), outside the agent's own state and /dev.
	Changes int64 `json:"changes"`
	// OwnChanges: files of the agent's own state changed in the range.
	OwnChanges int64 `json:"own_changes"`
	// Outside: files changed in the range outside the session's scope,
	// counted in Flags too; 0 unless FolderState is
	// "checked".
	Outside      int64 `json:"outside"`
	Sensitive    int64 `json:"sensitive"`
	Hosts        int64 `json:"hosts"`
	Flows        int64 `json:"flows"`
	BytesOut     int64 `json:"bytes_out"`
	BytesIn      int64 `json:"bytes_in"`
	LLMCalls     int64 `json:"llm_calls"`
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
	// CacheReadTokens: the part of InputTokens the providers served from
	// their prompt cache (0 when not reported).
	CacheReadTokens int64    `json:"cache_read_tokens"`
	Conversations   int64    `json:"conversations"`
	Models          []string `json:"models"`
	// Flags: denied network and file operations, flagged LLM calls
	// (flag_level > 0: a flag rule, or the local secret check), requests
	// with credentials over plain HTTP, and sensitive files read by the
	// agent or the commands it ran (one per file), in the range.
	Flags int64 `json:"flags"`
}

// SessionProc is one process of an agent session's tree.
type SessionProc struct {
	Session       string   `json:"session"`
	ParentSession string   `json:"parent_session"`
	Depth         int      `json:"depth"` // root = 0
	PID           int      `json:"pid"`
	Name          string   `json:"name"`
	Path          string   `json:"path"`
	Args          []string `json:"args"`
	// Cwd: the process's working folder ("" when unknown).
	Cwd     string `json:"cwd"`
	Started int64  `json:"started"`
	Ended   int64  `json:"ended"`
	// EndedInferred as SessionRow.EndedInferred.
	EndedInferred bool  `json:"ended_inferred"`
	Command       bool  `json:"command"` // a command the agent ran for the user
	Flows         int64 `json:"flows"`
	Changes       int64 `json:"changes"` // files, as SessionRow.Changes
	Sensitive     int64 `json:"sensitive"`
	BytesOut      int64 `json:"bytes_out"`
}

// SessionFsItem is one file change or sensitive access in a tree.
type SessionFsItem struct {
	ProcessFsItem
	Session string `json:"session"`
	PID     int    `json:"pid"`
	Name    string `json:"name"`
}

// SessionChanges are a tree's file changes: the user's files and the
// agent's own state, newest first, at most DetailFsMax each.
type SessionChanges struct {
	Files []SessionFsItem `json:"files"`
	Own   []SessionFsItem `json:"own"`
}

// Flag kinds.
const (
	FlagNetDeny = "net_deny"
	FlagFsDeny  = "fs_deny"
	FlagLLM     = "llm_flag"
	// FlagSensitiveRead: a sensitive file read by the agent or a command
	// it ran (one per file).
	FlagSensitiveRead = "sensitive_read"
	// FlagPlainCredentials: a request on an unencrypted HTTP flow that
	// carried a credential, one per request.
	FlagPlainCredentials = "plain_credentials"
)

// FlagNotPQ (tls.go): a connection without a post-quantum key exchange to
// an AI host.

// SessionFlag is one denied operation or flagged LLM call in a tree.
type SessionFlag struct {
	TS      int64  `json:"ts"`
	Kind    string `json:"kind" ts:"\"net_deny\" | \"fs_deny\" | \"llm_flag\" | \"sensitive_read\" | \"plain_credentials\" | \"not_pq\" | \"outside_folder\""`
	Session string `json:"session"`
	PID     int    `json:"pid"`
	Name    string `json:"name"`
	// Detail: host:port (net), the path (fs), the flag rule label (LLM),
	// "METHOD host/path" without the query (plain credentials), or
	// "host: TLS 1.3, x25519 (not post-quantum)" (not_pq), the changed
	// path (outside_folder).
	Detail string `json:"detail"`
	// Rule: JSON of the deciding rule (net, fs), "" for the others.
	Rule string `json:"rule"`
	// Conn: the connection of a not_pq flag (GET /v1/tls/conn with TS and
	// Session), "" for the others.
	Conn string `json:"conn,omitempty"`
}

// SessionDetail is one agent session.
type SessionDetail struct {
	Row           SessionRow            `json:"row"`
	Info          ProcessIdentity       `json:"info"`
	Tree          []SessionProc         `json:"tree"` // pre-order, children by start
	TreeTruncated bool                  `json:"tree_truncated"`
	Hosts         []ProcessHost         `json:"hosts"`
	Changes       SessionChanges        `json:"changes"`
	Sensitive     []SessionFsItem       `json:"sensitive"`
	Conversations []ConversationSummary `json:"conversations"`
	Flags         []SessionFlag         `json:"flags"`
	// Scope: the session's scope folders, empty when the
	// start folder is unknown. Outside: its outside-folder flags, newest
	// first, at most DetailFsMax (all of them are in Flags too).
	Scope   []agents.ScopeFolder `json:"scope"`
	Outside []SessionFlag        `json:"outside"`
	// Services: the agent's background services that sent LLM calls of
	// this session in the range. Such a service is not in the session's
	// process tree: the commands it ran and its connections are in its own
	// agent session (client_link.go). Clients: the reverse, the processes of
	// other agent sessions that have LLM calls a service of this session
	// sent. Most calls first.
	Services []SessionLink `json:"services"`
	Clients  []SessionLink `json:"clients"`
}

// SessionLink is one process on the other side of a client link.
type SessionLink struct {
	Session string `json:"session"`
	// AgentSession: the agent session the process is in, "" when it is in
	// none (GET /v1/sessions/{session}).
	AgentSession string `json:"agent_session"`
	PID          int    `json:"pid"`
	Name         string `json:"name"`
	// Calls: the linked LLM calls in the range.
	Calls int64 `json:"calls"`
}

// Detail caps.
const (
	DetailTreeMax  = 2000
	DetailFlagsMax = 200
)

// sessTree is one agent session while it is computed.
type sessTree struct {
	root    procNode
	members map[string]*procNode // the root too
	exit    int64
	row     SessionRow
	scope   *sessScope // treeScope
	// inferred: the sessions whose exit was inferred, not recorded
	// (exits.go); exit of an inferred root is its last activity.
	inferred map[string]bool
	// args: the members' decoded arguments of this query (info); the
	// nodes are shared and keep only the JSON.
	args map[string][]string
	// The flag lists and the stats each was made from: the row and
	// Home's attention list both need them (they were made twice per Home
	// read); the timeline asks each with other stats. Callers only read or
	// copy them.
	outsideOf, flaggedOf *treeStats
	outside, flagged     []SessionFlag
}

// info is a member's row with its arguments decoded once per query.
func (t *sessTree) info(k string, m *procNode) procinfo.Info {
	if len(m.Args) > 0 || m.argsJSON == "" {
		return m.ProcRow
	}
	p := m.ProcRow
	if a, ok := t.args[k]; ok {
		p.Args = a
		return p
	}
	p = m.withArgs()
	if t.args == nil {
		t.args = map[string][]string{}
	}
	t.args[k] = p.Args
	return p
}

// treeStats are the per-session counts that do not come from activity.
type treeStats struct {
	llm   map[string]*llmAgg
	flags map[string]int64 // denied net + fs per session
	// changed: the distinct paths each session changed (not /dev), with
	// the newest time.
	changed map[string]map[string]int64
	// sensReads: the sensitive files each session read (not folders), with
	// the newest time.
	sensReads map[string]map[string]int64
	// targets: the rename and link destinations each session wrote (not
	// /dev), with the newest time; read only for the scope check.
	targets map[string]map[string]int64
}

type llmAgg struct {
	calls, in, out, cached, flagged int64
	convs, models                   map[string]bool
}

func (q SessionQuery) now() int64 {
	if q.Now > 0 {
		return q.Now
	}
	return time.Now().UnixMilli()
}

// rootedNodes reads the rows with a root from day files (merged per
// session) into nodes.
func (s *Store) rootedNodes(days []string, cond string, args []any, nodes map[string]*procNode) error {
	return s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		rows, err := f.db.Query(`SELECT `+nodeCols+` FROM processes WHERE `+cond, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			n, err := scanNode(rows)
			if err != nil {
				return err
			}
			if o := nodes[n.Session]; o != nil {
				n = mergeNode(*o, n)
			}
			nodes[n.Session] = &n
		}
		return rows.Err()
	})
}

// treeNodes merges the rows with a root of days (newest first) into nodes:
// the roots in full, the other rows with what the list counts (pid,
// parent, path; the arguments as JSON, decoded only for a possible
// command: argsOf). The rows come from the tree cache (treecache.go); a
// node in nodes may be the cache's own, so callers never change one.
func (s *Store) treeNodes(ctx context.Context, days []string, nodes map[string]*procNode) error {
	dts, err := s.treeDays(ctx, days)
	if err != nil {
		return err
	}
	// Only the merge holds the lock: a refresh changes the maps under it.
	s.trees.mu.Lock()
	defer s.trees.mu.Unlock()
	for _, dt := range dts {
		for k, n := range dt.members {
			o := nodes[k]
			if o == nil {
				nodes[k] = n
				continue
			}
			// One session on two days: the later exec's image (mergeProc).
			c := *o
			if n.TS > c.TS && n.argsJSON != "" {
				c.Path, c.argsJSON = n.Path, n.argsJSON
			}
			c.TS = minNonZero(c.TS, n.TS)
			if c.ParentSession == "" {
				c.ParentSession = n.ParentSession
			}
			nodes[k] = &c
		}
	}
	// Every root is an agent: the agent index found them.
	for _, dt := range dts {
		for k, n := range dt.roots {
			if o := nodes[k]; o != nil {
				m := mergeNode(*o, *n)
				nodes[k] = &m
				continue
			}
			nodes[k] = n
		}
	}
	return nil
}

// exitsOf reads the exit times of sessions from day files into out: the
// earliest recorded exit, else the earliest inferred one (exits.go), which
// inferred marks when it is not nil.
func (s *Store) exitsOf(days []string, sessions []string, out map[string]int64, inferred map[string]bool) error {
	if len(sessions) == 0 {
		return nil
	}
	guessed := map[string]int64{}
	defer func() {
		for k, ts := range guessed {
			if out[k] == 0 {
				out[k] = ts
				if inferred != nil {
					inferred[k] = true
				}
			}
		}
	}()
	return s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		for i := 0; i < len(sessions); i += 500 {
			chunk := sessions[i:min(i+500, len(sessions))]
			args := make([]any, len(chunk))
			for j, v := range chunk {
				args[j] = v
			}
			if err := func() error {
				rows, err := f.db.Query(`SELECT session, ts, IFNULL(inferred,0) FROM proc_exits WHERE session IN (?`+strings.Repeat(",?", len(chunk)-1)+`)`, args...)
				if err != nil {
					return err
				}
				defer func() { _ = rows.Close() }()
				for rows.Next() {
					var sess string
					var ts int64
					var guess bool
					if err := rows.Scan(&sess, &ts, &guess); err != nil {
						return err
					}
					if guess {
						guessed[sess] = minNonZero(guessed[sess], ts)
					} else {
						out[sess] = minNonZero(out[sess], ts)
					}
				}
				return rows.Err()
			}(); err != nil {
				return err
			}
		}
		return nil
	})
}

// daysFrom lists the stored days from oldest on (newest first).
func (s *Store) daysFrom(oldest string) ([]string, error) {
	all, err := s.Days()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, d := range all {
		if d >= oldest {
			out = append(out, d)
		}
	}
	return out, nil
}

// sessionTrees finds the agent sessions whose life overlaps the range, with
// their rows computed from a (the range's activity; days its day files).
// An agent that started before the range's days is found in up to
// identityLookbackDays earlier days, when it had not exited by then.
func (s *Store) sessionTrees(q SessionQuery, a *activity, days []string) ([]*sessTree, *treeStats, error) {
	nodes := map[string]*procNode{}
	if err := s.treeNodes(q.Ctx, days, nodes); err != nil {
		return nil, nil, err
	}
	if err := ctxErr(q.Ctx); err != nil {
		return nil, nil, err
	}
	oldestRange := ""
	if len(days) > 0 {
		oldestRange = days[len(days)-1]
	}
	if q.From > 0 && oldestRange != "" {
		lb, err := s.lookbackTrees(q.Ctx, oldestRange)
		if err != nil {
			return nil, nil, err
		}
		for k, n := range lb {
			if nodes[k] == nil {
				nodes[k] = n // shared, read only (as the tree cache's)
			}
		}
	}
	trees := map[string]*sessTree{}
	for k, n := range nodes {
		if n.Root == k {
			trees[k] = &sessTree{root: *n, members: map[string]*procNode{}}
		}
	}
	for k, n := range nodes {
		if t := trees[n.Root]; t != nil {
			t.members[k] = n
		}
	}
	if len(trees) == 0 {
		return nil, &treeStats{}, nil
	}
	exitDays := days
	if oldestRange != "" {
		var err error
		if exitDays, err = s.daysFrom(oldestRange); err != nil {
			return nil, nil, err
		}
	}
	if err := ctxErr(q.Ctx); err != nil {
		return nil, nil, err
	}
	exits, inferred := map[string]int64{}, map[string]bool{}
	if err := s.exitsOf(exitDays, keys(trees), exits, inferred); err != nil {
		return nil, nil, err
	}
	var sessions []string
	for _, t := range trees {
		t.exit, t.inferred = exits[t.root.Session], inferred
		for k := range t.members {
			sessions = append(sessions, k)
		}
	}
	if err := ctxErr(q.Ctx); err != nil {
		return nil, nil, err
	}
	st := &treeStats{}
	if !q.noStats {
		var err error
		if st, err = s.treeStats(days, q.From, q.To, sessions); err != nil {
			return nil, nil, err
		}
	}
	now := q.now()
	out := make([]*sessTree, 0, len(trees))
	for _, t := range trees {
		s.computeRow(t, q, a, st, now)
		r := &t.row
		end := r.Ended
		switch {
		case end > 0:
		case r.State == StateRunning:
			end = now
		default:
			end = max(r.LastTS, r.Started)
		}
		if (q.To > 0 && r.Started >= q.To) || (q.From > 0 && end < q.From) {
			continue
		}
		out = append(out, t)
	}
	return out, st, nil
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// computeRow fills t.row from the tree, the activity and the stats.
func (s *Store) computeRow(t *sessTree, q SessionQuery, a *activity, st *treeStats, now int64) {
	root := t.root
	pr := makeRow(root.Session, &procAgg{hosts: map[string]bool{}}, &root.ProcRow)
	r := SessionRow{
		Session: root.Session, Agent: root.Agent, AgentName: s.AgentName(root.Agent),
		PID: pr.PID, Path: pr.Path, Name: pr.Name, Args: pr.Args,
		Signature: pr.Signature, SigningID: pr.SigningID, TeamID: pr.TeamID,
		Started: root.TS, Ended: t.exit, EndedInferred: t.exit > 0 && t.inferred[root.Session], Models: []string{},
	}
	sc := s.treeScope(t)
	r.Folder, r.FolderState = sc.start, sc.state
	if r.AgentName == "" {
		r.AgentName = root.Agent
	}
	set := s.agents()
	hosts, convs, models := map[string]bool{}, map[string]bool{}, map[string]bool{}
	files, own := map[string]bool{}, map[string]bool{}
	pids, cmdPIDs := map[int]bool{}, map[int]bool{}
	for k, m := range t.members {
		if k != root.Session && m.TS >= q.From && (q.To == 0 || m.TS < q.To) {
			pid := m.PID
			if pid == 0 {
				pid = sessionPID(k)
			}
			if pid != root.PID {
				pids[pid] = true
			}
			if byAgent := startedByAgent(t.members, root.Session, m); (byAgent || set.HasCommands(root.Agent)) &&
				set.IsCommand(root.Agent, t.info(k, m), byAgent) {
				cmdPIDs[pid] = true
			}
			r.LastTS = max(r.LastTS, m.TS)
		}
		for path := range st.changed[k] {
			if set.IsOwnPath(root.Agent, path) {
				own[path] = true
			} else {
				files[path] = true
			}
		}
		if p := a.procs[k]; p != nil {
			r.Flows += p.flows
			r.BytesOut += p.bytesOut
			r.BytesIn += p.bytesIn
			r.Sensitive += p.sensitive
			r.LastTS = max(r.LastTS, p.last)
			for h := range p.hosts {
				hosts[h] = true
			}
		}
		if l := st.llm[k]; l != nil {
			r.LLMCalls += l.calls
			r.InputTokens += l.in
			r.OutputTokens += l.out
			r.CacheReadTokens += l.cached
			r.Flags += l.flagged
			for c := range l.convs {
				convs[c] = true
			}
			for m := range l.models {
				models[m] = true
			}
		}
		r.Flags += st.flags[k]
	}
	if r.Started >= q.From && (q.To == 0 || r.Started < q.To) {
		r.LastTS = max(r.LastTS, r.Started)
	}
	if t.exit > 0 && t.exit >= q.From && (q.To == 0 || t.exit < q.To) {
		r.LastTS = max(r.LastTS, t.exit)
	}
	r.Hosts, r.Conversations = int64(len(hosts)), int64(len(convs))
	r.Processes, r.Commands = int64(len(pids)), int64(len(cmdPIDs))
	r.Changes, r.OwnChanges = int64(len(files)), int64(len(own))
	r.Flags += int64(len(s.flaggedReads(t, st)))
	r.Outside = int64(len(s.outsideFlags(t, st)))
	r.Flags += r.Outside
	for m := range models {
		r.Models = append(r.Models, m)
	}
	sort.Strings(r.Models)
	switch {
	case t.exit > 0:
		r.State = StateEnded
	case q.Alive != nil:
		alive, known := q.Alive(root.Session)
		switch {
		case !known:
			r.State = StateUnknown
		case alive:
			r.State = StateRunning
		default:
			r.State = StateEnded
		}
	default:
		r.State = StateUnknown
	}
	end := r.Ended
	switch {
	case end > 0:
	case r.State == StateRunning:
		end = now
	default:
		end = r.LastTS
	}
	r.LastedMs = max(end-r.Started, 0)
	t.row = r
}

// denyIDs are the strs ids of the deny results in a day file (none: no
// denied event that day).
func denyIDs(f *dayFile) ([]any, error) {
	rows, err := f.db.Query(`SELECT id FROM strs WHERE s IN ('deny','deny_unenforceable')`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []any
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func inList(n int) string { return "(?" + strings.Repeat(",?", n-1) + ")" }

// treeStats counts LLM calls and denied operations per session in the
// range (only the given sessions are kept).
func (s *Store) treeStats(days []string, from, to int64, sessions []string) (*treeStats, error) {
	st := &treeStats{
		llm: map[string]*llmAgg{}, flags: map[string]int64{},
		changed: map[string]map[string]int64{}, sensReads: map[string]map[string]int64{},
		targets: map[string]map[string]int64{},
	}
	if len(sessions) == 0 {
		return st, nil
	}
	want := make(map[string]bool, len(sessions))
	for _, k := range sessions {
		want[k] = true
	}
	sc, sargs := "", []any(nil)
	if len(sessions) <= maxSessionFilter {
		sc, sargs = sessionsIn("x", sessions)
	}
	err := s.eachFile(days, KindHTTP, func(_ string, f *dayFile) error {
		w, args := tsCond("x", from, to)
		rows, err := f.db.Query(`SELECT se.s, g.conv, g.model, g.n, g.i, g.o, g.fl, g.c FROM (
			SELECT x.session, IFNULL(x.conversation_id,'') AS conv, IFNULL(x.model,'') AS model, COUNT(*) AS n,
				SUM(x.input_tokens) AS i, SUM(x.output_tokens) AS o, SUM(IFNULL(x.flag_level,0) > 0) AS fl,
				IFNULL(SUM(x.cache_read_tokens),0) AS c
			FROM events_http_dissected x`+and(w, sc)+` GROUP BY x.session, 2, 3) g JOIN strs se ON se.id = g.session`,
			append(args, sargs...)...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var sess, conv, model string
			var n, in, out, fl, cached int64
			if err := rows.Scan(&sess, &conv, &model, &n, &in, &out, &fl, &cached); err != nil {
				return err
			}
			if !want[sess] {
				continue
			}
			l := st.llm[sess]
			if l == nil {
				l = &llmAgg{convs: map[string]bool{}, models: map[string]bool{}}
				st.llm[sess] = l
			}
			l.calls += n
			l.in += in
			l.cached += cached
			l.out += out
			l.flagged += fl
			if conv != "" {
				l.convs[conv] = true
			}
			if model != "" {
				l.models[model] = true
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	for _, k := range []struct{ kind, table string }{{KindNet, "events_net"}, {KindFs, "events_fs"}} {
		err := s.eachFile(days, k.kind, func(_ string, f *dayFile) error {
			ids, err := denyIDs(f)
			if err != nil || len(ids) == 0 {
				return err
			}
			w, args := tsCond("e", from, to)
			sc, sargs := "", []any(nil)
			if len(sessions) <= maxSessionFilter {
				sc, sargs = sessionsIn("e", sessions)
			}
			args = append(append(args, ids...), sargs...)
			rows, err := f.db.Query(`SELECT se.s, g.n FROM (SELECT e.session, COUNT(*) AS n FROM `+k.table+` e`+
				and(w, "e.result IN "+inList(len(ids)), sc)+` GROUP BY e.session) g JOIN strs se ON se.id = g.session`, args...)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var sess string
				var n int64
				if err := rows.Scan(&sess, &n); err != nil {
					return err
				}
				if want[sess] {
					st.flags[sess] += n
				}
			}
			return rows.Err()
		})
		if err != nil {
			return nil, err
		}
	}
	err = s.eachFile(days, KindHTTP, func(_ string, f *dayFile) error {
		w, args := tsCond("h", from, to)
		sc, sargs := "", []any(nil)
		if len(sessions) <= maxSessionFilter {
			sc, sargs = sessionsIn("h", sessions)
		}
		rows, err := f.db.Query(`SELECT se.s, g.n FROM (SELECT h.session, COUNT(*) AS n FROM events_http h`+
			and(w, "h.plain_secret = 1", sc)+` GROUP BY h.session) g JOIN strs se ON se.id = g.session`, append(args, sargs...)...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var sess string
			var n int64
			if err := rows.Scan(&sess, &n); err != nil {
				return err
			}
			if want[sess] {
				st.flags[sess] += n
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	// not_pq flags.
	ignored := s.pqIgnoredJSON()
	err = s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		w, args := tsCond("t", from, to)
		sc, sargs := "", []any(nil)
		if len(sessions) <= maxSessionFilter {
			sc, sargs = sessionsIn("t", sessions)
		}
		// One per process, host and posture (notPQFlagsSQL's rule).
		rows, err := f.db.Query(`SELECT se.s, COUNT(*) FROM (SELECT t.session FROM net_tls t`+
			and(notPQCond, w, sc)+` GROUP BY t.session, t.domain, t.posture) g JOIN strs se ON se.id = g.session GROUP BY g.session`,
			append(append([]any{ignored}, args...), sargs...)...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var sess string
			var n int64
			if err := rows.Scan(&sess, &n); err != nil {
				return err
			}
			if want[sess] {
				st.flags[sess] += n
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	if err := s.distinctFiles(days, from, to, sessions, want, "e.op IN "+changeOpsSQL, st.changed); err != nil {
		return nil, err
	}
	if check, _ := s.scopeSettings(); check {
		if err := s.distinctTargets(days, from, to, sessions, want, st.targets); err != nil {
			return nil, err
		}
	}
	err = s.distinctFiles(days, from, to, sessions, want,
		"e.sensitive = 1 AND IFNULL(e.is_dir,0) = 0 AND e.op NOT IN "+changeOpsSQL, st.sensReads)
	if err != nil {
		return nil, err
	}
	return st, nil
}

// distinctFiles adds the distinct paths each of sessions touched in the
// range by the fs events matching cond (not /dev), with the newest time.
func (s *Store) distinctFiles(days []string, from, to int64, sessions []string, want map[string]bool, cond string, out map[string]map[string]int64) error {
	return s.eachFile(days, KindFs, func(_ string, f *dayFile) error {
		w, args := tsCond("e", from, to)
		sc, sargs := "", []any(nil)
		if len(sessions) <= maxSessionFilter {
			sc, sargs = sessionsIn("e", sessions)
		}
		rows, err := f.db.Query(`SELECT se.s, d.s || g.name, g.ts FROM (SELECT e.session, e.dir, e.name, MAX(e.ts) AS ts FROM events_fs e`+
			and(w, cond, sc)+` GROUP BY e.session, e.dir, e.name) g JOIN strs se ON se.id = g.session JOIN strs d ON d.id = g.dir`,
			append(args, sargs...)...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var sess, path string
			var ts int64
			if err := rows.Scan(&sess, &path, &ts); err != nil {
				return err
			}
			if !want[sess] || agents.IgnoredChange(path) {
				continue
			}
			m := out[sess]
			if m == nil {
				m = map[string]int64{}
				out[sess] = m
			}
			m[path] = max(m[path], ts)
		}
		return rows.Err()
	})
}

// Sensitive reads as flags: reads of sensitive files by the
// agent process itself (its file tools) or by the commands it ran for the
// user and their children; not by the agent's own helpers (Claude Code's
// keychain lookups through security), not the agent's own files, and not
// files that hold no secret (known_hosts, public keys).

// flaggedReads are the tree's sensitive-read flags, one per file (the
// newest read).
func (s *Store) flaggedReads(t *sessTree, st *treeStats) []SessionFlag {
	if t.flaggedOf != st || st == nil {
		t.flagged, t.flaggedOf = s.flaggedReadsOf(t, st), st
	}
	return t.flagged
}

func (s *Store) flaggedReadsOf(t *sessTree, st *treeStats) []SessionFlag {
	if len(st.sensReads) == 0 {
		return nil
	}
	set := s.agents()
	eligible := s.readEligible(t)
	byPath := map[string]SessionFlag{}
	for k, paths := range st.sensReads {
		if !eligible(k) {
			continue
		}
		for path, ts := range paths {
			if notSecret(path) || set.IsOwnPath(t.root.Agent, path) {
				continue
			}
			if o, ok := byPath[path]; !ok || ts > o.TS {
				byPath[path] = SessionFlag{TS: ts, Kind: FlagSensitiveRead, Session: k, Detail: path}
			}
		}
	}
	out := make([]SessionFlag, 0, len(byPath))
	for _, f := range byPath {
		n := t.members[f.Session]
		f.Name, f.PID = procName(n), n.PID
		if f.PID == 0 {
			f.PID = sessionPID(f.Session)
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TS != out[j].TS {
			return out[i].TS > out[j].TS
		}
		return out[i].Detail < out[j].Detail
	})
	return out
}

// readEligible reports whether a tree member's sensitive reads are flags:
// the agent process itself, a command it ran for the user, or a process
// below such a command (not below the agent's other helpers).
func (s *Store) readEligible(t *sessTree) func(session string) bool {
	set := s.agents()
	root := t.root.Session
	elig := map[string]bool{}
	var eligible func(k string, depth int) bool
	eligible = func(k string, depth int) bool {
		if v, ok := elig[k]; ok {
			return v
		}
		m := t.members[k]
		v := false
		switch {
		case k == root:
			v = true
		case m == nil || depth > len(t.members):
		case set.IsCommand(t.root.Agent, t.info(k, m), startedByAgent(t.members, root, m)):
			v = true
		case m.ParentSession != "" && m.ParentSession != k:
			v = m.ParentSession != root && eligible(m.ParentSession, depth+1)
		}
		elig[k] = v
		return v
	}
	return func(k string) bool { return t.members[k] != nil && eligible(k, 0) }
}

// notSecret: sensitive-listed files that are no signal as a read: files
// that hold no secret (known_hosts, public keys), and macOS keychains, which
// the Security framework opens inside any process (TLS trust, keychain
// lookups) — seen on every Claude Code session.
func notSecret(path string) bool {
	b := baseName(path)
	return strings.HasPrefix(b, "known_hosts") || strings.HasSuffix(b, ".pub") || b == "authorized_keys" ||
		strings.Contains(path, "/Library/Keychains/")
}

// sessionKeys are the session sort columns; the bool is "descending by
// default".
var sessionKeys = map[string]struct {
	cmp  func(a, b *SessionRow) int
	desc bool
}{
	"started":   {func(a, b *SessionRow) int { return cmpInt(a.Started, b.Started) }, true},
	"lasted":    {func(a, b *SessionRow) int { return cmpInt(a.LastedMs, b.LastedMs) }, true},
	"commands":  {func(a, b *SessionRow) int { return cmpInt(a.Commands, b.Commands) }, true},
	"processes": {func(a, b *SessionRow) int { return cmpInt(a.Processes, b.Processes) }, true},
	"changes":   {func(a, b *SessionRow) int { return cmpInt(a.Changes, b.Changes) }, true},
	"sensitive": {func(a, b *SessionRow) int { return cmpInt(a.Sensitive, b.Sensitive) }, true},
	"hosts":     {func(a, b *SessionRow) int { return cmpInt(a.Hosts, b.Hosts) }, true},
	"bytes_out": {func(a, b *SessionRow) int { return cmpInt(a.BytesOut, b.BytesOut) }, true},
	"llm_calls": {func(a, b *SessionRow) int { return cmpInt(a.LLMCalls, b.LLMCalls) }, true},
	"tokens": {func(a, b *SessionRow) int {
		return cmpInt(a.InputTokens+a.OutputTokens, b.InputTokens+b.OutputTokens)
	}, true},
	"flags": {func(a, b *SessionRow) int { return cmpInt(a.Flags, b.Flags) }, true},
	"name": {func(a, b *SessionRow) int {
		if c := strings.Compare(strings.ToLower(a.AgentName), strings.ToLower(b.AgentName)); c != 0 {
			return c
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	}, false},
}

// ErrBadState is returned for an unknown state filter.
var ErrBadState = fmt.Errorf("store: state must be running or ended: %w", ErrBadSort)

func (r *SessionRow) matches(q string, pid int) bool {
	if pid > 0 && r.PID == pid {
		return true
	}
	for _, f := range []string{r.AgentName, r.Name, r.Path, strings.Join(r.Args, " "), r.Folder} {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

// Sessions lists the agent sessions whose life overlaps the range, sorted
// (default: started, newest first), with the total count before paging and
// the number of running ones in the filtered result.
func (s *Store) Sessions(q SessionQuery) (rows []SessionRow, total, running int, err error) {
	if q.Sort == "" {
		q.Sort = "started"
	}
	key, ok := sessionKeys[q.Sort]
	if !ok {
		return nil, 0, 0, ErrBadSort
	}
	desc, err := order(q.Order, key.desc)
	if err != nil {
		return nil, 0, 0, err
	}
	if q.State != "" && q.State != StateRunning && q.State != StateEnded {
		return nil, 0, 0, ErrBadState
	}
	a, days, err := s.activity(q.From, q.To, actOpts{ctx: q.Ctx})
	if err != nil {
		return nil, 0, 0, err
	}
	trees, _, err := s.sessionTrees(q, a, days)
	if err != nil {
		return nil, 0, 0, err
	}
	needle := strings.ToLower(strings.TrimSpace(q.Q))
	pid, _ := strconv.Atoi(needle)
	rows = make([]SessionRow, 0, len(trees))
	for _, t := range trees {
		r := t.row
		if q.State != "" && r.State != q.State {
			continue
		}
		if needle != "" && !r.matches(needle, pid) {
			continue
		}
		if r.State == StateRunning {
			running++
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		x, y := &rows[i], &rows[j]
		if c := key.cmp(x, y); c != 0 {
			return (c > 0) == desc
		}
		if c := cmpInt(x.Started, y.Started); c != 0 {
			return c > 0
		}
		return x.Session < y.Session
	})
	return pageOf(rows, q.ListQuery), len(rows), running, nil
}

// Session returns one agent session with its tree and activity in the
// range; ErrNotFound when session is not an agent session's root.
func (s *Store) Session(session string, q SessionQuery) (*SessionDetail, error) {
	t, days, exits, err := s.loadTree(session, q.From, q.To)
	if err != nil {
		return nil, err
	}
	root, nodes := t.root, t.members
	sessions := keys(nodes)
	a, _, err := s.activity(q.From, q.To, actOpts{sessions: sessions, ctx: q.Ctx})
	if err != nil {
		return nil, err
	}
	st, err := s.treeStats(days, q.From, q.To, sessions)
	if err != nil {
		return nil, err
	}
	s.computeRow(t, q, a, st, q.now())
	d := &SessionDetail{
		Row:  t.row,
		Info: ProcessIdentity{PPID: root.PPID, UID: root.UID, Hash: root.Hash, Started: root.Started, TS: root.TS},
	}
	set := s.agents()
	d.Tree, d.TreeTruncated = buildTree(t, exits, a, q.From, q.To, func(n *procNode) (bool, int64) {
		cmd := n.Session != session && set.IsCommand(root.Agent, n.ProcRow, startedByAgent(t.members, session, n))
		var files int64
		for path := range st.changed[n.Session] {
			if !set.IsOwnPath(root.Agent, path) {
				files++
			}
		}
		return cmd, files
	})
	d.Hosts = treeHosts(a, nodes)
	changes, err := s.treeFs(days, nodes, q.From, q.To, "e.op IN "+changeOpsSQL, detailChangesScan)
	if err != nil {
		return nil, err
	}
	d.Changes = SessionChanges{Files: []SessionFsItem{}, Own: []SessionFsItem{}}
	for _, it := range changes {
		switch {
		case agents.IgnoredChange(it.Path):
		case set.IsOwnPath(root.Agent, it.Path):
			if len(d.Changes.Own) < DetailFsMax {
				d.Changes.Own = append(d.Changes.Own, it)
			}
		case len(d.Changes.Files) < DetailFsMax:
			d.Changes.Files = append(d.Changes.Files, it)
		}
	}
	if d.Sensitive, err = s.treeFs(days, nodes, q.From, q.To, "e.sensitive = 1", DetailFsMax); err != nil {
		return nil, err
	}
	if d.Conversations, err = s.treeConversations(days, sessions, session, q.From, q.To); err != nil {
		return nil, err
	}
	if d.Services, d.Clients, err = s.treeLinks(days, nodes, q.From, q.To); err != nil {
		return nil, err
	}
	if d.Flags, err = s.treeFlags(days, nodes, q.From, q.To); err != nil {
		return nil, err
	}
	d.Flags = append(d.Flags, s.flaggedReads(t, st)...)
	outside := s.outsideFlags(t, st)
	d.Scope = s.treeScope(t).folders
	d.Outside = append([]SessionFlag{}, outside[:min(len(outside), DetailFsMax)]...)
	d.Flags = mergeOutside(d.Flags, outside, DetailFlagsMax)
	return d, nil
}

// loadTree reads one agent session's tree: the root (in the range's days,
// earlier days, or later ones), its members from the root's day to the
// range's end, and every member's exit. days are the range's day files.
// ErrNotFound when session is not an agent session's root.
func (s *Store) loadTree(session string, from, to int64) (t *sessTree, days []string, exits map[string]int64, err error) {
	if session == "" {
		return nil, nil, nil, ErrNotFound
	}
	if days, err = s.dayRange(Query{From: from, To: to}); err != nil {
		return nil, nil, nil, err
	}
	// The root: in the range's days, earlier days, or later ones.
	ids, err := s.identityNodes(days, []string{session})
	if err != nil {
		return nil, nil, nil, err
	}
	root, ok := ids[session]
	if !ok && len(days) > 0 {
		later, err := s.daysFrom(s.dayShift(days[0], 1))
		if err != nil {
			return nil, nil, nil, err
		}
		if ids, err = s.identityNodes(later, []string{session}); err != nil {
			return nil, nil, nil, err
		}
		root, ok = ids[session]
	}
	if !ok || root.Root != session {
		return nil, nil, nil, ErrNotFound
	}
	// The members: from the root's day (one day before: zone changes) to
	// the range's end.
	firstDay := s.dayShift(s.DayOf(root.TS), -1)
	treeDays, err := s.daysFrom(firstDay)
	if err != nil {
		return nil, nil, nil, err
	}
	if to > 0 {
		last := s.DayOf(to + dayPad)
		kept := treeDays[:0]
		for _, d := range treeDays {
			if d <= last {
				kept = append(kept, d)
			}
		}
		treeDays = kept
	}
	nodes := map[string]*procNode{}
	if err := s.rootedNodes(treeDays, "root = ?", []any{session}, nodes); err != nil {
		return nil, nil, nil, err
	}
	if nodes[session] == nil {
		nodes[session] = &root
	}
	t = &sessTree{root: *nodes[session], members: nodes}
	exitDays, err := s.daysFrom(firstDay)
	if err != nil {
		return nil, nil, nil, err
	}
	exits, inferred := map[string]int64{}, map[string]bool{}
	if err := s.exitsOf(exitDays, keys(nodes), exits, inferred); err != nil {
		return nil, nil, nil, err
	}
	t.exit, t.inferred = exits[session], inferred
	return t, days, exits, nil
}

// procName is a node's display name.
func procName(n *procNode) string {
	switch {
	case n == nil:
		return ""
	case n.Path != "":
		return baseName(n.Path)
	case len(n.Args) > 0:
		return baseName(n.Args[0])
	}
	return baseName(n.Exe)
}

// buildTree lists the tree's processes whose life overlaps the range (and
// their ancestors), in pre-order with children by start time, at most
// DetailTreeMax.
func buildTree(t *sessTree, exits map[string]int64, a *activity, from, to int64, about func(*procNode) (command bool, changes int64)) ([]SessionProc, bool) {
	rootID := t.root.Session
	parentOf := func(n *procNode) string {
		p := n.ParentSession
		if n.Session == rootID {
			return ""
		}
		if _, ok := t.members[p]; !ok || p == n.Session {
			return rootID // the parent has no row in the tree: under the root
		}
		return p
	}
	keep := map[string]bool{rootID: true}
	for k, n := range t.members {
		e := exits[k]
		if (to > 0 && n.TS >= to) || (from > 0 && e > 0 && e < from) {
			continue
		}
		for c, depth := k, 0; c != "" && !keep[c] && depth < len(t.members); depth++ {
			keep[c] = true
			c = parentOf(t.members[c])
		}
	}
	children := map[string][]*procNode{}
	for k := range keep {
		if k == rootID {
			continue
		}
		n := t.members[k]
		p := parentOf(n)
		children[p] = append(children[p], n)
	}
	for _, c := range children {
		sort.Slice(c, func(i, j int) bool {
			if c[i].TS != c[j].TS {
				return c[i].TS < c[j].TS
			}
			return c[i].Session < c[j].Session
		})
	}
	out := []SessionProc{}
	type item struct {
		n     *procNode
		depth int
	}
	stack := []item{{t.members[rootID], 0}}
	seen := map[string]bool{}
	truncated := false
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[it.n.Session] {
			continue
		}
		seen[it.n.Session] = true
		if len(out) >= DetailTreeMax {
			truncated = true
			break
		}
		n := it.n
		sp := SessionProc{
			Session: n.Session, ParentSession: n.ParentSession, Depth: it.depth, PID: n.PID, Name: procName(n), Path: n.Path,
			Args: n.Args, Cwd: n.Cwd, Started: n.TS, Ended: exits[n.Session], EndedInferred: t.inferred[n.Session],
		}
		if sp.Args == nil {
			sp.Args = []string{}
		}
		if sp.PID == 0 {
			sp.PID = sessionPID(n.Session)
		}
		if p := a.procs[n.Session]; p != nil {
			sp.Flows, sp.Sensitive, sp.BytesOut = p.flows, p.sensitive, p.bytesOut
		}
		sp.Command, sp.Changes = about(n)
		out = append(out, sp)
		c := children[n.Session]
		for i := len(c) - 1; i >= 0; i-- {
			stack = append(stack, item{c[i], it.depth + 1})
		}
	}
	return out, truncated
}

// treeHosts are the hosts of the tree's sessions, most flows first.
func treeHosts(a *activity, nodes map[string]*procNode) []ProcessHost {
	byHost := map[string]*ProcessHost{}
	for k, g := range a.groups {
		if nodes[k.session] == nil || k.host == "" {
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
	out := make([]ProcessHost, 0, len(byHost))
	for _, h := range byHost {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Flows != out[j].Flows {
			return out[i].Flows > out[j].Flows
		}
		return out[i].Host < out[j].Host
	})
	return out
}

// eachChunk runs fn on the session IN conditions for nodes, in chunks.
func eachChunk(alias string, nodes map[string]*procNode, fn func(cond string, args []any) error) error {
	all := keys(nodes)
	sort.Strings(all)
	for i := 0; i < len(all); i += 500 {
		c, args := sessionsIn(alias, all[i:min(i+500, len(all))])
		if err := fn(c, args); err != nil {
			return err
		}
	}
	return nil
}

// detailChangesScan bounds the change events read for a session drawer
// (split into the user's files and the agent's own afterwards).
const detailChangesScan = 4000

// treeFs lists the tree's fs events matching cond, newest first, at most
// limit.
func (s *Store) treeFs(days []string, nodes map[string]*procNode, from, to int64, cond string, limit int) ([]SessionFsItem, error) {
	out := []SessionFsItem{}
	err := s.eachFile(days, KindFs, func(_ string, f *dayFile) error {
		return eachChunk("e", nodes, func(sc string, sargs []any) error {
			w, args := tsCond("e", from, to)
			args = append(append(args, sargs...), limit)
			rows, err := f.db.Query(`SELECT e.ts, o.s, dr.s || e.name, r.s, se.s FROM events_fs e
				JOIN strs o ON o.id = e.op JOIN strs dr ON dr.id = e.dir JOIN strs r ON r.id = e.result JOIN strs se ON se.id = e.session`+
				and(w, sc, cond)+` ORDER BY e.ts DESC, e.id DESC LIMIT ?`, args...)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var it SessionFsItem
				if err := rows.Scan(&it.TS, &it.Op, &it.Path, &it.Result, &it.Session); err != nil {
					return err
				}
				n := nodes[it.Session]
				it.Name = procName(n)
				if n != nil {
					it.PID = n.PID
				}
				if it.PID == 0 {
					it.PID = sessionPID(it.Session)
				}
				out = append(out, it)
			}
			return rows.Err()
		})
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS > out[j].TS })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, err
}

// treeLinks are the tree's client links in the range: the services that
// sent its LLM calls, and the processes whose LLM calls its services sent.
func (s *Store) treeLinks(days []string, nodes map[string]*procNode, from, to int64) (services, clients []SessionLink, err error) {
	sent, got := map[string]int64{}, map[string]int64{}
	err = s.eachFile(days, KindHTTP, func(_ string, f *dayFile) error {
		return eachChunk("x", nodes, func(sc string, sargs []any) error {
			w, args := tsCond("x", from, to)
			for _, q := range []struct {
				sql string
				n   map[string]int64
			}{
				{`SELECT v.s, COUNT(*) FROM events_http_dissected x JOIN strs v ON v.id = x.via_session` + and(w, sc) + ` GROUP BY 1`, sent},
				// A service of the tree: sc on via_session; the rows are another session's.
				{`SELECT se.s, COUNT(*) FROM events_http_dissected x JOIN strs se ON se.id = x.session` +
					and(w, strings.Replace(sc, "x.session", "x.via_session", 1)) + ` GROUP BY 1`, got},
			} {
				if err := func() error {
					rows, err := f.db.Query(q.sql, append(append([]any{}, args...), sargs...)...)
					if err != nil {
						return err
					}
					defer func() { _ = rows.Close() }()
					for rows.Next() {
						var sess string
						var n int64
						if err := rows.Scan(&sess, &n); err != nil {
							return err
						}
						q.n[sess] += n
					}
					return rows.Err()
				}(); err != nil {
					return err
				}
			}
			return nil
		})
	})
	if err != nil || len(sent)+len(got) == 0 {
		return []SessionLink{}, []SessionLink{}, err
	}
	var all []string
	for k := range sent {
		all = append(all, k)
	}
	for k := range got {
		all = append(all, k)
	}
	ids, err := s.identityNodes(days, all)
	if err != nil {
		return nil, nil, err
	}
	list := func(m map[string]int64) []SessionLink {
		out := make([]SessionLink, 0, len(m))
		for k, n := range m {
			l := SessionLink{Session: k, PID: sessionPID(k), Calls: n}
			if id, ok := ids[k]; ok {
				l.AgentSession, l.Name = id.Root, baseName(id.Path)
			}
			out = append(out, l)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Calls != out[j].Calls {
				return out[i].Calls > out[j].Calls
			}
			return out[i].Session < out[j].Session
		})
		return out
	}
	return list(sent), list(got), nil
}

// treeConversations are the conversations of the tree's LLM calls in the
// range, most recent first.
func (s *Store) treeConversations(days, sessions []string, root string, from, to int64) ([]ConversationSummary, error) {
	byID := map[string]*ConversationSummary{}
	nodes := make(map[string]*procNode, len(sessions))
	for _, k := range sessions {
		nodes[k] = nil
	}
	err := s.eachFile(days, KindHTTP, func(_ string, f *dayFile) error {
		return eachChunk("x", nodes, func(sc string, sargs []any) error {
			w, args := tsCond("x", from, to)
			rows, err := f.db.Query(`SELECT x.conversation_id, IFNULL(MAX(x.provider),''), IFNULL(MAX(x.model),''),
				MIN(x.ts), MAX(x.ts), COUNT(*), SUM(x.input_tokens), SUM(x.output_tokens), MAX(x.flag_level),
				IFNULL(SUM(x.cache_read_tokens),0), IFNULL(SUM(x.cache_write_tokens),0)
				FROM events_http_dissected x`+and(w, sc, "x.conversation_id IS NOT NULL")+
				` GROUP BY x.conversation_id`, append(args, sargs...)...)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var c ConversationSummary
				if err := rows.Scan(&c.ConversationID, &c.Provider, &c.Model, &c.First, &c.Last, &c.Calls,
					&c.InputTokens, &c.OutputTokens, &c.MaxFlagLevel, &c.CacheReadTokens, &c.CacheWriteTokens); err != nil {
					return err
				}
				c.AgentSession = root
				mergeConversation(byID, c)
			}
			return rows.Err()
		})
	})
	out := make([]ConversationSummary, 0, len(byID))
	for _, c := range byID {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	return out, err
}

// mergeConversation adds one day's part of a conversation.
func mergeConversation(byID map[string]*ConversationSummary, c ConversationSummary) {
	o := byID[c.ConversationID]
	if o == nil {
		byID[c.ConversationID] = &c
		return
	}
	o.First = min(o.First, c.First)
	o.Last = max(o.Last, c.Last)
	o.Calls += c.Calls
	o.InputTokens += c.InputTokens
	o.OutputTokens += c.OutputTokens
	o.CacheReadTokens += c.CacheReadTokens
	o.CacheWriteTokens += c.CacheWriteTokens
	o.MaxFlagLevel = max(o.MaxFlagLevel, c.MaxFlagLevel)
}

// treeFlags lists the tree's denied operations and flagged LLM calls,
// newest first, at most DetailFlagsMax.
func (s *Store) treeFlags(days []string, nodes map[string]*procNode, from, to int64) ([]SessionFlag, error) {
	out := []SessionFlag{}
	add := func(fl SessionFlag) {
		n := nodes[fl.Session]
		fl.Name = procName(n)
		if n != nil {
			fl.PID = n.PID
		}
		if fl.PID == 0 {
			fl.PID = sessionPID(fl.Session)
		}
		out = append(out, fl)
	}
	scan := func(f *dayFile, q string, args []any, row func(r *sql.Rows) error) error {
		rows, err := f.db.Query(q, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			if err := row(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	err := s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		ids, err := denyIDs(f)
		if err != nil || len(ids) == 0 {
			return err
		}
		return eachChunk("e", nodes, func(sc string, sargs []any) error {
			w, args := tsCond("e", from, to)
			args = append(append(append(args, ids...), sargs...), DetailFlagsMax)
			return scan(f, `SELECT e.ts, se.s, IFNULL(dm.s,''), IFNULL(e.dest_ip,''), IFNULL(e.dest_port,0), IFNULL(e.rule,'')
				FROM events_net e JOIN strs se ON se.id = e.session LEFT JOIN strs dm ON dm.id = e.domain`+
				and(w, "e.result IN "+inList(len(ids)), sc)+` ORDER BY e.ts DESC, e.id DESC LIMIT ?`, args, func(r *sql.Rows) error {
				fl := SessionFlag{Kind: FlagNetDeny}
				var domain, ip string
				var port int
				if err := r.Scan(&fl.TS, &fl.Session, &domain, &ip, &port, &fl.Rule); err != nil {
					return err
				}
				host := domain
				if host == "" {
					host = ip
				}
				fl.Detail = host
				if port > 0 {
					fl.Detail = joinHostPort(host, port)
				}
				add(fl)
				return nil
			})
		})
	})
	if err != nil {
		return nil, err
	}
	err = s.eachFile(days, KindFs, func(_ string, f *dayFile) error {
		ids, err := denyIDs(f)
		if err != nil || len(ids) == 0 {
			return err
		}
		return eachChunk("e", nodes, func(sc string, sargs []any) error {
			w, args := tsCond("e", from, to)
			args = append(append(append(args, ids...), sargs...), DetailFlagsMax)
			return scan(f, `SELECT e.ts, se.s, dr.s || e.name, IFNULL(e.rule,'')
				FROM events_fs e JOIN strs se ON se.id = e.session JOIN strs dr ON dr.id = e.dir`+
				and(w, "e.result IN "+inList(len(ids)), sc)+` ORDER BY e.ts DESC, e.id DESC LIMIT ?`, args, func(r *sql.Rows) error {
				fl := SessionFlag{Kind: FlagFsDeny}
				if err := r.Scan(&fl.TS, &fl.Session, &fl.Detail, &fl.Rule); err != nil {
					return err
				}
				add(fl)
				return nil
			})
		})
	})
	if err != nil {
		return nil, err
	}
	err = s.eachFile(days, KindHTTP, func(_ string, f *dayFile) error {
		return eachChunk("x", nodes, func(sc string, sargs []any) error {
			w, args := tsCond("x", from, to)
			args = append(append(args, sargs...), DetailFlagsMax)
			return scan(f, `SELECT x.ts, se.s, IFNULL(x.flag_rule_label,'') FROM events_http_dissected x JOIN strs se ON se.id = x.session`+
				and(w, "x.flag_level > 0", sc)+` ORDER BY x.ts DESC, x.id DESC LIMIT ?`, args, func(r *sql.Rows) error {
				fl := SessionFlag{Kind: FlagLLM}
				if err := r.Scan(&fl.TS, &fl.Session, &fl.Detail); err != nil {
					return err
				}
				add(fl)
				return nil
			})
		})
	})
	if err != nil {
		return nil, err
	}
	err = s.eachFile(days, KindHTTP, func(_ string, f *dayFile) error {
		return eachChunk("h", nodes, func(sc string, sargs []any) error {
			w, args := tsCond("h", from, to)
			args = append(append(args, sargs...), DetailFlagsMax)
			return scan(f, plainFlagsSQL(w, sc), args, func(r *sql.Rows) error {
				fl, err := scanPlainFlag(r)
				if err != nil {
					return err
				}
				add(fl)
				return nil
			})
		})
	})
	if err != nil {
		return nil, err
	}
	ignored := s.pqIgnoredJSON()
	err = s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		return eachChunk("t", nodes, func(sc string, sargs []any) error {
			w, args := tsCond("t", from, to)
			args = append(append(append([]any{ignored}, args...), sargs...), DetailFlagsMax)
			return scan(f, notPQFlagsSQL(w, sc), args, func(r *sql.Rows) error {
				fl, err := scanNotPQFlag(r)
				if err != nil {
					return err
				}
				add(fl)
				return nil
			})
		})
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS > out[j].TS })
	if len(out) > DetailFlagsMax {
		out = out[:DetailFlagsMax]
	}
	return out, nil
}

// plainFlagsSQL selects the plain-credential requests of
// an HTTP day file matching the conditions, newest first, LIMIT ? last.
func plainFlagsSQL(conds ...string) string {
	return `SELECT h.ts, se.s, m.s, ho.s, h.uri FROM events_http h JOIN strs se ON se.id = h.session
		JOIN strs m ON m.id = h.method JOIN strs ho ON ho.id = h.host` +
		and(append([]string{"h.plain_secret = 1"}, conds...)...) + ` ORDER BY h.ts DESC, h.id DESC LIMIT ?`
}

// scanPlainFlag reads one row of plainFlagsSQL.
func scanPlainFlag(r *sql.Rows) (SessionFlag, error) {
	fl := SessionFlag{Kind: FlagPlainCredentials}
	var method, host, uri string
	if err := r.Scan(&fl.TS, &fl.Session, &method, &host, &uri); err != nil {
		return fl, err
	}
	fl.Detail = plainDetail(method, host, uri)
	return fl, nil
}

// plainDetailMax bounds a plain-credential flag's detail (bytes).
const plainDetailMax = 160

// plainDetail is "METHOD host/path": the stored (redacted) URI without its
// query or fragment, cut to plainDetailMax.
func plainDetail(method, host, uri string) string {
	path := uri
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	// An absolute-form request target (a proxy request): keep its path.
	if rest, ok := strings.CutPrefix(path, "http://"); ok {
		path = ""
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			path = rest[i:]
		}
	}
	d := method + " " + host + path
	if len(d) > plainDetailMax {
		cut := plainDetailMax
		for cut > 0 && !utf8.RuneStart(d[cut]) {
			cut--
		}
		d = d[:cut] + "…"
	}
	return d
}

func joinHostPort(host string, port int) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}

// rootsOf returns the root of each session that has one, from the range's
// days and up to identityLookbackDays earlier days.
func (s *Store) rootsOf(days, sessions []string) (map[string]string, error) {
	nodes, err := s.identityNodes(days, sessions)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for k, n := range nodes {
		if n.Root != "" {
			out[k] = n.Root
		}
	}
	return out, nil
}
