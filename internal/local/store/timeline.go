package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
)

// Session timeline: an agent session's whole tree in time
// order, in steps. A step is one LLM call of the tree and everything until
// the next call; step 0 is what happened before the first call.

// Timeline item kinds.
const (
	ItemCommand   = "command"
	ItemExit      = "exit"
	ItemFile      = "file"
	ItemSensitive = "sensitive"
	ItemConnect   = "connect"
	ItemFlag      = "flag"
)

// Timeline fold kinds.
const (
	FoldFile    = "file"
	FoldOwn     = "own"
	FoldConnect = "connect"
)

// Timeline limits.
const (
	TimelineStepsDefault = 50
	TimelineStepsMax     = 200
	// timelineItemsMax: items listed per step (after folding).
	timelineItemsMax = 200
	// Folding: a step with more file items than this folds folders with at
	// least foldDirMin files; more connections than this to one host fold.
	foldFilesAbove   = 20
	foldDirMin       = 5
	foldConnsAbove   = 20
	promptMax        = 4000
	toolTextMax      = 2000
	timelineFlagsMax = 10000
)

// TimelineQuery selects one page of a session's timeline.
type TimelineQuery struct {
	From, To int64
	// Offset is the first step of the page (the API's after); Limit the
	// steps per page (default TimelineStepsDefault, at most
	// TimelineStepsMax).
	Offset, Limit int
	// Content unseals the page's calls (prompt, reply, tools). Without it
	// no sealed field is read.
	Content bool
}

// TimelinePage is one page of steps.
type TimelinePage struct {
	Steps      []TimelineStep `json:"steps"`
	Next       string         `json:"next,omitempty"`
	TotalSteps int            `json:"total_steps"`
	// Sealed: content was asked for but the store is locked, so the page
	// has none (the app never unlocks from a timeline read).
	Sealed bool `json:"sealed,omitempty"`
}

// TimelineStep is one LLM call and what followed it (index 0: what came
// before the first call; listed only when it has items).
type TimelineStep struct {
	Index int   `json:"index"`
	TS    int64 `json:"ts"`     // the call's time (the first item's)
	EndTS int64 `json:"end_ts"` // the last item's time (else ts)
	// Call is absent for step 0.
	Call  *TimelineCall  `json:"call,omitempty"`
	Items []TimelineItem `json:"items"` // time order, at most 200
	Folds []TimelineFold `json:"folds"` // what was folded out of items
	// More counts the items beyond the 200 listed (not folded).
	More int `json:"more"`
}

// TimelineCall is a step's LLM call. Prompt, Reply and Tools are filled
// only with TimelineQuery.Content.
type TimelineCall struct {
	Day            string `json:"day"` // the HTTP event (day, id)
	ID             int64  `json:"id"`
	Session        string `json:"session"` // the process that made the call
	PID            int    `json:"pid"`
	Name           string `json:"name"`
	Provider       string `json:"provider"`
	Model          string `json:"model"`
	ConversationID string `json:"conversation_id"`
	InputTokens    int64  `json:"input_tokens"`
	OutputTokens   int64  `json:"output_tokens"`
	// CacheReadTokens/CacheWriteTokens: the part of InputTokens the
	// provider served from, and wrote to, its prompt cache.
	CacheReadTokens  int64    `json:"cache_read_tokens"`
	CacheWriteTokens int64    `json:"cache_write_tokens"`
	ToolNames        []string `json:"tool_names"`
	FlagLevel        int      `json:"flag_level"`
	FlagRuleLabel    string   `json:"flag_rule_label"`
	// Prompt: the last user message of this call (cut at 4000 chars).
	Prompt string `json:"prompt,omitempty"`
	// Reply: the assistant text of this call's reply (cut at 4000).
	Reply string `json:"reply,omitempty"`
	// Tools: this call's tool calls; a result comes from the next call of
	// the conversation (input and result cut at 2000).
	Tools []TimelineTool `json:"tools,omitempty"`
}

// TimelineTool is one tool call of a step's reply.
type TimelineTool struct {
	Name   string `json:"name"`
	Input  string `json:"input"`
	Result string `json:"result"`
}

// TimelineItem is one thing that happened in a step.
type TimelineItem struct {
	TS      int64  `json:"ts"`
	Kind    string `json:"kind" ts:"\"command\" | \"exit\" | \"file\" | \"sensitive\" | \"connect\" | \"flag\""`
	Session string `json:"session"` // the process
	PID     int    `json:"pid"`
	Name    string `json:"name"`
	// Detail: command, the arguments joined (redacted as stored); exit, "";
	// file and sensitive, the path; connect, host:port; flag, as
	// SessionFlag.Detail.
	Detail string `json:"detail"`
	// Op: file and sensitive, the fs op; flag, the flag kind.
	Op string `json:"op,omitempty"`
	// Result: file and connect, the result when not observe (deny,
	// would_deny, deny_unenforceable).
	Result string `json:"result,omitempty"`
	// Command: a command the agent ran for the user.
	Command bool `json:"command,omitempty"`
	// Own: a file of the agent's own state.
	Own bool `json:"own,omitempty"`
}

// TimelineFold is a group of items folded out of a step.
type TimelineFold struct {
	Kind    string `json:"kind" ts:"\"file\" | \"own\" | \"connect\""`
	Count   int    `json:"count"`
	FirstTS int64  `json:"first_ts"`
	LastTS  int64  `json:"last_ts"`
	// Summary: "/Users/u/proj/dist/ (214 files)", "api.github.com (37
	// connections)".
	Summary string `json:"summary"`
}

// tlItem is an item while the timeline is built.
type tlItem struct {
	TimelineItem
	host string // connect: the host (domain, else IP)
}

// kindOrder orders items of one time.
var kindOrder = map[string]int{ItemCommand: 0, ItemFile: 1, ItemSensitive: 2, ItemConnect: 3, ItemFlag: 4, ItemExit: 5}

// tlCall is a dissected call of the tree.
type tlCall struct {
	TimelineCall
	ts         int64
	hasContent bool
	messages   int // the request's message count (dissected message_count)
}

// ErrBadCursor: an after value that is not from next.
var ErrBadCursor = errors.New("store: after is not a value from next")

// Timeline returns one page of an agent session's timeline in the range;
// ErrNotFound when session is not an agent session's root. With
// q.Content it fails with seal.ErrLocked while the key is locked.
func (s *Store) Timeline(session string, q TimelineQuery) (*TimelinePage, error) {
	if q.Offset < 0 {
		return nil, ErrBadCursor
	}
	limit := q.Limit
	if limit <= 0 {
		limit = TimelineStepsDefault
	}
	limit = min(limit, TimelineStepsMax)
	t, days, exits, err := s.loadTree(session, q.From, q.To)
	if err != nil {
		return nil, err
	}
	nodes := t.members
	calls, err := s.treeCalls(days, nodes, q.From, q.To)
	if err != nil {
		return nil, err
	}
	items, set, agent, err := s.tlBaseItems(t, days, exits, q.From, q.To)
	if err != nil {
		return nil, err
	}
	add := func(it tlItem) { items = append(items, s.tlNamed(nodes, it)) }
	// File changes are the bulk of a long session (a build writes
	// thousands): they are read only for the time before the first call
	// (whether step 0 is listed) and for the page's steps.
	changes := func(from, to int64) error {
		return s.treeFsEvents(days, nodes, from, to, fsChanges, func(ts int64, sess, op, p, result string) {
			if agents.IgnoredChange(p) {
				return
			}
			it := tlItem{TimelineItem: TimelineItem{TS: ts, Kind: ItemFile, Session: sess, Detail: p, Op: op, Own: set.IsOwnPath(agent, p)}}
			if notable(result) {
				it.Result = result
			}
			add(it)
		})
	}
	// stepStart is where step k's items start (0: the range's start).
	stepStart := func(k int) int64 {
		if k == 0 {
			return q.From
		}
		return calls[k-1].ts
	}
	// stepEnd is where step k's items end (exclusive; 0: open).
	stepEnd := func(k int) int64 {
		if k < len(calls) {
			return calls[k].ts
		}
		return q.To
	}
	if err := changes(q.From, stepEnd(0)); err != nil {
		return nil, err
	}
	stepOf := func(ts int64) int { return sort.Search(len(calls), func(i int) bool { return calls[i].ts > ts }) }
	first := 1
	for _, it := range items {
		if stepOf(it.TS) == 0 {
			first = 0
			break
		}
	}
	total := len(calls) + 1 - first
	if q.Offset > total {
		return nil, ErrBadCursor
	}
	end := min(q.Offset+limit, total)
	page := &TimelinePage{Steps: []TimelineStep{}, TotalSteps: total}
	if end < total {
		page.Next = strconv.Itoa(end)
	}
	if lo, hi := q.Offset+first, end-1+first; lo <= hi && hi >= 1 {
		// The page's changes after the first call (before it: read above).
		if err := changes(max(stepStart(max(lo, 1)), stepEnd(0)), stepEnd(hi)); err != nil {
			return nil, err
		}
	}
	// Steps: the items of each call (the latest call at or before them).
	byStep := map[int][]tlItem{}
	for _, it := range items {
		k := stepOf(it.TS)
		if k >= q.Offset+first && k < end+first {
			byStep[k] = append(byStep[k], it)
		}
	}
	for pos := q.Offset; pos < end; pos++ {
		k := pos + first
		its := byStep[k]
		sortItems(its)
		st := TimelineStep{Index: k}
		if k > 0 {
			c := calls[k-1]
			cc := c.TimelineCall
			st.Call, st.TS = &cc, c.ts
		} else {
			st.TS = its[0].TS
		}
		st.EndTS = st.TS
		if n := len(its); n > 0 {
			st.EndTS = max(st.TS, its[n-1].TS)
		}
		st.Items, st.Folds, st.More = foldStep(its, s.AgentName(agent))
		page.Steps = append(page.Steps, st)
	}
	if q.Content {
		if err := s.timelineContent(page, calls); err != nil {
			return nil, err
		}
	}
	return page, nil
}

// notable: a result worth showing (not observe or allow).
func notable(result string) bool {
	return result != "" && result != "observe" && result != "allow"
}

// foldStep folds a step's items (time order) and caps them.
func foldStep(items []tlItem, agentName string) ([]TimelineItem, []TimelineFold, int) {
	// One file item per (process, path, op, result) in a step.
	type fileKey struct{ session, path, op, result string }
	seen := map[fileKey]bool{}
	// Sensitive reads: one per path in a step.
	sens := map[string]bool{}
	var files, own int
	dirFiles := map[string]map[string]bool{}
	hostConns := map[string]int{}
	kept := items[:0:0]
	for _, it := range items {
		switch it.Kind {
		case ItemFile:
			k := fileKey{it.Session, it.Detail, it.Op, it.Result}
			if seen[k] {
				continue
			}
			seen[k] = true
			if it.Own {
				own++
				break
			}
			files++
			if it.Result == "" {
				d, _ := splitPath(it.Detail)
				if dirFiles[d] == nil {
					dirFiles[d] = map[string]bool{}
				}
				dirFiles[d][it.Detail] = true
			}
		case ItemSensitive:
			if sens[it.Detail] {
				continue
			}
			sens[it.Detail] = true
		case ItemConnect:
			hostConns[it.host]++
		}
		kept = append(kept, it)
	}
	foldDir := map[string]bool{}
	if files > foldFilesAbove {
		for d, f := range dirFiles {
			if len(f) >= foldDirMin {
				foldDir[d] = true
			}
		}
	}
	type acc struct {
		fold  TimelineFold
		paths map[string]bool
		order int
	}
	folds := map[string]*acc{}
	fold := func(key, kind string, ts int64, member string) {
		a := folds[key]
		if a == nil {
			a = &acc{fold: TimelineFold{Kind: kind, FirstTS: ts}, paths: map[string]bool{}, order: len(folds)}
			folds[key] = a
		}
		a.fold.LastTS = max(a.fold.LastTS, ts)
		a.fold.FirstTS = min(a.fold.FirstTS, ts)
		a.paths[member] = true
		a.fold.Count = len(a.paths)
	}
	out := []TimelineItem{}
	more := 0
	var ownPaths []string
	for i, it := range kept {
		switch {
		case it.Kind == ItemFile && it.Own:
			if a := folds["own"]; a == nil || !a.paths[it.Detail] {
				ownPaths = append(ownPaths, it.Detail)
			}
			fold("own", FoldOwn, it.TS, it.Detail)
			continue
		case it.Kind == ItemFile && it.Result == "" && foldDir[dirOf(it.Detail)]:
			fold("dir:"+dirOf(it.Detail), FoldFile, it.TS, it.Detail)
			continue
		case it.Kind == ItemConnect && hostConns[it.host] > foldConnsAbove:
			fold("host:"+it.host, FoldConnect, it.TS, it.Detail+"#"+strconv.Itoa(i))
			continue
		}
		if len(out) >= timelineItemsMax {
			more++
			continue
		}
		out = append(out, it.TimelineItem)
	}
	list := make([]*acc, 0, len(folds))
	for key, a := range folds {
		switch {
		case key == "own":
			name := agentName
			if name == "" {
				name = "agent"
			}
			a.fold.Summary = fmt.Sprintf("%s state: %s (%s)", name, commonDir(ownPaths), plural(a.fold.Count, "file"))
		case strings.HasPrefix(key, "dir:"):
			a.fold.Summary = fmt.Sprintf("%s (%s)", strings.TrimPrefix(key, "dir:"), plural(a.fold.Count, "file"))
		default:
			a.fold.Summary = fmt.Sprintf("%s (%s)", strings.TrimPrefix(key, "host:"), plural(a.fold.Count, "connection"))
		}
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].fold.FirstTS != list[j].fold.FirstTS {
			return list[i].fold.FirstTS < list[j].fold.FirstTS
		}
		return list[i].order < list[j].order
	})
	fs := make([]TimelineFold, len(list))
	for i, a := range list {
		fs[i] = a.fold
	}
	return out, fs, more
}

// dirOf is a path's folder with its trailing slash.
func dirOf(p string) string {
	d, _ := splitPath(p)
	return d
}

// commonDir is the longest folder (with a trailing slash) that holds every
// path.
func commonDir(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	c := dirOf(paths[0])
	for _, p := range paths[1:] {
		for !strings.HasPrefix(p, c) && c != "" {
			c = dirOf(strings.TrimSuffix(c, "/"))
		}
	}
	if c == "" {
		return "/"
	}
	return c
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

// treeCalls lists the tree's dissected calls in the range, in time order.
func (s *Store) treeCalls(days []string, nodes map[string]*procNode, from, to int64) ([]tlCall, error) {
	var out []tlCall
	err := s.eachFile(days, KindHTTP, func(day string, f *dayFile) error {
		sc, sargs := treeCond("x", nodes)
		w, args := tsCond("x", from, to)
		rows, err := f.db.Query(`SELECT x.id, x.ts, se.s, IFNULL(x.provider,''), IFNULL(x.model,''), IFNULL(x.conversation_id,''),
				IFNULL(x.input_tokens,0), IFNULL(x.output_tokens,0), IFNULL(x.tool_names,''), IFNULL(x.flag_level,0),
				IFNULL(x.flag_rule_label,''), x.content IS NOT NULL, IFNULL(x.message_count,0),
				IFNULL(x.cache_read_tokens,0), IFNULL(x.cache_write_tokens,0)
				FROM events_http_dissected x JOIN strs se ON se.id = x.session`+and(w, sc), append(args, sargs...)...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			c := tlCall{TimelineCall: TimelineCall{Day: day, ToolNames: []string{}}}
			var tools string
			if err := rows.Scan(&c.ID, &c.ts, &c.Session, &c.Provider, &c.Model, &c.ConversationID, &c.InputTokens,
				&c.OutputTokens, &tools, &c.FlagLevel, &c.FlagRuleLabel, &c.hasContent, &c.messages,
				&c.CacheReadTokens, &c.CacheWriteTokens); err != nil {
				return err
			}
			n := nodes[c.Session]
			if n == nil {
				continue
			}
			c.Name, c.PID = procName(n), n.PID
			if c.PID == 0 {
				c.PID = sessionPID(c.Session)
			}
			if tools != "" {
				c.ToolNames = strings.Split(tools, ",")
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].ts != out[j].ts {
			return out[i].ts < out[j].ts
		}
		if out[i].Day != out[j].Day {
			return out[i].Day < out[j].Day
		}
		return out[i].ID < out[j].ID
	})
	return out, err
}

// treeCond is "alias.session IN (the tree's sessions)" with the sessions
// as one JSON parameter: a day file is read once whatever the tree's size
// (chunks of IN lists read a file without a session index once per
// chunk: 11 s for a 16k-process tree on older real day files).
func treeCond(alias string, nodes map[string]*procNode) (string, []any) {
	b, _ := json.Marshal(keys(nodes))
	return alias + ".session IN (SELECT id FROM strs WHERE s IN (SELECT value FROM json_each(?)))", []any{string(b)}
}

// The fs events treeFsEvents selects.
var (
	fsChanges = "e.op IN " + changeOpsSQL
	// fsReads: sensitive files read (as treeStats' sensReads).
	fsReads = "e.sensitive = 1 AND IFNULL(e.is_dir,0) = 0 AND e.op NOT IN " + changeOpsSQL
)

// treeFsEvents calls fn for each fs event of the tree in the range that
// matches cond (fsChanges, fsReads).
func (s *Store) treeFsEvents(days []string, nodes map[string]*procNode, from, to int64, cond string,
	fn func(ts int64, session, op, path, result string),
) error {
	return s.eachFile(days, KindFs, func(_ string, f *dayFile) error {
		sc, sargs := treeCond("e", nodes)
		w, args := tsCond("e", from, to)
		rows, err := f.db.Query(`SELECT e.ts, se.s, o.s, dr.s || e.name, r.s FROM events_fs e
			JOIN strs o ON o.id = e.op JOIN strs dr ON dr.id = e.dir JOIN strs r ON r.id = e.result JOIN strs se ON se.id = e.session`+
			and(w, sc, cond), append(args, sargs...)...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var ts int64
			var sess, op, p, result string
			if err := rows.Scan(&ts, &sess, &op, &p, &result); err != nil {
				return err
			}
			fn(ts, sess, op, p, result)
		}
		return rows.Err()
	})
}

// sortItems orders a step's items: by time, then kind, process, detail
// and op.
func sortItems(items []tlItem) {
	sort.Slice(items, func(i, j int) bool {
		a, b := &items[i], &items[j]
		if a.TS != b.TS {
			return a.TS < b.TS
		}
		if kindOrder[a.Kind] != kindOrder[b.Kind] {
			return kindOrder[a.Kind] < kindOrder[b.Kind]
		}
		if a.Session != b.Session {
			return a.Session < b.Session
		}
		if a.Detail != b.Detail {
			return a.Detail < b.Detail
		}
		return a.Op < b.Op
	})
}

// tlConn is one connection of a tree.
type tlConn struct {
	session, host, result string
	port                  int
	opened                int64
}

// treeConns lists the tree's connections opened in the range: frames that
// share a conn_id are one connection (legacy close-only frames one each),
// opened at its first frame's time less its duration.
func (s *Store) treeConns(days []string, nodes map[string]*procNode, from, to int64) ([]tlConn, error) {
	byKey := map[string]*tlConn{}
	err := s.eachFile(days, KindNet, func(day string, f *dayFile) error {
		if f.rollups && !f.netSessIdx {
			// A file from before the session index: net_conns (keyed by
			// session) gives the session's connections without scanning the
			// range's frames. It has no port and no result:
			// a denied connection shows as its own flag item. Newer files
			// read the frames through the index (port and result).
			sc, sargs := treeCond("c", nodes)
			rows, err := f.db.Query(`SELECT se.s, c.conn, IFNULL(dm.s,''), IFNULL(c.ip,''), c.opened_ts
				FROM net_conns c JOIN strs se ON se.id = c.session LEFT JOIN strs dm ON dm.id = c.domain`+and(sc), sargs...)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var c tlConn
				var conn, domain, ip string
				if err := rows.Scan(&c.session, &conn, &domain, &ip, &c.opened); err != nil {
					return err
				}
				c.host = normHost(domain)
				if c.host == "" {
					c.host = ip
				}
				key := c.session + "\x00" + conn
				if strings.HasPrefix(conn, "#") {
					key = c.session + "\x00#" + day + conn
				}
				if o := byKey[key]; o != nil {
					o.opened = min(o.opened, c.opened)
					continue
				}
				byKey[key] = &c
			}
			return rows.Err()
		}
		sc, sargs := treeCond("n", nodes)
		w, args := tsCond("n", from, to)
		rows, err := f.db.Query(`SELECT se.s, IFNULL(c.conn,''), c.rid, IFNULL(dm.s,''), c.ip, c.port, c.opened, IFNULL(r.s,'')
				FROM (SELECT n.session, n.conn_id AS conn, CASE WHEN IFNULL(n.conn_id,'') = '' THEN n.id ELSE 0 END AS rid,
					MAX(NULLIF(n.domain, IFNULL((SELECT id FROM strs WHERE s = ''), -1))) AS domain,
					MAX(IFNULL(n.dest_ip,'')) AS ip, MAX(IFNULL(n.dest_port,0)) AS port,
					MIN(n.ts - CASE WHEN IFNULL(n.conn_id,'') = '' THEN 0 ELSE MAX(IFNULL(n.duration_ms,0), 0) END) AS opened,
					MAX(CASE WHEN n.result IN (SELECT id FROM strs WHERE s IN ('observe','allow','')) THEN NULL ELSE n.result END) AS res
					FROM events_net n`+and(w, sc)+` GROUP BY n.session, n.conn_id, rid) c
				JOIN strs se ON se.id = c.session LEFT JOIN strs dm ON dm.id = c.domain LEFT JOIN strs r ON r.id = c.res`,
			append(args, sargs...)...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var c tlConn
			var conn, domain, ip string
			var rid int64
			if err := rows.Scan(&c.session, &conn, &rid, &domain, &ip, &c.port, &c.opened, &c.result); err != nil {
				return err
			}
			if nodes[c.session] == nil {
				continue
			}
			c.host = normHost(domain)
			if c.host == "" {
				c.host = ip
			}
			key := c.session + "\x00" + conn
			if rid != 0 {
				key = c.session + "\x00#" + day + "#" + strconv.FormatInt(rid, 10)
			}
			if o := byKey[key]; o != nil {
				o.opened = min(o.opened, c.opened)
				if o.result == "" {
					o.result = c.result
				}
				if o.port == 0 {
					o.port = c.port
				}
				continue
			}
			byKey[key] = &c
		}
		return rows.Err()
	})
	out := make([]tlConn, 0, len(byKey))
	for _, c := range byKey {
		if c.opened < from || (to > 0 && c.opened >= to) {
			continue // opened before the range: not this timeline's
		}
		out = append(out, *c)
	}
	return out, err
}

// rangeFlagsPerKind lists the denied network and file operations, the flagged
// LLM calls, the plain-credential requests and the not_pq alerts in the range of the sessions keep accepts, newest first, at
// most limit of each kind per day file (so one kind cannot crowd out another). The deny and flag conditions select few rows, so the range
// is read without a session condition and without an SQL limit (other
// processes' denies must not crowd out the kept ones).
func (s *Store) rangeFlagsPerKind(days []string, from, to int64, sessions []string, limit int) ([]SessionFlag, error) {
	// The sessions as one json_each parameter, and the newest limit per
	// day file in SQL (every deny of every process in the
	// range was read and cut in memory).
	b, err := json.Marshal(sessions)
	if err != nil {
		return nil, err
	}
	in := func(alias string) string {
		return alias + ".session IN (SELECT id FROM strs WHERE s IN (SELECT value FROM json_each(?)))"
	}
	var out []SessionFlag
	scan := func(f *dayFile, q string, args []any, row func(fl *SessionFlag) []any) error {
		rows, err := f.db.Query(q, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var fl SessionFlag
			if err := rows.Scan(row(&fl)...); err != nil {
				return err
			}
			out = append(out, fl)
		}
		return rows.Err()
	}
	if len(sessions) == 0 {
		return out, nil
	}
	err = s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		ids, err := denyIDs(f)
		if err != nil || len(ids) == 0 {
			return err
		}
		w, args := tsCond("e", from, to)
		args = append(append(append(args, ids...), string(b)), limit)
		rows, err := f.db.Query(`SELECT e.ts, se.s, IFNULL(dm.s,''), IFNULL(e.dest_ip,''), IFNULL(e.dest_port,0), IFNULL(e.rule,'')
			FROM events_net e JOIN strs se ON se.id = e.session LEFT JOIN strs dm ON dm.id = e.domain`+
			and(w, "e.result IN "+inList(len(ids)), in("e"))+` ORDER BY e.ts DESC LIMIT ?`, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			fl := SessionFlag{Kind: FlagNetDeny}
			var domain, ip string
			var port int
			if err := rows.Scan(&fl.TS, &fl.Session, &domain, &ip, &port, &fl.Rule); err != nil {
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
			out = append(out, fl)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	err = s.eachFile(days, KindFs, func(_ string, f *dayFile) error {
		ids, err := denyIDs(f)
		if err != nil || len(ids) == 0 {
			return err
		}
		w, args := tsCond("e", from, to)
		args = append(append(append(args, ids...), string(b)), limit)
		return scan(f, `SELECT e.ts, se.s, dr.s || e.name, IFNULL(e.rule,'')
			FROM events_fs e JOIN strs se ON se.id = e.session JOIN strs dr ON dr.id = e.dir`+
			and(w, "e.result IN "+inList(len(ids)), in("e"))+` ORDER BY e.ts DESC LIMIT ?`, args,
			func(fl *SessionFlag) []any {
				fl.Kind = FlagFsDeny
				return []any{&fl.TS, &fl.Session, &fl.Detail, &fl.Rule}
			})
	})
	if err != nil {
		return nil, err
	}
	err = s.eachFile(days, KindHTTP, func(_ string, f *dayFile) error {
		w, args := tsCond("x", from, to)
		args = append(append(args, string(b)), limit)
		if err := scan(f, `SELECT x.ts, se.s, IFNULL(x.flag_rule_label,'') FROM events_http_dissected x JOIN strs se ON se.id = x.session`+
			and(w, "x.flag_level > 0", in("x"))+` ORDER BY x.ts DESC LIMIT ?`, args,
			func(fl *SessionFlag) []any {
				fl.Kind = FlagLLM
				return []any{&fl.TS, &fl.Session, &fl.Detail}
			}); err != nil {
			return err
		}
		w, args = tsCond("h", from, to)
		args = append(append(args, string(b)), limit)
		rows, err := f.db.Query(plainFlagsSQL(w, in("h")), args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			fl, err := scanPlainFlag(rows)
			if err != nil {
				return err
			}
			out = append(out, fl)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	ignored := s.pqIgnoredJSON()
	err = s.eachFile(days, KindNet, func(_ string, f *dayFile) error { // not_pq
		w, args := tsCond("t", from, to)
		args = append(append(append([]any{ignored}, args...), string(b)), limit)
		rows, err := f.db.Query(notPQFlagsSQL(w, in("t")), args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			fl, err := scanNotPQFlag(rows)
			if err != nil {
				return err
			}
			out = append(out, fl)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS > out[j].TS })
	return out, nil
}

// rangeFlags are the newest limit flags of the range (rangeFlagsPerKind,
// cut).
func (s *Store) rangeFlags(days []string, from, to int64, sessions []string, limit int) ([]SessionFlag, error) {
	out, err := s.rangeFlagsPerKind(days, from, to, sessions, limit)
	if err != nil {
		return nil, err
	}
	return out[:min(len(out), limit)], nil
}

// --- content ---------------------------------------------------------------------

// tlTurn is the part of a stored turn (internal/greyproxy/convo Turn, uncut) the
// timeline reads.
type tlTurn struct {
	Role      string `json:"role"`
	Text      string `json:"text"`
	Collapsed bool   `json:"collapsed"`
	Tools     []struct {
		Name   string `json:"name"`
		Input  string `json:"input"`
		Result string `json:"result"`
	} `json:"tools"`
}

// timelineContent fills the page's calls with their prompt, reply and tool
// calls. A tool's result is in the next call of the same conversation (the
// request that carries it), which is read too.
func (s *Store) timelineContent(page *TimelinePage, calls []tlCall) error {
	pos := map[Ref]int{}
	for i, c := range calls {
		pos[Ref{c.Day, c.ID}] = i
	}
	nextOf := continuations(calls)
	want := map[int]bool{}
	for _, st := range page.Steps {
		if st.Call == nil {
			continue
		}
		i := pos[Ref{st.Call.Day, st.Call.ID}]
		want[i] = true
		if j, ok := nextOf[i]; ok {
			want[j] = true
		}
	}
	turns := map[int][]tlTurn{}
	byDay := map[string][]int{}
	for i := range want {
		if calls[i].hasContent {
			byDay[calls[i].Day] = append(byDay[calls[i].Day], i)
		}
	}
	for day, idx := range byDay {
		f, err := s.acquire(day, KindHTTP, false)
		if err != nil {
			return err
		}
		if f == nil {
			continue
		}
		err = func() error {
			for _, i := range idx {
				var keyID string
				var blob []byte
				err := f.db.QueryRow(`SELECT IFNULL(key_id,''), content FROM events_http_dissected WHERE id = ?`, calls[i].ID).Scan(&keyID, &blob)
				if err != nil {
					return err
				}
				if len(blob) == 0 {
					continue
				}
				var dc dissectedContent
				if err := s.openJSON(keyID, blob, aad(day, KindHTTP, "events_http_dissected", calls[i].ID), &dc); err != nil {
					return err
				}
				var t []tlTurn
				if len(dc.Turns) > 0 && json.Unmarshal(dc.Turns, &t) == nil {
					turns[i] = t
				}
			}
			return nil
		}()
		s.release(f)
		if err != nil {
			return fmt.Errorf("store: %s/%s: %w", day, KindHTTP, err)
		}
	}
	for k := range page.Steps {
		c := page.Steps[k].Call
		if c == nil {
			continue
		}
		i := pos[Ref{c.Day, c.ID}]
		var results []string
		if j, ok := nextOf[i]; ok {
			results = toolResults(turns[j])
		}
		fillContent(c, turns[i], results)
	}
	return nil
}

// toolResults are the results a call's request carries for the previous
// call's tool calls (its leading user turns), in order.
func toolResults(turns []tlTurn) []string {
	var out []string
	for _, t := range turns {
		if t.Role == "assistant" {
			break
		}
		for _, tc := range t.Tools {
			if tc.Name == "" {
				out = append(out, tc.Result)
			}
		}
	}
	return out
}

// fillContent sets a call's prompt, reply and tools from its turns (the
// call's delta: the new user messages and the reply).
func fillContent(c *TimelineCall, turns []tlTurn, results []string) {
	var reply []string
	r := 0
	for _, t := range turns {
		switch t.Role {
		case "user":
			if strings.TrimSpace(t.Text) != "" && !t.Collapsed {
				c.Prompt = cutText(t.Text, promptMax)
			}
		case "assistant":
			if strings.TrimSpace(t.Text) != "" {
				reply = append(reply, t.Text)
			}
			for _, tc := range t.Tools {
				if tc.Name == "" {
					continue
				}
				res := tc.Result
				if res == "" && r < len(results) {
					res = results[r]
				}
				r++
				c.Tools = append(c.Tools, TimelineTool{Name: tc.Name, Input: cutText(tc.Input, toolTextMax), Result: cutText(res, toolTextMax)})
			}
		}
	}
	c.Reply = cutText(strings.Join(reply, "\n\n"), promptMax)
}

// cutText cuts s to n characters, marking the cut with "…".
func cutText(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	i := 0
	for k := range s {
		if i == n {
			return s[:k] + "…"
		}
		i++
	}
	return s
}

// tlNamed fills an item's process name and pid from the tree.
func (s *Store) tlNamed(nodes map[string]*procNode, it tlItem) tlItem {
	n := nodes[it.Session]
	if it.Name == "" {
		it.Name = procName(n)
	}
	if n != nil {
		it.PID = n.PID
	}
	if it.PID == 0 {
		it.PID = sessionPID(it.Session)
	}
	return it
}

// tlBaseItems collects a tree's timeline items in the range except file
// changes (the bulk, read per page): process starts and exits, sensitive
// reads by the agent or its commands, connections and flags. It also
// returns the agent set and the agent id.
func (s *Store) tlBaseItems(t *sessTree, days []string, exits map[string]int64, from, to int64) ([]tlItem, *agents.Set, string, error) {
	nodes := t.members
	in := func(ts int64) bool { return ts >= from && (to == 0 || ts < to) }
	var items []tlItem
	add := func(it tlItem) { items = append(items, s.tlNamed(nodes, it)) }
	set := s.agents()
	rootID, agent := t.root.Session, t.root.Agent
	// Process starts and exits.
	for k, m := range nodes {
		if in(m.TS) {
			byAgent := m.ParentSession == rootID
			info := t.info(k, m)
			cmd := k != rootID && (byAgent || set.HasCommands(agent)) && set.IsCommand(agent, info, byAgent)
			add(tlItem{TimelineItem: TimelineItem{TS: m.TS, Kind: ItemCommand, Session: k, Detail: strings.Join(info.Args, " "), Command: cmd}})
		}
		// An inferred exit was not seen: no exit item at a guessed time.
		if e := exits[k]; e > 0 && in(e) && !t.inferred[k] {
			add(tlItem{TimelineItem: TimelineItem{TS: e, Kind: ItemExit, Session: k}})
		}
	}
	// Sensitive reads, over the whole range: a sensitive-read flag is the
	// newest read of each file.
	reads := &treeStats{sensReads: map[string]map[string]int64{}}
	eligible := s.readEligible(t)
	err := s.treeFsEvents(days, nodes, from, to, fsReads, func(ts int64, sess, op, p, _ string) {
		if agents.IgnoredChange(p) {
			return
		}
		m := reads.sensReads[sess]
		if m == nil {
			m = map[string]int64{}
			reads.sensReads[sess] = m
		}
		m[p] = max(m[p], ts)
		if eligible(sess) && !notSecret(p) && !set.IsOwnPath(agent, p) {
			add(tlItem{TimelineItem: TimelineItem{TS: ts, Kind: ItemSensitive, Session: sess, Detail: p, Op: op}})
		}
	})
	if err != nil {
		return nil, nil, "", err
	}
	// Connections, at their opening.
	conns, err := s.treeConns(days, nodes, from, to)
	if err != nil {
		return nil, nil, "", err
	}
	for _, c := range conns {
		it := tlItem{TimelineItem: TimelineItem{TS: c.opened, Kind: ItemConnect, Session: c.session, Detail: c.host}, host: c.host}
		if c.port > 0 {
			it.Detail = joinHostPort(c.host, c.port)
		}
		if notable(c.result) {
			it.Result = c.result
		}
		add(it)
	}
	// Flags: denied operations, flagged calls, plain-credential requests,
	// sensitive reads.
	flags, err := s.rangeFlags(days, from, to, keys(nodes), timelineFlagsMax)
	if err != nil {
		return nil, nil, "", err
	}
	flags = append(flags, s.flaggedReads(t, reads)...)
	// Changes outside the session's folder, one per file.
	if s.treeScope(t).state == FolderChecked {
		chg := &treeStats{changed: map[string]map[string]int64{}, targets: map[string]map[string]int64{}}
		sessions := keys(nodes)
		want := make(map[string]bool, len(sessions))
		for _, k := range sessions {
			want[k] = true
		}
		if err := s.distinctFiles(days, from, to, sessions, want, "e.op IN "+changeOpsSQL, chg.changed); err != nil {
			return nil, nil, "", err
		}
		if err := s.distinctTargets(days, from, to, sessions, want, chg.targets); err != nil {
			return nil, nil, "", err
		}
		flags = append(flags, s.outsideFlags(t, chg)...)
	}
	for _, f := range flags {
		add(tlItem{TimelineItem: TimelineItem{TS: f.TS, Kind: ItemFlag, Session: f.Session, Detail: f.Detail, Op: f.Kind}})
	}
	return items, set, agent, nil
}

// continuationLookahead bounds the calls searched for a continuation.
const continuationLookahead = 50

// continuations maps each call (by position, calls in time order) to its
// continuation: a later call of its conversation that repeats it plus the
// reply and the tool results (at least two more messages), the closest one
// (fewest messages; the earliest of equals). Claude Code's subagents and
// helper calls share the conversation id with a short context of their
// own: the plain next call would hand their tool results to this call,
// and a subagent must not take the main thread's
// continuation. Without a message count: the next call.
func continuations(calls []tlCall) map[int]int {
	nextOf := map[int]int{}
	byConv := map[string][]int{}
	for i, c := range calls {
		if c.ConversationID != "" {
			byConv[c.ConversationID] = append(byConv[c.ConversationID], i)
		}
	}
	for _, idx := range byConv {
		for a, i := range idx {
			best := -1
			for _, j := range idx[a+1 : min(len(idx), a+1+continuationLookahead)] {
				if calls[i].messages == 0 {
					best = j
					break
				}
				if calls[j].messages >= calls[i].messages+2 && (best < 0 || calls[j].messages < calls[best].messages) {
					best = j
				}
			}
			if best >= 0 {
				nextOf[i] = best
			}
		}
	}
	return nextOf
}
