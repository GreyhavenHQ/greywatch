package store

import (
	"database/sql"
	"sort"
	"sync"

	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
)

// Client link: an LLM call that an agent's background service sent goes to
// the agent session of the program the user started.
//
// Some agents do their work in a shared background process (agents.Set
// IsService): a plain `codex` is only the screen of the Codex daemon, which
// makes the model requests of every open CLI. The daemon is not in the
// CLI's process tree, so without a link the CLI's session has no LLM calls
// and the daemon's session has the calls of every CLI.
//
// Nothing outside the agent says which CLI process a thread belongs to. The
// link uses time: the conversation id is the thread id, a UUID version 7,
// which holds the thread's creation time; a CLI makes its thread when it
// starts. So the client of a conversation is the process of the same agent
// that started just before the thread was made. A thread that is made later
// in a running CLI, or resumed, has no such process and gets no link.
//
// The rule, for a call of conversation C sent by service process S of agent
// A:
//   - the candidates are the processes that match A, are not a service, are
//     not in S's tree, and whose exec was seen from linkBefore before C's
//     creation time to linkAfter after it;
//   - the processes of one agent session count as one candidate: the
//     session's root (a CLI also starts short helpers that match), at the
//     time of its last such process;
//   - a session whose root had exited before C was made is no candidate
//     (it did not make the thread);
//   - the candidate that started last is the owner of the thread, unless
//     another started less than linkApart before it (then nothing tells
//     them apart);
//   - an owner that had exited before the call is no client, and no other
//     candidate takes its place: the thread was resumed, and nothing says
//     where.
//
// A linked call is stored with the client's session; via_session keeps the
// service that sent it. The connection and the HTTP row stay the service's.

const (
	linkBefore = 10_000 // ms
	linkAfter  = 2_000
	linkApart  = 5_000
	// linkTTL: how long a result is used before it is looked up again (in
	// row time). A missing client can be in a batch not written yet. A
	// found one can exit and the thread be resumed in another CLI: a
	// result is also bounded by the client's exit time (when the exit is
	// stored at the lookup, and by clientEnded when it is stored later),
	// so no call after the exit uses it. The thread link (threadRoots)
	// has the same bounds: a call and a command of one thread go to the
	// same session.
	linkTTL = 30_000
	// linkSenderTTL: how long a sender's identity is used once it is read
	// (what a process is does not change; the time bounds a wrong first
	// read, such as a row without its arguments yet).
	linkSenderTTL = 10 * 60_000
	// linkCacheMax bounds each cache; it is emptied when full.
	linkCacheMax = 4096
)

// clientLinks caches the lookups of one agent list (gen).
type clientLinks struct {
	mu      sync.Mutex
	gen     int64
	convs   map[linkKey]linkEntry
	senders map[string]linkSender
	// clients: the sessions that are the client of an entry of convs.
	clients map[string]bool
}

type linkKey struct{ sender, conv string }

// linkEntry is a result for the calls after from (0 = no bound) and before
// until. A client that ended at x is the client of a call at x: a miss for
// an ended owner has from = x, a found client has until = x.
type linkEntry struct {
	client      string // "" = none
	from, until int64
}

// linkSender is what is known of a process that sent a call.
type linkSender struct {
	agent, root string
	service     bool
	until       int64
}

// linkClients returns, per index of rows, the session a dissected call is
// stored with when that is not the sender's: the client of the service
// that sent it. A lookup that fails gives no link (the call stays the
// sender's); it never fails the batch.
func (s *Store) linkClients(rows []HTTPRow) map[int]string {
	var out map[int]string
	for i := range rows {
		d := rows[i].Dissected
		if d == nil || d.ConversationID == "" || rows[i].Session == "" {
			continue
		}
		if c, _ := s.clientSession(rows[i].Session, d.ConversationID, rows[i].TS); c != "" {
			if out == nil {
				out = map[int]string{}
			}
			out[i] = c
		}
	}
	return out
}

// clientSession is the client of conversation conv for a call that process
// sender sent at ts; "" when there is none. until is the row time up to
// which the result is good for a later call.
func (s *Store) clientSession(sender, conv string, ts int64) (client string, until int64) {
	made, ok := agents.ThreadTime(conv)
	if !ok || made > ts+linkAfter {
		return "", 0
	}
	set := s.agents()
	if set == nil {
		return "", 0
	}
	c := &s.links
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen := s.agentGen.Load(); c.convs == nil || c.gen != gen {
		c.gen, c.convs, c.senders, c.clients = gen, map[linkKey]linkEntry{}, map[string]linkSender{}, map[string]bool{}
	}
	k := linkKey{sender, conv}
	if e, ok := c.convs[k]; ok && ts < e.until && ts > e.until-2*linkTTL && ts > e.from {
		return e.client, e.until
	}
	snd, ok := c.senders[sender]
	if !ok || ts >= snd.until || ts <= snd.until-2*linkSenderTTL {
		snd = s.loadSender(set, sender)
		snd.until = ts + linkTTL
		if snd.agent != "" {
			snd.until = ts + linkSenderTTL
		}
		if len(c.senders) >= linkCacheMax {
			c.senders = map[string]linkSender{}
		}
		c.senders[sender] = snd
	}
	if !snd.service {
		return "", 0
	}
	client, from, exit := s.findClient(set, snd, sender, made, ts)
	until = ts + linkTTL
	if exit != 0 && exit < until {
		until = exit
	}
	if len(c.convs) >= linkCacheMax {
		c.convs, c.clients = map[linkKey]linkEntry{}, map[string]bool{}
	}
	c.convs[k] = linkEntry{client: client, from: from, until: until}
	if client != "" {
		c.clients[client] = true
	}
	return client, until
}

// clientEnded bounds the kept results of client session by its exit time
// ts: a call or a command after the exit is looked up again (and then has
// no client). It is called when an exit record is stored.
func (s *Store) clientEnded(session string, ts int64) {
	c := &s.links
	c.mu.Lock()
	if c.clients[session] {
		for k, e := range c.convs {
			if e.client == session && e.until > ts {
				e.until = ts
				c.convs[k] = e
			}
		}
	}
	c.mu.Unlock()
	s.procMu.Lock()
	if s.threadTos[session] {
		for k, r := range s.threadRoots {
			if r.to == session && r.until > ts {
				r.until = ts
				s.threadRoots[k] = r
			}
		}
	}
	s.procMu.Unlock()
}

// loadSender reads the sender's identity: its agent, its root and whether
// it is the agent's service.
func (s *Store) loadSender(set *agents.Set, sender string) linkSender {
	days, err := s.Days()
	if err != nil || len(days) == 0 {
		return linkSender{}
	}
	nodes, err := s.identityNodes(days[:1], []string{sender})
	if err != nil {
		return linkSender{}
	}
	n, ok := nodes[sender]
	if !ok || n.Agent == "" {
		return linkSender{}
	}
	return linkSender{agent: n.Agent, root: n.Root, service: set.IsService(n.Agent, n.withArgs())}
}

// findClient applies the rule to the processes of the sender's agent that
// started near the thread's creation time made. With a client, exit is the
// client's exit time when one is stored (it is after ts), else 0. Without
// one because the owner had ended, from is the owner's exit time: the
// result holds for the calls after it.
func (s *Store) findClient(set *agents.Set, snd linkSender, sender string, made, ts int64) (client string, from, exit int64) {
	from, to := made-linkBefore, made+linkAfter
	days := []string{s.DayOf(from)}
	if d := s.DayOf(to); d != days[0] {
		days = append(days, d)
	}
	// best holds each agent session's last candidate.
	best := map[string]procNode{}
	err := s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		rows, err := f.db.Query(`SELECT `+nodeCols+` FROM processes
			WHERE agent = ? AND ts >= ? AND ts <= ? AND IFNULL(started,0) = 1`, snd.agent, from, to)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			n, err := scanNode(rows)
			if err != nil {
				return err
			}
			root := n.Root
			if root == "" {
				root = n.Session
			}
			if n.Session == sender || (snd.root != "" && root == snd.root) || set.IsService(snd.agent, n.ProcRow) {
				continue
			}
			if o, ok := best[root]; !ok || n.TS > o.TS || (n.TS == o.TS && n.Session > o.Session) {
				best[root] = n
			}
		}
		return rows.Err()
	})
	if err != nil || len(best) == 0 {
		return "", 0, 0
	}
	// One candidate per agent session: the session's root, at the time of
	// its last process in the window. A session whose root had exited
	// before the thread was made is none (a program that an exec replaced,
	// a run that ended before).
	type cand struct {
		root     string
		ts, exit int64
	}
	cands := make([]cand, 0, len(best))
	for root, n := range best {
		if x := s.exitTime(root, n.TS); x == 0 || x >= made {
			cands = append(cands, cand{root, n.TS, x})
		}
	}
	if len(cands) == 0 {
		return "", 0, 0
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].ts != cands[j].ts {
			return cands[i].ts > cands[j].ts
		}
		return cands[i].root > cands[j].root
	})
	if len(cands) > 1 && cands[0].ts-cands[1].ts < linkApart {
		return "", 0, 0
	}
	// The owner is cands[0], also when it has ended: a candidate that
	// started before it does not get the thread then.
	if x := cands[0].exit; x != 0 && x < ts {
		return "", x, 0
	}
	return cands[0].root, 0, cands[0].exit
}

// exitTime is the time of session's exit record, 0 when it has none
// (session started at started). An exit is in the day file of its time.
func (s *Store) exitTime(session string, started int64) int64 {
	all, err := s.Days()
	if err != nil {
		return 0
	}
	first := s.DayOf(started)
	var days []string
	for _, d := range all {
		if d >= first {
			days = append(days, d)
		}
	}
	var exit int64
	_ = s.eachFile(days, KindNet, func(_ string, f *dayFile) error {
		var x sql.NullInt64
		if err := f.db.QueryRow(`SELECT MIN(ts) FROM proc_exits WHERE session = ?`, session).Scan(&x); err != nil {
			return err
		}
		if x.Valid && (exit == 0 || x.Int64 < exit) {
			exit = x.Int64
		}
		return nil
	})
	return exit
}
