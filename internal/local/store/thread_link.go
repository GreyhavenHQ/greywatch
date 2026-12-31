package store

import (
	"database/sql"
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
)

// Thread link: a tool command that an agent's background service ran goes
// to the agent session of the program the user started.
//
// The service (client_link.go) runs the commands of every open CLI as its
// own children, so they are in the service's tree. An agent that sets
// procinfo.ThreadEnv on each command says which thread a command is for:
// the row's Thread is the conversation id. The client of that thread is
// found as for an LLM call (clientSession), and the row gets the root of
// the client's session; the rows below it follow (propagateRoots). The
// row's parent stays the service: the session's tree shows it under the
// root (buildTree), and it counts as a command the agent started
// (startedByAgent).
//
// A thread without a client (made later in a running CLI, or resumed, or
// whose client has ended) is not moved: its commands stay in the service's
// session.
//
// A thread row whose parent's row comes later has no root when it is
// written; it gets the service's root when the parent's root goes down the
// tree (propagateRoots), and relinkThreads then looks at it again.

// threadKey: the rows of thread in the tree of root.
type threadKey struct{ root, thread string }

// threadRoot is where the rows of a threadKey go, for rows before until
// (row time, as for an LLM call: clientSession gives it, and clientEnded
// bounds it by the client's exit).
type threadRoot struct {
	to    string
	until int64
}

func (r threadRoot) fresh(ts int64) bool {
	return r.to != "" && ts < r.until && ts > r.until-2*linkTTL
}

// threadCacheMax bounds threadRoots and svcAbove; each is emptied when full.
const threadCacheMax = 1 << 14

// serviceDepth bounds the walk from a command up to the service.
const serviceDepth = 16

// linkThreads moves pending (thread rows that writeProcs stored with the
// root of their parent) to the session of their thread's
// client, and returns the root changes for the rows below them. A lookup
// that fails moves nothing; it never fails the batch. Caller holds procMu.
func (s *Store) linkThreads(set *agents.Set, pending []ProcRow) []rootChange {
	if len(pending) == 0 || set == nil {
		return nil
	}
	var changes []rootChange
	for _, p := range pending {
		root := s.rootCache[p.Session]
		if root == "" || root == p.Session {
			continue
		}
		k := threadKey{root, p.Thread}
		to := ""
		if r := s.threadRoots[k]; r.fresh(p.TS) {
			to = r.to
		}
		if to == "" {
			svc := s.serviceAbove(set, p.ParentSession)
			if svc == "" {
				continue
			}
			client, until := s.clientSession(svc, p.Thread, p.TS)
			if client == "" {
				continue
			}
			if to = s.rootOf(client); to == "" || to == root {
				continue
			}
			if len(s.threadRoots) >= threadCacheMax {
				s.threadRoots, s.threadTos = map[threadKey]threadRoot{}, map[string]bool{}
			}
			s.threadRoots[k] = threadRoot{to, until}
			s.threadTos[to] = true
		}
		day := s.DayOf(p.TS)
		err := s.inTx(day, KindNet, func(_ *dayFile, tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE processes SET root = ? WHERE session = ?`, to, p.Session)
			return err
		})
		if err != nil {
			continue
		}
		s.cacheRoot(p.Session, to)
		s.trees.mark(day, []string{p.Session})
		changes = append(changes, rootChange{day, p.Session, to})
	}
	return changes
}

// relinkThreads applies linkThreads to the thread rows among moved (rows
// that got a root from a row above them), and returns the root changes for
// the rows below them. Caller holds procMu.
func (s *Store) relinkThreads(set *agents.Set, moved []rootChange) []rootChange {
	if len(moved) == 0 || set == nil {
		return nil
	}
	byDay := map[string][]string{}
	for _, m := range moved {
		byDay[m.day] = append(byDay[m.day], m.session)
	}
	var rows []ProcRow
	for day, sessions := range byDay {
		_ = s.eachFile([]string{day}, KindNet, func(_ string, f *dayFile) error {
			for i := 0; i < len(sessions); i += 500 {
				chunk := sessions[i:min(i+500, len(sessions))]
				args := make([]any, len(chunk))
				for j, c := range chunk {
					args[j] = c
				}
				err := func() error {
					q, err := f.db.Query(`SELECT session, ts, IFNULL(parent_session,''), thread FROM processes
						WHERE IFNULL(thread,'') <> '' AND session IN (?`+strings.Repeat(",?", len(chunk)-1)+`)`, args...)
					if err != nil {
						return err
					}
					defer func() { _ = q.Close() }()
					for q.Next() {
						var p ProcRow
						if err := q.Scan(&p.Session, &p.TS, &p.ParentSession, &p.Thread); err != nil {
							return err
						}
						rows = append(rows, p)
					}
					return q.Err()
				}()
				if err != nil {
					return err
				}
			}
			return nil
		})
	}
	if len(rows) == 0 {
		return nil
	}
	return s.linkThreads(set, rows)
}

// threadCaches empties the thread caches when the agent list changed (what
// is a service, and so each link, can differ). Caller holds procMu.
func (s *Store) threadCaches() {
	if gen := s.agentGen.Load(); s.threadRoots == nil || s.threadGen != gen {
		s.threadGen, s.threadRoots, s.threadTos, s.svcAbove = gen, map[threadKey]threadRoot{}, map[string]bool{}, map[string]string{}
	}
}

// rootOf is the root of session's agent session, "" when it has none.
// Caller holds procMu.
func (s *Store) rootOf(session string) string {
	if r, ok := s.rootCache[session]; ok {
		return r
	}
	days, err := s.Days()
	if err != nil || len(days) == 0 {
		return ""
	}
	roots, err := s.rootsOf(days[:1], []string{session})
	if err != nil {
		return ""
	}
	return roots[session]
}

// serviceAbove is the agent service that session runs under: session itself
// or the nearest process above it that is one, "" when there is none in
// serviceDepth steps. Caller holds procMu.
func (s *Store) serviceAbove(set *agents.Set, session string) string {
	days, err := s.Days()
	if err != nil || len(days) == 0 {
		return ""
	}
	var walked []string
	found, known := "", false
	for cur, depth := session, 0; cur != "" && depth < serviceDepth; depth++ {
		if v, ok := s.svcAbove[cur]; ok {
			found, known = v, true
			break
		}
		nodes, err := s.identityNodes(days[:1], []string{cur})
		if err != nil {
			break
		}
		n, ok := nodes[cur]
		if !ok {
			break // its row is not written yet: not known, not kept
		}
		walked = append(walked, cur)
		if n.Agent != "" && set.IsService(n.Agent, n.withArgs()) {
			found, known = cur, true
			break
		}
		if n.ParentSession == "" || n.ParentSession == cur {
			known = true // the top: no service above
			break
		}
		cur = n.ParentSession
	}
	if known {
		if len(s.svcAbove)+len(walked) > threadCacheMax {
			s.svcAbove = map[string]string{}
		}
		for _, w := range walked {
			s.svcAbove[w] = found
		}
	}
	return found
}

// startedByAgent reports whether the agent itself started m, a process of
// the tree with root root: its parent is the root, or m is the first
// process of an agent thread (its parent has no thread, or no row in the
// tree: the agent's service started it for the thread).
func startedByAgent(members map[string]*procNode, root string, m *procNode) bool {
	if m.ParentSession == root {
		return true
	}
	if m.Thread == "" {
		return false
	}
	p := members[m.ParentSession]
	return p == nil || p.Thread == ""
}
