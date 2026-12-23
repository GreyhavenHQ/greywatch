package store

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
)

// The agent scope folder: a session's scope is its root's
// working folder, the folders its command line adds and the repository's
// git folder. Every file its tree changes outside the scope is a flag,
// one per file. All of it is computed at query time from the stored rows,
// so a change to the settings applies to stored data too.

// FlagOutsideFolder: a file changed outside the session's scope folder
// (one per file).
const FlagOutsideFolder = "outside_folder"

// Folder states of a session (SessionRow.FolderState).
const (
	FolderChecked = "checked" // the scope is known and checked
	FolderUnknown = "unknown" // the root has no working folder (stored before the folder was recorded, or not readable)
	FolderWide    = "wide"    // started in, or given on the command line, a root, the homes folder or a home folder: not checked
	FolderOff     = "off"     // Settings.ScopeCheck is off
)

// sessScope is one session's scope.
type sessScope struct {
	state   string
	start   string
	folders []agents.ScopeFolder
	allowed []string
}

// paths are the scope's folder paths.
func (sc *sessScope) paths() []string {
	out := make([]string, len(sc.folders))
	for i, f := range sc.folders {
		out[i] = f.Path
	}
	return out
}

// scopeSettings are Settings.ScopeCheck and ScopeAllowed without a copy
// of the other settings.
func (s *Store) scopeSettings() (bool, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings.ScopeCheck, s.settings.ScopeAllowed
}

// treeScope is the scope of a session (cached on the tree).
func (s *Store) treeScope(t *sessTree) *sessScope {
	if t.scope != nil {
		return t.scope
	}
	root := t.root
	sc := &sessScope{start: agents.ScopeStartFolder(root.ProcRow), folders: []agents.ScopeFolder{}}
	check, allowed := s.scopeSettings()
	sc.allowed = allowed
	if sc.start == "" {
		sc.state = FolderUnknown
		t.scope = sc
		return sc
	}
	seen := map[string]bool{}
	add := func(p, from string) {
		if p != "" && !seen[p] {
			seen[p] = true
			sc.folders = append(sc.folders, agents.ScopeFolder{Path: p, From: from})
		}
	}
	add(sc.start, agents.ScopeStart)
	for _, f := range s.agents().ScopeArgFolders(root.Agent, root.withArgs(), sc.start) {
		add(f, agents.ScopeArgument)
	}
	// A wide folder from the command line (--add-dir ~) voids the check as
	// a wide start folder does: the row says so instead of "checked".
	wide := false
	for _, f := range sc.folders {
		wide = wide || agents.WideFolder(f.Path)
	}
	switch {
	case wide:
		sc.state = FolderWide
	case !check:
		sc.state = FolderOff
	default:
		sc.state = FolderChecked
		for _, f := range s.gitFolders(sc.start) {
			add(f, agents.ScopeGit)
		}
	}
	t.scope = sc
	return sc
}

// gitCacheTTL bounds how long a start folder's git folders are reused; a
// repository rarely moves, and the lookup reads the file system.
const (
	gitCacheTTL = time.Minute
	gitCacheMax = 4096
)

type gitEntry struct {
	at   time.Time
	dirs []string
}

// gitCache caches agents.GitFolders per start folder.
type gitCache struct {
	mu sync.Mutex
	m  map[string]gitEntry
}

func (s *Store) gitFolders(start string) []string {
	c := &s.git
	now := time.Now()
	c.mu.Lock()
	if e, ok := c.m[start]; ok && now.Sub(e.at) < gitCacheTTL {
		c.mu.Unlock()
		return e.dirs
	}
	c.mu.Unlock()
	dirs := agents.GitFolders(start)
	c.mu.Lock()
	if c.m == nil || len(c.m) >= gitCacheMax {
		c.m = map[string]gitEntry{}
	}
	c.m[start] = gitEntry{now, dirs}
	c.mu.Unlock()
	return dirs
}

// outsideFlags are the tree's outside-folder flags, one per file (the
// newest change), newest first; nil when the scope is not checked. st
// needs changed and targets.
func (s *Store) outsideFlags(t *sessTree, st *treeStats) []SessionFlag {
	if t.outsideOf != st || st == nil {
		t.outside, t.outsideOf = s.outsideFlagsOf(t, st), st
	}
	return t.outside
}

func (s *Store) outsideFlagsOf(t *sessTree, st *treeStats) []SessionFlag {
	sc := s.treeScope(t)
	if sc.state != FolderChecked {
		return nil
	}
	check := s.agents().ScopeChecker(t.root.Agent, sc.paths(), sc.allowed)
	byPath := map[string]SessionFlag{}
	add := func(k string, paths map[string]int64) {
		for p, ts := range paths {
			if !check.Outside(p) {
				continue
			}
			// The newest change; on a tie, the lowest session (map order
			// must not pick the process from one load to the next).
			if o, ok := byPath[p]; !ok || ts > o.TS || (ts == o.TS && k < o.Session) {
				byPath[p] = SessionFlag{TS: ts, Kind: FlagOutsideFolder, Session: k, Detail: p}
			}
		}
	}
	for k := range t.members {
		add(k, st.changed[k])
		add(k, st.targets[k])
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

// mergeOutside is flags and outside (newest first) in one list, newest
// first, at most limit long. Outside-folder flags take only the places the
// other flags leave: one brew install is hundreds of them, and they must
// not push a denied connection or a sensitive read out of the list.
func mergeOutside(flags, outside []SessionFlag, limit int) []SessionFlag {
	sort.SliceStable(flags, func(i, j int) bool { return flags[i].TS > flags[j].TS })
	flags = flags[:min(len(flags), limit)]
	flags = append(flags, outside[:min(len(outside), limit-len(flags))]...)
	sort.SliceStable(flags, func(i, j int) bool { return flags[i].TS > flags[j].TS })
	return flags
}

// linkOpsSQL are the strs ids of the ops whose target_path is a second
// changed path (rename and link destinations).
const linkOpsSQL = `(SELECT id FROM strs WHERE s IN ('rename','link'))`

// distinctTargets adds the distinct rename and link destinations each of
// sessions wrote in the range (not /dev), with the newest time: a rename
// out of the folder is a change outside it. It reads fs_target_ts, so it
// costs the renames, not the range's file events; a file without the index
// yet is read without it (and its build is queued).
func (s *Store) distinctTargets(days []string, from, to int64, sessions []string, want map[string]bool, out map[string]map[string]int64) error {
	return s.eachFile(days, KindFs, func(_ string, f *dayFile) error {
		w, args := tsCond("e", from, to)
		sc, sargs := "", []any(nil)
		if len(sessions) <= maxSessionFilter {
			sc, sargs = sessionsIn("e", sessions)
		}
		from := "events_fs e"
		if f.targetIdx.Load() {
			from += " INDEXED BY fs_target_ts"
		} else {
			s.ensureCatIndex(f)
		}
		rows, err := f.db.Query(`SELECT se.s, g.target_path, g.ts FROM (SELECT e.session, e.target_path, MAX(e.ts) AS ts
			FROM `+from+and(w, "e.target_path IS NOT NULL", "e.op IN "+linkOpsSQL, sc)+
			` GROUP BY e.session, e.target_path) g JOIN strs se ON se.id = g.session`, append(args, sargs...)...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var sess, p string
			var ts int64
			if err := rows.Scan(&sess, &p, &ts); err != nil {
				return err
			}
			if !want[sess] || p == "" || agents.IgnoredChange(p) || !strings.Contains(p, "/") {
				continue
			}
			m := out[sess]
			if m == nil {
				m = map[string]int64{}
				out[sess] = m
			}
			m[p] = max(m[p], ts)
		}
		return rows.Err()
	})
}
