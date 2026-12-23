package api

import (
	"bytes"
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bmatcuk/doublestar/v4"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// RulesPreview is rules.preview.post: what a card (not saved yet) would
// have done to the stored file events of its programs in [From, To)
// (default: the last 7 days). Target is "all", a profile id, or a
// RulesPreviewTarget (a process, or an identity: the profile that owns it,
// else a new one).
type RulesPreview struct {
	Target json.RawMessage     `json:"target" ts:"string | RulesProgramAdd"`
	Card   profile.RuleCardPut `json:"card"`
	From   int64               `json:"from,omitempty"`
	To     int64               `json:"to,omitempty"`
	// Limit is the page size of Items (default 100, max 1000); After
	// continues a previous page (its Next).
	Limit int    `json:"limit,omitempty"`
	After string `json:"after,omitempty"`
	// BudgetMs bounds the event scan (default 8000, max 60000): past it
	// the result is Partial.
	BudgetMs int `json:"budget_ms,omitempty"`
	// ChecksOnly: answer with the compiled chain and the checks only, no
	// scan (the Rules page checks a draft as it is edited).
	ChecksOnly bool `json:"checks_only,omitempty"`
}

// RulesPreviewTarget is a program to preview: a process (PID and Session),
// or an identity.
type RulesPreviewTarget = RulesProgramAdd

// RulesPreviewResult is the preview. TotalOpsChecked: the stored operations
// of the target's processes in the range; WouldBlock: those a deny rule
// decides (Block blocks them, Watch reports them); WouldAllowByRule: those
// an allow rule decides. ByRule counts per compiled rule (ChainIndex is its
// position in Compiled). Items are the decided operations, newest first.
type RulesPreviewResult struct {
	From             int64                    `json:"from"`
	To               int64                    `json:"to"`
	TotalOpsChecked  int64                    `json:"total_ops_checked"`
	WouldBlock       int64                    `json:"would_block"`
	WouldAllowByRule int64                    `json:"would_allow_by_rule"`
	ByRule           []RulesPreviewCount      `json:"by_rule"`
	Items            []RulesPreviewItem       `json:"items"`
	Compiled         []profile.CompiledFsRule `json:"compiled"`
	Checks           []profile.RuleCheck      `json:"checks"`
	Coverage         RulesPreviewCoverage     `json:"coverage"`
	// Programs: how many processes the target has in the range's process
	// trees (0 for all programs).
	Programs int `json:"programs"`
	// Partial: the scan ran out of its budget; the counts and items cover
	// only the days it finished (the newest first, about).
	Partial bool   `json:"partial"`
	Next    string `json:"next,omitempty"`
	TookMs  int64  `json:"took_ms"`
}

// RulesPreviewCount is one rule's hits.
type RulesPreviewCount struct {
	ChainIndex int    `json:"chain_index"`
	Origin     string `json:"origin"`
	Index      int    `json:"index"`
	N          int64  `json:"n"`
}

// RulesPreviewItem is one decided operation.
type RulesPreviewItem struct {
	Day        string `json:"day"`
	ID         int64  `json:"id"`
	TS         int64  `json:"ts"`
	Program    string `json:"program"`
	PID        int    `json:"pid"`
	Session    string `json:"session"`
	Op         string `json:"op"`
	Access     string `json:"access,omitempty"`
	Path       string `json:"path"`
	TargetPath string `json:"target_path,omitempty"`
	ChainIndex int    `json:"chain_index"`
	RuleOrigin string `json:"rule_origin"`
	Result     string `json:"result" ts:"\"deny\" | \"allow\""`
}

// RulesPreviewCoverage says what the stored events can show. Reads are
// stored under the sensitive paths only, unless the programs' profile has
// file reads on ("all").
type RulesPreviewCoverage struct {
	ReadsRecorded string `json:"reads_recorded" ts:"\"sensitive_only\" | \"all\""`
	Note          string `json:"note"`
}

// Preview bounds.
const (
	previewDefaultRange = 7 * 24 * time.Hour
	previewMaxRange     = 31 * 24 * time.Hour
	// previewLookbackDays: process trees are followed from this many
	// days before the range (a long-running program started earlier).
	previewLookbackDays = 7
	previewMaxMembers   = 200_000
	previewBudget       = 8 * time.Second
	// previewDecideParts: a day's rows are decided on this many
	// goroutines.
	previewDecideParts = 4
	previewMaxBudget   = 60 * time.Second
)

// previewTarget is a resolved target.
type previewTarget struct {
	all       bool
	profileID string             // an existing user profile, else ""
	rules     []engine.MatchRule // the program's match rules
	agent     string
	exe       string
	fsReads   bool
}

func (s *Server) postRulesPreview(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	var q RulesPreview
	if !decodeStrict(w, r, &q) {
		return
	}
	now := s.cfg.Now()
	if q.To <= 0 {
		q.To = now.UnixMilli()
	}
	if q.From <= 0 {
		q.From = q.To - previewDefaultRange.Milliseconds()
	}
	if q.From >= q.To || q.To-q.From > previewMaxRange.Milliseconds() {
		fail(w, http.StatusBadRequest, "bad_request", errors.New("from must be before to, at most 31 days"))
		return
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, 1000)
	after, err := decodeCursor(q.After)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", fmt.Errorf("after: %w", err))
		return
	}
	s.layerMu.Lock()
	data, err := s.readLayer()
	s.layerMu.Unlock()
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	f, err := profile.Parse(nonEmpty(data))
	if err != nil {
		fail(w, http.StatusConflict, "invalid_profiles", err)
		return
	}
	t, err := s.previewTarget(f, q.Target)
	if err != nil {
		rulesFail(w, err)
		return
	}
	if err := profile.ValidatePut(q.Card, t.all, s.homeDir()); err != nil {
		fail(w, http.StatusUnprocessableEntity, "invalid_rules", err)
		return
	}
	opt := s.rulesOptions()
	home := opt.Home
	var builtin []profile.FsRule
	if t.all {
		builtin = profile.BuiltinFor(f, profile.AllID, q.Card, opt)
	}
	compiled, err := profile.CompileChain(profile.ChainInput{All: t.all, Builtin: builtin, Custom: q.Card.Rules, Presets: q.Card.Presets, Folders: q.Card.PresetFolders, Agent: t.agent, Home: home})
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, "invalid_rules", err)
		return
	}
	sens := append(append([]string(nil), profile.DefaultSensitivePaths...), f.SensitivePaths...)
	if opt.SensitiveDefaults != nil {
		sens = append(append([]string(nil), opt.SensitiveDefaults...), f.SensitivePaths...)
	}
	res := RulesPreviewResult{
		From: q.From, To: q.To, ByRule: []RulesPreviewCount{}, Items: []RulesPreviewItem{}, Compiled: compiled,
		Checks: profile.CheckRules(profile.CheckInput{All: t.all, Put: q.Card, ExePath: t.exe, Agent: t.agent, Home: home, Sensitive: sens, FsReads: t.fsReads, BlockAll: opt.Capabilities.BlockAll, Fold: opt.Fold, IsDir: opt.IsDir}),
	}
	if compiled == nil {
		res.Compiled = []profile.CompiledFsRule{}
	}
	res.Coverage = coverage(t)
	if q.ChecksOnly {
		res.TookMs = time.Since(started).Milliseconds()
		writeJSON(w, http.StatusOK, res)
		return
	}
	if home == "" {
		fail(w, http.StatusNotImplemented, "not_supported", errors.New("the user's home folder is not known"))
		return
	}

	// The processes, then the scan, within the budget.
	budget := time.Duration(q.BudgetMs) * time.Millisecond
	if budget <= 0 {
		budget = previewBudget
	}
	ctx, cancel := context.WithTimeout(r.Context(), min(budget, previewMaxBudget))
	defer cancel()
	scan := store.FsScan{From: q.From, To: q.To, Fold: foldPaths}
	var seeds map[string]bool
	if !t.all {
		members, seedSet, err := s.members(ctx, f, t, q.From, q.To)
		if ctx.Err() != nil && r.Context().Err() == nil {
			res.Partial = true
			res.Coverage.Note += " The search for the program's processes stopped at the time budget: nothing was counted."
			res.TookMs = time.Since(started).Milliseconds()
			writeJSON(w, http.StatusOK, res)
			return
		}
		if err != nil {
			fail(w, http.StatusInternalServerError, "internal", err)
			return
		}
		scan.Sessions, seeds = members, seedSet
		res.Programs = len(members)
	}
	if len(compiled) == 0 {
		res.TookMs = time.Since(started).Milliseconds()
		writeJSON(w, http.StatusOK, res)
		return
	}
	scan.Groups, scan.Targets, scan.All = scanGroups(compiled, home, foldPaths)
	m := profile.NewFsMatcher(compiled, home, foldPaths)
	counts := make([]int64, len(compiled))
	items := newTally(0, limit)
	essential := map[string]int64{}
	// Days are decided on the scan's goroutines, each into its own
	// tally; the tallies merge under mu.
	var mu sync.Mutex
	res.TotalOpsChecked, err = s.cfg.Store.ScanFs(ctx, scan, func(rows []store.FsScanRow) bool {
		tl := newTally(len(compiled), limit)
		// Each distinct operation is decided once (a memo per part, parts
		// in parallel). Rows an except can decide need the identity.
		decs := make([]decided, len(rows))
		parts := min(previewDecideParts, 1+len(rows)/20000)
		var wg sync.WaitGroup
		for p := 0; p < parts; p++ {
			wg.Add(1)
			go func(lo, hi int) {
				defer wg.Done()
				memo := &decideMemo{m: m, cache: map[decideKey]decided{}}
				for i := lo; i < hi; i++ {
					decs[i] = memo.get(rows[i])
				}
			}(p*len(rows)/parts, (p+1)*len(rows)/parts)
		}
		wg.Wait()
		var need []string
		seen := map[string]bool{}
		for i, row := range rows {
			if !seen[row.Session] && decs[i].needs {
				seen[row.Session] = true
				need = append(need, row.Session)
			}
		}
		idents := map[string]engine.Identity{}
		if len(need) > 0 {
			ids, err := s.cfg.Store.IdentitiesOn(rows[0].Day, need)
			if err == nil {
				for k, p := range ids {
					idents[k] = identityOf(p)
				}
			}
		}
		for k, row := range rows {
			d := decs[k]
			i, v := d.i, d.v
			if d.needs {
				i, v = m.Decide(idents[row.Session], row.Path, row.Target, row.Op, row.Access)
			}
			if i < 0 {
				continue
			}
			tl.counts[i]++
			result := "allow"
			if v == engine.VerdictDeny {
				result = "deny"
				tl.block++
				if !seeds[row.Session] {
					if n := essentialName(row.Exe); n != "" {
						tl.essential[n]++
					}
				}
			} else {
				tl.allow++
			}
			if after != nil && !before(row.Day, row.TS, row.ID, after) {
				continue
			}
			it := RulesPreviewItem{
				Day: row.Day, ID: row.ID, TS: row.TS, Program: row.Exe, PID: store.SessionPID(row.Session), Session: row.Session,
				Op: row.Op, Access: row.Access, Path: row.Path, TargetPath: row.Target, ChainIndex: i, RuleOrigin: compiled[i].Origin, Result: result,
			}
			tl.add(it)
		}
		mu.Lock()
		defer mu.Unlock()
		for i, n := range tl.counts {
			counts[i] += n
		}
		res.WouldBlock += tl.block
		res.WouldAllowByRule += tl.allow
		for k, n := range tl.essential {
			essential[k] += n
		}
		for _, it := range *tl.items {
			items.add(it)
		}
		return true
	})
	if errors.Is(err, context.DeadlineExceeded) && r.Context().Err() == nil {
		res.Partial, err = true, nil
		res.Coverage.Note += " The scan stopped at its time budget: the counts cover part of the range."
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", err)
		return
	}
	for i, n := range counts {
		if n > 0 {
			res.ByRule = append(res.ByRule, RulesPreviewCount{ChainIndex: i, Origin: compiled[i].Origin, Index: compiled[i].Index, N: n})
		}
	}
	res.Items = append(res.Items, *items.items...)
	sort.Slice(res.Items, func(i, j int) bool { return newer(res.Items[i], res.Items[j]) })
	if len(res.Items) == limit {
		last := res.Items[len(res.Items)-1]
		res.Next = encodeCursor(&store.Cursor{Day: last.Day, TS: last.TS, ID: last.ID})
	}
	if q.Card.Mode == profile.ModeBlock && len(essential) > 0 {
		res.Checks = append(res.Checks, essentialCheck(essential, t.all))
	}
	res.TookMs = time.Since(started).Milliseconds()
	writeJSON(w, http.StatusOK, res)
}

// before reports whether (day, ts, id) comes after the cursor in newest
// first order.
func before(day string, ts, id int64, c *store.Cursor) bool {
	if ts != c.TS {
		return ts < c.TS
	}
	if day != c.Day {
		return day < c.Day
	}
	return id < c.ID
}

func newer(a, b RulesPreviewItem) bool {
	if a.TS != b.TS {
		return a.TS > b.TS
	}
	if a.Day != b.Day {
		return a.Day > b.Day
	}
	return a.ID > b.ID
}

// tally is one day's decisions: counts per rule, totals, essential
// programs hit, and the newest limit items.
type tally struct {
	counts       []int64
	block, allow int64
	essential    map[string]int64
	items        *itemHeap
	limit        int
}

func newTally(rules, limit int) *tally {
	return &tally{counts: make([]int64, rules), essential: map[string]int64{}, items: &itemHeap{}, limit: limit}
}

// add keeps it when it is among the newest limit items.
func (t *tally) add(it RulesPreviewItem) {
	if t.items.Len() < t.limit {
		heap.Push(t.items, it)
	} else if newer(it, (*t.items)[0]) {
		(*t.items)[0] = it
		heap.Fix(t.items, 0)
	}
}

// itemHeap keeps the newest items: the oldest kept is at the top.
type itemHeap []RulesPreviewItem

func (h itemHeap) Len() int           { return len(h) }
func (h itemHeap) Less(i, j int) bool { return newer(h[j], h[i]) }
func (h itemHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *itemHeap) Push(x any)        { *h = append(*h, x.(RulesPreviewItem)) }
func (h *itemHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// essentialNames are programs a session cannot work without: a Block that
// stops them breaks the program's own work.
var essentialNames = map[string]bool{
	"git": true, "node": true, "npm": true, "npx": true, "pnpm": true, "yarn": true, "bun": true, "deno": true,
	"sh": true, "bash": true, "zsh": true, "fish": true, "dash": true, "python": true, "python3": true, "pip": true, "pip3": true,
	"ruby": true, "go": true, "cargo": true, "rustc": true, "make": true, "ssh": true, "curl": true, "java": true,
	"swift": true, "xcodebuild": true, "clang": true, "cc": true, "ld": true, "brew": true, "uv": true,
	// Tools the secrets preset blocks from their own files (no trusted
	// identity).
	"gh": true, "aws": true, "gcloud": true, "az": true, "kubectl": true, "helm": true, "terraform": true, "tofu": true,
	"vault": true, "docker": true, "gpg": true, "gpg-agent": true, "glab": true, "rclone": true, "codex": true, "twine": true,
	"gem": true, "mvn": true, "gradle": true,
}

// essentialName is the essential program an exe string (signing id or
// path) names, or "".
func essentialName(exe string) string {
	n := exe[strings.LastIndexByte(exe, '/')+1:]
	n = strings.TrimPrefix(n, "com.apple.")
	n = strings.ToLower(n)
	if essentialNames[n] {
		return n
	}
	// python3.12, node22
	for _, p := range []string{"python", "node"} {
		if strings.HasPrefix(n, p) && strings.Trim(n[len(p):], "0123456789.") == "" {
			return p
		}
	}
	return ""
}

func essentialCheck(n map[string]int64, all bool) profile.RuleCheck {
	names := make([]string, 0, len(n))
	for k := range n {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool {
		return n[names[i]] > n[names[j]] || (n[names[i]] == n[names[j]] && names[i] < names[j])
	})
	var parts []string
	for _, k := range names[:min(len(names), 6)] {
		parts = append(parts, fmt.Sprintf("%s (%d)", k, n[k]))
	}
	who := "the program's own commands"
	if all {
		who = "tools"
	}
	return profile.RuleCheck{
		Level: profile.CheckWarning, Code: "essential_hits",
		Message: "In this range Block would have stopped " + who + ": " + strings.Join(parts, ", ") + ". Tools without a trusted identity are blocked from their own files too. Check the hits before you save.",
	}
}

func coverage(t previewTarget) RulesPreviewCoverage {
	if t.fsReads {
		return RulesPreviewCoverage{ReadsRecorded: "all", Note: "Every read of these programs is stored, so read rules show all their hits."}
	}
	return RulesPreviewCoverage{
		ReadsRecorded: "sensitive_only",
		Note:          "Reads are stored only under the sensitive paths (SSH keys, credentials, …). A rule on other reads shows no hits here, and Watch does not report them: only Block acts on them.",
	}
}

// previewTarget resolves a preview target.
func (s *Server) previewTarget(f *profile.File, raw json.RawMessage) (previewTarget, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return previewTarget{}, errors.New(`target is required ("all", a profile id, or a program)`)
	}
	var id string
	if raw[0] == '"' {
		if err := json.Unmarshal(raw, &id); err != nil {
			return previewTarget{}, err
		}
		if id == profile.AllID {
			fr := f.Default.FsReads
			for _, p := range f.Profiles {
				fr = fr && p.FsReads
			}
			return previewTarget{all: true, fsReads: fr}, nil
		}
		for _, p := range f.Profiles {
			if p.ID == id {
				return targetOf(p), nil
			}
		}
		return previewTarget{}, fmt.Errorf("%w: %q", profile.ErrUnknownProfile, id)
	}
	var a RulesPreviewTarget
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return previewTarget{}, fmt.Errorf("target: %w", err)
	}
	ident, _, err := s.identityFor(a)
	if err != nil {
		return previewTarget{}, err
	}
	if owner := f.UserProfileFor(ident, foldPaths); owner != "" {
		for _, p := range f.Profiles {
			if p.ID == owner {
				return targetOf(p), nil
			}
		}
	}
	rule, _, err := profile.RuleFor(ident)
	if err != nil {
		return previewTarget{}, err
	}
	rules := []engine.MatchRule{rule}
	return previewTarget{rules: rules, agent: profile.AgentOf(rules), exe: ident.Path, fsReads: f.Default.FsReads}, nil
}

func targetOf(p profile.Profile) previewTarget {
	t := previewTarget{profileID: p.ID, rules: p.Rules, agent: profile.AgentOf(p.Rules), fsReads: p.FsReads}
	for _, r := range p.Rules {
		if r.Path != "" && !strings.ContainsAny(r.Path, "*?[{\\") {
			t.exe = r.Path
			break
		}
	}
	return t
}

// members are the sessions of the target's programs in the range: the
// processes whose own identity the target owns (seeds) and their
// descendants, except a descendant another user profile owns (and its
// tree). A process no user profile owns stays with its parent's profile.
func (s *Server) members(ctx context.Context, f *profile.File, t previewTarget, from, to int64) (members, seeds map[string]bool, err error) {
	owns := func(id engine.Identity) bool {
		owner := f.UserProfileFor(id, foldPaths)
		if t.profileID != "" {
			return owner == t.profileID
		}
		if owner != "" {
			return false
		}
		for _, r := range t.rules {
			if r.Matches(id) {
				return true
			}
		}
		return false
	}
	filters, err := procFilters(t.rules)
	if err != nil {
		return nil, nil, err
	}
	members, seeds = map[string]bool{}, map[string]bool{}
	if len(filters) > 0 {
		rows, err := s.cfg.Store.FindProcs(ctx, from, to, previewLookbackDays, filters)
		if err != nil {
			return nil, nil, err
		}
		for _, p := range rows {
			if owns(identityOf(p)) {
				members[p.Session], seeds[p.Session] = true, true
			}
		}
	}
	frontier := make([]string, 0, len(members))
	for k := range members {
		frontier = append(frontier, k)
	}
	for round := 0; len(frontier) > 0 && round < 64 && len(members) < previewMaxMembers; round++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		kids, err := s.cfg.Store.ChildProcs(ctx, from, to, previewLookbackDays, frontier)
		if err != nil {
			return nil, nil, err
		}
		frontier = frontier[:0]
		for _, k := range kids {
			if members[k.Session] {
				continue
			}
			id := identityOf(k)
			if owner := f.UserProfileFor(id, foldPaths); owner != "" && owner != t.profileID {
				continue // another profile owns it (and its tree)
			}
			members[k.Session] = true
			if owns(id) {
				seeds[k.Session] = true
			}
			frontier = append(frontier, k.Session)
		}
	}
	return members, seeds, nil
}

// procFilters narrow the identity rows a program's match rules can match
// (exact matching is done after). A rule with only a script glob or a
// cdhash cannot be narrowed: an error.
func procFilters(rules []engine.MatchRule) ([]store.ProcFilter, error) {
	var out []store.ProcFilter
	for _, r := range rules {
		var pf store.ProcFilter
		switch {
		case r.SigningID != "":
			pf.SigningID = r.SigningID
		case r.TeamID != "":
			pf.TeamID = r.TeamID
		case r.Path != "":
			lp := globPrefix(r.Path)
			pf.PathFrom, pf.PathTo = lp, store.PrefixEnd(lp)
			if lp == "" {
				pf.PathFrom, pf.PathTo = "/", store.PrefixEnd("/")
			}
		case r.SigningIDPrefix != "":
			pf.PathFrom, pf.PathTo = "", "\xff" // no index: every row, matched after
		default:
			return nil, errors.New("the program's profile matches by script or cdhash only: its processes cannot be found in the store")
		}
		out = append(out, pf)
	}
	return out, nil
}

// globPrefix is the literal text of a doublestar glob before its first
// meta character (escapes resolved).
func globPrefix(g string) string {
	var b strings.Builder
	for i := 0; i < len(g); i++ {
		c := g[i]
		switch c {
		case '\\':
			if i+1 < len(g) {
				i++
				b.WriteByte(g[i])
			}
			continue
		case '*', '?', '[', '{':
			return b.String()
		}
		b.WriteByte(c)
	}
	return b.String()
}

// wireOps are the stored ops of each op class.
var wireOps = map[string][]string{
	"read": {"open"}, "write": {"open", "write", "truncate"}, "create": {"create", "mkdir", "symlink", "link"},
	"delete": {"unlink", "delete"}, "rename": {"rename"}, "setattr": {"setattr"}, "exec": {"exec"},
}

// scanGroups are the SQL narrowing of a compiled chain, one group per op
// set and file name: the folder ranges of its paths (a literal path: its
// subtree, and its parent folder for the path itself, any name), and its
// last segment as a name glob. targets: rows with a rename or link target
// are read too (their target decides). all: some path cannot be narrowed.
func scanGroups(rules []profile.CompiledFsRule, home string, fold bool) (groups []store.FsScanGroup, targets, all bool) {
	type key struct{ ops, name string }
	byKey := map[key]*store.FsScanGroup{}
	anyDir := map[key]bool{} // a path of the group has no folder prefix
	var order []key
	seen := map[string]bool{}
	get := func(ops []string, name string) *store.FsScanGroup {
		k := key{strings.Join(ops, ","), name}
		if g := byKey[k]; g != nil {
			return g
		}
		g := &store.FsScanGroup{Ops: ops, Name: name}
		byKey[k] = g
		order = append(order, k)
		return g
	}
	low := func(s string) string {
		if fold {
			return strings.ToLower(s)
		}
		return s
	}
	addRange := func(g *store.FsScanGroup, dir string) {
		dir = low(dir)
		if k := fmt.Sprintf("%p r %s", g, dir); !seen[k] {
			seen[k] = true
			g.Ranges = append(g.Ranges, [2]string{dir, store.PrefixEnd(dir)})
		}
	}
	addDir := func(g *store.FsScanGroup, dir string) {
		dir = low(dir)
		if k := fmt.Sprintf("%p d %s", g, dir); !seen[k] {
			seen[k] = true
			g.Dirs = append(g.Dirs, dir)
		}
	}
	h := strings.TrimSuffix(home, "/")
	for _, r := range rules {
		var ops []string
		for _, o := range r.Ops {
			ops = append(ops, wireOps[o]...)
		}
		sort.Strings(ops)
		if len(r.Ops) == 0 || hasAny(r.Ops, "rename", "create") {
			targets = true
		}
		if len(r.Paths) == 0 {
			return nil, targets, true
		}
		for _, p := range r.Paths {
			switch {
			case strings.HasPrefix(p, "~/"):
				p = h + p[1:]
			case strings.HasPrefix(p, "$HOME/"):
				p = h + p[5:]
			}
			if fold && !isASCII(p) {
				// SQLite's lower() folds ASCII only; Go folds Unicode.
				return nil, targets, true
			}
			if !strings.ContainsAny(p, "*?[{") {
				lit := path.Clean(p)
				if lit == "/" {
					return nil, targets, true
				}
				g := get(ops, "")
				addRange(g, lit+"/")
				addDir(g, dirKey(lit)) // the path itself (a superset: any name)
				continue
			}
			lp := profile.LiteralPrefix(p)
			if strings.Contains(p, "{") {
				// An alternation can hold "/" ("{.env,secrets/*.pem}"):
				// the last segment is not a name; narrow by folder only.
				if lp == "/" {
					return nil, targets, true
				}
				g := get(ops, "")
				addRange(g, lp+"/")
				addDir(g, dirKey(lp))
				continue
			}
			last := p[strings.LastIndex(p, "/")+1:]
			name := ""
			if last != "**" {
				name = low(sqlGlob(last))
			}
			if lp == "/" && name == "" {
				// ".../X/**": the folders that match the rest, and X itself.
				dirPart := p[:strings.LastIndex(p, "/")]
				g := get(ops, "")
				if k := fmt.Sprintf("%p g %s", g, dirPart); !seen[k] {
					seen[k] = true
					g.Globs = append(g.Globs, low(sqlGlob(dirPart)+"/*"))
				}
				if x := dirPart[strings.LastIndex(dirPart, "/")+1:]; x != "**" && x != "" {
					get(ops, low(sqlGlob(x)))
					anyDir[key{strings.Join(ops, ","), low(sqlGlob(x))}] = true
				} else {
					return nil, targets, true
				}
				continue
			}
			g := get(ops, name)
			if lp == "/" {
				anyDir[key{strings.Join(ops, ","), name}] = true
			} else {
				addRange(g, lp+"/")
				if ok, _ := doublestar.Match(p, lp); ok {
					addDir(get(ops, ""), dirKey(lp))
				}
			}
		}
	}
	for _, k := range order {
		g := byKey[k]
		if anyDir[k] {
			g.Ranges, g.Dirs, g.Globs = nil, nil, nil
		}
		if len(g.Ranges)+len(g.Dirs)+len(g.Globs) == 0 && g.Name == "" {
			return nil, targets, true
		}
		groups = append(groups, *g)
	}
	return groups, targets, false
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func hasAny(ops []string, want ...string) bool {
	for _, o := range ops {
		for _, w := range want {
			if o == w {
				return true
			}
		}
	}
	return false
}

// sqlGlob is a SQL GLOB that matches every string the doublestar pattern
// matches (a superset): "**" and "*" are "*" (SQL's crosses "/"), a class
// or an alternation is one "?" or "*", escapes are literals (quoted).
func sqlGlob(pat string) string {
	var b strings.Builder
	for i := 0; i < len(pat); i++ {
		switch c := pat[i]; c {
		case '*':
			b.WriteByte('*')
			for i+1 < len(pat) && pat[i+1] == '*' {
				i++
			}
		case '?':
			b.WriteByte('?')
		case '[':
			if j := strings.IndexByte(pat[i+1:], ']'); j >= 0 {
				i += j + 1
			}
			b.WriteByte('?')
		case '{':
			if j := strings.IndexByte(pat[i:], '}'); j >= 0 {
				i += j
			}
			b.WriteByte('*')
		case '\\':
			if i+1 < len(pat) {
				i++
				quoteGlob(&b, pat[i])
			}
		default:
			quoteGlob(&b, c)
		}
	}
	return b.String()
}

func quoteGlob(b *strings.Builder, c byte) {
	switch c {
	case '*', '?', '[', ']':
		b.WriteByte('[')
		b.WriteByte(c)
		b.WriteByte(']')
	default:
		b.WriteByte(c)
	}
}

// dirKey is the stored folder of a path ("/a/b" → "/a/", "/a" → "/").
func dirKey(p string) string {
	d := path.Dir(p)
	if d == "/" {
		return d
	}
	return d + "/"
}

// decideMemo decides each distinct operation once: whether an except can
// decide it (then it needs the process identity), else its rule.
type decideMemo struct {
	m     *profile.FsMatcher
	cache map[decideKey]decided
}

type decideKey struct{ path, target, op, access string }

type decided struct {
	needs bool
	i     int
	v     engine.Verdict
}

// memoMax bounds the memo (it starts over when full).
const memoMax = 1 << 19

func (d *decideMemo) get(r store.FsScanRow) decided {
	k := decideKey{r.Path, r.Target, r.Op, r.Access}
	if v, ok := d.cache[k]; ok {
		return v
	}
	v := decided{needs: d.m.NeedsIdentity(r.Path, r.Target, r.Op, r.Access), i: -1}
	if !v.needs {
		v.i, v.v = d.m.Decide(engine.Identity{}, r.Path, r.Target, r.Op, r.Access)
	}
	if len(d.cache) >= memoMax {
		clear(d.cache)
	}
	d.cache[k] = v
	return v
}
