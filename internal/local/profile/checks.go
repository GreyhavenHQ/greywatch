package profile

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path"
	"runtime"
	"strings"
	"sync"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
)

// Safety checks of file rules. An error refuses the save
// of a Block card (on a Watch or Off card it is a warning, "Block
// would refuse it"); at load a Block card with an error runs as Watch
// (File.Demoted). A warning is shown. They guard against the rules that break the system
// or the program itself: a deny on "/" for delete and rename once broke
// every atomic save (temp file + rename) and lock file of an agent.

// Check levels.
const (
	CheckError   = "error"
	CheckWarning = "warning"
)

// CheckInput is what the checks look at.
type CheckInput struct {
	All bool
	Put RuleCardPut
	// ExePath is the program's executable ("" unknown); Agent its
	// built-in agent id.
	ExePath string
	Agent   string
	Home    string
	// Sensitive are the sensitive paths (reads under them are stored for
	// every program); FsReads: the card's processes store every read.
	Sensitive []string
	FsReads   bool
	// BlockAll: Block for all programs blocks on this OS.
	BlockAll bool
	// Fold compares paths without case (also on when the OS
	// folds).
	Fold bool
	// IsDir reports whether an absolute path is a folder (nil: unknown).
	// A delete or rename deny on a literal folder is a warning.
	IsDir func(string) bool
}

// osFolds: the default file system of the OS compares names without case.
var osFolds = runtime.GOOS == "darwin"

// protectedRoots: a deny on one of them as a whole (the root, or every
// entry in it) breaks the system or every program.
var protectedRoots = []string{
	"/", "~/", "~/Library", "/Users", "/home", "/root", "/System", "/usr", "/usr/local", "/Library", "/Applications",
	"/private", "/private/var", "/private/etc", "/private/tmp", "/var", "/etc", "/tmp", "/bin", "/sbin", "/lib", "/lib64",
	"/opt", "/opt/homebrew", "/dev", "/proc", "/sys", "/run", "/snap", "/Volumes", "/nix",
}

// churnRoots: where programs keep their state, save atomically (temp
// file, then rename) and delete temp and lock files all the time.
var churnRoots = []string{
	"/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/var/folders", "/private/var/folders",
	"~/Library/Caches", "~/Library/Application Support", "~/Library/Preferences", "~/Library/Containers",
	"~/Library/Group Containers", "~/Library/Saved Application State", "~/Library/HTTPStorages", "~/Library/WebKit",
	"~/Library/Logs", "~/Library/Keychains", "~/.cache", "~/.config", "~/.local/share", "~/.local/state",
}

// churnFiles are files programs create, rename over and delete all the
// time, below a folder: the probe of a churn location.
var churnFiles = []string{
	"a/b.json", "f.lock", ".#x", "f.tmp", "x.db-journal", "x.sqlite-wal", "x.plist", ".git/index.lock", "x/y/z.txt", "x~", ".x.swp",
}

// probeDir is a folder no rule names: a delete or rename deny that
// matches the churn files in it hits every folder (lock and journal
// files, atomic saves).
const probeDir = "~/gw-probe-folder"

// execDirs: the system binary folders (an exec deny over one as a whole);
// shells: what programs run their commands through.
var (
	execDirs = []string{
		"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/lib", "/System", "/usr/local/bin", "/opt/homebrew/bin",
	}
	shells = []string{
		"/bin/sh", "/bin/zsh", "/bin/bash", "/bin/dash", "/bin/ksh", "/usr/bin/sh", "/usr/bin/zsh", "/usr/bin/bash", "/usr/bin/dash", "/usr/bin/env",
	}
)

// loaderRoots: the dynamic loader and system libraries (read deny).
var loaderRoots = []string{"/System", "/usr/lib", "/lib", "/lib64", "/usr/lib64"}

// systemData: files and folders programs read to load, resolve names,
// users, time zones and certificates (read deny).
var systemData = []string{
	"/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/ld.so.preload",
	"/etc/passwd", "/etc/group", "/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/hosts", "/etc/host.conf",
	"/etc/gai.conf", "/etc/localtime", "/etc/ssl", "/etc/pki", "/etc/ca-certificates",
	"/private/etc/passwd", "/private/etc/group", "/private/etc/resolv.conf", "/private/etc/hosts",
	"/private/etc/localtime", "/private/etc/ssl", "/usr/share",
}

// deviceRoots: devices and kernel files (/dev/null, /dev/tty, /dev/fd,
// /dev/urandom, /proc/self): a deny of any operation in them breaks
// programs.
var deviceRoots = []string{"/dev", "/proc", "/sys"}

// scriptExts: an exec of a script names the interpreter (the image) in
// the kernel's path filter, not the script.
var scriptExts = []string{
	".sh", ".bash", ".zsh", ".py", ".rb", ".pl", ".js", ".mjs", ".cjs", ".ts", ".php", ".command", ".ps1",
}

// Check bounds: the checks run on every edit of a draft
// and on every parse of the file.
const (
	// MaxCardPaths bounds the path patterns of a card's own rules.
	MaxCardPaths = 1024
	// maxShadowPairs bounds the path pairs the shadow check compares;
	// past it, no more shadow warnings.
	maxShadowPairs = 100_000
)

// probe is a check location: its name as shown, and sample paths
// (absolute, folded) a rule over it would match.
type probe struct {
	root  string
	paths []string
	// glob: the location is a glob (an agent's own "~/.claude.json*"),
	// expanded: a literal path it matches is in it too.
	glob string
}

// checker holds a card's expanded probes.
type checker struct {
	home string // "" unknown: a stand-in home
	fold bool
}

// stand-in for an unknown home: "~/" patterns and samples expand to it.
const unknownHome = "/gw-unknown-home"

func (k *checker) abs(p string) string {
	h := k.home
	if h == "" {
		h = unknownHome
	}
	a := cleanPattern(expandHome([]string{p}, strings.TrimSuffix(h, "/"))[0])
	if k.fold {
		a = strings.ToLower(a)
	}
	return a
}

// whole are the samples of a root as a whole: itself, an entry, a file
// in an entry.
func (k *checker) whole(roots []string) []probe {
	out := make([]probe, 0, len(roots))
	for _, r := range roots {
		a := k.abs(r)
		out = append(out, probe{root: r, paths: []string{a, path.Join(a, "gw-probe-entry"), path.Join(a, "gw-probe-entry/f")}})
	}
	return out
}

// churn are whole plus the churn files under each root.
func (k *checker) churn(roots []string) []probe {
	out := k.whole(roots)
	for i := range out {
		a := out[i].paths[0]
		for _, f := range churnFiles {
			out[i].paths = append(out[i].paths, path.Join(a, f))
		}
	}
	return out
}

// pat is one expanded path pattern and its literal prefix.
type pat struct{ abs, lp string }

func (k *checker) pats(paths []string) []pat {
	if len(paths) == 0 {
		paths = []string{"/"}
	}
	out := make([]pat, 0, len(paths))
	for _, p := range paths {
		a := k.abs(p)
		out = append(out, pat{abs: a, lp: LiteralPrefix(a)})
	}
	return out
}

// hit is the first probe one of ps matches a sample of (engine matching),
// or, for a glob probe, whose glob matches a literal of ps; "" none.
func hit(ps []pat, probes []probe) (string, bool) {
	for _, pr := range probes {
		if pr.glob != "" {
			for _, p := range ps {
				if !isGlob(p.abs) && engine.PathAllowed([]string{pr.glob}, nil, p.abs) {
					return pr.root, true
				}
			}
		}
		for _, s := range pr.paths {
			for _, p := range ps {
				if p.lp != "/" && s != p.lp && !strings.HasPrefix(s, p.lp+"/") {
					continue
				}
				if engine.PathAllowed([]string{p.abs}, nil, s) {
					return pr.root, true
				}
			}
		}
	}
	return "", false
}

// ownProbes are the state of agent ("" every agent) as check locations
// (M1): each own pattern of the agent list ("*/.claude/*",
// "*/.claude.json*", "*/tmp/claude-*") where it lives (the home; "tmp/…"
// in /tmp and /private/tmp), with sample
// paths built from the pattern ("*" → "" and "gw-probe"). churn: the
// churn files under each sample too.
func (k *checker) ownProbes(agent string, churn bool) []probe {
	var out []probe
	for _, d := range agents.Builtin() {
		if agent != "" && d.ID != agent {
			continue
		}
		for _, p := range d.Own {
			rel := strings.TrimSuffix(strings.TrimPrefix(p, "*/"), "/*")
			bases := []string{"~/"}
			switch {
			case strings.HasPrefix(rel, "tmp/"):
				bases = []string{"/", "/private/"}
			}
			subs := []string{""}
			if isGlob(rel) {
				subs = []string{"", "gw-probe"}
			}
			for _, b := range bases {
				pr := probe{root: b + rel}
				if isGlob(rel) {
					pr.glob = k.abs(b + rel)
				}
				for _, sub := range subs {
					a := k.abs(b + strings.ReplaceAll(rel, "*", sub))
					pr.paths = append(pr.paths, a, path.Join(a, "gw-probe-entry"), path.Join(a, "gw-probe-entry/f"))
					if churn {
						for _, f := range churnFiles {
							pr.paths = append(pr.paths, path.Join(a, f))
						}
					}
				}
				out = append(out, pr)
			}
		}
	}
	return out
}

// checkCacheSize bounds the cached check results (one per distinct card
// input).
const checkCacheSize = 64

// checkCache holds check results by input: the checks of a card run
// once per distinct content, not on every parse, compile, push and page
// load.
var checkCache = struct {
	sync.Mutex
	m     map[[32]byte][]RuleCheck
	order [][32]byte
}{m: map[[32]byte][]RuleCheck{}}

// CheckRules runs the safety checks on a card. Results are cached by the
// card's input (IsDir answers included).
func CheckRules(in CheckInput) []RuleCheck {
	key, in := checkKey(in)
	checkCache.Lock()
	cs, ok := checkCache.m[key]
	checkCache.Unlock()
	if !ok {
		cs = checkCard(in)
		checkCache.Lock()
		if _, dup := checkCache.m[key]; !dup {
			if len(checkCache.order) >= checkCacheSize {
				delete(checkCache.m, checkCache.order[0])
				checkCache.order = checkCache.order[1:]
			}
			checkCache.m[key] = cs
			checkCache.order = append(checkCache.order, key)
		}
		checkCache.Unlock()
	}
	out := make([]RuleCheck, len(cs))
	for i, c := range cs {
		if c.Rule != nil {
			r := *c.Rule
			c.Rule = &r
		}
		out[i] = c
	}
	return out
}

// resetCheckCache empties the cache (tests and benchmarks).
func resetCheckCache() {
	checkCache.Lock()
	checkCache.m, checkCache.order = map[[32]byte][]RuleCheck{}, nil
	checkCache.Unlock()
}

// checkKey is the cache key of in, and in with IsDir replaced by its
// answers for the paths the checks ask about (literal paths of delete
// and rename denies), which are part of the key.
func checkKey(in CheckInput) ([32]byte, CheckInput) {
	var dirs []string
	if in.IsDir != nil && in.Home != "" {
		seen := map[string]bool{}
		for _, r := range in.Put.Rules {
			if r.Action != engine.ActionDeny || (!hasOp(r.Ops, "delete") && !hasOp(r.Ops, "rename")) {
				continue
			}
			for _, p := range r.Paths {
				if a := absPattern(p, in.Home); !isGlob(p) && !seen[a] {
					seen[a] = true
					if in.IsDir(a) {
						dirs = append(dirs, a)
					}
				}
			}
		}
		set := map[string]bool{}
		for _, d := range dirs {
			set[d] = true
		}
		in.IsDir = func(p string) bool { return set[p] }
	}
	b, _ := json.Marshal(struct {
		All                    bool
		Put                    RuleCardPut
		ExePath, Agent, Home   string
		Sensitive              []string
		FsReads, BlockAll, Dir bool
		Fold                   bool
		Dirs                   []string
	}{in.All, in.Put, in.ExePath, in.Agent, in.Home, in.Sensitive, in.FsReads, in.BlockAll, in.IsDir != nil, in.Fold || osFolds, dirs})
	return sha256.Sum256(b), in
}

// checkCard is runChecks with E1: on a card that is not in Block, an
// error is a warning (the rule is saved; Block would refuse it).
func checkCard(in CheckInput) []RuleCheck {
	out := runChecks(in)
	if in.Put.Mode != ModeBlock {
		for i := range out {
			if out[i].Level == CheckError {
				out[i].Level = CheckWarning
				out[i].Message += " Block would refuse this."
			}
		}
	}
	return out
}

// runChecks runs the checks.
func runChecks(in CheckInput) []RuleCheck {
	out := []RuleCheck{}
	add := func(level, code, msg string, rule int) {
		c := RuleCheck{Level: level, Code: code, Message: msg}
		if rule >= 0 {
			r := rule
			c.Rule = &r
		}
		out = append(out, c)
	}
	home := in.Home
	put := in.Put
	k := &checker{home: home, fold: in.Fold || osFolds}
	protected := k.whole(protectedRoots)
	churn, stateWhole := k.churn(churnRoots), k.whole(churnRoots)
	if in.All || in.Agent != "" {
		agent := in.Agent
		if in.All {
			agent = ""
		}
		churn = append(churn, k.ownProbes(agent, true)...)
		stateWhole = append(stateWhole, k.ownProbes(agent, false)...)
	}
	anywhere := k.churn([]string{probeDir})
	execs := k.whole(execDirs)
	loaders := k.whole(loaderRoots)
	sysData := k.whole(systemData)
	devices := k.whole(deviceRoots)
	npaths := 0
	for _, r := range put.Rules {
		npaths += max(len(r.Paths), 1)
	}
	if npaths > MaxCardPaths {
		add(CheckError, "too_many_paths", fmt.Sprintf("The rules have %d paths, limit %d.", npaths, MaxCardPaths), -1)
		return out
	}
	expanded := make([][]pat, len(put.Rules))
	for i, r := range put.Rules {
		expanded[i] = k.pats(r.Paths)
	}
	shadowBudget := maxShadowPairs
	for i, r := range put.Rules {
		ps := expanded[i]
		if r.Action == engine.ActionDeny {
			if root, ok := hit(ps, protected); ok {
				add(CheckError, "broad_deny", fmt.Sprintf("Rule %d denies %s as a whole: programs and the system stop working.", i+1, show(root)), i)
			}
			changes := hasOp(r.Ops, "delete") || hasOp(r.Ops, "rename") || hasOp(r.Ops, "write") || hasOp(r.Ops, "create")
			churnErr := false
			if changes {
				if loc, ok := hit(ps, churn); ok {
					churnErr = true
					add(CheckError, "atomic_save", fmt.Sprintf("Rule %d denies changes in %s, where programs keep their state, save files (temp file, then rename) and remove temp and lock files.", i+1, show(loc)), i)
				}
			}
			if hasOp(r.Ops, "delete") || hasOp(r.Ops, "rename") {
				if _, ok := hit(ps, anywhere); ok && !churnErr {
					churnErr = true
					add(CheckError, "atomic_save", fmt.Sprintf("Rule %d denies deletes or renames of lock, journal, temp or saved files in every folder: programs save files (temp file, then rename) and remove lock files there.", i+1), i)
				}
				if !churnErr {
					if p, ok := k.subtree(r.Paths, ps, in.IsDir); ok {
						add(CheckWarning, "subtree_changes", fmt.Sprintf("Rule %d denies deletes or renames under %s: a program that saves there (temp file, then rename) or keeps lock files there fails.", i+1, p), i)
					}
				}
			}
			if hasOp(r.Ops, "read") {
				if loc, ok := hit(ps, stateWhole); ok {
					add(CheckError, "state_read", fmt.Sprintf("Rule %d denies reads in %s as a whole: programs read their settings and state there.", i+1, show(loc)), i)
				}
			}
			if hasOp(r.Ops, "exec") {
				if loc, ok := hit(ps, execs); ok {
					add(CheckError, "exec_system", fmt.Sprintf("Rule %d denies running the programs in %s: system tools.", i+1, show(loc)), i)
				}
				for _, sh := range shells {
					if _, ok := hit(ps, []probe{{root: sh, paths: []string{k.abs(sh)}}}); ok {
						add(CheckError, "exec_system", fmt.Sprintf("Rule %d denies running the shell %s: programs run their commands through it.", i+1, sh), i)
						break
					}
				}
				if in.All && scriptPaths(r.Paths) {
					add(CheckWarning, "exec_script", fmt.Sprintf("Rule %d denies running scripts. For all programs the system filters a run by the interpreter's path, not the script's, so the rule may only watch.", i+1), i)
				}
			}
			if hasOp(r.Ops, "read") || hasOp(r.Ops, "exec") {
				if in.ExePath != "" {
					if _, ok := hit(ps, []probe{{paths: []string{k.abs(in.ExePath)}}}); ok {
						add(CheckError, "read_self", fmt.Sprintf("Rule %d denies reading the program's own executable (%s).", i+1, in.ExePath), i)
					}
				}
			}
			if hasOp(r.Ops, "read") {
				if loc, ok := overlaps(ps, loaders); ok {
					add(CheckError, "read_loader", fmt.Sprintf("Rule %d denies reads in %s: the system loads programs and libraries from there.", i+1, show(loc)), i)
				} else if loc, ok := overlaps(ps, sysData); ok {
					add(CheckError, "read_system", fmt.Sprintf("Rule %d denies reads of %s: programs read it to load libraries and resolve names, users, time zones or certificates.", i+1, loc), i)
				}
			}
			if loc, ok := overlaps(ps, devices); ok {
				add(CheckError, "devices", fmt.Sprintf("Rule %d denies operations in %s: programs use the devices and kernel files there (/dev/null, /dev/tty, /dev/fd, /dev/urandom, /proc/self).", i+1, loc), i)
			}
		}
		if r.Action == engine.ActionAllow {
			for _, p := range r.Paths {
				if root, ok := k.coversAny(p, []string{"/", "~/"}); ok {
					add(CheckWarning, "wide_allow", fmt.Sprintf("Rule %d allows %s as a whole: no rule after it (presets included) applies there.", i+1, show(root)), i)
					break
				}
			}
		}
		if shadowBudget > 0 {
			j, cost := k.shadowedBy(put.Rules, expanded, i, shadowBudget)
			shadowBudget -= cost
			if j >= 0 {
				add(CheckWarning, "shadowed", fmt.Sprintf("Rule %d never applies: rule %d before it matches all its paths and operations.", i+1, j+1), i)
			}
		}
		if hasOp(r.Ops, "read") && !in.FsReads && !allSensitive(r.Paths, in.Sensitive, home) {
			add(CheckWarning, "reads_not_recorded", fmt.Sprintf("Rule %d covers reads outside the sensitive paths. Such reads are not stored: the preview cannot count them, and Watch does not report them. Only Block acts on them.", i+1), i)
		}
	}
	presets := map[string]bool{}
	for _, p := range put.Presets {
		presets[p] = true
	}
	if presets[PresetDeletes] {
		if len(put.PresetFolders) == 0 {
			add(CheckError, "deletes_no_folders", ErrDeletesNoFolders.Error()+".", -1)
		}
		for _, f := range put.PresetFolders {
			if root, ok := k.coversAny(f, []string{"/", "~/"}); ok {
				add(CheckWarning, "deletes_folder_wide", fmt.Sprintf("The folder %s holds your whole home: the deletes preset blocks nothing.", show(root)), -1)
				break
			}
		}
	}
	block := put.Mode == ModeBlock
	if block && presets[PresetSecrets] {
		add(CheckWarning, "owner_untrusted", UntrustedOwnersText, -1)
	}
	if in.All && block {
		if !in.BlockAll {
			add(CheckWarning, "block_all_unavailable", "Block for all programs is not available on this OS yet: the rules run as Watch.", -1)
		}
		rules, _ := CompileChain(ChainInput{All: true, Custom: put.Rules, Presets: put.Presets, Folders: put.PresetFolders, Home: home})
		seen := map[string]bool{}
		for _, r := range rules {
			if r.EnforceableAll == nil || *r.EnforceableAll {
				continue
			}
			key := r.Origin
			idx := -1
			if r.Origin == OriginCustom {
				key = fmt.Sprintf("custom/%d", r.Index)
				idx = r.Index
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			what := fmt.Sprintf("Rule %d", r.Index+1)
			if r.Origin != OriginCustom {
				what = "Preset " + presetText[r.Origin][0]
			}
			add(CheckWarning, "watch_only", fmt.Sprintf("%s: %s has no folder the system can filter on, so it runs as Watch for all programs.", what, strings.Join(r.Paths, ", ")), idx)
		}
	}
	return out
}

// subtree reports a path of a delete or rename deny that is a folder
// subtree (a glob that matches files in a folder under its prefix, or a
// literal folder): its pattern as written.
func (k *checker) subtree(paths []string, ps []pat, isDir func(string) bool) (string, bool) {
	for n, p := range ps {
		w := "/"
		if n < len(paths) {
			w = paths[n]
		}
		if isGlob(p.abs) {
			s := path.Join(p.lp, "gw-probe", "x.txt")
			if engine.PathAllowed([]string{p.abs}, nil, s) {
				return w, true
			}
			continue
		}
		if isDir != nil && k.home != "" && isDir(absPattern(w, k.home)) {
			return w, true
		}
	}
	return "", false
}

// scriptPaths reports whether a path looks like a script.
func scriptPaths(paths []string) bool {
	for _, p := range paths {
		b := strings.ToLower(p[strings.LastIndexByte(p, '/')+1:])
		for _, e := range scriptExts {
			if strings.HasSuffix(b, e) {
				return true
			}
		}
	}
	return false
}

// overlaps: the first root one of ps can match something in: its literal
// prefix inside the root, or a match of the root as a whole.
func overlaps(ps []pat, roots []probe) (string, bool) {
	for _, r := range roots {
		for _, p := range ps {
			if under(p.lp, r.paths[0]) {
				return r.root, true
			}
		}
		if root, ok := hit(ps, []probe{r}); ok {
			return root, true
		}
	}
	return "", false
}

func show(p string) string {
	if p == "~/" {
		return "your home folder (~)"
	}
	return p
}

func hasOp(ops []string, op string) bool {
	if len(ops) == 0 {
		return true
	}
	for _, o := range ops {
		if o == op {
			return true
		}
	}
	return false
}

// absPattern expands a pattern's home ("" home: "~/" stays, compared as
// text).
func absPattern(p, home string) string {
	if home == "" {
		return cleanPattern(p)
	}
	return cleanPattern(expandHome([]string{p}, strings.TrimSuffix(home, "/"))[0])
}

// covers reports whether the expanded pattern p matches every path under
// the expanded location l (l itself included): a literal at or above l,
// or a glob whose literal prefix is at or above l and whose rest is only
// "*" and "**".
func covers(p, l string) bool {
	if !isGlob(p) {
		return under(l, p)
	}
	i := globAt(p)
	if i < 0 { // escaped: one path, no subtree
		return false
	}
	lp := LiteralPrefix(p)
	rest := p[strings.LastIndexByte(p[:i], '/')+1:]
	for _, s := range strings.Split(rest, "/") {
		if s != "*" && s != "**" {
			return false
		}
	}
	return under(l, lp) && strings.Contains(rest, "**")
}

// under reports whether p is base or under it.
func under(p, base string) bool {
	if base == "/" {
		return true
	}
	if strings.HasSuffix(base, "/") { // "~/"
		return p == base || strings.HasPrefix(p, base)
	}
	return p == base || strings.HasPrefix(p, base+"/")
}

// coversAny: the first root that pattern p covers (a pattern inside a
// root is fine).
func (k *checker) coversAny(p string, roots []string) (string, bool) {
	a := k.abs(p)
	for _, r := range roots {
		if covers(a, k.abs(r)) {
			return r, true
		}
	}
	return "", false
}

// allSensitive reports whether every path is under a sensitive path.
func allSensitive(paths, sensitive []string, home string) bool {
	for _, p := range paths {
		lp := LiteralPrefix(absPattern(p, home))
		ok := false
		for _, s := range sensitive {
			if under(lp, absPattern(s, home)) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// shadowedBy is the index of an earlier custom rule that matches every
// path and operation of rule i (-1: none), and the path pairs it compared
// (at most budget). Only earlier rules without an except are compared.
func (k *checker) shadowedBy(rules []FsRule, ps [][]pat, i, budget int) (int, int) {
	r := rules[i]
	cost := 0
	for j := 0; j < i; j++ {
		e := rules[j]
		if len(e.Except) > 0 || !opsCover(e.Ops, r.Ops) {
			continue
		}
		all := len(r.Paths) > 0
		for _, p := range ps[i] {
			hit := len(e.Paths) == 0
			for _, q := range ps[j] {
				if hit {
					break
				}
				cost++
				// p's matches are all under its literal prefix.
				hit = covers(q.abs, p.lp)
			}
			if !hit {
				all = false
				break
			}
		}
		if all {
			return j, cost
		}
		if cost >= budget {
			return -1, cost
		}
	}
	return -1, cost
}

// opsCover: ops a include every op of b (empty = all).
func opsCover(a, b []string) bool {
	if len(a) == 0 {
		return true
	}
	if len(b) == 0 {
		return false
	}
	for _, o := range b {
		if !hasOp(a, o) {
			return false
		}
	}
	return true
}
