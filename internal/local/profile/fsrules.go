package profile

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/bmatcuk/doublestar/v4"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/filecat"
)

// File rules: two chains of fs rules.
//
//   - The app chain of a profile: its custom fs_rules, then its presets
//     (fs_presets) expanded. It applies to the profile's processes.
//   - The all-programs chain (File.AllPrograms): its custom rules, then
//     its presets. It applies to every process the layer tracks, the
//     default profile's included. A rule's except lists programs it does
//     not apply to, matched on the process's own identity.
//
// Each chain is first-match-wins (engine.FsRuleMatch, the engine's own
// path grammar and canonicalization). Both chains are evaluated; the
// stronger outcome wins (deny > would_deny > allow > observe).

// Chains (FsRuleDecision.Chain).
const (
	ChainApp = "app"
	ChainAll = "all"
)

// AllID names the all-programs chain in rule refs ("local:all/fs/<n>")
// and in the rules API. No profile may use it as its id.
const AllID = "all"

// MaxChainRules bounds a compiled chain (the engine's limit on an
// application's fs_rules).
const MaxChainRules = 256

// AllPrograms is the all-programs chain as the file has it.
type AllPrograms struct {
	FsEnforcementMode engine.Mode `json:"fs_enforcement_mode,omitempty"`
	FsPresets         []string    `json:"fs_presets,omitempty"`
	FsPresetFolders   []string    `json:"fs_preset_folders,omitempty"`
	FsRules           []FsRule    `json:"fs_rules,omitempty"`
}

// FsRule is one file rule: the engine's fs rule, plus Except (the
// all-programs chain only): programs the rule does not apply to, matched on
// the process's own identity (not inherited from its parent). Paths use
// the monitor_paths grammar (engine.ValidateFsPathPattern); empty Ops is
// every operation.
type FsRule struct {
	Action engine.Action      `json:"action" ts:"\"allow\" | \"deny\""`
	Paths  []string           `json:"paths"`
	Ops    []string           `json:"ops"`
	Except []engine.MatchRule `json:"except,omitempty"`
}

// Rule origins (CompiledFsRule.Origin): a custom rule, a preset id, or
// the built-in rules that protect the layer file (BuiltinRules).
const (
	OriginCustom  = "custom"
	OriginBuiltin = "builtin"
)

// builtinOps are the ops the built-in rule denies: every change.
var builtinOps = []string{"write", "create", "delete", "rename", "setattr"}

// StoreFolder is the name of the local store's folder in the layer file's
// folder on macOS: the day files, meta.db, the recovery file, the learned
// bypass and api.sock.
//
// Keep it equal to the name in the host app (LocalLayer.swift, storeDir):
// the host makes the folder, and the built-in read rule guards the folder
// of this name. If the two differ, the rule guards a folder that is not
// the store.
const StoreFolder = "local"

// BuiltinRules are the rules that protect the layer file and the store
// (always in force, not only while a
// chain blocks): no program but the host app changes the
// folder that holds the file (else a program could turn its own rules
// off), or renames or deletes the folder that holds that folder (the app
// group container: moving it moves the file; M3). The second rule is an
// exact match (a glob of one name, "…/group.co.greywatc[h]"), not a
// subtree: the system writes in the container (cfprefsd keeps
// Library/Preferences there). They are first in the all-programs chain,
// always block, and cannot be removed.
//
// The third rule closes the store to reads: the files
// are the user's on macOS, so any program of the user could open the day
// files with SQLite and read the metadata that is in clear, past the AI
// access switch and the AI call log. Only the store folder: programs read
// the CA files next to it (mitm-ca.crt, ca-bundle.pem, ca-env.sh). The
// desktop app and greywatch-ai only connect to api.sock there, which is
// not an open. An open of a folder (a listing) is a read too. Not covered:
// root has no layer, so its programs are not asked.
func BuiltinRules(layerDir string, hostApp []engine.MatchRule) []FsRule {
	out := []FsRule{{
		Action: engine.ActionDeny, Paths: []string{layerDir}, Ops: append([]string{}, builtinOps...),
		Except: append([]engine.MatchRule(nil), hostApp...),
	}}
	if c := path.Dir(layerDir); c != "/" && c != "." {
		out = append(out, FsRule{
			Action: engine.ActionDeny, Paths: []string{exactGlob(c)}, Ops: []string{"delete", "rename"},
			Except: append([]engine.MatchRule(nil), hostApp...),
		})
	}
	// Last, so the refs of the two rules before it stay (stored events
	// name them by index).
	out = append(out, FsRule{
		Action: engine.ActionDeny, Paths: []string{path.Join(layerDir, StoreFolder)}, Ops: []string{"read"},
		Except: append([]engine.MatchRule(nil), hostApp...),
	})
	return out
}

// exactGlob is a glob that matches the path p alone: p with its glob
// characters escaped and its last character as a class ("/a/b" →
// "/a/[b]").
func exactGlob(p string) string {
	esc := func(s string) string {
		var b strings.Builder
		for _, c := range s {
			if strings.ContainsRune(globEscapes, c) {
				b.WriteByte('\\')
			}
			b.WriteRune(c)
		}
		return b.String()
	}
	_, n := utf8.DecodeLastRuneInString(p)
	return esc(p[:len(p)-n]) + "[" + esc(p[len(p)-n:]) + "]"
}

// CompiledFsRule is one rule of a compiled chain: where it comes from
// (Origin: "custom" or a preset id; Index: its position in the custom
// rules or in the preset's expansion). EnforceableAll (all-programs chain
// only): the rule has a literal path prefix the kernel can filter on, so
// Block can block it; false: it runs as Watch. Its position in the chain
// is the n of its rule ref.
type CompiledFsRule struct {
	FsRule
	Origin         string `json:"origin"`
	Index          int    `json:"index"`
	EnforceableAll *bool  `json:"enforceable_all,omitempty"`
}

// ChainInput is one chain as the file has it.
type ChainInput struct {
	// All: the all-programs chain (owner exceptions only, no agent
	// allows; enforceability is computed).
	All     bool
	Custom  []FsRule
	Presets []string
	Folders []string
	// Agent is the built-in agent id of the profile's program (app chain
	// only), "" for none: its own files are allowed by the presets.
	Agent string
	// Home is the user's home, for enforceability ("" = unknown: then
	// only "/" and the home itself have no usable prefix).
	Home string
	// Builtin are the built-in rules (all-programs chain only), first.
	Builtin []FsRule
}

// CompileChain builds a chain: the custom rules first (a custom allow can
// carve out of a preset), then the presets in PresetOrder. In the
// all-programs chain a deny rule is split by path into a part with a
// usable literal prefix and a part without (Watch only), keeping order.
func CompileChain(in ChainInput) ([]CompiledFsRule, error) {
	var out []CompiledFsRule
	for i, r := range in.Builtin {
		out = append(out, CompiledFsRule{FsRule: cloneRule(r), Origin: OriginBuiltin, Index: i})
	}
	for i, r := range in.Custom {
		out = append(out, CompiledFsRule{FsRule: cloneRule(r), Origin: OriginCustom, Index: i})
	}
	want := map[string]bool{}
	for _, p := range in.Presets {
		if !KnownPreset(p) {
			return nil, fmt.Errorf("unknown preset %q", p)
		}
		want[p] = true
	}
	for _, id := range PresetOrder {
		if !want[id] {
			continue
		}
		rules, err := ExpandPreset(id, PresetOptions{All: in.All, Folders: in.Folders, Agent: in.Agent})
		if err != nil {
			return nil, err
		}
		for i, r := range rules {
			out = append(out, CompiledFsRule{FsRule: r, Origin: id, Index: i})
		}
	}
	if in.All {
		out = splitEnforceable(out, in.Home)
	}
	if len(out) > MaxChainRules {
		return nil, fmt.Errorf("the rules compile to %d rules, limit %d", len(out), MaxChainRules)
	}
	return out, nil
}

func cloneRule(r FsRule) FsRule {
	r.Paths = append([]string{}, r.Paths...)
	r.Ops = append([]string{}, r.Ops...)
	if r.Except != nil {
		r.Except = append([]engine.MatchRule(nil), r.Except...)
	}
	return r
}

// splitEnforceable marks every rule of the all-programs chain: an allow
// needs no prefix (true); a deny is split into its paths with a usable
// literal prefix and those without.
func splitEnforceable(rules []CompiledFsRule, home string) []CompiledFsRule {
	yes, no := true, false
	out := make([]CompiledFsRule, 0, len(rules))
	for _, r := range rules {
		if r.Action != engine.ActionDeny {
			r.EnforceableAll = &yes
			out = append(out, r)
			continue
		}
		var good, bad []string
		for _, p := range r.Paths {
			if _, ok := UsablePrefix(p, home); ok {
				good = append(good, p)
			} else {
				bad = append(bad, p)
			}
		}
		if len(r.Paths) == 0 {
			bad = nil // no paths: every path, no prefix
			r.EnforceableAll = &no
			out = append(out, r)
			continue
		}
		if len(good) > 0 {
			g := r
			g.FsRule = cloneRule(r.FsRule)
			g.Paths, g.EnforceableAll = good, &yes
			out = append(out, g)
		}
		if len(bad) > 0 {
			b := r
			b.FsRule = cloneRule(r.FsRule)
			b.Paths, b.EnforceableAll = bad, &no
			out = append(out, b)
		}
	}
	return out
}

// LiteralPrefix is the part of a path pattern before its first glob
// segment, cleaned ("~/.ssh/**" → "~/.ssh", "/**/.env" → "/"). A pattern
// without glob characters is its own prefix (a subtree). In a glob, "\x"
// is x (the engine's doublestar escape): "~/p/\[id\]/*" → "~/p/[id]".
func LiteralPrefix(pat string) string {
	if !isGlob(pat) {
		return cleanPattern(pat)
	}
	i := globAt(pat)
	if i < 0 { // every glob character escaped: the path itself
		return cleanPattern(unescapeGlob(pat))
	}
	p := strings.TrimSuffix(pat[:strings.LastIndexByte(pat[:i], '/')+1], "/")
	if p == "" || p == "~" || p == "$HOME" {
		p += "/"
	}
	return cleanPattern(unescapeGlob(p))
}

// globAt is the index of the first glob metacharacter of pat not escaped
// with "\" (-1: none).
func globAt(pat string) int {
	for i := 0; i < len(pat); i++ {
		switch pat[i] {
		case '\\':
			i++
		case '*', '?', '[', '{':
			return i
		}
	}
	return -1
}

// globEscapes are the characters "\" may escape in a rule path: the glob
// metacharacters, "\" itself and "," (in an alternation).
const globEscapes = `*?[]{}\,`

// badEscape reports a "\" in p that does not escape a glob metacharacter
// (globEscapes). The engine reads "\" as an escape in a glob and as a
// plain character in a literal path, so "~/\.ssh/**" and "~/\.ssh" name
// different files: such a path is refused.
func badEscape(p string) bool {
	for i := 0; i < len(p); i++ {
		if p[i] != '\\' {
			continue
		}
		if i+1 >= len(p) || !strings.ContainsRune(globEscapes, rune(p[i+1])) {
			return true
		}
		i++
	}
	return false
}

// cleanPattern cleans a pattern as the engine does, keeping "~/" and
// "$HOME/" roots: "~/" stays "~/".
func cleanPattern(p string) string {
	for _, root := range []string{"~", "$HOME"} {
		if p == root || p == root+"/" {
			return root + "/"
		}
		if strings.HasPrefix(p, root+"/") {
			rest := strings.TrimPrefix(path.Clean("/"+p[len(root)+1:]), "/")
			if rest == "" {
				return root + "/"
			}
			return root + "/" + rest
		}
	}
	return path.Clean(p)
}

// UsablePrefix returns the literal prefix of pat, and whether the kernel
// can filter on it for Block for all programs: every kernel prefix of pat
// (KernelPrefixes, string prefixes) leaves out the home as a whole, every
// folder above it and the folders that hold the homes (home: the user's
// home; "" = only "/" and "~/" are refused).
func UsablePrefix(pat, home string) (string, bool) {
	lp := LiteralPrefix(pat)
	h := strings.TrimSuffix(home, "/")
	for _, kp := range KernelPrefixes(pat, h) {
		if kp == "" || kp == "/" || kp == "~" || kp == "~/" || kp == "$HOME" || kp == "$HOME/" {
			return lp, false
		}
		// A string prefix of "<home>/" selects the whole home (and maybe
		// more): "/Users/me", "/Users/m", "/U".
		if h != "" && hasPrefixFold(h+"/", kp) {
			return lp, false
		}
		for _, top := range homeParents {
			if hasPrefixFold(top+"/", kp) {
				return lp, false
			}
		}
	}
	return lp, true
}

// hasPrefixFold is strings.HasPrefix without case.
func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// homeParents are the folders that hold the homes.
var homeParents = []string{"/Users", "/home", "/var/root", "/private/var/root", "/root"}

// fsChain is a compiled chain ready for matching: paths home-expanded (and
// lowercased with FoldCase), excepts lowercased.
type fsChain struct {
	rules   []engine.FsAccessRule
	except  [][]engine.MatchRule
	enforce []bool // all-programs chain: the rule can block
	origin  []CompiledFsRule
	// guard: per deny rule, the kernel prefixes of its usable paths (moved:
	// a folder above one of them holds the rule's files).
	guard [][]string
	// pre: per rule, a necessary condition per path pattern (its literal
	// prefix, and the glob of its last segment): a path that meets none
	// cannot match, so the engine walk is skipped (the engine still
	// decides every match). nil: no paths (every path).
	pre [][]pathPre
}

// pathPre is a necessary condition of one path pattern: the path is lp or
// under it ("/": any), and its last segment matches name ("": any).
type pathPre struct{ lp, name string }

// newFsChain expands a compiled chain for one user.
func newFsChain(rules []CompiledFsRule, home string, fold bool) *fsChain {
	c := &fsChain{origin: rules}
	for _, r := range rules {
		paths := lowerPaths(expandHome(r.Paths, home), fold)
		c.rules = append(c.rules, engine.FsAccessRule{Action: r.Action, Paths: paths, Ops: append([]string(nil), r.Ops...)})
		c.except = append(c.except, lowerRules(r.Except, fold))
		c.enforce = append(c.enforce, r.EnforceableAll == nil || *r.EnforceableAll)
		var guard []string
		if r.Action == engine.ActionDeny {
			for _, p := range r.Paths {
				if _, ok := UsablePrefix(p, home); ok {
					guard = append(guard, lowerPaths(KernelPrefixes(p, home), fold)...)
				}
			}
		}
		c.guard = append(c.guard, guard)
		var pre []pathPre
		for _, p := range paths {
			pp := pathPre{lp: LiteralPrefix(p)}
			if !strings.HasPrefix(pp.lp, "/") {
				pp.lp = "/"
			}
			if isGlob(p) && !strings.Contains(p, "{") {
				if last := p[strings.LastIndexByte(p, '/')+1:]; last != "**" && last != "" {
					pp.name = last
				}
			}
			pre = append(pre, pp)
		}
		c.pre = append(c.pre, pre)
	}
	return c
}

// candidate is rule i as the engine must see it for cp: ok false when it
// cannot match (maybe); else the rule, with only the path patterns that
// can match cp when that is fewer (a rule matches when any path does, so
// the decision is the same, and the engine cleans fewer patterns).
func (c *fsChain) candidate(i int, cp, class string) (engine.FsAccessRule, bool) {
	if !c.maybe(i, cp, class) {
		return engine.FsAccessRule{}, false
	}
	r := c.rules[i]
	pre := c.pre[i]
	if len(pre) < 4 {
		return r, true
	}
	var keep []string
	for k, pp := range pre {
		if pp.ok(cp) {
			keep = append(keep, r.Paths[k])
		}
	}
	r.Paths = keep
	return r, true
}

// ok reports whether cp meets the condition.
func (pp pathPre) ok(cp string) bool {
	lp := pp.lp
	if lp != "/" && cp != lp && (!strings.HasPrefix(cp, lp) || len(cp) <= len(lp) || cp[len(lp)] != '/') {
		return false
	}
	if pp.name != "" {
		base := cp[strings.LastIndexByte(cp, '/')+1:]
		if ok, _ := doublestar.Match(pp.name, base); !ok {
			return false
		}
	}
	return true
}

// maybe reports whether rule i can match the cleaned path cp and class
// (a necessary condition: ops, then literal prefixes).
func (c *fsChain) maybe(i int, cp, class string) bool {
	if ops := c.rules[i].Ops; len(ops) > 0 {
		ok := false
		for _, o := range ops {
			if o == class || (class == "readwrite" && (o == "read" || o == "write")) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	pre := c.pre[i]
	if pre == nil {
		return true
	}
	for _, pp := range pre {
		if pp.ok(cp) {
			return true
		}
	}
	return false
}

func cleanPath(p string) string {
	if p == "" {
		return ""
	}
	return path.Clean(p)
}

// match is the first rule that applies to the process id and matches
// (path, class): its verdict and index (-1: none). A rule whose except
// matches id is skipped.
func (c *fsChain) match(id engine.Identity, p, class string) (engine.Verdict, int) {
	if c == nil {
		return engine.VerdictObserve, -1
	}
	return c.matchClean(id, cleanPath(p), class)
}

// matchClean is match for a cleaned path.
func (c *fsChain) matchClean(id engine.Identity, cp, class string) (engine.Verdict, int) {
	var one [1]engine.FsAccessRule
	for i := range c.rules {
		r, ok := c.candidate(i, cp, class)
		if !ok {
			continue
		}
		if len(c.except[i]) > 0 && excepted(c.except[i], id) {
			continue
		}
		one[0] = r
		if v, j := engine.FsRuleMatch(one[:], cp, class); j >= 0 {
			return v, i
		}
	}
	return engine.VerdictObserve, -1
}

// moved is the first deny rule on reads or writes that applies to id and
// that a rename or hard link of cp to ct takes files out of (-1: none). The
// rules name files by path, so after such a move the files have a path the
// rule does not cover, and the program can read or change them there:
//   - cp is a file or folder the rule covers, and the rule does not cover
//     ct (a move or a link out of the rule's folder; a move inside it is
//     left to the rule's own rename class);
//   - above (a rename): cp is a folder above one of the rule's folders.
//
// An allow rule that covers cp first ends the walk, as in match.
func (c *fsChain) moved(id engine.Identity, cp, ct string, above bool) int {
	if c == nil || cp == "" || ct == "" {
		return -1
	}
	var one [1]engine.FsAccessRule
	for i, r := range c.rules {
		if len(c.except[i]) > 0 && excepted(c.except[i], id) {
			continue
		}
		one[0] = engine.FsAccessRule{Action: r.Action, Paths: r.Paths}
		_, j := engine.FsRuleMatch(one[:], cp, "read")
		if r.Action != engine.ActionDeny {
			if j >= 0 {
				return -1
			}
			continue
		}
		if len(r.Ops) > 0 && !slices.Contains(r.Ops, "read") && !slices.Contains(r.Ops, "write") {
			continue // a rule on creates or deletes: the move leaves it nothing to evade
		}
		if j >= 0 {
			if _, k := engine.FsRuleMatch(one[:], ct, "read"); k < 0 {
				return i
			}
			continue
		}
		if above {
			for _, g := range c.guard[i] {
				if strings.HasPrefix(g, cp+"/") {
					return i
				}
			}
		}
	}
	return -1
}

// denyFrom is the first deny rule at or after start that can block
// (enforce), applies to id and matches (cp, class); -1 none.
func (c *fsChain) denyFrom(id engine.Identity, cp, class string, start int) int {
	var one [1]engine.FsAccessRule
	for i := start; i < len(c.rules); i++ {
		if c.rules[i].Action != engine.ActionDeny || !c.enforce[i] {
			continue
		}
		r, ok := c.candidate(i, cp, class)
		if !ok || (len(c.except[i]) > 0 && excepted(c.except[i], id)) {
			continue
		}
		one[0] = r
		if _, j := engine.FsRuleMatch(one[:], cp, class); j >= 0 {
			return i
		}
	}
	return -1
}

func excepted(rules []engine.MatchRule, id engine.Identity) bool {
	for _, r := range rules {
		if r.Matches(id) {
			return true
		}
	}
	return false
}

// prefixes are the kernel path prefixes of the chain's enforceable deny
// rules (KernelPrefixes), expanded, without one that another one starts
// with.
func (c *fsChain) prefixes(home string, fold bool) []string {
	var ps []string
	for i, r := range c.origin {
		if r.Action != engine.ActionDeny || !c.enforce[i] {
			continue
		}
		for _, p := range r.Paths {
			if _, ok := UsablePrefix(p, home); !ok {
				continue
			}
			ps = append(ps, lowerPaths(KernelPrefixes(p, home), fold)...)
		}
	}
	return dedupPrefixes(ps)
}

// dedupPrefixes sorts string prefixes and drops each one an earlier one
// starts with (sorted, every string that starts with q follows q).
func dedupPrefixes(ps []string) []string {
	sort.Strings(ps)
	var out []string
	for _, p := range ps {
		if n := len(out); n > 0 && strings.HasPrefix(p, out[n-1]) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// KernelPrefixes are the string prefixes (not bound to a folder: the ES
// target-path filter compares text) that every path pat can match starts
// with, home-expanded: a literal is itself, a glob the text before its
// first glob character ("/private/etc/cron*/**" → "/private/etc/cron"),
// with its escapes removed ("~/p/\[id\]/*" → "<home>/p/[id]/").
// A Chromium profile file ("<user data>/*/Login Data") is the file in
// "Default" and the numbered profiles ("<user data>/Profile "), not the
// whole user data folder; the other profiles (Guest, System) are then
// only watched.
func KernelPrefixes(pat, home string) []string {
	a := pat
	if home != "" {
		a = expandHome([]string{pat}, strings.TrimSuffix(home, "/"))[0]
	}
	if !isGlob(a) {
		return []string{cleanPattern(a)}
	}
	i := globAt(a)
	if i < 0 { // every glob character escaped: the path itself
		return []string{cleanPattern(unescapeGlob(a))}
	}
	if strings.HasPrefix(a[i:], "*/") && i > 0 && a[i-1] == '/' && globAt(a[i+2:]) < 0 {
		dir, rest := unescapeGlob(a[:i-1]), unescapeGlob(a[i+2:])
		for _, d := range filecat.ChromiumDirs {
			if home != "" {
				d = expandHome([]string{d}, strings.TrimSuffix(home, "/"))[0]
			}
			if d == dir {
				return []string{dir + "/Default/" + rest, dir + "/Profile "}
			}
		}
	}
	return []string{unescapeGlob(a[:i])}
}

// Modes of the rules page (RuleCard.Mode) and the file's mode.
const (
	ModeOff   = "off"
	ModeWatch = "watch"
	ModeBlock = "block"
)

// CardMode is the rules page mode of an engine mode.
func CardMode(m engine.Mode) string {
	switch m {
	case engine.ModeShadow:
		return ModeWatch
	case engine.ModeEnforce:
		return ModeBlock
	default:
		return ModeOff
	}
}

// EngineMode is the engine mode of a rules page mode.
func EngineMode(m string) (engine.Mode, error) {
	switch m {
	case ModeOff, "":
		return engine.ModeOff, nil
	case ModeWatch:
		return engine.ModeShadow, nil
	case ModeBlock:
		return engine.ModeEnforce, nil
	}
	return "", fmt.Errorf("mode must be off, watch or block, got %q", m)
}

// validateFsRules checks file rules: action, paths, known op classes and
// the engine's limits; except only where allowed.
func validateFsRules(what string, rules []FsRule, allowExcept bool) error {
	if len(rules) > MaxChainRules {
		return fmt.Errorf("%s has %d rules, limit %d", what, len(rules), MaxChainRules)
	}
	n := 0
	for _, r := range rules {
		n += len(r.Paths)
	}
	if n > MaxCardPaths {
		return fmt.Errorf("%s have %d paths, limit %d", what, n, MaxCardPaths)
	}
	for i, r := range rules {
		w := fmt.Sprintf("%s[%d]", what, i)
		if err := checkRulePaths(w+".paths", r.Paths); err != nil {
			return err
		}
		if err := engine.ValidateFsAccessRules([]engine.FsAccessRule{{Action: r.Action, Paths: r.Paths, Ops: r.Ops}}); err != nil {
			return fmt.Errorf("%s: %w", w, err)
		}
		if len(r.Except) > 0 && !allowExcept {
			return fmt.Errorf("%s: except is for the all-programs rules only", w)
		}
		if err := checkRules(w+".except", r.Except); err != nil {
			return err
		}
	}
	return nil
}

// checkRulePaths is checkPaths for rule paths, which must not have "."
// or ".." segments: the engine cleans them away ("~/../other/**" is
// "/Users/other/**"), but the prefilter and the kernel prefixes read
// the text. A "\\" must escape a glob character (badEscape).
func checkRulePaths(what string, paths []string) error {
	if err := checkPaths(what, paths); err != nil {
		return err
	}
	for _, p := range paths {
		if badEscape(p) {
			return fmt.Errorf("%s %q: \\ only escapes a glob character (* ? [ ] { } , \\); remove it", what, p)
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == "." || seg == ".." {
				return fmt.Errorf("%s %q: \".\" and \"..\" are not allowed in rule paths", what, p)
			}
		}
	}
	return nil
}

// validatePresets checks preset ids and their folders.
func validatePresets(what string, presets, folders []string) error {
	if len(presets) > len(PresetOrder) {
		return fmt.Errorf("%s has %d entries", what, len(presets))
	}
	seen := map[string]bool{}
	for _, p := range presets {
		if !KnownPreset(p) {
			return fmt.Errorf("%s: unknown preset %q", what, p)
		}
		if seen[p] {
			return fmt.Errorf("%s: %q twice", what, p)
		}
		seen[p] = true
	}
	if err := checkRulePaths(strings.Replace(what, "presets", "preset_folders", 1), folders); err != nil {
		return err
	}
	if seen[PresetDeletes] && len(folders) == 0 {
		return ErrDeletesNoFolders
	}
	return nil
}

// ErrDeletesNoFolders: the deletes preset needs the folders where deletes
// stay allowed.
var ErrDeletesNoFolders = errors.New(`the "Block deletes outside chosen folders" preset needs at least one folder`)

// FsMatcher evaluates one compiled chain with the engine's matching, for
// the rules preview: the same expansion, canonicalization and except
// handling as capture.
type FsMatcher struct {
	c    *fsChain
	fold bool
}

// NewFsMatcher expands a compiled chain for one user.
func NewFsMatcher(rules []CompiledFsRule, home string, fold bool) *FsMatcher {
	return &FsMatcher{c: newFsChain(rules, strings.TrimSuffix(home, "/"), fold), fold: fold}
}

// sides are the (path, class) pairs one stored operation is decided on:
// both sides of a rename or link, the read and write halves of an O_RDWR
// open.
func (m *FsMatcher) sides(p, target, op, access string) [][2]string {
	classes := []string{engine.FsOpClass(op, access)}
	if classes[0] == "readwrite" {
		classes = []string{"read", "write"}
	}
	var out [][2]string
	for _, x := range []string{p, target} {
		if x == "" {
			continue
		}
		if m.fold {
			x = strings.ToLower(x)
		}
		x = cleanPath(x)
		for _, c := range classes {
			out = append(out, [2]string{x, c})
		}
	}
	return out
}

// NeedsIdentity reports whether a rule with an except matches the
// operation (then Decide needs the process's identity).
func (m *FsMatcher) NeedsIdentity(p, target, op, access string) bool {
	for _, s := range m.sides(p, target, op, access) {
		cp := s[0]
		for i := range m.c.rules {
			if len(m.c.except[i]) == 0 {
				continue
			}
			r, ok := m.c.candidate(i, cp, s[1])
			if !ok {
				continue
			}
			if _, j := engine.FsRuleMatch([]engine.FsAccessRule{r}, cp, s[1]); j >= 0 {
				return true
			}
		}
	}
	return false
}

// Decide returns the rule that decides one stored operation of a process
// whose own identity is id (-1: none) and its verdict; of the sides, a
// deny wins over an allow (capture's "stronger").
func (m *FsMatcher) Decide(id engine.Identity, p, target, op, access string) (int, engine.Verdict) {
	if m.fold {
		id.Path, id.Script = strings.ToLower(id.Path), strings.ToLower(id.Script)
	}
	best, bv := -1, engine.VerdictObserve
	for _, s := range m.sides(p, target, op, access) {
		v, i := m.c.matchClean(id, s[0], s[1])
		if i < 0 {
			continue
		}
		if best < 0 || (v == engine.VerdictDeny && bv != engine.VerdictDeny) {
			best, bv = i, v
		}
	}
	return best, bv
}
