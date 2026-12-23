package fsmon

// Local file rule enforcement in
// the kernel (bpf/localfs.bpf.c). This file compiles one user's local
// chains (profile.KernelChains) into what the program reads: automata that
// give, for a path, the set of rules that match it; per set, the decision
// list the kernel walks with the reader's exceptions; an automaton over the
// reader's executable path for the exceptions; and a cheap prefilter (rule
// folders by inode, file names, name suffixes). Pure Go, so it is tested
// on every platform against profile.Layer.FsClassFor.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"path"
	"regexp/syntax"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// Decision verdicts (VERDICT_* in localfs.bpf.c).
const (
	localNone  = 0
	localAllow = 1
	localWatch = 2
	localBlock = 3
)

const (
	// localDecisionMax entries per decision list (DECISIONS in the program).
	localDecisionMax = 8
	// localExceptMax exception lists per user: one bit each.
	localExceptMax = 32
	localSuffixMax = 8
	localSuffixLen = 16
	localChainMax  = 65535 // rule index is a u16
	// localGroupMax automata per chain: a chain too large for one
	// automaton is split in rule order (secrets and env_history together
	// exceed dfaStateMax).
	localGroupMax = 4
	// localExpandMax folders a glob folder part may expand to.
	localExpandMax = 64
)

// localEntry and localDecision are struct entry and struct decision.
type localEntry struct {
	Rule    uint16
	Except  uint8 // 0: none, else the exception list's bit + 1
	Verdict uint8
}

type localDecision struct {
	N uint32
	E [localDecisionMax]localEntry
}

// localAutomaton is an automaton whose state result is a set index
// (Sets[0] is the empty set): the rules (or exception lists) that match
// the path read so far. Row 0 holds the start state of each lane and, at
// [7], the alphabet size; row 1 the alphabet.
type localAutomaton struct {
	Rows []dfaRow
	Sets [][]int
}

// compileSetAutomaton builds the automaton of the patterns (alternatives
// per item: one rule's paths, or one exception list's executable globs);
// lanes[l] lists the items lane l starts with. exact: a literal pattern
// names that path only (executables), else a subtree (rule paths). An item
// with no pattern matches every path.
func compileSetAutomaton(items [][]string, lanes [][]int, exact bool) (localAutomaton, error) {
	programs := make([]*syntax.Prog, len(items))
	boundaries := map[rune]bool{0: true, utf8.MaxRune + 1: true}
	for i, pats := range items {
		parts := make([]string, 0, len(pats))
		for _, p := range pats {
			var re string
			var err error
			if exact {
				re, err = exactGlobRegexp(p)
			} else {
				re, err = fsPatternRegexp(p)
			}
			if err != nil {
				return localAutomaton{}, err
			}
			parts = append(parts, "(?:"+re+")")
		}
		re := "(?s:.*)"
		if len(parts) != 0 {
			re = strings.Join(parts, "|")
		}
		tree, err := syntax.Parse(re, syntax.Perl)
		if err != nil {
			return localAutomaton{}, err
		}
		if programs[i], err = syntax.Compile(tree.Simplify()); err != nil {
			return localAutomaton{}, err
		}
		for _, inst := range programs[i].Inst {
			if inst.Op != syntax.InstRune && inst.Op != syntax.InstRune1 {
				continue
			}
			if len(inst.Rune) == 1 {
				boundaries[inst.Rune[0]], boundaries[inst.Rune[0]+1] = true, true
			} else {
				for j := 0; j < len(inst.Rune); j += 2 {
					boundaries[inst.Rune[j]], boundaries[inst.Rune[j+1]+1] = true, true
				}
			}
		}
	}
	letters := make([]rune, 0, len(boundaries))
	for r := range boundaries {
		letters = append(letters, r)
	}
	sort.Slice(letters, func(i, j int) bool { return letters[i] < letters[j] })
	letters = letters[:len(letters)-1]
	if len(letters) > dfaAlphabetMax {
		return localAutomaton{}, fmt.Errorf("local file rules need %d character classes (maximum %d)", len(letters), dfaAlphabetMax)
	}
	if len(lanes) > 7 {
		return localAutomaton{}, fmt.Errorf("%d lanes (maximum 7)", len(lanes))
	}
	a := localAutomaton{Rows: make([]dfaRow, 2), Sets: [][]int{nil}}
	a.Rows[0].Next[7] = uint32(len(letters)) //nolint:gosec // capped above
	for i, r := range letters {
		a.Rows[1].Next[i] = uint32(r) //nolint:gosec // nonnegative rune boundary
	}
	closure := func(points []nfaPoint) []nfaPoint {
		seen := map[nfaPoint]bool{}
		out := []nfaPoint{}
		for len(points) != 0 {
			p := points[len(points)-1]
			points = points[:len(points)-1]
			if seen[p] {
				continue
			}
			seen[p] = true
			inst := programs[p.rule].Inst[p.pc]
			switch inst.Op {
			case syntax.InstAlt, syntax.InstAltMatch:
				points = append(points, nfaPoint{p.lane, p.rule, int(inst.Out)}, nfaPoint{p.lane, p.rule, int(inst.Arg)})
			case syntax.InstNop, syntax.InstCapture:
				points = append(points, nfaPoint{p.lane, p.rule, int(inst.Out)})
			case syntax.InstFail:
			default:
				out = append(out, p)
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].rule != out[j].rule {
				return out[i].rule < out[j].rule
			}
			return out[i].pc < out[j].pc
		})
		return out
	}
	states := [][]nfaPoint{{}, {}}
	ids := map[string]uint32{}
	setIDs := map[string]uint32{"": 0}
	add := func(points []nfaPoint) uint32 {
		if len(points) == 0 {
			return 0
		}
		key := make([]byte, len(points)*8)
		for i, p := range points {
			binary.LittleEndian.PutUint32(key[i*8:], uint32(p.rule)) //nolint:gosec // rule index
			binary.LittleEndian.PutUint32(key[i*8+4:], uint32(p.pc)) //nolint:gosec // instruction index
		}
		if id, ok := ids[string(key)]; ok {
			return id
		}
		id := uint32(len(states)) //nolint:gosec // checked against dfaStateMax
		ids[string(key)] = id
		states = append(states, points)
		a.Rows = append(a.Rows, dfaRow{})
		return id
	}
	for l, items := range lanes {
		initial := make([]nfaPoint, 0, len(items))
		for _, i := range items {
			initial = append(initial, nfaPoint{0, i, programs[i].Start})
		}
		a.Rows[0].Next[l] = add(closure(initial))
	}
	for i := 2; i < len(states); i++ {
		if len(states) > dfaStateMax {
			return localAutomaton{}, fmt.Errorf("local file rules exceed %d automaton states", dfaStateMax)
		}
		var set []int
		for _, p := range states[i] {
			if programs[p.rule].Inst[p.pc].Op == syntax.InstMatch && (len(set) == 0 || set[len(set)-1] != p.rule) {
				set = append(set, p.rule)
			}
		}
		if len(set) != 0 {
			key := fmt.Sprint(set)
			id, ok := setIDs[key]
			if !ok {
				id = uint32(len(a.Sets)) //nolint:gosec // at most one per state
				setIDs[key] = id
				a.Sets = append(a.Sets, set)
			}
			a.Rows[i].Result = id
		}
		for letter, r := range letters {
			next := []nfaPoint{}
			for _, p := range states[i] {
				inst := programs[p.rule].Inst[p.pc]
				matches := inst.Op == syntax.InstRuneAny || (inst.Op == syntax.InstRuneAnyNotNL && r != '\n')
				if inst.Op == syntax.InstRune || inst.Op == syntax.InstRune1 {
					matches = inst.MatchRune(r)
				}
				if matches {
					next = append(next, nfaPoint{p.lane, p.rule, int(inst.Out)})
				}
			}
			a.Rows[i].Next[letter] = add(closure(next))
		}
	}
	return a, nil
}

// exactGlobRegexp is an executable glob (engine.MatchRule.Path: doublestar,
// a literal names that file only).
func exactGlobRegexp(pattern string) (string, error) {
	patterns, err := expandFsAlternatives(path.Clean(pattern))
	if err != nil {
		return "", err
	}
	parts := make([]string, 0, len(patterns))
	for _, p := range patterns {
		re, err := fsGlobRegexp(p)
		if err != nil {
			return "", err
		}
		parts = append(parts, "(?:"+re+")")
	}
	return strings.Join(parts, "|"), nil
}

// match runs the automaton on p from lane's start state, as the kernel
// does: the set of the state the whole path ends in (Sets index).
func (a *localAutomaton) match(lane int, p string) uint32 {
	n := int(a.Rows[0].Next[7])
	st := a.Rows[0].Next[lane]
	for _, r := range p {
		if st == 0 {
			return 0
		}
		lo, hi := 0, n
		for lo+1 < hi {
			mid := (lo + hi) / 2
			if rune(a.Rows[1].Next[mid]) <= r { //nolint:gosec // rune boundary
				lo = mid
			} else {
				hi = mid
			}
		}
		st = a.Rows[st].Next[lo]
	}
	if st == 0 {
		return 0
	}
	return a.Rows[st].Result
}

// localGroup is one automaton of a chain (one lane per class, fsClasses
// order) and the decision list of each of its sets; entries carry the
// chain's rule indices.
type localGroup struct {
	auto      localAutomaton
	decisions []localDecision // by set index
}

// localChain is one compiled chain: its rules in at most localGroupMax
// groups, in rule order.
type localChain struct {
	groups    []localGroup
	truncated int // decision lists cut at localDecisionMax
}

// localPolicy is one user's compiled policy.
type localPolicy struct {
	all      *localChain
	profiles map[string]*localChain
	// excepts: the exception lists (bit i = excepts[i]); exe: the
	// automaton of their executable paths (Result: the bits that match);
	// slow: the bits with a rule the kernel cannot check (a package or a
	// hash: the daemon sets them per process).
	excepts [][]engine.MatchRule
	exe     *localAutomaton
	slow    uint32
	// classes: the classes any deny rule covers (bit per fsClasses index).
	classes uint32
	pre     localPrefilter
}

// compileLocalPolicy compiles one user's chains.
func compileLocalPolicy(profiles map[string]profile.KernelChain, all *profile.KernelChain) (*localPolicy, error) {
	p := &localPolicy{profiles: map[string]*localChain{}}
	exceptIDs := map[string]uint8{}
	exceptID := func(rules []engine.MatchRule) (uint8, error) {
		if len(rules) == 0 {
			return 0, nil
		}
		b, _ := json.Marshal(rules)
		if id, ok := exceptIDs[string(b)]; ok {
			return id, nil
		}
		if len(p.excepts) >= localExceptMax {
			return 0, fmt.Errorf("more than %d different exception lists", localExceptMax)
		}
		p.excepts = append(p.excepts, rules)
		id := uint8(len(p.excepts)) //nolint:gosec // capped above
		exceptIDs[string(b)] = id
		return id, nil
	}
	group := func(c profile.KernelChain, lo, hi int) (localGroup, error) {
		items := make([][]string, len(c.Rules))
		lanes := make([][]int, len(fsClasses))
		for i := lo; i < hi; i++ {
			r := c.Rules[i]
			items[i] = r.Paths
			for l, class := range fsClasses {
				if len(r.Ops) == 0 || containsString(r.Ops, class) {
					lanes[l] = append(lanes[l], i)
				}
			}
		}
		auto, err := compileSetAutomaton(items, lanes, false)
		if err != nil {
			return localGroup{}, err
		}
		return localGroup{auto: auto, decisions: make([]localDecision, len(auto.Sets))}, nil
	}
	compile := func(c profile.KernelChain) (*localChain, error) {
		if len(c.Rules) > localChainMax {
			return nil, fmt.Errorf("%d rules (maximum %d)", len(c.Rules), localChainMax)
		}
		for i, r := range c.Rules {
			for l, class := range fsClasses {
				if r.Action == engine.ActionDeny && (len(r.Ops) == 0 || containsString(r.Ops, class)) {
					p.classes |= 1 << l
				}
			}
			_ = i
		}
		lc := &localChain{}
		// Rule ranges in order; a range too large for one automaton is
		// split in two.
		var split func(lo, hi int) error
		split = func(lo, hi int) error {
			g, err := group(c, lo, hi)
			if err != nil && hi-lo > 1 && strings.Contains(err.Error(), "automaton states") {
				mid := (lo + hi) / 2
				if err := split(lo, mid); err != nil {
					return err
				}
				return split(mid, hi)
			}
			if err != nil {
				return err
			}
			if len(lc.groups) == localGroupMax {
				return fmt.Errorf("too large for the kernel (more than %d automata)", localGroupMax)
			}
			lc.groups = append(lc.groups, g)
			return nil
		}
		if err := split(0, len(c.Rules)); err != nil {
			return nil, err
		}
		for gi := range lc.groups {
			g := &lc.groups[gi]
			for s, set := range g.auto.Sets {
				var d localDecision
				// After an entry with no exception, only Block entries can
				// still decide (after a Watch deny, possibly one in another
				// group): the others are left out.
				final := false
				for _, i := range set {
					ex, err := exceptID(c.Except[i])
					if err != nil {
						return nil, err
					}
					v := uint8(localAllow)
					if c.Rules[i].Action == engine.ActionDeny {
						v = localWatch
						if c.Block[i] {
							v = localBlock
						}
					}
					if final && v != localBlock {
						continue
					}
					if d.N == localDecisionMax {
						lc.truncated++
						break
					}
					d.E[d.N] = localEntry{Rule: uint16(i), Except: ex, Verdict: v} //nolint:gosec // capped by localChainMax
					d.N++
					if ex == 0 {
						if v == localBlock {
							break
						}
						final = true
					}
				}
				g.decisions[s] = d
			}
		}
		return lc, nil
	}
	if all != nil {
		c, err := compile(*all)
		if err != nil {
			return nil, fmt.Errorf("all programs: %w", err)
		}
		p.all = c
	}
	for id, kc := range profiles {
		c, err := compile(kc)
		if err != nil {
			return nil, fmt.Errorf("profile %q: %w", id, err)
		}
		p.profiles[id] = c
	}
	if len(p.excepts) != 0 {
		items := make([][]string, len(p.excepts))
		lane := make([]int, 0, len(p.excepts))
		for i, rules := range p.excepts {
			for _, r := range rules {
				switch {
				case r.Path != "" && r.TeamID == "" && r.SigningID == "" && r.SigningIDPrefix == "" && r.CDHash == "" && r.ScriptGlob == "":
					items[i] = append(items[i], r.Path)
				case r.TeamID != "":
					// No team id on Linux: the rule never matches.
				default:
					p.slow |= 1 << i
				}
			}
			if len(items[i]) != 0 {
				lane = append(lane, i)
			}
		}
		exe, err := compileSetAutomaton(items, [][]int{lane}, true)
		if err != nil {
			return nil, fmt.Errorf("exceptions: %w", err)
		}
		// The kernel reads the bits of the exceptions that match.
		for i := 2; i < len(exe.Rows); i++ {
			var bits uint32
			for _, e := range exe.Sets[exe.Rows[i].Result] {
				bits |= 1 << e
			}
			exe.Rows[i].Result = bits
		}
		p.exe = &exe
	}
	return p, nil
}

// slowBits is the exception bits the daemon sets for a process whose own
// image is id: its exceptions by package or hash.
func (p *localPolicy) slowBits(id engine.Identity) uint32 {
	var bits uint32
	for i, rules := range p.excepts {
		if p.slow&(1<<i) == 0 {
			continue
		}
		for _, r := range rules {
			if r.Matches(id) {
				bits |= 1 << i
				break
			}
		}
	}
	return bits
}

// exeBits is what the kernel finds for the executable at exe.
func (p *localPolicy) exeBits(exe string) uint32 {
	if p.exe == nil {
		return 0
	}
	return p.exe.match(0, exe)
}

// localGroupResult is one group's part of a decision: its first entry
// the reader is not excepted from, and its first such Block entry (-1:
// none), as decide_group() in localfs.bpf.c.
type localGroupResult struct {
	first        int
	firstVerdict uint8
	block        int
}

// evalLocalDecision walks one decision list with the reader's exception
// bits.
func evalLocalDecision(d *localDecision, bits uint32) localGroupResult {
	r := localGroupResult{first: -1, block: -1}
	for k := uint32(0); k < d.N && k < localDecisionMax; k++ {
		e := d.E[k]
		if e.Except != 0 && bits&(1<<(e.Except-1)) != 0 {
			continue
		}
		if r.first < 0 {
			r.first, r.firstVerdict = int(e.Rule), e.Verdict
		}
		if e.Verdict == localBlock {
			r.block = int(e.Rule)
			break
		}
	}
	return r
}

// combineLocal joins the groups' parts in rule order, as FsClassFor's
// first match: the first applicable rule decides; after a Watch deny,
// the first applicable Block deny (always a later rule) decides.
func combineLocal(parts []localGroupResult) (uint8, int) {
	first, fv, block := -1, uint8(localNone), -1
	for _, r := range parts {
		if r.first >= 0 && (first < 0 || r.first < first) {
			first, fv = r.first, r.firstVerdict
		}
		if r.block >= 0 && (block < 0 || r.block < block) {
			block = r.block
		}
	}
	switch {
	case first < 0:
		return localNone, -1
	case fv == localWatch && block >= 0:
		return localBlock, block
	}
	return fv, first
}

// decide is the policy's decision for a process of profile lp (""
// none) whose executable is exe, with the daemon's exception bits slow,
// on path for class (an fsClasses index): the stronger of the two chains
// (block, then watch, then allow; the profile's chain on a tie), as
// FsClassFor. chainAll reports the all-programs chain decided.
func (p *localPolicy) decide(lp, exe string, slow uint32, path string, class int) (verdict uint8, rule int, chainAll bool) {
	bits := p.exeBits(exe) | (slow & p.slow)
	one := func(c *localChain) (uint8, int) {
		if c == nil {
			return localNone, -1
		}
		parts := make([]localGroupResult, 0, len(c.groups))
		for gi := range c.groups {
			g := &c.groups[gi]
			if set := g.auto.match(class, path); set != 0 {
				parts = append(parts, evalLocalDecision(&g.decisions[set], bits))
			}
		}
		return combineLocal(parts)
	}
	av, ar := one(p.profiles[lp])
	bv, br := one(p.all)
	if bv > av {
		return bv, br, true
	}
	return av, ar, false
}

// localPrefilter is the kernel's cheap test before it builds the path:
// a file whose name (exact, prefix or suffix) or a folder above it (by
// inode) a deny rule needs, for the classes in each bit mask.
type localPrefilter struct {
	always   uint32            // classes whose rules need every path
	anchors  map[string]uint32 // folder or file path → classes (by inode at install)
	block    map[string]uint32 // anchors a Block rule names exactly → classes
	names    map[string]uint32 // exact file name → classes
	prefixes map[string]uint32 // file name prefix → classes
	suffixes map[string]uint32 // file name suffix → classes
	want     []string          // paths whose creation or rename rebuilds the prefilter
}

// nameHash is the kernel's hash of a file name (FNV-1a, 32 bits).
func nameHash(name string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	return h.Sum32()
}

const globChars = "*?[]{}\\"

// localFS is what the prefilter reads of the file system (tests fake it).
type localFS struct {
	exists func(string) bool
	glob   func(string) []string // folders and files a pattern (*, ?, []) names
}

// prefilter builds the prefilter of the policy's deny rules. home is the
// user's home: a folder at or above it is too wide for an anchor.
func (p *localPolicy) prefilter(chains []profile.KernelChain, home string, fs localFS) localPrefilter {
	f := localPrefilter{
		anchors: map[string]uint32{}, block: map[string]uint32{}, names: map[string]uint32{},
		prefixes: map[string]uint32{}, suffixes: map[string]uint32{},
	}
	shallow := func(dir string) bool {
		return dir == "/" || dir == home || strings.HasPrefix(home, dir+"/")
	}
	// folder anchors the folders dir (no "**"; may hold *, ?, [] and {})
	// names, or every path when it is too wide.
	folder := func(dir string, classes uint32) {
		if strings.Contains(dir, "**") {
			dir = profile.LiteralPrefix(dir)
		}
		var found []string
		if !strings.ContainsAny(dir, globChars) {
			if fs.exists(dir) {
				found = []string{dir}
			}
		} else if alts, err := expandFsAlternatives(dir); err == nil {
			for _, a := range alts {
				found = append(found, fs.glob(a)...)
			}
		}
		if len(found) > localExpandMax {
			found = []string{profile.LiteralPrefix(dir)}
		}
		for _, d := range found {
			if shallow(d) {
				f.always |= classes
				return
			}
		}
		for _, d := range found {
			f.anchors[d] |= classes
		}
	}
	for _, c := range chains {
		for i, r := range c.Rules {
			if r.Action != engine.ActionDeny {
				continue
			}
			var classes uint32
			for l, class := range fsClasses {
				if len(r.Ops) == 0 || containsString(r.Ops, class) {
					classes |= 1 << l
				}
			}
			if len(r.Paths) == 0 {
				f.always |= classes
				continue
			}
			for _, pat := range r.Paths {
				pat = path.Clean(pat)
				lit := profile.LiteralPrefix(pat)
				last := path.Base(pat)
				f.want = append(f.want, lit)
				star := strings.LastIndexByte(last, '*')
				switch {
				case lit == pat && fs.exists(lit):
					// A literal names a subtree: the folder (or file).
					f.anchors[lit] |= classes
					if c.Block[i] {
						f.block[lit] |= classes
					}
				case lit == pat:
					// Not there: its name, wherever it is made; a file
					// below it once it exists (rebuilt on creation).
					f.names[last] |= classes
				case !strings.ContainsAny(last, globChars):
					// A glob matches whole paths: every match has this name.
					f.names[last] |= classes
				case star == len(last)-1 && star > 0 && star <= localSuffixLen && !strings.ContainsAny(last[:star], globChars):
					f.prefixes[last[:star]] |= classes
				case star >= 0 && star < len(last)-1 && len(last)-star-1 <= localSuffixLen && !strings.ContainsAny(last[star+1:], globChars):
					f.suffixes[last[star+1:]] |= classes
				default: // "**", or a name no test can take
					folder(path.Dir(pat), classes)
				}
			}
		}
	}
	for _, m := range []map[string]uint32{f.prefixes, f.suffixes} {
		if len(m) > localSuffixMax {
			// Too many for the program: their classes see every path.
			for k, c := range m {
				f.always |= c
				delete(m, k)
			}
		}
	}
	sort.Strings(f.want)
	return f
}

// passes is the kernel's prefilter for a file at p (a test aid: the
// kernel compares inodes, this compares paths).
func (f *localPrefilter) passes(p string, class int) bool {
	bit := uint32(1) << class
	if f.always&bit != 0 {
		return true
	}
	name := path.Base(p)
	if f.names[name]&bit != 0 {
		return true
	}
	for s, c := range f.suffixes {
		if c&bit != 0 && strings.HasSuffix(name, s) {
			return true
		}
	}
	for s, c := range f.prefixes {
		if c&bit != 0 && strings.HasPrefix(name, s) {
			return true
		}
	}
	for d := p; ; d = path.Dir(d) {
		if f.anchors[d]&bit != 0 {
			return true
		}
		if d == "/" {
			return false
		}
	}
}
