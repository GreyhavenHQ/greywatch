package profile

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
)

// DefaultID is the profile id the default profile reports as.
const DefaultID = "default"

// DefaultMonitorPaths: the default profile reports file changes everywhere
// (full audit). The endpoint mutes its own store directory in
// the kernel; the user adds exclude_paths to cut volume.
var DefaultMonitorPaths = []string{"/"}

// DefaultExcludePaths is empty on purpose (processes write to
// /Library, /usr/local, /private/var, and a full audit must see it).
var DefaultExcludePaths []string

// Options compile a File for one user.
type Options struct {
	// Home is the user's home directory; "~/" and "$HOME/" expand to it.
	// It is in the canonical form of the system.
	Home string
	// FoldCase compares paths without case (for a file system that is
	// case-insensitive). Every path pattern (identity path and script
	// globs, monitor and exclude paths, fs rule paths, sensitive paths) is
	// lowercased here, and every path is lowercased before it is matched.
	// Paths must be in the canonical form.
	FoldCase bool
	// SensitiveDefaults replaces DefaultSensitivePaths (nil: keep them).
	SensitiveDefaults []string
	// LayerDir is the folder of the layer file when programs of the user
	// can write it (macOS: the app group container); "" when only root
	// can (not macOS). The built-in rules (BuiltinRules, always in
	// force since) deny changes in it, and reads of the store
	// in it, to every program but HostApp.
	LayerDir string
	HostApp  []engine.MatchRule
}

// Layer is a compiled local layer for one user. It is immutable; compile a
// new one when the file changes.
type Layer struct {
	apps      *engine.Applications // user profiles, for identity matching
	profiles  map[string]*compiled // by profile id
	def       *compiled            // nil when the default profile is off
	defSkip   []engine.MatchRule
	sensitive []string // absolute path prefixes (expanded)
	learned   []bypass.Entry
	fold      bool // Options.FoldCase
	home      string
	maxBody   int // File.BodyLimit
	// all is the all-programs file rule chain (nil: none in force);
	// allEnforce: in enforce mode; allPrefixes: its Block prefixes.
	all         *fsChain
	allEnforce  bool // a rule of all can block
	allPrefixes []string
	// demoted: the Block cards that run as Watch (File.Demoted).
	demoted map[string]string
}

// Demoted are the Block cards this layer runs as Watch because they fail
// a safety check (card id → the first error), nil for none.
func (l *Layer) Demoted() map[string]string {
	if l.demoted == nil {
		return nil
	}
	out := make(map[string]string, len(l.demoted))
	for k, v := range l.demoted {
		out[k] = v
	}
	return out
}

// LearnedBypass returns the learned MITM bypass entries pushed with the layer.
func (l *Layer) LearnedBypass() []bypass.Entry { return append([]bypass.Entry(nil), l.learned...) }

// MaxBodyBytes is the most that is kept of one request or response body; the
// default for a nil layer. A connection keeps the value it started with.
func (l *Layer) MaxBodyBytes() int {
	if l == nil || l.maxBody == 0 {
		return DefaultMaxBodyBytes
	}
	return l.maxBody
}

// DefaultSensitivePaths are always-audited read locations (tier 3): credentials and keys. Literal prefixes, home-relative.
var DefaultSensitivePaths = []string{
	"~/.ssh", "~/.aws", "~/.config/gcloud", "~/.azure", "~/.kube", "~/.gnupg",
	"~/.docker/config.json", "~/.netrc", "~/.git-credentials", "~/.npmrc", "~/.pypirc",
	"~/.config/gh", "~/Library/Keychains",
	"~/Library/Application Support/Google/Chrome/Default/Login Data",
	"~/Library/Application Support/Google/Chrome/Default/Cookies",
	"~/Library/Application Support/Firefox/Profiles",
	"~/Library/Cookies",
	"~/.claude/.credentials.json", "~/.codex/auth.json", "~/.config/github-copilot",
	"/Library/Keychains",
}

// SensitivePaths returns the layer's sensitive prefixes (absolute).
func (l *Layer) SensitivePaths() []string { return append([]string(nil), l.sensitive...) }

// IsSensitive reports whether path is a sensitive location (subtree match:
// "~/.ssh" covers "~/.ssh/id_ed25519" but not "~/.sshx").
func (l *Layer) IsSensitive(path string) bool {
	return len(l.sensitive) > 0 && engine.PathAllowed(l.sensitive, nil, l.pathKey(path))
}

// pathKey is path as the layer's patterns are stored (lowercased with
// FoldCase).
func (l *Layer) pathKey(p string) string {
	if l.fold {
		return strings.ToLower(p)
	}
	return p
}

// identKey is id with its paths as pathKey.
func (l *Layer) identKey(id engine.Identity) engine.Identity {
	if l.fold {
		id.Path, id.Script = strings.ToLower(id.Path), strings.ToLower(id.Script)
	}
	return id
}

// lowerPaths returns ps lowercased when fold is set.
func lowerPaths(ps []string, fold bool) []string {
	if !fold || ps == nil {
		return ps
	}
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = strings.ToLower(p)
	}
	return out
}

// lowerRules returns rs with their path globs lowercased when fold is set.
func lowerRules(rs []engine.MatchRule, fold bool) []engine.MatchRule {
	if !fold || rs == nil {
		return rs
	}
	out := make([]engine.MatchRule, len(rs))
	for i, r := range rs {
		r.Path, r.ScriptGlob = strings.ToLower(r.Path), strings.ToLower(r.ScriptGlob)
		out[i] = r
	}
	return out
}

type compiled struct {
	id                         string
	isDefault                  bool
	monitorHosts, excludeHosts []string
	captureBodies, allBodies   bool
	bodyHosts                  []string
	monitorPaths, excludePaths []string
	fsReads                    bool
	// rules is the profile's own application for its network rules; nil when its enforcement_mode is off.
	rules *engine.Application
	// fsRules: the profile's fs rules are in force (shadow or enforce);
	// fsEnforce: in enforce mode, so its processes go on the AUTH client.
	fsRules, fsEnforce bool
	// fs is the profile's chain: fs_rules, then its presets.
	fs *fsChain
}

// Compile builds the layer. A nil File means "no local file": only the
// default profile, with its defaults.
func Compile(f *File, opt Options) (*Layer, error) {
	if opt.Home == "" || !strings.HasPrefix(opt.Home, "/") {
		return nil, fmt.Errorf("profile: home %q must be an absolute path", opt.Home)
	}
	if f == nil {
		f = &File{Version: 1}
	}
	home := strings.TrimSuffix(opt.Home, "/")
	if err := f.ValidateHome(home); err != nil {
		return nil, err
	}
	fold := opt.FoldCase
	l := &Layer{profiles: map[string]*compiled{}, fold: fold, home: home, maxBody: f.BodyLimit()}
	// E1: a Block card that fails a safety check runs as Watch; nothing
	// else changes.
	if l.demoted = f.Demoted(home, fold); len(l.demoted) > 0 {
		f = f.asWatch(l.demoted)
	}

	apps := make([]engine.Application, 0, len(f.Profiles))
	for i := range f.Profiles {
		p := f.Profiles[i]
		a := p.Application
		a.Rules = lowerRules(a.Rules, fold)
		a.MonitorPaths = lowerPaths(expandHome(a.MonitorPaths, home), fold)
		a.ExcludePaths = lowerPaths(expandHome(a.ExcludePaths, home), fold)
		// The chain: fs_rules, then the presets. The
		// engine gets it too, so its parser checks the expanded rules.
		chainRules, err := CompileChain(ChainInput{
			Custom: fsRulesOf(p.FsRules), Presets: p.FsPresets, Folders: p.FsPresetFolders, Agent: AgentOf(p.Rules), Home: home,
		})
		if err != nil {
			return nil, fmt.Errorf("profile %q: %w", p.ID, err)
		}
		chain := newFsChain(chainRules, home, fold)
		a.FsRules = chain.rules
		apps = append(apps, a)
		var rules *engine.Application
		if a.EnforcementMode == engine.ModeShadow || a.EnforcementMode == engine.ModeEnforce {
			r := a
			rules = &r
		}
		fsMode := a.FsEnforcementMode
		l.profiles[p.ID] = &compiled{
			rules:     rules,
			fs:        chain,
			fsRules:   len(a.FsRules) > 0 && (fsMode == engine.ModeShadow || fsMode == engine.ModeEnforce),
			fsEnforce: len(a.FsRules) > 0 && fsMode == engine.ModeEnforce,
			id:        p.ID, monitorHosts: a.MonitorHosts, excludeHosts: a.ExcludeHosts,
			captureBodies: p.CaptureBodies, allBodies: p.CaptureBodies && len(p.BodyHosts) == 0, bodyHosts: p.BodyHosts,
			monitorPaths: a.MonitorPaths, excludePaths: a.ExcludePaths, fsReads: p.FsReads,
		}
	}
	// The engine's own parser re-validates and gives the first-match
	// identity lookup.
	payload, err := json.Marshal(map[string]any{"version": 1, "applications": apps})
	if err != nil {
		return nil, err
	}
	if l.apps, err = engine.ParseApplications(payload); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}

	if d := f.Default; !d.Disabled {
		monitor := append(append([]string(nil), DefaultMonitorPaths...), d.MonitorPaths...)
		l.def = &compiled{
			id: DefaultID, isDefault: true,
			excludeHosts:  d.ExcludeHosts,
			captureBodies: true, allBodies: d.CaptureAllBodies,
			bodyHosts:    append(append([]string(nil), AIHosts...), d.BodyHosts...),
			monitorPaths: lowerPaths(expandHome(monitor, home), fold),
			excludePaths: lowerPaths(expandHome(append(append([]string(nil), DefaultExcludePaths...), d.ExcludePaths...), home), fold),
			fsReads:      d.FsReads,
		}
		l.defSkip = lowerRules(d.ExcludeApps, fold)
	}
	a := f.AllPrograms
	inForce := a != nil && len(a.FsRules)+len(a.FsPresets) > 0 &&
		(a.FsEnforcementMode == engine.ModeShadow || a.FsEnforcementMode == engine.ModeEnforce)
	in := ChainInput{All: true, Builtin: f.builtin(opt.LayerDir, opt.HostApp), Home: home}
	if inForce {
		in.Custom, in.Presets, in.Folders = a.FsRules, a.FsPresets, a.FsPresetFolders
	}
	if inForce || len(in.Builtin) > 0 {
		chainRules, err := CompileChain(in)
		if err != nil {
			return nil, fmt.Errorf("profile: all_programs: %w", err)
		}
		l.all = newFsChain(chainRules, home, fold)
		// A rule blocks when it has a usable prefix and its chain is in
		// enforce mode; the built-in rule always does.
		enforce := inForce && a.FsEnforcementMode == engine.ModeEnforce
		for i, r := range chainRules {
			if r.Origin != OriginBuiltin && !enforce {
				l.all.enforce[i] = false
			}
			l.allEnforce = l.allEnforce || l.all.enforce[i]
		}
		if l.allEnforce {
			l.allPrefixes = l.all.prefixes(home, fold)
		}
	}
	sensitive := DefaultSensitivePaths
	if opt.SensitiveDefaults != nil {
		sensitive = opt.SensitiveDefaults
	}
	l.sensitive = lowerPaths(expandHome(append(append([]string(nil), sensitive...), f.SensitivePaths...), home), fold)
	return l, nil
}

// profileFor returns the profile that owns the process: the first user
// profile whose rules match, else the default profile (unless it is off or
// skips this process), else nil.
func (l *Layer) profileFor(id engine.Identity) *compiled {
	id = l.identKey(id)
	if appID, _, ok := l.apps.MatchIdentity(id); ok {
		return l.profiles[appID]
	}
	if l.def == nil {
		return nil
	}
	for _, r := range l.defSkip {
		if r.Matches(id) {
			return nil
		}
	}
	return l.def
}

// Tracks reports whether any profile owns the process, so the platform core
// tracks it (and its children) for file events.
func (l *Layer) Tracks(id engine.Identity) bool { return l.profileFor(id) != nil }

// WantsReads reports whether any profile reports read-only opens, so the
// platform only subscribes to open events when someone needs them.
func (l *Layer) WantsReads() bool {
	if l.def != nil && l.def.fsReads {
		return true
	}
	for _, p := range l.profiles {
		if p.fsReads {
			return true
		}
	}
	return false
}

// ProfileID returns the id of the profile that owns the process, or "" when
// none does.
func (l *Layer) ProfileID(id engine.Identity) string {
	if p := l.profileFor(id); p != nil {
		return p.id
	}
	return ""
}

// FlowDecision is the local layer's verdict for one network flow.
type FlowDecision struct {
	// Matched: a profile owns the flow and its host scope admits it. Every
	// matched flow is reported (metadata event).
	Matched   bool
	ProfileID string
	Default   bool
	// CaptureBodies: intercept TLS and keep bodies. The platform still needs a
	// trusted CA, and skips hosts on its bypass list.
	CaptureBodies bool

	// The profile's network rules: Block
	// refuses the flow, Result labels it (observe when the profile has no
	// rules in force), Rule decided it. NeedsMITM: a request-level rule can
	// only be decided on an intercepted flow.
	Block     bool
	Result    string
	Rule      *engine.AccessRule
	RuleIndex int
	NeedsMITM bool
	Strict    bool
	Enforce   bool
}

// Flow decides one flow. host is the sniffed SNI/Host ("" until known): an
// unknown host is reported (metadata) but never gets bodies from a host list.
func (l *Layer) Flow(id engine.Identity, host string) FlowDecision {
	p := l.profileFor(id)
	if p == nil || !engine.HostAllowed(p.monitorHosts, p.excludeHosts, host) {
		return FlowDecision{Result: engine.ResultObserve, RuleIndex: -1}
	}
	d := FlowDecision{Matched: true, ProfileID: p.id, Default: p.isDefault, Result: engine.ResultObserve, RuleIndex: -1}
	switch {
	case !p.captureBodies:
	case p.allBodies:
		d.CaptureBodies = true
	default:
		d.CaptureBodies = host != "" && engine.HostAllowed(p.bodyHosts, nil, host)
	}
	if a := p.rules; a != nil {
		d.Block, d.Result, d.Rule = a.ConnDecisionRule(host)
		if d.Rule != nil {
			_, d.RuleIndex = a.ConnRuleMatch(host)
		}
		d.NeedsMITM = a.NeedsMITM()
		d.Strict = a.Strict
		d.Enforce = a.EnforcementMode == engine.ModeEnforce
	}
	return d
}

// NeedsHost reports whether the owner's profile decides a flow by its server
// name, and the profile's id: it has network rules in enforce mode, or it
// captures bodies (bodies: body capture is possible now). A flow of such a
// profile whose name is not known cannot be decided (QUIC that does not open
// with a readable Initial).
func (l *Layer) NeedsHost(id engine.Identity, bodies bool) (string, bool) {
	p := l.profileFor(id)
	if p == nil {
		return "", false
	}
	if bodies && p.captureBodies {
		return p.id, true
	}
	if a := p.rules; a != nil && a.EnforcementMode == engine.ModeEnforce && len(a.AccessRules) > 0 {
		return p.id, true
	}
	return "", false
}

// HTTPDecision is the local layer's request-level verdict (on an intercepted
// flow), as engine.Application.HTTPDecisionRule: block (enforce + deny),
// result label, the deciding rule and its index (-1 for none).
type HTTPDecision struct {
	ProfileID string
	Block     bool
	Result    string
	Rule      *engine.AccessRule
	RuleIndex int
}

// HTTP decides one request of an intercepted flow.
func (l *Layer) HTTP(id engine.Identity, host, method, uri string) HTTPDecision {
	p := l.profileFor(id)
	if p == nil || p.rules == nil || !engine.HostAllowed(p.monitorHosts, p.excludeHosts, host) {
		return HTTPDecision{Result: engine.ResultObserve, RuleIndex: -1}
	}
	d := HTTPDecision{ProfileID: p.id, RuleIndex: -1}
	d.Block, d.Result, d.Rule = p.rules.HTTPDecisionRule(host, method, uri)
	if d.Rule != nil {
		_, d.RuleIndex = p.rules.HTTPRuleMatch(host, method, uri)
	}
	return d
}

// FsEnforcing reports whether the profile enforces fs rules: its processes
// must be selected on the ES AUTH client.
func (l *Layer) FsEnforcing(profileID string) bool {
	p := l.profiles[profileID]
	return p != nil && p.fsEnforce
}

// AnyFsEnforcing reports whether any profile enforces fs rules (the AUTH
// client must run).
func (l *Layer) AnyFsEnforcing() bool {
	for _, p := range l.profiles {
		if p.fsEnforce {
			return true
		}
	}
	return false
}

// FsRuleDecision is a local fs rule outcome.
// Chain is the chain of the deciding rule (ChainApp, ChainAll; "" for
// none): its ref is FsRuleRef(profileID, ...) for the app chain and
// FsRuleRef(AllID, ...) for the all-programs chain (Ref does it).
type FsRuleDecision struct {
	Block     bool
	Result    string
	RuleIndex int // -1: no rule
	Chain     string
}

// Ref is the decision's rule ref ("" for none): "local:<profile>/fs/<n>"
// or "local:all/fs/<n>".
func (d FsRuleDecision) Ref(profileID string) string {
	if d.Chain == ChainAll {
		profileID = AllID
	}
	return FsRuleRef(profileID, d.RuleIndex, d.Result)
}

func noFsRule() FsRuleDecision { return FsRuleDecision{Result: engine.ResultObserve, RuleIndex: -1} }

// chainDecision maps a chain's verdict through its mode. enforce: the
// chain is in enforce mode (and, all-programs chain, the rule can block).
func chainDecision(v engine.Verdict, i int, enforce bool, chain string) FsRuleDecision {
	switch v {
	case engine.VerdictDeny:
		if enforce {
			return FsRuleDecision{Block: true, Result: engine.ResultDeny, RuleIndex: i, Chain: chain}
		}
		return FsRuleDecision{Result: engine.ResultWouldDeny, RuleIndex: i, Chain: chain}
	case engine.VerdictAllow:
		return FsRuleDecision{Result: engine.ResultAllow, RuleIndex: i, Chain: chain}
	}
	return noFsRule()
}

// appClass is the app chain's decision (identity for excepts).
func (l *Layer) appClass(profileID string, id engine.Identity, key, class string) FsRuleDecision {
	p := l.profiles[profileID]
	if p == nil || !p.fsRules {
		return noFsRule()
	}
	v, i := p.fs.match(id, key, class)
	return chainDecision(v, i, p.fsEnforce, ChainApp)
}

// allClass is the all-programs chain's decision.
func (l *Layer) allClass(id engine.Identity, key, class string) FsRuleDecision {
	if l.all == nil {
		return noFsRule()
	}
	cp := cleanPath(key)
	v, i := l.all.matchClean(id, cp, class)
	if v == engine.VerdictDeny && !l.all.enforce[i] {
		// The deciding deny has no usable prefix (Watch only); a later
		// deny that matches and has one blocks (the kernel delivers the
		// operation through its prefix).
		if j := l.all.denyFrom(id, cp, class, i+1); j >= 0 {
			return chainDecision(v, j, true, ChainAll)
		}
	}
	return chainDecision(v, i, i >= 0 && l.all.enforce[i], ChainAll)
}

// stronger is the stronger of two decisions: the higher result rank; a
// block wins a tie; a's chain on a full tie. Block is either's block.
func stronger(a, b FsRuleDecision) FsRuleDecision {
	out := a
	if rank(b.Result) > rank(a.Result) || (rank(b.Result) == rank(a.Result) && b.Block && !a.Block) {
		out = b
	}
	out.Block = a.Block || b.Block
	return out
}

// FsClassFor decides one access class ("read", "write", ...) of path for a
// process of profileID whose own identity is id, by both file rule chains:
// the profile's chain (fs_rules and presets) and the all-programs chain
// (every tracked process, the default profile's included). The stronger
// outcome wins (deny > would_deny > allow > observe); Block when either
// chain denies in enforce mode (all-programs chain: only rules with a
// usable path prefix, AllFsBlockPrefixes; the others give would_deny).
// A rule's except is matched on id.
func (l *Layer) FsClassFor(profileID string, id engine.Identity, path, class string) FsRuleDecision {
	key, id := l.pathKey(path), l.identKey(id)
	return stronger(l.appClass(profileID, id, key, class), l.allClass(id, key, class))
}

// FsOpFor decides one operation (op and access as in FsEventPayload) by
// both chains, as FsClassFor. An O_RDWR open is split into read and write,
// and the stronger outcome wins, as the AUTH tier strips each bit by itself.
func (l *Layer) FsOpFor(profileID string, id engine.Identity, path, op, access string) FsRuleDecision {
	class := engine.FsOpClass(op, access)
	if class != "readwrite" {
		return l.FsClassFor(profileID, id, path, class)
	}
	return stronger(l.FsClassFor(profileID, id, path, "read"), l.FsClassFor(profileID, id, path, "write"))
}

// FsOpChains is FsOpFor with the two chains' outcomes kept apart (app: the
// profile's chain, all: the all-programs chain), for a capture that
// enforces them in different ways (one chain in the kernel, one not).
// FsOpFor is Stronger(app, all) for one access class.
func (l *Layer) FsOpChains(profileID string, id engine.Identity, path, op, access string) (app, all FsRuleDecision) {
	class := engine.FsOpClass(op, access)
	if class != "readwrite" {
		return l.FsClassChains(profileID, id, path, class)
	}
	ra, rl := l.FsClassChains(profileID, id, path, "read")
	wa, wl := l.FsClassChains(profileID, id, path, "write")
	return stronger(ra, wa), stronger(rl, wl)
}

// FsClassChains is FsOpChains for one access class.
func (l *Layer) FsClassChains(profileID string, id engine.Identity, path, class string) (app, all FsRuleDecision) {
	key, id := l.pathKey(path), l.identKey(id)
	return l.appClass(profileID, id, key, class), l.allClass(id, key, class)
}

// FsMoveChains decides a rename (rename true) or a hard link of path to
// target by what the move does to the rules, one outcome per chain as
// FsOpChains: a deny when it takes files out of a deny rule on reads or
// writes (fsChain.moved), so that the rule cannot be evaded by a rename of
// its folder, of a folder above it, or of a file out of it. For a capture
// whose kernel can ask about such a move.
func (l *Layer) FsMoveChains(profileID string, id engine.Identity, path, target string, rename bool) (app, all FsRuleDecision) {
	app, all = noFsRule(), noFsRule()
	cp, ct, id := cleanPath(l.pathKey(path)), cleanPath(l.pathKey(target)), l.identKey(id)
	if target == "" {
		return app, all
	}
	if p := l.profiles[profileID]; p != nil && p.fsRules {
		if i := p.fs.moved(id, cp, ct, rename); i >= 0 {
			app = chainDecision(engine.VerdictDeny, i, p.fsEnforce, ChainApp)
		}
	}
	if l.all != nil {
		if i := l.all.moved(id, cp, ct, rename); i >= 0 {
			all = chainDecision(engine.VerdictDeny, i, l.all.enforce[i], ChainAll)
		}
	}
	return app, all
}

// Stronger is the stronger of two outcomes of one operation: the higher
// result (deny > would_deny > allow > observe); a block wins a tie, then a.
// Block is either's.
func Stronger(a, b FsRuleDecision) FsRuleDecision { return stronger(a, b) }

// FsBlockCovers reports whether the profile is in Block and one of its deny
// rules that applies to id covers one of the access classes, whatever the
// path: the answer for an operation whose path cannot be compared with the
// rules' paths.
func (l *Layer) FsBlockCovers(profileID string, id engine.Identity, classes []string) bool {
	p := l.profiles[profileID]
	if p == nil || !p.fsEnforce || p.fs == nil {
		return false
	}
	id = l.identKey(id)
	for i, r := range p.fs.rules {
		if r.Action != engine.ActionDeny || (len(p.fs.except[i]) > 0 && excepted(p.fs.except[i], id)) {
			continue
		}
		if len(r.Ops) == 0 && len(classes) > 0 {
			return true
		}
		for _, o := range r.Ops {
			for _, c := range classes {
				if o == c {
					return true
				}
			}
		}
	}
	return false
}

// FsClass is the profile's own chain alone, with no identity (excepts of
// its preset rules never match): the evaluation before the all-programs
// chain. Unknown profile, the default profile, or rules off: observe.
// Capture moves to FsClassFor.
func (l *Layer) FsClass(profileID, path, class string) FsRuleDecision {
	return l.appClass(profileID, engine.Identity{}, l.pathKey(path), class)
}

// FsOp is FsClass for one operation (see FsOpFor).
func (l *Layer) FsOp(profileID, path, op, access string) FsRuleDecision {
	class := engine.FsOpClass(op, access)
	if class != "readwrite" {
		return l.FsClass(profileID, path, class)
	}
	return stronger(l.FsClass(profileID, path, "read"), l.FsClass(profileID, path, "write"))
}

// AllFsEnforcing reports whether the all-programs chain is in enforce mode
// with a rule that can block (AllFsBlockPrefixes is not empty).
func (l *Layer) AllFsEnforcing() bool { return l.allEnforce && len(l.allPrefixes) > 0 }

// AllFsBlockPrefixes are the kernel path prefixes of the all-programs
// deny rules that Block can enforce (KernelPrefixes: STRING prefixes, not
// bound to a folder, "/private/etc/cron" selects "/private/etc/crontab";
// home-expanded, lowercased with FoldCase, none starting with another),
// for a kernel target-path filter. nil unless the chain is in enforce
// mode.
func (l *Layer) AllFsBlockPrefixes() []string { return append([]string(nil), l.allPrefixes...) }

// AllFsRules reports whether the all-programs chain is in force (Watch or
// Block).
func (l *Layer) AllFsRules() bool { return l.all != nil }

// UserProfileID is the id of the user profile that owns the process, ""
// when none does (the default profile is not considered): a child that
// execs an image no user profile owns keeps its parent's profile.
func (l *Layer) UserProfileID(id engine.Identity) string {
	if appID, _, ok := l.apps.MatchIdentity(l.identKey(id)); ok {
		return appID
	}
	return ""
}

// ChildProfile is the local profile of a process that runs image self and
// had profile cur, owned by identity curOwner (cur inherited from its
// parent, or set at an earlier exec; "" for none), and the identity that
// owns the result. A user profile that owns self takes the process; else it
// keeps cur while cur still owns curOwner in this layer (a program's
// per-app rules and scope reach its children: a child that execs git or a
// shell stays in its parent's profile); else the profile
// that owns self (the default profile, or "" when none does).
func (l *Layer) ChildProfile(cur string, curOwner, self engine.Identity) (string, engine.Identity) {
	if up := l.UserProfileID(self); up != "" {
		return up, self
	}
	if cur != "" && l.ProfileID(curOwner) == cur {
		return cur, curOwner
	}
	if p := l.ProfileID(self); p != "" {
		return p, self
	}
	return "", engine.Identity{}
}

// FsRuleRef names a local fs rule: "local:<profile>/fs/<index>".
func FsRuleRef(profileID string, index int, result string) string {
	if index < 0 || result == engine.ResultObserve || result == "" {
		return ""
	}
	return fmt.Sprintf("local:%s/fs/%d", profileID, index)
}

// RuleRef names a local rule in the local store: "local:<profile>/<index>",
// or "local:<profile>/default" for the profile's default_action.
func RuleRef(profileID string, index int, result string) string {
	if result == engine.ResultObserve || result == "" {
		return ""
	}
	if index < 0 {
		return "local:" + profileID + "/default"
	}
	return fmt.Sprintf("local:%s/%d", profileID, index)
}

// Decided reports whether result is an outcome of a rule (allow, would_deny,
// deny_unenforceable, deny), not observe. Only a decided result goes on a
// frame's local tag.
func Decided(result string) bool { return rank(result) > 0 }

// rank orders results by strength: deny > deny_unenforceable > would_deny >
// allow > observe.
func rank(result string) int {
	switch result {
	case engine.ResultDeny:
		return 4
	case engine.ResultDenyUnenforceable:
		return 3
	case engine.ResultWouldDeny:
		return 2
	case engine.ResultAllow:
		return 1
	default:
		return 0
	}
}

// FsDecision is the local layer's verdict for one file operation.
type FsDecision struct {
	Matched   bool
	ProfileID string
	Default   bool
}

// Fs decides one file operation (op and access as in endpointwire
// FsEventPayload). Read-only opens are left out unless the profile asks for
// them.
func (l *Layer) Fs(id engine.Identity, path, op, access string) FsDecision {
	p := l.profileFor(id)
	if p == nil {
		return FsDecision{}
	}
	if !p.fsReads && engine.FsOpClass(op, access) == "read" {
		return FsDecision{}
	}
	if !engine.PathAllowed(p.monitorPaths, p.excludePaths, l.pathKey(path)) {
		return FsDecision{}
	}
	return FsDecision{Matched: true, ProfileID: p.id, Default: p.isDefault}
}
