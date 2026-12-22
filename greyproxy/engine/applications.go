package engine

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

// MatchRule matches a binary's identity. Within a rule the present fields are
// AND'd (all must match); an empty rule matches nothing. signing_id_prefix
// matches binaries whose signing_id starts with the prefix (e.g. an app bundle
// plus its helpers). Across an Application's rules, any rule matching is enough.
type MatchRule struct {
	TeamID          string `json:"team_id,omitempty"`
	SigningID       string `json:"signing_id,omitempty"`
	SigningIDPrefix string `json:"signing_id_prefix,omitempty"`
	CDHash          string `json:"cdhash,omitempty"`
	Path            string `json:"path,omitempty"` // glob (doublestar): single * per segment, ** spans segments
	// ScriptGlob matches Identity.Script (an interpreter-hosted tool's target
	// script path), same doublestar dialect as Path. AND'd with the other fields,
	// so `signing_id:node` + `script_glob:**/@google/gemini-cli/**` matches the
	// gemini CLI without matching other node tools. Like Path it is only live on
	// an endpoint whose extension embeds the script-capture + globstar engine;
	// see globMatch.
	ScriptGlob string `json:"script_glob,omitempty"`
}

func (r MatchRule) empty() bool {
	return r.TeamID == "" && r.SigningID == "" && r.SigningIDPrefix == "" && r.CDHash == "" && r.Path == "" && r.ScriptGlob == ""
}

// ValidateMatchRules checks the glob syntax before a rule can enter an
// application payload.
func ValidateMatchRules(rules []MatchRule) error {
	for j, r := range rules {
		if err := validateGlob(r.Path); err != nil {
			return fmt.Errorf("rule %d path %q: %w", j, r.Path, err)
		}
		if err := validateGlob(r.ScriptGlob); err != nil {
			return fmt.Errorf("rule %d script_glob %q: %w", j, r.ScriptGlob, err)
		}
	}
	return nil
}

// Matches reports whether the rule matches the identity, with the endpoint's
// semantics.
func (r MatchRule) Matches(id Identity) bool { return r.matches(id) }

func (r MatchRule) matches(id Identity) bool {
	if r.empty() {
		return false
	}
	if r.TeamID != "" && r.TeamID != id.TeamID {
		return false
	}
	if r.SigningID != "" && r.SigningID != id.SigningID {
		return false
	}
	if r.SigningIDPrefix != "" && !strings.HasPrefix(id.SigningID, r.SigningIDPrefix) {
		return false
	}
	if r.CDHash != "" && !strings.EqualFold(r.CDHash, id.CDHash) {
		return false
	}
	// The id.Path=="" / id.Script=="" guards below matter because globMatch
	// short-circuits a catch-all pattern ("" / "*", and doublestar "**") to true
	// without examining the subject. A glob field must only match a process that
	// actually HAS that attribute: an unresolved Path (SecCodeCopyPath can fail
	// while signing info resolves) must not satisfy `{signing_id:node, path:"*"}`,
	// and a native binary (empty Script) must not satisfy `{…, script_glob:"*"}`
	// — otherwise the rule silently degrades to "every process with this signing id".
	if r.Path != "" && (id.Path == "" || !globMatch(r.Path, id.Path)) {
		return false
	}
	if r.ScriptGlob != "" && (id.Script == "" || !globMatch(r.ScriptGlob, id.Script)) {
		return false
	}
	return true
}

// Application is a logical app: a set of match rules over binary identity. A
// flow whose binary matches any rule is attributed to this Application and
// monitored — scoped by the optional host filter (see HostAllowed).
type Application struct {
	ID    string      `json:"id"`
	Name  string      `json:"name"`
	Rules []MatchRule `json:"rules"`
	// MonitorHosts, when non-empty, restricts monitoring to flows whose
	// destination host matches an entry (exact hostname or leading "*.").
	// Empty means every destination — the pre-host-filter behavior.
	MonitorHosts []string `json:"monitor_hosts,omitempty"`
	// ExcludeHosts removes matching destinations from monitoring. It wins over
	// MonitorHosts, so an entry can only ever reduce what is logged.
	ExcludeHosts []string `json:"exclude_hosts,omitempty"`
	// MonitorPaths / ExcludePaths are the filesystem-event peers of
	// MonitorHosts / ExcludeHosts: they scope WHICH accessed paths a matched
	// app's fs events report, with identical allowlist/exclude-wins semantics
	// (see PathAllowed). Empty MonitorPaths means every path under the process
	// scope. Patterns are absolute or home-relative ("~/", "$HOME/"); see
	// ValidateFsPathPattern.
	MonitorPaths []string `json:"monitor_paths,omitempty"`
	ExcludePaths []string `json:"exclude_paths,omitempty"`
	// DefaultAction is the app-wide verdict when no AccessRule matches
	// (observe|allow|deny|ask; empty == observe). AccessRules is an ordered,
	// first-match-wins list of allow/deny predicates. See access.go.
	DefaultAction Action       `json:"default_action,omitempty"`
	AccessRules   []AccessRule `json:"access_rules,omitempty"`
	// EnforcementMode gates whether the verdicts act: off (default, rules inert),
	// shadow (evaluate + report would_deny, relay anyway), enforce (block). Strict
	// flips fail-open→fail-closed for request-level rules that can't be evaluated
	// (MITM-resistant apps). Monitored has no effect: it is kept so a stored
	// file that has it still parses.
	EnforcementMode Mode `json:"enforcement_mode,omitempty"`
	Strict          bool `json:"strict,omitempty"`
	Monitored       bool `json:"monitored,omitempty"`
	// FsRules is the ordered filesystem allow/deny list (engine.FsAccessRule,
	// first-match-wins), evaluated per file operation by the Endpoint Security
	// core. FsEnforcementMode gates whether fs verdicts act — off/shadow/enforce,
	// INDEPENDENT of EnforcementMode so fs blocking rolls out separately from net.
	// Unmatched operations observe; there is no fs default action (DefaultAction
	// is net-only). See fsaccess.go.
	FsRules           []FsAccessRule `json:"fs_rules,omitempty"`
	FsEnforcementMode Mode           `json:"fs_enforcement_mode,omitempty"`
}

func (a *Application) matches(id Identity) bool {
	for i := range a.Rules {
		if a.Rules[i].matches(id) {
			return true
		}
	}
	return false
}

// Applications is a compiled, immutable set.
type Applications struct {
	apps []Application
}

// applicationsFile is the on-disk shape.
type applicationsFile struct {
	Version      int           `json:"version"`
	Applications []Application `json:"applications"`
}

// ParseApplications compiles the payload, validating path globs up front.
func ParseApplications(data []byte) (*Applications, error) {
	var f applicationsFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("engine: parse applications: %w", err)
	}
	for i := range f.Applications {
		if err := ValidateMatchRules(f.Applications[i].Rules); err != nil {
			return nil, fmt.Errorf("engine: app %q %w", f.Applications[i].ID, err)
		}
		for _, p := range f.Applications[i].MonitorHosts {
			if err := ValidateHostPattern(p); err != nil {
				return nil, fmt.Errorf("engine: app %q monitor_hosts %q: %w", f.Applications[i].ID, p, err)
			}
		}
		for _, p := range f.Applications[i].ExcludeHosts {
			if err := ValidateHostPattern(p); err != nil {
				return nil, fmt.Errorf("engine: app %q exclude_hosts %q: %w", f.Applications[i].ID, p, err)
			}
		}
		if err := ValidateAccessRules(f.Applications[i].AccessRules); err != nil {
			return nil, fmt.Errorf("engine: app %q %w", f.Applications[i].ID, err)
		}
		if err := ValidateMode(string(f.Applications[i].EnforcementMode)); err != nil {
			return nil, fmt.Errorf("engine: app %q %w", f.Applications[i].ID, err)
		}
		// Unknown op classes are tolerated here (see validateFsAccessRule).
		if err := validateFsAccessRules(f.Applications[i].FsRules, false); err != nil {
			return nil, fmt.Errorf("engine: app %q %w", f.Applications[i].ID, err)
		}
		if err := ValidateMode(string(f.Applications[i].FsEnforcementMode)); err != nil {
			return nil, fmt.Errorf("engine: app %q fs_%w", f.Applications[i].ID, err)
		}
		for _, p := range f.Applications[i].MonitorPaths {
			if err := ValidateFsPathPattern(p); err != nil {
				return nil, fmt.Errorf("engine: app %q monitor_paths %q: %w", f.Applications[i].ID, p, err)
			}
		}
		for _, p := range f.Applications[i].ExcludePaths {
			if err := ValidateFsPathPattern(p); err != nil {
				return nil, fmt.Errorf("engine: app %q exclude_paths %q: %w", f.Applications[i].ID, p, err)
			}
		}
	}
	return &Applications{apps: f.Applications}, nil
}

// MatchIdentity returns the id + name of the first Application whose rules match
// the identity, ignoring host AND path scope. It answers "which Application
// owns this binary": no scope filter applies, so a process is trackable
// before any specific path or host is known.
func (s *Applications) MatchIdentity(id Identity) (appID, appName string, matched bool) {
	app, ok := s.lookup(id)
	if !ok {
		return "", "", false
	}
	return app.ID, app.Name, true
}

// lookup returns the first Application whose rules match the identity, ignoring
// host scope. The returned pointer is into the immutable compiled set, so
// callers may read its fields but must not mutate it.
func (s *Applications) lookup(id Identity) (*Application, bool) {
	if s == nil {
		return nil, false
	}
	for i := range s.apps {
		if s.apps[i].matches(id) {
			return &s.apps[i], true
		}
	}
	return nil, false
}

// globMatch reports whether s matches the glob pat. It uses doublestar, which
// preserves path.Match semantics for a single `*` (it does NOT cross `/`) and
// adds `**` (globstar), which DOES span path segments — so existing single-`*`
// rules keep matching exactly as before and `**` is the new capability. Like
// path.Match, the pattern must match the ENTIRE string.
//
// doublestar ALSO honors two constructs path.Match took literally: `{a,b}` brace
// alternatives and `[!...]` (bash-style) negation. These only change meaning for
// a pattern that already contained a literal `{`/`}`/`[!` — which could never
// match a real absolute binary path under path.Match anyway — so no working rule
// regresses. Authors should avoid literal braces / `[!` in path & script_glob.
//
// This matcher (via MatchRule.Path) is compiled into the Greywatch macOS
// network-extension c-archive (which embeds this engine package).
func globMatch(pat, s string) bool {
	if pat == "" || pat == "*" {
		return true
	}
	ok, _ := doublestar.Match(pat, s)
	return ok
}

func validateGlob(pat string) error {
	if pat == "" {
		return nil
	}
	if !doublestar.ValidatePattern(pat) {
		return fmt.Errorf("invalid glob pattern")
	}
	return nil
}
