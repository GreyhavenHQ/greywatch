// Package profile is the local layer: the user's own
// profiles plus a built-in default profile that matches every process.
//
// A profile uses the engine.Application JSON schema (id, name, rules,
// monitor/exclude hosts and paths) plus three local fields:
//
//   - capture_bodies: intercept TLS (MITM) and keep request/response bodies.
//   - body_hosts: with capture_bodies, only these hosts (empty = every
//     monitored host).
//   - fs_reads: also report read-only file opens (off).
//
// Evaluation: the user's profiles first, first identity match wins (engine
// semantics, no fall-through: a matching profile whose host or path scope
// excludes the event leaves it unmatched). A process no user profile matches
// goes to the default profile. The default profile reports every flow
// (metadata) and captures bodies only for AIHosts, and reports
// file changes, not reads, on every path (full audit).
//
// "monitored" is ignored: a local profile always reports what it matches.
//
// Network rules (access_rules, default_action, enforcement_mode, strict) use
// the engine's semantics ("ask" is observe, as in the engine). File rules
// (fs_rules, fs_enforcement_mode) are evaluated by profile id and enforced
// for the processes of an enforcing profile only.
package profile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// Limits on the local layer file. It is user-controlled input to a root
// process, so everything is bounded.
const (
	MaxFileBytes   = 1 << 20
	MaxProfiles    = 256
	MaxListEntries = 1024
	MaxStringBytes = 4096
	MaxIDBytes     = 128
)

// The size of a captured body (File.MaxBodyBytes): the default, which is also
// the least, and the most. The HTTPS recorder keeps no more than the most
// (sniffing.MaxBodySize), and on macOS one frame has to hold a request and a
// response of that size (endpointwire.MaxFrameBytes).
const (
	DefaultMaxBodyBytes = 256 << 10
	LimitMaxBodyBytes   = 2 << 20
)

// File is the local layer as stored on disk (one per user).
type File struct {
	Version  int             `json:"version"`
	Profiles []Profile       `json:"profiles,omitempty"`
	Default  DefaultSettings `json:"default_profile"`
	// SensitivePaths are added to DefaultSensitivePaths: reads under them are
	// captured for every process, one row per read.
	SensitivePaths []string `json:"sensitive_paths,omitempty"`
	// MaxBodyBytes is the most that is kept of one request or response body,
	// for every program; 0: DefaultMaxBodyBytes.
	MaxBodyBytes int `json:"max_body_bytes,omitempty"`
	// AllPrograms is the all-programs file rule chain.
	AllPrograms *AllPrograms `json:"all_programs,omitempty"`
}

// Profile is one user profile.
type Profile struct {
	engine.Application
	CaptureBodies bool     `json:"capture_bodies,omitempty"`
	BodyHosts     []string `json:"body_hosts,omitempty"`
	FsReads       bool     `json:"fs_reads,omitempty"`
	// FsPresets are file rule presets, after fs_rules in the
	// profile's chain; FsPresetFolders are the folders of the deletes preset.
	FsPresets       []string `json:"fs_presets,omitempty"`
	FsPresetFolders []string `json:"fs_preset_folders,omitempty"`
}

// DefaultSettings are the user's changes to the built-in default profile.
type DefaultSettings struct {
	// Disabled turns the default profile off: only the user's profiles capture.
	Disabled bool `json:"disabled,omitempty"`
	// ExcludeApps are processes the default profile skips (engine match rules).
	ExcludeApps []engine.MatchRule `json:"exclude_apps,omitempty"`
	// ExcludeHosts are destinations the default profile does not report.
	ExcludeHosts []string `json:"exclude_hosts,omitempty"`
	// BodyHosts are added to AIHosts for body capture.
	BodyHosts []string `json:"body_hosts,omitempty"`
	// CaptureAllBodies captures bodies for every host (option a).
	CaptureAllBodies bool `json:"capture_all_bodies,omitempty"`
	// MonitorPaths are added to the default fs paths; ExcludePaths to the
	// default exclusions.
	MonitorPaths []string `json:"monitor_paths,omitempty"`
	ExcludePaths []string `json:"exclude_paths,omitempty"`
	// FsReads also reports read-only opens (off).
	FsReads bool `json:"fs_reads,omitempty"`
}

// BodyLimit is the most that is kept of one body (MaxBodyBytes, or the
// default).
func (f *File) BodyLimit() int {
	if f.MaxBodyBytes == 0 {
		return DefaultMaxBodyBytes
	}
	return f.MaxBodyBytes
}

// Parse decodes and validates a local layer file. Unknown fields are errors,
// so a typo cannot silently widen or narrow capture. The safety checks do
// not refuse a file: Compile runs a Block card that fails one as
// Watch (Demoted).
func Parse(data []byte) (*File, error) {
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("profile: file is %d bytes, limit %d", len(data), MaxFileBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	if dec.More() {
		return nil, errors.New("profile: trailing data after the JSON object")
	}
	if err := f.validate(""); err != nil {
		return nil, err
	}
	return &f, nil
}

// Validate checks every limit and pattern. The home is not known here:
// "~/" rules are checked as written; ValidateHome checks with the home.
// The safety checks are not run (they refuse writes, WriteChecks, and
// demote Block cards at load, Demoted).
func (f *File) Validate() error { return f.validate("") }

// ValidateHome is Validate for the user whose home is home: the chains
// compile as Compile does (the all-programs split depends on the home).
func (f *File) ValidateHome(home string) error { return f.validate(home) }

func (f *File) validate(home string) error {
	if f.Version != 1 {
		return fmt.Errorf("profile: version %d, want 1", f.Version)
	}
	if n := f.MaxBodyBytes; n != 0 && (n < DefaultMaxBodyBytes || n > LimitMaxBodyBytes) {
		return fmt.Errorf("max_body_bytes %d: want %d to %d", n, DefaultMaxBodyBytes, LimitMaxBodyBytes)
	}
	if err := checkPaths("sensitive_paths", f.SensitivePaths); err != nil {
		return err
	}
	for _, p := range f.SensitivePaths {
		if isGlob(p) {
			return fmt.Errorf("sensitive_paths %q: globs are not supported (the kernel filters by prefix)", p)
		}
	}
	if len(f.Profiles) > MaxProfiles {
		return fmt.Errorf("profile: %d profiles, limit %d", len(f.Profiles), MaxProfiles)
	}
	seen := map[string]bool{}
	for i := range f.Profiles {
		p := &f.Profiles[i]
		if err := p.validate(home); err != nil {
			return fmt.Errorf("profile %d (%q): %w", i, p.ID, err)
		}
		if seen[p.ID] {
			return fmt.Errorf("profile %d: duplicate id %q", i, p.ID)
		}
		seen[p.ID] = true
	}
	if err := f.Default.validate(); err != nil {
		return fmt.Errorf("default_profile: %w", err)
	}
	if a := f.AllPrograms; a != nil {
		if err := engine.ValidateMode(string(a.FsEnforcementMode)); err != nil {
			return fmt.Errorf("all_programs: fs_%w", err)
		}
		if err := validateFsRules("all_programs.fs_rules", a.FsRules, true); err != nil {
			return err
		}
		if err := validatePresets("all_programs.fs_presets", a.FsPresets, a.FsPresetFolders); err != nil {
			return fmt.Errorf("all_programs: %w", err)
		}
		if _, err := CompileChain(ChainInput{All: true, Custom: a.FsRules, Presets: a.FsPresets, Folders: a.FsPresetFolders, Home: home}); err != nil {
			return fmt.Errorf("all_programs: %w", err)
		}
	}
	return nil
}

// cardCheck is the check input of one card of a file.
type cardCheck struct {
	id string
	in CheckInput
}

// cardChecks are the check inputs of the cards with rules: the profiles,
// then all programs (the inputs that decide error-level checks).
func (f *File) cardChecks(home string, fold bool) []cardCheck {
	var out []cardCheck
	for i := range f.Profiles {
		p := &f.Profiles[i]
		if len(p.FsRules)+len(p.FsPresets) == 0 {
			continue
		}
		out = append(out, cardCheck{id: p.ID, in: CheckInput{
			Home: home, Fold: fold, Agent: AgentOf(p.Rules), ExePath: exeOf(p.Rules),
			Put: RuleCardPut{Mode: CardMode(p.FsEnforcementMode), Presets: p.FsPresets, PresetFolders: p.FsPresetFolders, Rules: fsRulesOf(p.FsRules)},
		}})
	}
	if a := f.AllPrograms; a != nil && len(a.FsRules)+len(a.FsPresets) > 0 {
		out = append(out, cardCheck{id: AllID, in: CheckInput{
			All: true, Home: home, Fold: fold,
			Put: RuleCardPut{Mode: CardMode(a.FsEnforcementMode), Presets: a.FsPresets, PresetFolders: a.FsPresetFolders, Rules: a.FsRules},
		}})
	}
	return out
}

// Demoted are the Block cards of f that fail an error-level check, by card
// id ("all" or a profile id), with the first error: the layer runs
// them as Watch. The other cards and settings are not touched.
func (f *File) Demoted(home string, fold bool) map[string]string {
	var out map[string]string
	for _, c := range f.cardChecks(home, fold) {
		if c.in.Put.Mode != ModeBlock {
			continue
		}
		if cs := errorChecks(CheckRules(c.in)); len(cs) > 0 {
			if out == nil {
				out = map[string]string{}
			}
			out[c.id] = cs[0].Message
		}
	}
	return out
}

// asWatch is f with the cards in demoted (Demoted) in Watch; f is not
// changed.
func (f *File) asWatch(demoted map[string]string) *File {
	g := *f
	g.Profiles = append([]Profile(nil), f.Profiles...)
	for i := range g.Profiles {
		if _, ok := demoted[g.Profiles[i].ID]; ok {
			g.Profiles[i].FsEnforcementMode = engine.ModeShadow
		}
	}
	if _, ok := demoted[AllID]; ok && f.AllPrograms != nil {
		a := *f.AllPrograms
		a.FsEnforcementMode = engine.ModeShadow
		g.AllPrograms = &a
	}
	return &g
}

// WriteChecks refuses a write of next (the API's PUTs) when a Block
// card fails an error-level check (a *ChecksError naming the card). A card
// that is the same in prev (nil: none) is not refused: it is already
// stored, and runs as Watch (Demoted); refusing it would block every other
// edit.
func WriteChecks(prev, next *File, home string, fold bool) error {
	old := map[string]string{}
	if prev != nil {
		for _, c := range prev.cardChecks(home, fold) {
			k, _ := checkKey(c.in)
			old[c.id] = string(k[:])
		}
	}
	for _, c := range next.cardChecks(home, fold) {
		if c.in.Put.Mode != ModeBlock {
			continue
		}
		if k, _ := checkKey(c.in); old[c.id] == string(k[:]) {
			continue
		}
		if cs := errorChecks(CheckRules(c.in)); len(cs) > 0 {
			return &ChecksError{Card: c.id, Checks: cs}
		}
	}
	return nil
}

func errorChecks(cs []RuleCheck) []RuleCheck {
	var out []RuleCheck
	for _, c := range cs {
		if c.Level == CheckError {
			out = append(out, c)
		}
	}
	return out
}

func checkString(what, s string, limit int) error {
	if len(s) > limit {
		return fmt.Errorf("%s is %d bytes, limit %d", what, len(s), limit)
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f {
			return fmt.Errorf("%s contains a control character", what)
		}
	}
	return nil
}

func checkHosts(what string, hosts []string) error {
	if len(hosts) > MaxListEntries {
		return fmt.Errorf("%s has %d entries, limit %d", what, len(hosts), MaxListEntries)
	}
	for _, h := range hosts {
		if err := checkString(what, h, MaxStringBytes); err != nil {
			return err
		}
		if err := engine.ValidateHostPattern(h); err != nil {
			return fmt.Errorf("%s %q: %w", what, h, err)
		}
	}
	return nil
}

func checkPaths(what string, paths []string) error {
	if len(paths) > MaxListEntries {
		return fmt.Errorf("%s has %d entries, limit %d", what, len(paths), MaxListEntries)
	}
	for _, p := range paths {
		if err := checkString(what, p, MaxStringBytes); err != nil {
			return err
		}
		if err := engine.ValidateFsPathPattern(p); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
	}
	return nil
}

func checkRules(what string, rules []engine.MatchRule) error {
	if len(rules) > MaxListEntries {
		return fmt.Errorf("%s has %d entries, limit %d", what, len(rules), MaxListEntries)
	}
	for j, r := range rules {
		for _, s := range []string{r.TeamID, r.SigningID, r.SigningIDPrefix, r.CDHash, r.Path, r.ScriptGlob} {
			if err := checkString(what, s, MaxStringBytes); err != nil {
				return err
			}
		}
		if r == (engine.MatchRule{}) {
			return fmt.Errorf("%s %d is empty (it would match nothing)", what, j)
		}
	}
	if err := engine.ValidateMatchRules(rules); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

func (p *Profile) validate(home string) error {
	if p.ID == "" {
		return errors.New("id is required")
	}
	if p.ID == AllID {
		return fmt.Errorf("id %q is reserved (the all-programs file rules)", AllID)
	}
	if err := checkString("id", p.ID, MaxIDBytes); err != nil {
		return err
	}
	if err := checkString("name", p.Name, MaxStringBytes); err != nil {
		return err
	}
	if len(p.Rules) == 0 {
		return errors.New("rules are required (only the default profile matches every process)")
	}
	if err := checkRules("rules", p.Rules); err != nil {
		return err
	}
	for what, hosts := range map[string][]string{"monitor_hosts": p.MonitorHosts, "exclude_hosts": p.ExcludeHosts, "body_hosts": p.BodyHosts} {
		if err := checkHosts(what, hosts); err != nil {
			return err
		}
	}
	if len(p.BodyHosts) > 0 && !p.CaptureBodies {
		return errors.New("body_hosts needs capture_bodies")
	}
	for what, paths := range map[string][]string{"monitor_paths": p.MonitorPaths, "exclude_paths": p.ExcludePaths} {
		if err := checkPaths(what, paths); err != nil {
			return err
		}
	}
	if err := engine.ValidateAccessRules(p.AccessRules); err != nil {
		return err
	}
	if err := engine.ValidateMode(string(p.EnforcementMode)); err != nil {
		return err
	}
	switch p.DefaultAction {
	case "", engine.ActionObserve, engine.ActionAllow, engine.ActionDeny, engine.ActionAsk:
	default:
		return fmt.Errorf("default_action must be observe, allow, deny or ask, got %q", p.DefaultAction)
	}
	// fs rules: the engine validates paths and ops at Compile; here only
	// what is local.
	if err := engine.ValidateMode(string(p.FsEnforcementMode)); err != nil {
		return fmt.Errorf("fs_%w", err)
	}
	for i, r := range p.FsRules {
		if err := checkRulePaths(fmt.Sprintf("fs_rules[%d].paths", i), r.Paths); err != nil {
			return err
		}
	}
	if err := validatePresets("fs_presets", p.FsPresets, p.FsPresetFolders); err != nil {
		return err
	}
	if _, err := CompileChain(ChainInput{Custom: fsRulesOf(p.FsRules), Presets: p.FsPresets, Folders: p.FsPresetFolders, Agent: AgentOf(p.Rules), Home: home}); err != nil {
		return err
	}
	return nil
}

// AnyBlock reports whether a file rule chain of f is in Block (enforce
// mode with rules): the built-in rule then protects the layer file.
func (f *File) AnyBlock() bool {
	if a := f.AllPrograms; a != nil && a.FsEnforcementMode == engine.ModeEnforce && len(a.FsRules)+len(a.FsPresets) > 0 {
		return true
	}
	for _, p := range f.Profiles {
		if p.FsEnforcementMode == engine.ModeEnforce && len(p.FsRules)+len(p.FsPresets) > 0 {
			return true
		}
	}
	return false
}

// builtin are the built-in rules of the all-programs chain (BuiltinRules):
// none without a layer folder (not macOS: the file is root's). On
// macOS they are always in force: the local API asks for
// a confirmation for each change, so the file itself must not be the way
// around it.
func (f *File) builtin(layerDir string, hostApp []engine.MatchRule) []FsRule {
	if layerDir == "" {
		return nil
	}
	return BuiltinRules(layerDir, hostApp)
}

// fsRulesOf are a profile's engine fs rules as file rules.
func fsRulesOf(rs []engine.FsAccessRule) []FsRule {
	out := make([]FsRule, 0, len(rs))
	for _, r := range rs {
		out = append(out, FsRule{Action: r.Action, Paths: append([]string{}, r.Paths...), Ops: append([]string{}, r.Ops...)})
	}
	return out
}

func (d *DefaultSettings) validate() error {
	if err := checkRules("exclude_apps", d.ExcludeApps); err != nil {
		return err
	}
	for what, hosts := range map[string][]string{"exclude_hosts": d.ExcludeHosts, "body_hosts": d.BodyHosts} {
		if err := checkHosts(what, hosts); err != nil {
			return err
		}
	}
	for what, paths := range map[string][]string{"monitor_paths": d.MonitorPaths, "exclude_paths": d.ExcludePaths} {
		if err := checkPaths(what, paths); err != nil {
			return err
		}
	}
	return nil
}

// expandHome turns "~/x" and "$HOME/x" into "<home>/x".
func expandHome(paths []string, home string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		switch {
		case strings.HasPrefix(p, "~/"):
			p = home + p[1:]
		case strings.HasPrefix(p, "$HOME/"):
			p = home + p[5:]
		}
		out = append(out, p)
	}
	return out
}

func isGlob(p string) bool { return strings.ContainsAny(p, "*?[{") }
