package profile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// The rules page: a card per program (user profile) and
// one for all programs, edited without JSON. As the body capture settings
// (bodies.go), edits work on the file's JSON objects: keys keep their
// order, untouched values stay as written.

// RulesPrefix starts the id of a profile added by the rules page.
const RulesPrefix = "rules:"

// RulesPage is rules.get.
type RulesPage struct {
	AllPrograms  RuleCard          `json:"all_programs"`
	Programs     []RuleCard        `json:"programs"`
	Presets      []RulePreset      `json:"presets"`
	Capabilities RulesCapabilities `json:"capabilities"`
	// FileState: "missing" (no file: defaults), "invalid" (the file does
	// not parse: InvalidError says why; the layer keeps the previous
	// file), "ok". A file that does not parse shows no cards and refuses
	// edits. A Block card that fails a safety check does not make the
	// file invalid: it runs as Watch (RuleCard.Demoted).
	FileState    string `json:"file_state" ts:"\"ok\" | \"missing\" | \"invalid\""`
	InvalidError string `json:"invalid_error,omitempty"`
	// Home is the user's home as rule paths see it ("~/" expands to it;
	// in the canonical form of the system), "" when not known.
	Home string `json:"home"`
}

// RulesCapabilities say what this OS's capture can do: BlockPrograms, a
// program's Block blocks; BlockAll, the all-programs Block blocks (false:
// it runs as Watch).
type RulesCapabilities struct {
	BlockPrograms bool   `json:"block_programs"`
	BlockAll      bool   `json:"block_all"`
	OS            string `json:"os"`
}

// ProgramMatch is a card's program: its profile's first match rule.
type ProgramMatch struct {
	SigningID string `json:"signing_id,omitempty"`
	TeamID    string `json:"team_id,omitempty"`
	Path      string `json:"path,omitempty"`
}

// RuleCard is one card: the all-programs chain (ID "all") or a user
// profile.
type RuleCard struct {
	ID    string        `json:"id"`
	Name  string        `json:"name"`
	Match *ProgramMatch `json:"match,omitempty"`
	// Agent: the built-in agent the program is ("claude-code", …), whose
	// own files the presets allow.
	Agent string `json:"agent,omitempty"`
	// Created: a rules:<slug> profile the page added (removing its rules
	// removes it when nothing else is in it).
	Created           bool             `json:"created"`
	Editable          bool             `json:"editable"`
	NotEditableReason string           `json:"not_editable_reason,omitempty"`
	Mode              string           `json:"mode" ts:"\"off\" | \"watch\" | \"block\""`
	Presets           []string         `json:"presets"`
	PresetFolders     []string         `json:"preset_folders"`
	Rules             []FsRule         `json:"rules"`
	Compiled          []CompiledFsRule `json:"compiled"`
	Warnings          []RuleCheck      `json:"warnings"`
	// Demoted: the card is in Block but fails an error-level check (its
	// Warnings have it): capture runs it as Watch.
	// The first error, "" when it blocks.
	Demoted string `json:"demoted,omitempty"`
	// OtherFields: the profile has settings this page does not show
	// (bodies, network rules, paths, …); Profiles shows them.
	OtherFields bool `json:"other_fields"`
}

// RuleCardPut is rules.all.put and rules.programs.put: the card's whole
// file rule state.
type RuleCardPut struct {
	Mode          string   `json:"mode" ts:"\"off\" | \"watch\" | \"block\""`
	Presets       []string `json:"presets"`
	PresetFolders []string `json:"preset_folders"`
	Rules         []FsRule `json:"rules"`
}

// RuleCheck is one safety check result. Rule: the index of the custom
// rule it is about.
type RuleCheck struct {
	Level   string `json:"level" ts:"\"error\" | \"warning\""`
	Code    string `json:"code"`
	Message string `json:"message"`
	Rule    *int   `json:"rule,omitempty"`
}

// ChecksError refuses a save or a file: Checks holds at least one error.
// Card is the card ("all" or a profile id) when the whole file was
// checked, "" for one card's save.
type ChecksError struct {
	Card   string
	Checks []RuleCheck
}

func (e *ChecksError) Error() string {
	what := "the rules are not safe"
	if e.Card == AllID {
		what = "the all-programs rules are not safe"
	} else if e.Card != "" {
		what = fmt.Sprintf("the rules of profile %q are not safe", e.Card)
	}
	for _, c := range e.Checks {
		if c.Level == CheckError {
			return "profile: " + what + ": " + c.Message
		}
	}
	return "profile: " + what
}

// ErrUnknownProfile: no user profile has that id.
var ErrUnknownProfile = errors.New("profile: no such profile")

// RulesOptions give the rules page what it cannot read from the file.
type RulesOptions struct {
	Home         string
	Fold         bool
	Capabilities RulesCapabilities
	// SensitiveDefaults replaces DefaultSensitivePaths (Options).
	SensitiveDefaults []string
	// IsDir reports whether an absolute path is a folder (CheckInput).
	IsDir func(string) bool
	// LayerDir and HostApp: the built-in rule (Options); it shows first
	// in the all-programs card's compiled chain while a chain blocks.
	LayerDir string
	HostApp  []engine.MatchRule
}

// fsKeys are the keys of a profile this page edits.
var fsKeys = []string{"fs_enforcement_mode", "fs_presets", "fs_preset_folders", "fs_rules"}

// rulesCreatedKeys are the keys of a profile the page adds.
var rulesCreatedKeys = map[string]bool{
	"id": true, "name": true, "rules": true, "capture_bodies": true, "body_hosts": true,
	"exclude_hosts": true, "exclude_paths": true, "fs_reads": true,
	"fs_enforcement_mode": true, "fs_presets": true, "fs_preset_folders": true, "fs_rules": true,
}

// cardKeys are the keys a card shows.
var cardKeys = map[string]bool{
	"id": true, "name": true, "rules": true,
	"fs_enforcement_mode": true, "fs_presets": true, "fs_preset_folders": true, "fs_rules": true,
}

// RulesOf reads the rules page of a layer file (nil or empty: no file).
func RulesOf(data []byte, opt RulesOptions) RulesPage {
	page := RulesPage{Programs: []RuleCard{}, Presets: Presets(), Capabilities: opt.Capabilities, FileState: "ok", Home: strings.TrimSuffix(opt.Home, "/")}
	if len(bytes.TrimSpace(data)) == 0 {
		page.FileState, data = "missing", emptyFile
	}
	f, err := ParseLayer(data, opt.Home)
	var top *jsonObject
	if err == nil {
		top, err = decodeLayer(data)
	}
	if err != nil {
		page.FileState, page.InvalidError = "invalid", err.Error()
		page.AllPrograms = RuleCard{ID: AllID, Name: "All programs", Mode: ModeOff, Presets: []string{}, PresetFolders: []string{}, Rules: []FsRule{}, Compiled: []CompiledFsRule{}, Warnings: []RuleCheck{}}
		return page
	}
	notEditable := ""
	if err := editable(top); err != nil {
		notEditable = err.Error()
	} else if all, err := top.object("all_programs"); err != nil || !lowerKeys(all) {
		notEditable = "all_programs has keys that are not lower case"
	}
	page.AllPrograms = allCard(f, opt, notEditable)
	objs, _ := top.profiles()
	for i := range f.Profiles {
		var o *jsonObject
		if i < len(objs) {
			o = objs[i]
		}
		page.Programs = append(page.Programs, programCard(f, i, o, opt, notEditable))
	}
	return page
}

// BuiltinFor are the built-in rules of the all-programs chain when the
// card id ("all" or a profile id) is saved as put: none without a layer
// folder; with one they are always in force, whatever the
// card's mode.
func BuiltinFor(_ *File, _ string, _ RuleCardPut, opt RulesOptions) []FsRule {
	if opt.LayerDir == "" {
		return nil
	}
	return BuiltinRules(opt.LayerDir, opt.HostApp)
}

// ParseLayer is Parse for the user whose home is home ("" unknown): the
// file as the layer compiles it.
func ParseLayer(data []byte, home string) (*File, error) {
	f, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if err := f.ValidateHome(home); err != nil {
		return nil, err
	}
	return f, nil
}

func lowerKeys(o *jsonObject) bool {
	for _, k := range o.keys {
		if k != strings.ToLower(k) {
			return false
		}
	}
	return true
}

func allCard(f *File, opt RulesOptions, notEditable string) RuleCard {
	a := AllPrograms{}
	if f.AllPrograms != nil {
		a = *f.AllPrograms
	}
	put := RuleCardPut{Mode: CardMode(a.FsEnforcementMode), Presets: a.FsPresets, PresetFolders: a.FsPresetFolders, Rules: a.FsRules}
	c := RuleCard{ID: AllID, Name: "All programs", Editable: notEditable == "", NotEditableReason: notEditable}
	fillCard(&c, put, f.builtin(opt.LayerDir, opt.HostApp), CheckInput{All: true, Home: opt.Home, Fold: opt.Fold, IsDir: opt.IsDir, Sensitive: sensitiveOf(f, opt), FsReads: f.Default.FsReads, BlockAll: opt.Capabilities.BlockAll})
	return c
}

func programCard(f *File, i int, o *jsonObject, opt RulesOptions, notEditable string) RuleCard {
	p := f.Profiles[i]
	c := RuleCard{ID: p.ID, Name: p.Name, Created: strings.HasPrefix(p.ID, RulesPrefix), Agent: AgentOf(p.Rules)}
	if c.Name == "" {
		c.Name = p.ID
	}
	if len(p.Rules) > 0 {
		r := p.Rules[0]
		c.Match = &ProgramMatch{SigningID: r.SigningID, TeamID: r.TeamID, Path: r.Path}
	}
	for _, r := range p.FsRules {
		if r.Notify && notEditable == "" {
			notEditable = "a file rule has notify set"
		}
	}
	c.Editable, c.NotEditableReason = notEditable == "", notEditable
	if o != nil {
		allowed := cardKeys
		if c.Created {
			allowed = rulesCreatedKeys
		}
		c.OtherFields = !onlyKeys(o, allowed)
	}
	put := RuleCardPut{Mode: CardMode(p.FsEnforcementMode), Presets: p.FsPresets, PresetFolders: p.FsPresetFolders, Rules: fsRulesOf(p.FsRules)}
	fillCard(&c, put, nil, CheckInput{Home: opt.Home, Fold: opt.Fold, IsDir: opt.IsDir, Sensitive: sensitiveOf(f, opt), FsReads: p.FsReads, Agent: c.Agent, ExePath: exeOf(p.Rules)})
	return c
}

// exeOf is the literal executable path of a profile's first path rule, "".
func exeOf(rules []engine.MatchRule) string {
	for _, r := range rules {
		if p := unescapeGlob(r.Path); p != "" && !isGlob(p) {
			return p
		}
	}
	return ""
}

func sensitiveOf(f *File, opt RulesOptions) []string {
	s := DefaultSensitivePaths
	if opt.SensitiveDefaults != nil {
		s = opt.SensitiveDefaults
	}
	return append(append([]string(nil), s...), f.SensitivePaths...)
}

// fillCard sets a card's state, compiled chain (after the built-in
// rules) and checks.
func fillCard(c *RuleCard, put RuleCardPut, builtin []FsRule, in CheckInput) {
	c.Mode = put.Mode
	c.Presets = append([]string{}, put.Presets...)
	c.PresetFolders = append([]string{}, put.PresetFolders...)
	c.Rules = make([]FsRule, 0, len(put.Rules))
	for _, r := range put.Rules {
		c.Rules = append(c.Rules, cloneRule(r))
	}
	c.Compiled, _ = CompileChain(ChainInput{All: in.All, Builtin: builtin, Custom: put.Rules, Presets: put.Presets, Folders: put.PresetFolders, Agent: in.Agent, Home: in.Home})
	if c.Compiled == nil {
		c.Compiled = []CompiledFsRule{}
	}
	in.Put = put
	c.Warnings = CheckRules(in)
	if put.Mode == ModeBlock {
		if cs := errorChecks(c.Warnings); len(cs) > 0 {
			c.Demoted = cs[0].Message
		}
	}
}

// CardFor returns the card of id ("all" or a profile id) as RulesOf has it.
func CardFor(data []byte, id string, opt RulesOptions) (RuleCard, error) {
	page := RulesOf(data, opt)
	if page.FileState == "invalid" {
		return RuleCard{}, errors.New("profile: " + page.InvalidError)
	}
	if id == AllID {
		return page.AllPrograms, nil
	}
	for _, c := range page.Programs {
		if c.ID == id {
			return c, nil
		}
	}
	return RuleCard{}, fmt.Errorf("%w: %q", ErrUnknownProfile, id)
}

// ValidatePut checks a card put on its own: mode, presets and folders,
// rules (paths required, known ops, except only for all programs), and
// that the chain compiles for home ("" unknown) as Compile has it.
func ValidatePut(put RuleCardPut, all bool, home string) error {
	if _, err := EngineMode(put.Mode); err != nil {
		return err
	}
	what := "fs_presets"
	if err := validatePresets(what, put.Presets, put.PresetFolders); err != nil {
		return err
	}
	for i, r := range put.Rules {
		if len(r.Paths) == 0 {
			return fmt.Errorf("rules[%d]: paths are required", i)
		}
	}
	if err := validateFsRules("rules", put.Rules, all); err != nil {
		return err
	}
	_, err := CompileChain(ChainInput{All: all, Custom: put.Rules, Presets: put.Presets, Folders: put.PresetFolders, Home: home})
	return err
}

// SetRules returns data with the card id ("all" or a profile id) set to
// put, after ValidatePut and the safety checks (an error-level check is a
// *ChecksError; warnings are allowed). The result is validated.
func SetRules(data []byte, id string, put RuleCardPut, opt RulesOptions) ([]byte, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		data = emptyFile
	}
	all := id == AllID
	if err := ValidatePut(put, all, opt.Home); err != nil {
		return nil, err
	}
	f, err := Parse(data) // the caller validates the result
	if err != nil {
		return nil, err
	}
	top, err := decodeLayer(data)
	if err != nil {
		return nil, err
	}
	if err := editable(top); err != nil {
		return nil, err
	}
	in := CheckInput{All: all, Put: put, Home: opt.Home, Fold: opt.Fold, IsDir: opt.IsDir, Sensitive: sensitiveOf(f, opt), BlockAll: opt.Capabilities.BlockAll}
	if all {
		in.FsReads = f.Default.FsReads
	} else {
		i := profileIndex(f, id)
		if i < 0 {
			return nil, fmt.Errorf("%w: %q", ErrUnknownProfile, id)
		}
		p := f.Profiles[i]
		for _, r := range p.FsRules {
			if r.Notify {
				return nil, fmt.Errorf("%w: profile %q has a file rule with notify", ErrNotEditable, id)
			}
		}
		in.FsReads, in.Agent, in.ExePath = p.FsReads, AgentOf(p.Rules), exeOf(p.Rules)
	}
	if checks := CheckRules(in); hasError(checks) {
		return nil, &ChecksError{Checks: checks}
	}
	mode, _ := EngineMode(put.Mode)
	if all {
		o, err := top.object("all_programs")
		if err != nil {
			return nil, err
		}
		if !lowerKeys(o) {
			return nil, fmt.Errorf("%w: all_programs has keys that are not lower case", ErrNotEditable)
		}
		if err := setFsKeys(o, mode, put, put.Rules); err != nil {
			return nil, err
		}
		if len(o.keys) == 0 {
			top.del("all_programs")
		} else if err := top.setObject("all_programs", o); err != nil {
			return nil, err
		}
		return top.encode()
	}
	objs, err := top.profiles()
	if err != nil {
		return nil, err
	}
	i := profileIndex(f, id)
	if i >= len(objs) {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProfile, id)
	}
	rules := make([]engine.FsAccessRule, 0, len(put.Rules))
	for _, r := range put.Rules {
		rules = append(rules, engine.FsAccessRule{Action: r.Action, Paths: r.Paths, Ops: r.Ops})
	}
	if err := setFsKeys(objs[i], mode, put, rules); err != nil {
		return nil, err
	}
	if err := top.setProfiles(objs); err != nil {
		return nil, err
	}
	return top.encode()
}

func profileIndex(f *File, id string) int {
	for i, p := range f.Profiles {
		if p.ID == id {
			return i
		}
	}
	return -1
}

func hasError(cs []RuleCheck) bool {
	for _, c := range cs {
		if c.Level == CheckError {
			return true
		}
	}
	return false
}

// setFsKeys writes the four fs keys of o (an empty value removes its key).
func setFsKeys(o *jsonObject, mode engine.Mode, put RuleCardPut, rules any) error {
	set := func(k string, empty bool, v any) error {
		if empty {
			o.del(k)
			return nil
		}
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		o.set(k, b)
		return nil
	}
	n := 0
	switch r := rules.(type) {
	case []FsRule:
		n = len(r)
	case []engine.FsAccessRule:
		n = len(r)
	}
	if err := set("fs_enforcement_mode", mode == engine.ModeOff, mode); err != nil {
		return err
	}
	if err := set("fs_presets", len(put.Presets) == 0, put.Presets); err != nil {
		return err
	}
	if err := set("fs_preset_folders", len(put.PresetFolders) == 0, put.PresetFolders); err != nil {
		return err
	}
	return set("fs_rules", n == 0, rules)
}

// AddProgram returns data with a profile for the program id (from a
// process or a stored identity) and the id of that profile: the user
// profile that owns it (first match), else a new "rules:<slug>" profile
// that captures as the default profile does (its exclusions, file reads,
// and bodies for the AI hosts and the default's body hosts, or all hosts
// with capture_all_bodies), so adding rules does not change capture. A
// profile that may own the program through a script rule is
// ErrNotEditable. fold compares paths without case.
func AddProgram(data []byte, id engine.Identity, name string, fold bool) ([]byte, string, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		data = emptyFile
	}
	f, err := Parse(data) // the caller validates the result
	if err != nil {
		return nil, "", err
	}
	top, err := decodeLayer(data)
	if err != nil {
		return nil, "", err
	}
	if err := editable(top); err != nil {
		return nil, "", err
	}
	i, amb := matchUserProfile(f, id, fold)
	if amb != "" {
		return nil, "", fmt.Errorf("%w: profile %q may own this program through its script rule", ErrNotEditable, amb)
	}
	if i >= 0 {
		return data, f.Profiles[i].ID, nil
	}
	// A new profile captures the program; the default profile does not
	// when it is off or skips the program: do not start capture here.
	if f.Default.Disabled {
		return nil, "", fmt.Errorf("%w: the default profile is off, so a new profile would start capturing this program; add one in Setup → Profiles", ErrNotEditable)
	}
	kid := id
	if fold {
		kid.Path, kid.Script = strings.ToLower(kid.Path), strings.ToLower(kid.Script)
	}
	for _, r := range lowerRules(f.Default.ExcludeApps, fold) {
		if r.Matches(kid) {
			return nil, "", fmt.Errorf("%w: the default profile skips this program (exclude_apps), so a new profile would start capturing it; add one in Setup → Profiles", ErrNotEditable)
		}
	}
	rule, slugFrom, err := RuleFor(id)
	if err != nil {
		return nil, "", err
	}
	ids := map[string]bool{}
	for _, p := range f.Profiles {
		ids[p.ID] = true
	}
	pid := RulesPrefix + slug(slugFrom)
	for n := 2; ids[pid]; n++ {
		pid = RulesPrefix + slug(slugFrom) + "-" + strconv.Itoa(n)
	}
	if name == "" {
		name = slugFrom
	}
	if err := checkString("name", name, MaxStringBytes); err != nil {
		return nil, "", err
	}
	d := f.Default
	np := Profile{
		Application: engine.Application{
			ID: pid, Name: name, Rules: []engine.MatchRule{rule},
			ExcludeHosts: d.ExcludeHosts, ExcludePaths: d.ExcludePaths,
		},
		CaptureBodies: true, FsReads: d.FsReads,
	}
	if !d.CaptureAllBodies {
		np.BodyHosts = append(append([]string(nil), AIHosts...), d.BodyHosts...)
	}
	b, err := json.Marshal(np)
	if err != nil {
		return nil, "", err
	}
	var o jsonObject
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, "", err
	}
	small := &jsonObject{}
	for _, k := range []string{"id", "name", "rules", "capture_bodies", "body_hosts", "exclude_hosts", "exclude_paths", "fs_reads"} {
		if v, ok := o.vals[k]; ok {
			small.set(k, v)
		}
	}
	objs, err := top.profiles()
	if err != nil {
		return nil, "", err
	}
	if err := top.setProfiles(append(objs, small)); err != nil {
		return nil, "", err
	}
	out, err := top.encode()
	return out, pid, err
}

// RuleFor is the match rule for a program: signing id (with the team id
// when known), else team id, else the path; and the text its slug comes
// from (EnableAppBodies's identity rules).
func RuleFor(id engine.Identity) (engine.MatchRule, string, error) {
	if n := interpreterName(id); n != "" {
		if id.Script == "" {
			return engine.MatchRule{}, "", fmt.Errorf("%w: %s runs scripts, and a profile for it would hold every %s program. "+
				"Add a profile with a script_glob in Setup → Profiles, or use the All programs card", ErrInterpreter, n, n)
		}
		r, _, err := ruleForBinary(id)
		r.ScriptGlob = escapeGlob(id.Script)
		return r, id.Script[strings.LastIndex(id.Script, "/")+1:], err
	}
	return ruleForBinary(id)
}

// ErrInterpreter: the program is an interpreter or a shell, and no script
// is known; a profile for it would hold every program it runs.
var ErrInterpreter = errors.New("profile: the program is an interpreter")

// interpreters are the programs that run other programs' code: a
// profile matched by their identity alone holds them all.
var interpreters = regexp.MustCompile(`^(node|nodejs|bun|deno|npx|bunx|pnpx|uvx|pipx|(python|pypy)[0-9.]*[a-z]?|ruby|perl[0-9.]*|php[0-9.]*|java|osascript|` +
	`sh|bash|zsh|dash|ksh|fish|tcsh|csh|env|pwsh|lua[0-9.]*|rscript|tclsh[0-9.]*)$`)

// interpreterName is the interpreter id runs as ("" none): its path's
// base name, else its signing id (Apple's "com.apple.python3").
func interpreterName(id engine.Identity) string {
	n := id.Path[strings.LastIndex(id.Path, "/")+1:]
	if n == "" {
		n = strings.TrimPrefix(id.SigningID, "com.apple.")
	}
	n = strings.ToLower(n)
	if interpreters.MatchString(n) {
		return n
	}
	return ""
}

// ruleForBinary is RuleFor's rule from the binary's identity.
func ruleForBinary(id engine.Identity) (engine.MatchRule, string, error) {
	switch {
	case id.SigningID != "":
		return engine.MatchRule{SigningID: id.SigningID, TeamID: id.TeamID}, id.SigningID, nil
	case id.TeamID != "":
		return engine.MatchRule{TeamID: id.TeamID}, id.TeamID, nil
	case id.Path != "":
		return engine.MatchRule{Path: escapeGlob(id.Path)}, id.Path[strings.LastIndex(id.Path, "/")+1:], nil
	}
	return engine.MatchRule{}, "", errors.New("profile: the program has no signing id, team id or path to match")
}

// RemoveRules returns data with the file rules of profile id removed (its
// mode, presets, folders and rules); a rules: profile that holds nothing
// else the page did not add is removed. removed reports that.
func RemoveRules(data []byte, id string) (out []byte, removed bool, err error) {
	if len(bytes.TrimSpace(data)) == 0 {
		data = emptyFile
	}
	f, err := Parse(data) // the caller validates the result
	if err != nil {
		return nil, false, err
	}
	top, err := decodeLayer(data)
	if err != nil {
		return nil, false, err
	}
	if err := editable(top); err != nil {
		return nil, false, err
	}
	i := profileIndex(f, id)
	objs, err := top.profiles()
	if err != nil {
		return nil, false, err
	}
	if i < 0 || i >= len(objs) {
		return nil, false, fmt.Errorf("%w: %q", ErrUnknownProfile, id)
	}
	o := objs[i]
	for _, k := range fsKeys {
		o.del(k)
	}
	if strings.HasPrefix(id, RulesPrefix) && onlyKeys(o, rulesCreatedKeys) {
		objs = append(objs[:i:i], objs[i+1:]...)
		removed = true
	}
	if err := top.setProfiles(objs); err != nil {
		return nil, false, err
	}
	out, err = top.encode()
	return out, removed, err
}
