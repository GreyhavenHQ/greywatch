// Package agents decides which processes are AI agents: a
// built-in list (Claude Code, Codex, …) plus the user's own entries. The
// store tags each process identity with the agent it matches; an agent
// process and every process it started form one agent session.
package agents

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// Def is one agent. A match entry is one of:
//   - a program name ("claude"), or an npm package ("@anthropic-ai/claude-code"):
//     compared with the program names of a process (Names);
//   - a pattern with a path separator ("*/claude/versions/*"): compared with
//     the executable path, argv[0] and the script an interpreter runs; "*"
//     matches any run of characters (separators too), "?" one character;
//   - "signing:<id>": the code-signing identifier (macOS).
//
// Names and patterns are case-sensitive.
type Def struct {
	ID    string   `json:"id"`    // builtin: "claude-code", "codex", ...; custom: "custom:<slug>"
	Name  string   `json:"name"`  // "Claude Code"
	Match []string `json:"match"` // program names, path patterns, or "signing:<id>"
	// Commands: argument patterns ("*" matches any run) that mark a process
	// of the agent's tree as a command the agent ran for the user; one
	// argument must match. Empty: a shell with -c that the agent process
	// started itself.
	Commands []string `json:"commands,omitempty"`
	// Own: path patterns of the agent's own state (settings, transcripts,
	// caches, temp files). Changes to them are not counted in the session's
	// Changes; the drawer lists them apart.
	Own []string `json:"own,omitempty"`
	// ScopeArgs: the command-line flags whose values name more folders of
	// the session's scope, such as "--add-dir".
	ScopeArgs []string `json:"scope_args,omitempty"`
	Builtin   bool     `json:"builtin"`

	// not: patterns that rule a process out even when Match matches
	// (built-in entries only: desktop apps that ship a same-named binary).
	not []string
	// scopeMulti: the ScopeArgs flags that take several values (built-in
	// entries only: Claude Code's --add-dir). Every other flag takes one.
	scopeMulti []string
	// service: argument patterns of the agent's shared background service
	// (built-in entries only; IsService). One argument must match.
	service []string
}

// Limits on the user's entries.
const (
	MaxCustom   = 64
	MaxPatterns = 16
	maxPattern  = 512
	maxName     = 128
)

// CustomPrefix starts every custom id.
const CustomPrefix = "custom:"

// Builtin returns the built-in agents.
func Builtin() []Def {
	b := []Def{
		{
			ID: "claude-code", Name: "Claude Code",
			Match: []string{
				"claude", "@anthropic-ai/claude-code", "signing:com.anthropic.claude-code",
				// The native install runs ~/.local/share/claude/versions/<ver>.
				"*/.local/share/claude/versions/*",
			},
			// The desktop app.
			not: []string{"*/Claude.app/Contents/MacOS/*", "*/Claude.app/Contents/Frameworks/*"},
			// The Bash tool sources a shell snapshot first; the agent's own
			// shells (credential lookups, ps) do not.
			Commands:   []string{"source */shell-snapshots/snapshot-*"},
			ScopeArgs:  []string{"--add-dir"},
			scopeMulti: []string{"--add-dir"},
			Own: []string{
				"*/.claude/*", "*/.claude.json*", "*/.local/state/claude/*", "*/.local/share/claude/*",
				// Temp: the tool output dirs, the Bash tool's cwd file, the SSH
				// config and sockets (/private/tmp/claude-…, /tmp/cc-socks/…).
				"*/tmp/claude-*", "*/tmp/cc-socks/*",
			},
		},
		{
			ID: "codex", Name: "Codex", Match: []string{"codex", "@openai/codex"},
			// The desktop app and its bundled helpers.
			not: []string{"*/Codex.app/*"},
			Own: []string{"*/.codex/*"},
			// --cd moves the start folder; the launch folder stays in scope.
			ScopeArgs: []string{"--cd", "-C", "--add-dir"},
			// The daemon that a plain `codex` is the screen of (codex
			// app-server --listen unix:// --managed-daemon). The desktop
			// app's own app-server does not have the flag.
			service: []string{"--managed-daemon"},
		},
		{ID: "gemini-cli", Name: "Gemini CLI", Match: []string{"gemini", "@google/gemini-cli"}, Own: []string{"*/.gemini/*"}, not: []string{"*/Gemini.app/*"}, ScopeArgs: []string{"--include-directories"}},
		{ID: "cursor-agent", Name: "Cursor agent", Match: []string{"cursor-agent", "*/cursor-agent/versions/*"}, Own: []string{"*/.cursor/*", "*/.local/share/cursor-agent/*"}},
		{ID: "aider", Name: "Aider", Match: []string{"aider", "aider-chat"}, Own: []string{"*/.aider*"}},
		{ID: "opencode", Name: "opencode", Match: []string{"opencode", "opencode-ai"}, Own: []string{"*/.local/share/opencode/*", "*/.local/state/opencode/*", "*/.config/opencode/*", "*/.cache/opencode/*"}},
		{
			ID: "goose", Name: "Goose", Match: []string{"goose"},
			Own: []string{"*/.config/goose/*", "*/.local/share/goose/*", "*/.local/state/goose/*"},
			// The desktop app, and pressly/goose (database migrations), which
			// installs a goose binary too (go install, Homebrew "goose").
			not: []string{"*/Goose.app/*", "*/go/bin/goose", "*/Cellar/goose/*", "*/pressly/goose*"},
		},
		{ID: "copilot-cli", Name: "GitHub Copilot CLI", Match: []string{"script:copilot", "@github/copilot"}, Own: []string{"*/.copilot/*"}},
		{ID: "amp", Name: "Amp", Match: []string{"amp", "@sourcegraph/amp"}, Own: []string{"*/.config/amp/*", "*/.local/share/amp/*", "*/.cache/amp/*"}},
		{ID: "qwen-code", Name: "Qwen Code", Match: []string{"qwen", "@qwen-code/qwen-code"}, Own: []string{"*/.qwen/*"}},
		{ID: "crush", Name: "Crush", Match: []string{"crush", "@charmland/crush"}, Own: []string{"*/.crush/*", "*/.local/share/crush/*", "*/.config/crush/*"}},
	}
	for i := range b {
		b[i].Builtin = true
	}
	return b
}

// Set is the agents in force: the user's entries first, then the built-in
// ones. It is read-only after NewSet.
type Set struct {
	defs []Def
	// own: each entry's Own compiled once (IsOwnPath), "/"-separated.
	own map[string]ownPats
}

type ownPats struct{ posix []pattern }

// NewSet builds the set from the user's entries (already validated) and the
// built-in list.
func NewSet(custom []Def) *Set {
	s := &Set{}
	for _, d := range custom {
		d.Builtin = false
		d.not, d.scopeMulti, d.service = nil, nil, nil
		s.defs = append(s.defs, d)
	}
	s.defs = append(s.defs, Builtin()...)
	s.own = map[string]ownPats{}
	slash := func(p string) string { return p }
	for _, d := range s.defs {
		if _, ok := s.own[d.ID]; ok || len(d.Own) == 0 {
			continue // the first entry of an id wins, as def
		}
		s.own[d.ID] = ownPats{
			posix: compilePatterns(d.Own, slash),
		}
	}
	return s
}

// Defs returns the set's entries, the user's first.
func (s *Set) Defs() []Def { return append([]Def(nil), s.defs...) }

// Name returns the display name of an agent id ("" when unknown).
func (s *Set) Name(id string) string {
	for _, d := range s.defs {
		if d.ID == id {
			return d.Name
		}
	}
	return ""
}

// Fingerprint identifies the set's matching rules: it changes when an entry
// is added, removed or changed (the store re-tags its rows then).
func (s *Set) Fingerprint() string {
	var b strings.Builder
	// The matching rules' version: a change to how processes match
	// re-tags the stored rows too.
	fmt.Fprintf(&b, "v%d;", matchVersion)
	for _, d := range s.defs {
		fmt.Fprintf(&b, "%q%q%q%q;", d.ID, d.Name, d.Match, d.not)
	}
	return b.String()
}

// matchVersion is bumped when Match changes for the same defs.
const matchVersion = 3

// Match returns the agent a process is, if any.
func (s *Set) Match(p procinfo.Info) (id string, ok bool) {
	if s == nil {
		return "", false
	}
	c := newCandidate(p)
	if c.empty() {
		return "", false
	}
	for _, d := range s.defs {
		if c.matchesAny(d.Match) && !c.pathMatchesAny(d.not) {
			return d.ID, true
		}
	}
	return "", false
}

// candidate is what a process is matched on.
type candidate struct {
	names   []string // program names (normalized)
	paths   []string // full paths: executable, argv[0], script (normalized)
	signing string
	// alias: argv[0] names another program than the executable (a
	// multi-call binary: Claude Code's native binary also runs as ugrep
	// and bfs for its own tools). Then only names count, not path
	// patterns or the signing id, which describe the file.
	alias bool
	// scripts: the names from the script an interpreter runs ("script:"
	// patterns match only these).
	scripts []string
}

func (c *candidate) empty() bool { return len(c.names) == 0 && len(c.paths) == 0 && c.signing == "" }

func (c *candidate) matchesAny(pats []string) bool {
	for _, pat := range pats {
		switch {
		case strings.HasPrefix(pat, "script:"):
			// A name only as a script (GitHub's copilot runs on node; AWS
			// Copilot is a native copilot binary).
			p := strings.TrimPrefix(pat, "script:")
			for _, n := range c.scripts {
				if glob(p, n) {
					return true
				}
			}
		case strings.HasPrefix(pat, "signing:"):
			if c.alias {
				continue
			}
			if id := strings.TrimPrefix(pat, "signing:"); id != "" && id == c.signing {
				return true
			}
		case isPathPattern(pat):
			if !c.alias && c.pathMatches(pat) {
				return true
			}
		default:
			p := pat
			for _, n := range c.names {
				if glob(p, n) {
					return true
				}
			}
		}
	}
	return false
}

func (c *candidate) pathMatchesAny(pats []string) bool {
	for _, pat := range pats {
		if c.pathMatches(pat) {
			return true
		}
	}
	return false
}

func (c *candidate) pathMatches(pat string) bool {
	p := pat
	for _, x := range c.paths {
		if glob(p, x) {
			return true
		}
	}
	return false
}

// isPathPattern: a pattern with a path separator, except an npm package
// name ("@scope/name").
func isPathPattern(p string) bool {
	if !strings.Contains(p, "/") {
		return false
	}
	return !isPackage(p)
}

// isPackage: "@scope/name" (one slash).
func isPackage(p string) bool {
	return strings.HasPrefix(p, "@") && strings.Count(p, "/") == 1 && !strings.HasSuffix(p, "/")
}

func newCandidate(p procinfo.Info) *candidate {
	c := &candidate{signing: p.SigningID}
	arg0 := ""
	if len(p.Args) > 0 {
		arg0 = p.Args[0]
	}
	seen := map[string]bool{}
	addName := func(n string) {
		n = c.norm(n)
		if n != "" && !seen[n] {
			seen[n] = true
			c.names = append(c.names, n)
		}
	}
	addPath := func(x string) {
		if !strings.Contains(x, "/") {
			return
		}
		c.paths = append(c.paths, x)
	}
	c.alias = p.Path != "" && arg0 != "" && c.norm(base(arg0)) != c.norm(base(p.Path)) &&
		interpreter(c.norm(base(p.Path))) == "" && interpreter(c.norm(base(arg0))) == ""
	if !c.alias {
		addName(base(p.Path))
	}
	addPath(p.Path)
	addName(base(arg0))
	addPath(arg0)
	// An interpreter (node, python, …) or a package runner (npx, …): the
	// program is the script or package it runs.
	kind := interpreter(c.norm(base(p.Path)))
	if kind == "" {
		kind = interpreter(c.norm(base(arg0)))
	}
	if kind != "" && len(p.Args) > 1 {
		if target, tkind := scriptArg(kind, p.Args[1:]); target != "" {
			addPath(target)
			if tkind == kModule {
				addName(target)
			} else {
				for _, n := range scriptNames(tkind, target) {
					addName(n)
					c.scripts = append(c.scripts, c.norm(n))
				}
			}
		}
	}
	return c
}

// norm is a program name as compared.
func (c *candidate) norm(n string) string {
	return n
}

func base(p string) string {
	p = strings.TrimRight(p, "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

// Interpreter kinds.
const (
	kNode   = "node"   // node, nodejs, bun, deno
	kRunner = "runner" // npx, bunx, pnpx, uvx, pipx: the argument is a package
	kPython = "python"
	kRuby   = "ruby"
	kShell  = "shell"
	kModule = "module" // python -m <module>
)

var pythonRe = regexp.MustCompile(`^(python|pypy)[0-9.]*[a-z]?$`)

// interpreter returns the kind of an interpreter's program name ("" when it
// is not one). Case-insensitive.
func interpreter(name string) string {
	switch n := strings.ToLower(name); {
	case n == "node" || n == "nodejs" || n == "bun" || n == "deno":
		return kNode
	case n == "npx" || n == "bunx" || n == "pnpx" || n == "uvx" || n == "pipx":
		return kRunner
	case pythonRe.MatchString(n):
		return kPython
	case n == "ruby":
		return kRuby
	case n == "sh" || n == "bash" || n == "zsh" || n == "dash":
		return kShell
	}
	return ""
}

// Flags that take the next argument as their value, per kind; and flags
// after which no script follows (inline code).
var (
	valueFlags = map[string]map[string]bool{
		kNode: {
			"-r": true, "--require": true, "--import": true, "--loader": true, "--experimental-loader": true,
			"--env-file": true, "--title": true, "--inspect-port": true, "--conditions": true, "-C": true,
		},
		kRunner: {"-p": true, "--package": true, "--from": true, "--with": true, "--python": true, "--spec": true},
		kPython: {"-W": true, "-X": true, "-Q": true},
		kRuby:   {"-I": true, "-r": true, "-C": true},
		kShell:  {"-o": true, "-O": true, "--rcfile": true, "--init-file": true},
	}
	inlineFlags = map[string]bool{"-e": true, "--eval": true, "-p": true, "--print": true, "-c": true}
	subcommands = map[string]bool{"run": true, "x": true, "exec": true, "dlx": true}
)

// scriptArg returns the script, package or python module an interpreter
// runs, from its arguments after argv[0], and its kind (kModule: python -m;
// kRunner: a package spec; else a script path).
func scriptArg(kind string, args []string) (target, tkind string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1], kind
			}
			return "", ""
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if kind == kPython && a == "-m" {
				if i+1 < len(args) {
					return args[i+1], kModule
				}
				return "", ""
			}
			if kind == kPython && strings.HasPrefix(a, "-m") && len(a) > 2 {
				return a[2:], kModule
			}
			if inlineFlags[a] && kind != kRunner {
				return "", ""
			}
			if valueFlags[kind][a] {
				i++
			}
			continue
		}
		// deno run, bun run: the script follows; bun x, pnpm dlx: a package.
		if kind == kNode && subcommands[a] && i == firstPlain(args) {
			if a == "x" || a == "dlx" {
				kind = kRunner
			}
			continue
		}
		return a, kind
	}
	return "", ""
}

// firstPlain is the index of the first argument that is not a flag.
func firstPlain(args []string) int {
	for i, a := range args {
		if !strings.HasPrefix(a, "-") {
			return i
		}
	}
	return -1
}

// scriptNames are the program names of a script path or a package spec:
// its base name without the script extension, and the npm package it
// belongs to.
func scriptNames(kind, t string) []string {
	if strings.HasPrefix(t, "npm:") || strings.HasPrefix(t, "jsr:") {
		kind, t = kRunner, t[4:]
	}
	if kind == kRunner && isSpec(t) {
		return []string{stripVersion(t)}
	}
	var out []string
	b := base(t)
	for _, ext := range []string{".js", ".mjs", ".cjs", ".ts", ".py", ".rb", ".sh"} {
		if len(b) > len(ext) && strings.EqualFold(b[len(b)-len(ext):], ext) {
			b = b[:len(b)-len(ext)]
			break
		}
	}
	out = append(out, b)
	if pkg := nodePackage(t); pkg != "" {
		out = append(out, pkg)
	}
	return out
}

// isSpec: a package spec rather than a path ("@scope/name@1.2", "name@1").
func isSpec(t string) bool {
	if strings.HasPrefix(t, "@") {
		return strings.Count(t, "/") == 1
	}
	return !strings.Contains(t, "/")
}

// stripVersion drops "@version" from a package spec.
func stripVersion(t string) string {
	from := 0
	if strings.HasPrefix(t, "@") {
		from = 1
	}
	if i := strings.Index(t[from:], "@"); i >= 0 {
		return t[:from+i]
	}
	return t
}

// nodePackage is the package of a path under node_modules ("" when none).
func nodePackage(p string) string {
	i := strings.LastIndex(p, "node_modules/")
	if i < 0 {
		return ""
	}
	parts := strings.Split(p[i+len("node_modules/"):], "/")
	if parts[0] == "" {
		return ""
	}
	if strings.HasPrefix(parts[0], "@") {
		if len(parts) < 2 || parts[1] == "" {
			return ""
		}
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

// glob matches s against a pattern where "*" is any run of characters and
// "?" one character.
func glob(pat, s string) bool {
	if !strings.ContainsAny(pat, "*?") {
		return pat == s
	}
	// Iterative wildcard match with backtracking on the last "*".
	p, i, star, mark := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case p < len(pat) && (pat[p] == '?' || pat[p] == s[i]):
			p++
			i++
		case p < len(pat) && pat[p] == '*':
			star, mark = p, i
			p++
		case star >= 0:
			p = star + 1
			mark++
			i = mark
		default:
			return false
		}
	}
	for p < len(pat) && pat[p] == '*' {
		p++
	}
	return p == len(pat)
}

// --- the user's entries ----------------------------------------------------------

// ErrInvalid wraps every validation error.
var ErrInvalid = errors.New("agents: invalid entry")

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

// maxID bounds a custom id; idRe is its form.
const maxID = 64

var idRe = regexp.MustCompile(`^custom:[A-Za-z0-9._-]{1,57}$`)

// Validate checks the user's entries and returns them normalized: trimmed,
// Builtin false. An entry keeps its id when it has one ("custom:<slug>", at
// most 64 characters, unique); an entry without one gets
// "custom:<slug of the name>" (with -2, -3, … when taken).
func Validate(custom []Def) ([]Def, error) {
	if len(custom) > MaxCustom {
		return nil, fmt.Errorf("%w: at most %d entries", ErrInvalid, MaxCustom)
	}
	out := make([]Def, 0, len(custom))
	ids := map[string]bool{}
	for _, b := range Builtin() {
		ids[b.ID] = true
	}
	// Given ids first, so a generated id never takes one the client sent.
	for _, d := range custom {
		id := strings.TrimSpace(d.ID)
		if id == "" {
			continue
		}
		if !idRe.MatchString(id) {
			return nil, fmt.Errorf("%w: id %q: must be custom:<slug> (letters, digits, '-', '_', '.'), at most %d characters", ErrInvalid, id, maxID)
		}
		if ids[id] {
			return nil, fmt.Errorf("%w: id %q is used twice", ErrInvalid, id)
		}
		ids[id] = true
	}
	for i, d := range custom {
		d.Name = strings.TrimSpace(d.Name)
		if d.Name == "" || len(d.Name) > maxName || hasControl(d.Name) {
			return nil, fmt.Errorf("%w: entry %d: name must be 1 to %d printable characters", ErrInvalid, i+1, maxName)
		}
		if len(d.Match) == 0 || len(d.Match) > MaxPatterns {
			return nil, fmt.Errorf("%w: %s: 1 to %d match patterns", ErrInvalid, d.Name, MaxPatterns)
		}
		var match []string
		for _, m := range d.Match {
			m = strings.TrimSpace(m)
			if m == "" || len(m) > maxPattern || hasControl(m) || m == "signing:" || strings.Trim(m, "*?") == "" {
				return nil, fmt.Errorf("%w: %s: bad match pattern %q", ErrInvalid, d.Name, m)
			}
			match = append(match, m)
		}
		id := strings.TrimSpace(d.ID)
		if id == "" {
			slug := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(d.Name), "-"), "-")
			if slug == "" {
				slug = "agent"
			}
			slug = strings.TrimRight(slug[:min(len(slug), maxID-len(CustomPrefix)-4)], "-")
			base := CustomPrefix + slug
			id = base
			for n := 2; ids[id]; n++ {
				id = fmt.Sprintf("%s-%d", base, n)
			}
			ids[id] = true
		}
		cmds, err := cleanPatterns(d.Name, "command", d.Commands)
		if err != nil {
			return nil, err
		}
		own, err := cleanPatterns(d.Name, "own file", d.Own)
		if err != nil {
			return nil, err
		}
		scope, err := cleanFlags(d.Name, d.ScopeArgs)
		if err != nil {
			return nil, err
		}
		out = append(out, Def{ID: id, Name: d.Name, Match: match, Commands: cmds, Own: own, ScopeArgs: scope})
	}
	return out, nil
}

// cleanPatterns validates optional command or own-file patterns.
func cleanPatterns(name, what string, in []string) ([]string, error) {
	if len(in) > MaxPatterns {
		return nil, fmt.Errorf("%w: %s: at most %d %s patterns", ErrInvalid, name, MaxPatterns, what)
	}
	var out []string
	for _, m := range in {
		m = strings.TrimSpace(m)
		if m == "" {
			continue
		}
		if len(m) > maxPattern || hasControl(m) || strings.Trim(m, "*?") == "" {
			return nil, fmt.Errorf("%w: %s: bad %s pattern %q", ErrInvalid, name, what, m)
		}
		out = append(out, m)
	}
	return out, nil
}

// cleanFlags validates the optional scope flags: "-x" or "--name", no
// "=" or blanks.
func cleanFlags(name string, in []string) ([]string, error) {
	if len(in) > MaxPatterns {
		return nil, fmt.Errorf("%w: %s: at most %d scope flags", ErrInvalid, name, MaxPatterns)
	}
	var out []string
	for _, f := range in {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if len(f) < 2 || len(f) > 64 || f[0] != '-' || strings.Trim(f, "-") == "" ||
			strings.ContainsAny(f, "= \t") || hasControl(f) {
			return nil, fmt.Errorf("%w: %s: bad scope flag %q (\"-x\" or \"--name\")", ErrInvalid, name, f)
		}
		out = append(out, f)
	}
	return out, nil
}

func hasControl(s string) bool {
	return strings.IndexFunc(s, unicode.IsControl) >= 0
}
