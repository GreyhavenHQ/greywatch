package agents

import (
	"fmt"
	"path"
	"runtime"
	"slices"
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// The agent scope folder: the folder an agent session
// started in, plus the folders its command line adds. A change by the
// session outside them is flagged.

// Where a scope folder came from.
const (
	ScopeStart    = "start"    // the root process's working folder
	ScopeArgument = "argument" // a ScopeArgs value on the command line
	ScopeGit      = "git"      // the git folder of the repository the start folder is in
)

// ScopeFolder is one folder of a session's scope.
type ScopeFolder struct {
	Path string `json:"path"`
	From string `json:"from" ts:"\"start\" | \"argument\" | \"git\""`
}

// DefaultScopeAllowed are the paths a session may change outside its folder
// by default: tool caches and package stores (Settings.ScopeAllowed). The
// agent's own state, devices and the system temp folders are always
// allowed (ScopeAlwaysAllowed).
var DefaultScopeAllowed = []string{
	"*/.cache/*", "*/Library/Caches/*", "*/.npm/*", "*/.pnpm-store/*", "*/.yarn/*",
	"*/go/pkg/*", "*/.cargo/registry/*", "*/.cargo/git/*", "*/.rustup/*",
	"*/.gradle/*", "*/.m2/*", "*/.nuget/*",
	"*/.local/share/uv/*", "*/.local/share/pnpm/*", "*/Library/pnpm/*",
}

// alwaysAllowed: the system temp folders (macOS per-user temp is under
// /private/var/folders), and the user temp folders.
var alwaysAllowed = []string{
	"/tmp/*", "/private/tmp/*", "/var/tmp/*", "/private/var/tmp/*", "/private/var/folders/*", "/var/folders/*",
}

// ScopeStartFolder is the start folder in normal form, "" when the
// process has none.
func ScopeStartFolder(p procinfo.Info) string {
	return cleanFolder(p.Cwd)
}

// ScopeArgFolders are the folders the command line of root (agent id's
// process) adds to the scope: the values of the entry's ScopeArgs, as
// "--flag value", "--flag=value", or a short flag's "-Cvalue". A flag of
// scopeMulti takes every following argument up to the next one that
// starts with "-" (Claude Code's --add-dir takes several); any other flag
// takes one, so a prompt after it (codex --cd /repo "fix the bug") is not
// a folder. A value can be a comma-separated list (Gemini
// CLI's --include-directories). A relative value is resolved against start;
// with no start, it is dropped.
func (s *Set) ScopeArgFolders(id string, root procinfo.Info, start string) []string {
	d := s.def(id)
	if d == nil || len(d.ScopeArgs) == 0 || len(root.Args) < 2 {
		return nil
	}
	var out []string
	add := func(v string) {
		for _, x := range strings.Split(v, ",") {
			if f := resolveFolder(strings.TrimSpace(x), start); f != "" {
				out = append(out, f)
			}
		}
	}
	args := root.Args[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		for _, flag := range d.ScopeArgs {
			switch {
			case a == flag:
				multi := slices.Contains(d.scopeMulti, flag)
				for i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					i++
					add(args[i])
					if !multi {
						break
					}
				}
			case strings.HasPrefix(a, flag+"="):
				add(a[len(flag)+1:])
			case len(flag) == 2 && flag[0] == '-' && flag[1] != '-' && len(a) > 2 && strings.HasPrefix(a, flag):
				add(a[2:])
			default:
				continue
			}
			break
		}
	}
	return out
}

// goos is runtime.GOOS (tests set it). The store runs where its data was
// captured, so it decides the path forms and whether case counts (APFS, by
// default, compares without case).
var goos = runtime.GOOS

// resolveFolder is v as an absolute folder in normal form: relative to
// start; "" for an empty value, a "~" value (the shell did not expand it)
// or a relative one without start.
func resolveFolder(v, start string) string {
	switch {
	case v == "" || strings.HasPrefix(v, "~"):
		return ""
	case strings.HasPrefix(v, "/"):
		return cleanFolder(v)
	case start == "":
		return ""
	}
	return cleanFolder(start + "/" + v)
}

// cleanFolder is an absolute folder in normal form ("." and ".." resolved,
// no trailing "/" except the root); "" for a relative or empty path.
func cleanFolder(p string) string {
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	return path.Clean(p)
}

// foldKey is a path as compared: lower case where the system ignores case
// (macOS), exact on Linux.
func foldKey(p string) string {
	if goos == "darwin" {
		p = strings.ToLower(p)
	}
	return p
}

// InFolder reports whether p is folder itself or below it (at a separator
// boundary: /work/app does not hold /work/app2). Both are absolute.
func InFolder(p, folder string) bool {
	f := strings.TrimRight(foldKey(folder), "/")
	x := foldKey(p)
	if f == "" { // the root holds everything
		return strings.HasPrefix(x, "/")
	}
	return x == f || strings.HasPrefix(x, f+"/")
}

// WideFolder reports a scope folder (start or command line) too wide to
// check: the root, the folder of the homes, a home folder, the root
// user's (and the same folders of the other path forms). Case is folded
// only where the system folds it (foldKey).
func WideFolder(f string) bool {
	x := strings.TrimRight(foldKey(f), "/")
	if x == "" {
		return true
	}
	parts := strings.Split(x[1:], "/")
	switch parts[0] {
	case "root":
		return len(parts) == 1
	case "users", "home":
		return len(parts) <= 2
	case "var":
		return x == "/var" || x == "/var/root"
	case "private":
		return x == "/private" || x == "/private/var" || x == "/private/var/root"
	}
	return false
}

// ScopeChecker checks many paths against one session's scope (OutsideScope
// with the folders and patterns folded once).
type ScopeChecker struct {
	set     *Set
	id      string
	folders []string  // foldKey, no trailing "/"; "" = the root
	pats    []pattern // foldKey of alwaysAllowed and allowed, compiled
}

// ScopeChecker returns a checker for agent id's session with folders and
// allowed (as OutsideScope).
func (s *Set) ScopeChecker(id string, folders, allowed []string) *ScopeChecker {
	c := &ScopeChecker{set: s, id: id}
	for _, f := range folders {
		c.folders = append(c.folders, strings.TrimRight(foldKey(f), "/"))
	}
	c.pats = append(compilePatterns(alwaysAllowed, foldKey), compilePatterns(allowed, foldKey)...)
	return c
}

// Outside is OutsideScope for the checker's session.
func (c *ScopeChecker) Outside(p string) bool {
	x := foldKey(p)
	for _, f := range c.folders {
		if f == "" || x == f || (strings.HasPrefix(x, f) && len(x) > len(f) && x[len(f)] == '/') {
			return false
		}
	}
	if matchAny(c.pats, x) {
		return false
	}
	return !IgnoredChange(p) && !c.set.IsOwnPath(c.id, p)
}

// OutsideScope reports whether a change to p by agent id's session is
// outside the folders: not in one of them, not the agent's own state, not
// a device, not a system temp folder, and not in allowed (glob patterns,
// as Own).
func (s *Set) OutsideScope(id, p string, folders []string, allowed []string) bool {
	return s.ScopeChecker(id, folders, allowed).Outside(p)
}

// MatchPath reports whether p matches one of the glob patterns ("*" any
// run, "?" one character), compared as foldKey on both sides.
func MatchPath(pats []string, p string) bool {
	x := foldKey(p)
	for _, pat := range pats {
		if glob(foldKey(pat), x) {
			return true
		}
	}
	return false
}

// ValidateAllowed trims the allowed-outside patterns and drops blanks and
// repeats; an error for a pattern that is too long, has a control
// character, or matches everything ("*").
func ValidateAllowed(in []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, m := range in {
		m = strings.TrimSpace(m)
		if m == "" || seen[m] {
			continue
		}
		if len(m) > maxPattern || hasControl(m) || strings.Trim(m, "*?/\\") == "" {
			return nil, errInvalidf("bad allowed pattern %q", m)
		}
		seen[m] = true
		out = append(out, m)
	}
	if len(out) > MaxAllowed {
		return nil, errInvalidf("at most %d allowed patterns", MaxAllowed)
	}
	return out, nil
}

// MaxAllowed bounds Settings.ScopeAllowed.
const MaxAllowed = 256

func errInvalidf(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, a...)...)
}
