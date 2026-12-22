package engine

import (
	"fmt"
	"path"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

// Path filtering scopes WHICH accessed paths a matched Application's filesystem
// events report, orthogonal to the identity match (WHICH binaries belong to the
// app). It is the direct peer of host filtering (see hosts.go): MonitorPaths is
// the baseline (empty = every path under the process scope) and ExcludePaths
// always wins, so adding an exclude entry can only ever reduce what is logged.
//
// Pattern grammar (see ValidateFsPathPattern):
//
//   - A pattern with NO glob metacharacters is a SUBTREE prefix: it matches the
//     path itself and everything beneath it. "/etc" matches "/etc" and
//     "/etc/hosts" but not "/etcd". This is the common case ("watch ~/.ssh").
//   - A pattern WITH glob metacharacters (*, ?, [, {) is matched by doublestar
//     against the WHOLE path, exactly like MatchRule.Path: "*" does not cross
//     "/", "**" (globstar) does. "/Users/*/.ssh/**" matches any user's .ssh
//     subtree; the apex "/Users/lena/.ssh" itself needs a separate entry (or the
//     bare-subtree form).
//
// Patterns are absolute ("/...") or home-relative ("~/...", "$HOME/..."). Home
// expansion is the ENDPOINT's job — it knows the acting process's user — and
// happens before the Applications set is compiled, so this matcher only ever
// compares absolute paths on both sides. Comparison is byte-exact (case
// sensitive); macOS paths are case-preserving and doublestar is case sensitive.

// PathAllowed reports whether accessPath falls within the monitor/exclude
// scope described by the given pattern lists: ExcludePaths always wins, and an empty monitor list admits every
// path. The fs peer of HostAllowed. (exported so the local
// layer's default profile, which has no match rule, scopes paths the same way.)
func PathAllowed(monitorPaths, excludePaths []string, accessPath string) bool {
	p := canonicalFsPath(accessPath)
	if pathMatches(excludePaths, p) {
		return false
	}
	if len(monitorPaths) == 0 {
		return true
	}
	return pathMatches(monitorPaths, p)
}

// pathMatches reports whether the already-canonicalized path matches any pattern
// in the list. An empty path (never a real fs event) matches nothing, so it
// passes an empty allowlist but never a non-empty one — the same edge behavior
// as hostMatches.
func pathMatches(patterns []string, canonicalPath string) bool {
	if canonicalPath == "" {
		return false
	}
	for _, p := range patterns {
		if pathPatternMatches(p, canonicalPath) {
			return true
		}
	}
	return false
}

// pathPatternMatches reports whether the already-canonicalized path matches the
// pattern under the grammar documented above.
func pathPatternMatches(pat, canonicalPath string) bool {
	if isGlobPattern(pat) {
		ok, _ := doublestar.Match(canonicalFsPath(pat), canonicalPath)
		return ok
	}
	// Literal pattern → subtree: the path itself or anything beneath it.
	lit := canonicalFsPath(pat)
	if canonicalPath == lit {
		return true
	}
	// "/etc" must match "/etc/hosts" but not "/etcd": require a separator. The
	// root "/" is special-cased since it already ends in the separator.
	if lit == "/" {
		return true
	}
	return strings.HasPrefix(canonicalPath, lit+"/")
}

// canonicalFsPath cleans a path (collapses "//", "." and "..", drops a trailing
// slash except at the root) so authored patterns and observed paths share one
// vocabulary. It does NOT lowercase and does NOT expand "~"/"$HOME" (an endpoint
// concern). "" stays "".
func canonicalFsPath(p string) string {
	if p == "" {
		return ""
	}
	// Preserve a home-relative prefix through path.Clean ("~" and "$HOME" are
	// ordinary path elements to Clean, which is fine — they round-trip).
	return path.Clean(p)
}

// isGlobPattern reports whether pat carries any glob metacharacter doublestar
// would interpret; a pattern with none is treated as a literal subtree prefix.
func isGlobPattern(pat string) bool {
	return strings.ContainsAny(pat, "*?[{")
}

// ValidateFsPathPattern validates one monitor_paths/exclude_paths entry.
// Exported so code that writes patterns rejects bad ones under the same
// rules the endpoint applies. A pattern must be rooted — absolute ("/...") or
// home-relative ("~/...", "$HOME/...") — carry no NUL or control character, and,
// if it uses glob metacharacters, be a valid doublestar pattern. Rejects
// anything that could only ever be an inert entry (a bare relative path, "~"
// without a following "/", an empty pattern).
func ValidateFsPathPattern(pat string) error {
	if pat == "" {
		return fmt.Errorf("empty path pattern")
	}
	if !(strings.HasPrefix(pat, "/") ||
		strings.HasPrefix(pat, "~/") ||
		strings.HasPrefix(pat, "$HOME/")) {
		return fmt.Errorf("path pattern %q must be absolute (\"/...\") or home-relative (\"~/...\", \"$HOME/...\")", pat)
	}
	for i := 0; i < len(pat); i++ {
		if c := pat[i]; c < 0x20 || c == 0x7f {
			return fmt.Errorf("path pattern %q contains a control character", pat)
		}
	}
	if isGlobPattern(pat) && !doublestar.ValidatePattern(pat) {
		return fmt.Errorf("path pattern %q is not a valid glob", pat)
	}
	return nil
}
