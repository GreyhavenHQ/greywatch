package mitm

import (
	"bufio"
	"os"
	"strings"
)

// BypassFile is the newline-separated list of host suffixes (in the state
// dir) that must never be intercepted — the
// escape hatch for cert-pinned apps, which otherwise break under interception.
const BypassFile = "mitm-bypass.txt" //nolint:gosec // G101 false positive: "bypass" trips the "pass" credential heuristic; this is a filename, not a secret

// BypassList matches hosts against a set of bypass suffixes. The zero value (or
// nil) matches nothing. Immutable after construction, so it's safe to publish
// via an atomic pointer.
type BypassList struct {
	suffixes []string
}

// NewBypassList builds a list from suffixes (lowercased).
func NewBypassList(suffixes []string) *BypassList {
	out := make([]string, 0, len(suffixes))
	for _, s := range suffixes {
		if s = strings.TrimSpace(strings.ToLower(s)); s != "" {
			out = append(out, s)
		}
	}
	return &BypassList{suffixes: out}
}

// LoadBypass reads host suffixes from path (a missing file yields an empty,
// match-nothing list). Blank lines and '#' comments are skipped.
func LoadBypass(path string) *BypassList {
	var suffixes []string
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec // fixed app-group path, not user input
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			suffixes = append(suffixes, line)
		}
	}
	return NewBypassList(suffixes)
}

// Matches reports whether host matches a bypass entry — an exact match or a
// dot-suffix match (so "example.com" also covers "api.example.com").
func (b *BypassList) Matches(host string) bool {
	if b == nil || host == "" {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, s := range b.suffixes {
		if h == s || strings.HasSuffix(h, "."+s) {
			return true
		}
	}
	return false
}
