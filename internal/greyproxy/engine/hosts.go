package engine

import (
	"fmt"
	"net"
	"strings"
)

// Host filtering scopes WHAT a matched Application's flows report, orthogonal
// to the identity match (WHICH binaries belong to the app). An Application's
// MonitorHosts is the baseline (empty = every destination) and ExcludeHosts
// always wins, so adding an exclude entry can only ever reduce what is logged.
// Patterns are case-insensitive exact hostnames, or a leading "*." matching
// subdomains at any depth but NOT the apex ("*.claude.ai" matches
// "a.b.claude.ai", not "claude.ai" — list the apex separately).
//
// NOTE the apex rule differs from the mitm-bypass list ("example.com" there
// covers the apex AND every subdomain); the two grammars are intentionally not
// the same, so a bypass entry copied verbatim into monitor_hosts/exclude_hosts
// will NOT cover subdomains — add an explicit "*." entry for that.
//
// Both host and pattern are canonicalized before comparison (lowercased, a
// single trailing dot dropped, and any ":port" stripped from the host) so a
// Host header like "api.claude.ai:8443" or an FQDN form "claude.ai." matches
// the pattern as it was written. The comparison is otherwise byte-exact.

// HostAllowed reports whether host falls within the monitor/exclude scope
// described by the given pattern lists:
// ExcludeHosts always wins, and an empty monitor list admits every host.
// Exported so other code can scope hosts to an application's tracked set
// using semantics identical to the endpoint.
func HostAllowed(monitorHosts, excludeHosts []string, host string) bool {
	h := canonicalHost(host)
	if hostMatches(excludeHosts, h) {
		return false
	}
	if len(monitorHosts) == 0 {
		return true
	}
	return hostMatches(monitorHosts, h)
}

// hostMatches reports whether the already-canonicalized host matches any
// pattern in the list.
func hostMatches(patterns []string, canonicalHost string) bool {
	if canonicalHost == "" {
		return false
	}
	for _, p := range patterns {
		if hostPatternMatches(p, canonicalHost) {
			return true
		}
	}
	return false
}

// hostPatternMatches reports whether the already-canonicalized host matches the
// pattern. The pattern is canonicalized here (patterns are few and this keeps a
// literal-constructed Application matching identically to a parsed one).
func hostPatternMatches(pat, canonicalHost string) bool {
	rest, wildcard := canonicalPattern(pat)
	if wildcard {
		// A subdomain at any depth: host must end in "."+rest, with at least
		// one label before the dot. The apex itself does not match.
		n := len(canonicalHost) - len(rest)
		return n >= 2 && canonicalHost[n-1] == '.' && canonicalHost[n:] == rest
	}
	return canonicalHost == rest
}

// canonicalHost lowercases host, strips a single trailing dot (FQDN form), and
// removes a ":port" suffix if present — so the vocabulary matches an authored
// pattern regardless of how the host arrived (SNI, or an HTTP Host header that
// legally carries a port).
func canonicalHost(host string) string {
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// canonicalPattern splits a "*." wildcard prefix and canonicalizes the rest
// (lowercase, single trailing dot dropped) to match canonicalHost's vocabulary.
func canonicalPattern(pat string) (rest string, wildcard bool) {
	rest, wildcard = strings.CutPrefix(pat, "*.")
	rest = strings.ToLower(strings.TrimSuffix(rest, "."))
	return rest, wildcard
}

// ValidateHostPattern validates one monitor_hosts/exclude_hosts entry: a bare
// hostname, or a leading "*." for subdomains. Exported so code that writes
// patterns rejects bad ones under the same rules the endpoint applies at parse
// time. Rejects anything that could only ever be an inert entry — a port, a
// slash/space, an internal "*", an empty label (leading/trailing/doubled dot),
// or a non-ASCII character (SNI on the wire is punycode, so an internationalized
// name must be entered in its "xn--" form to match).
func ValidateHostPattern(pat string) error {
	rest, _ := strings.CutPrefix(pat, "*.")
	rest = strings.TrimSuffix(rest, ".") // an FQDN trailing dot is tolerated
	if rest == "" {
		return fmt.Errorf("empty host pattern")
	}
	for label := range strings.SplitSeq(rest, ".") {
		if label == "" {
			return fmt.Errorf("host pattern %q has an empty label (a leading, trailing, or doubled dot)", pat)
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; c != '-' && (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
				return fmt.Errorf("host pattern %q: only letters, digits, '-', '.', and a leading %q are allowed (use the punycode \"xn--\" form for internationalized names)", pat, "*.")
			}
		}
	}
	return nil
}
