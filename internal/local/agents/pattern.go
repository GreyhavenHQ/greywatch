package agents

import "strings"

// pattern is a glob compiled once (glob's semantics: "*" any run, "?" one
// character), with fast paths for the forms the built-in entries use: no
// wildcard (equal), "lit*" (prefix), "*lit" (suffix) and "*lit*"
// (contains). Home matched every changed path of a session against the
// patterns on each read: 1.1 s of a 7 s profile in glob alone.
type pattern struct {
	kind byte // '=' equal, '^' prefix, '$' suffix, '~' contains, 'g' glob
	lit  string
}

func compilePattern(pat string) pattern {
	if !strings.ContainsAny(pat, "*?") {
		return pattern{kind: '=', lit: pat}
	}
	inner := strings.Trim(pat, "*")
	if inner == "" || strings.ContainsAny(inner, "*?") {
		return pattern{kind: 'g', lit: pat}
	}
	lead, trail := strings.HasPrefix(pat, "*"), strings.HasSuffix(pat, "*")
	switch {
	case lead && trail:
		return pattern{kind: '~', lit: inner}
	case lead:
		return pattern{kind: '$', lit: inner}
	default:
		return pattern{kind: '^', lit: inner}
	}
}

func (p pattern) match(s string) bool {
	switch p.kind {
	case '=':
		return s == p.lit
	case '^':
		return strings.HasPrefix(s, p.lit)
	case '$':
		return strings.HasSuffix(s, p.lit)
	case '~':
		return strings.Contains(s, p.lit)
	}
	return glob(p.lit, s)
}

func compilePatterns(pats []string, conv func(string) string) []pattern {
	out := make([]pattern, len(pats))
	for i, p := range pats {
		out[i] = compilePattern(conv(p))
	}
	return out
}

func matchAny(pats []pattern, s string) bool {
	for _, p := range pats {
		if p.match(s) {
			return true
		}
	}
	return false
}
