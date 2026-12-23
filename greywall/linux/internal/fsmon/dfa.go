package fsmon

import (
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kernel policies are immutable finite automata. All expensive glob parsing
// happens in userspace; the LSM performs one bounded transition per path rune.
// Rows 0 and 1 contain the header and alphabet, followed by DFA states.
const (
	dfaAlphabetMax = 256
	dfaStateMax    = 8192
)

var fsClasses = [...]string{"read", "write", "create", "delete", "rename", "setattr"}

type dfaRow struct {
	Next   [dfaAlphabetMax]uint32
	Result uint32 // the state result (localAutomaton: a set index)
}

// lane separates simultaneous evaluations in one automaton: the content
// class walks the read (lane 1) and write (lane 2) rules together.
type nfaPoint struct{ lane, rule, pc int }

func containsString(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

// fsPatternRegexp translates the shared doublestar grammar. A bare literal
// names a subtree. The parser preserves segment-sensitive **, alternatives,
// character classes, escaped literals, and UTF-8 rune matching.
func fsPatternRegexp(pattern string) (string, error) {
	pattern = path.Clean(pattern)
	if !strings.ContainsAny(pattern, "*?[{") {
		if pattern == "/" {
			return "/(?s:.*)", nil
		}
		return regexp.QuoteMeta(pattern) + "(?:/(?s:.*))?", nil
	}
	patterns, err := expandFsAlternatives(pattern)
	if err != nil {
		return "", err
	}
	parts := make([]string, 0, len(patterns))
	for _, p := range patterns {
		re, err := fsGlobRegexp(p)
		if err != nil {
			return "", err
		}
		parts = append(parts, "(?:"+re+")")
	}
	return strings.Join(parts, "|"), nil
}

// Expand alternatives before recognizing globstar segment boundaries. For
// example /{**,one}/file contains a globstar even though ** is followed by a
// comma in the authored pattern. Expanded literals remain whole-path globs.
func expandFsAlternatives(pattern string) ([]string, error) {
	pending, out := []string{pattern}, []string{}
	for len(pending) != 0 {
		p := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		open, depth, start := -1, 0, 0
		inClass, escaped := false, false
		parts := []string{}
		expanded := false
		for i, r := range p {
			if escaped {
				escaped = false
				continue
			}
			if r == '\\' {
				escaped = true
				continue
			}
			if r == '[' {
				inClass = true
			}
			if r == ']' {
				inClass = false
			}
			if inClass {
				continue
			}
			switch r {
			case '{':
				if depth == 0 {
					open, start = i, i+1
				}
				depth++
			case ',':
				if depth == 1 {
					parts = append(parts, p[start:i])
					start = i + 1
				}
			case '}':
				if depth == 0 {
					continue
				}
				depth--
				if depth == 0 {
					parts = append(parts, p[start:i])
					for _, part := range parts {
						pending = append(pending, p[:open]+part+p[i+1:])
					}
					expanded = true
				}
			}
			if expanded {
				break
			}
		}
		if !expanded {
			out = append(out, p)
		}
		if len(pending)+len(out) > 1024 {
			return nil, fmt.Errorf("filesystem glob exceeds 1024 alternatives")
		}
	}
	return out, nil
}

func fsGlobRegexp(pattern string) (string, error) {
	segments := strings.Split(pattern, "/")
	compact := make([]string, 0, len(segments))
	for _, segment := range segments {
		if segment == "**" && len(compact) != 0 && compact[len(compact)-1] == "**" {
			continue
		}
		compact = append(compact, segment)
	}
	pattern = strings.Join(compact, "/")
	var out strings.Builder
	depth := 0
	segmentStart := true
	for i := 0; i < len(pattern); {
		r, n := utf8.DecodeRuneInString(pattern[i:])
		i += n
		switch r {
		case '\\':
			if i == len(pattern) {
				return "", fmt.Errorf("trailing escape in %q", pattern)
			}
			r, n = utf8.DecodeRuneInString(pattern[i:])
			i += n
			out.WriteString(regexp.QuoteMeta(string(r)))
			segmentStart = r == '/'
		case '*':
			if i < len(pattern) && pattern[i] == '*' {
				i++
				if segmentStart && i == len(pattern) {
					prefix := strings.TrimSuffix(out.String(), "/")
					out.Reset()
					out.WriteString(prefix + "(?:/(?s:.*))?")
					continue
				}
				if segmentStart && i < len(pattern) && pattern[i] == '/' {
					i++
					out.WriteString("(?:[^/]+/)*")
					continue
				}
			}
			out.WriteString("[^/]*")
			segmentStart = false
		case '?':
			out.WriteString("[^/]")
			segmentStart = false
		case '[':
			out.WriteByte('[')
			if i < len(pattern) && (pattern[i] == '!' || pattern[i] == '^') {
				out.WriteByte('^')
				i++
			}
			for i < len(pattern) && pattern[i] != ']' {
				r, n = utf8.DecodeRuneInString(pattern[i:])
				i += n
				switch r {
				case '\\':
					// A glob escape is literal; \d must not become a regexp class.
					r, n = utf8.DecodeRuneInString(pattern[i:])
					i += n
					if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
						out.WriteByte('\\')
					}
				case '[', '^':
					out.WriteByte('\\')
				}
				out.WriteRune(r)
			}
			if i == len(pattern) {
				return "", fmt.Errorf("unclosed character class in %q", pattern)
			}
			i++
			out.WriteByte(']')
			segmentStart = false
		case '{':
			out.WriteString("(?:")
			depth++
		case ',':
			if depth > 0 {
				out.WriteByte('|')
			} else {
				out.WriteByte(',')
			}
		case '}':
			if depth == 0 {
				out.WriteString("\\}")
			} else {
				out.WriteByte(')')
				depth--
			}
		default:
			out.WriteString(regexp.QuoteMeta(string(r)))
			segmentStart = r == '/'
		}
	}
	if depth != 0 {
		return "", fmt.Errorf("unclosed alternatives in %q", pattern)
	}
	return out.String(), nil
}
