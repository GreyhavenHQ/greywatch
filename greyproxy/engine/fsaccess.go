package engine

import (
	"fmt"
	"strings"
)

// Filesystem access rules — the fs peer of AccessRule (access.go). An
// Application carries an ordered FsRules list evaluated first-match-wins per
// file operation by the Endpoint Security core, gated by FsEnforcementMode.
// Unmatched operations observe: there is no fs default action.

// fsOpClasses is the closed set of coarse operation classes a rule's Ops may
// name. Classes, not wire ops: the wire's open/write/truncate distinctions
// collapse to what a rule author means ("read", "write"), and enforcement maps ES
// AUTH events onto the same classes.
var fsOpClasses = []string{"read", "write", "create", "delete", "rename", "setattr", "exec"}

func validFsOpClass(c string) bool {
	for _, k := range fsOpClasses {
		if c == k {
			return true
		}
	}
	return false
}

// FsOpClass maps a wire op (+ access, meaningful for op=open only) onto the
// rule op class. open splits by access — read stays read, write/readwrite
// count as write; readwrite maps to the dedicated "readwrite" class, which
// opAny treats as exercising BOTH read and write — a rule naming either
// matches. (Collapsing readwrite to "write" let a deny on ops:["read"] miss an
// O_RDWR open entirely, diverging from the AUTH enforcement path, which
// evaluates the read and write bits separately.) "readwrite" is an EVENT class
// only, never a valid rule op (validateFsAccessRule rejects it). Unknown ops
// map to "" (matches only rules with empty Ops via opAny — never a named class).
func FsOpClass(op, access string) string {
	switch op {
	case "open":
		switch access {
		case "write":
			return "write"
		case "readwrite":
			return "readwrite"
		default: // "read" or omitted
			return "read"
		}
	case "write", "truncate":
		return "write"
	case "create", "mkdir", "symlink", "link":
		return "create"
	case "unlink":
		return "delete"
	case "rename":
		return "rename"
	case "setattr":
		return "setattr"
	case "exec":
		// Starting a process from the image at path. Its own class, not
		// "read": a rule can block running a binary while still letting the
		// app read it, or the reverse.
		return "exec"
	default:
		return ""
	}
}

// FsAccessRule is one ordered allow/deny predicate over a file operation.
// Present fields are AND'd; an empty field means "any". Paths use the
// monitor_paths grammar (ValidateFsPathPattern): bare = subtree prefix,
// doublestar glob otherwise, absolute or home-relative (~/, $HOME/) with home
// expansion done on the endpoint before compilation.
type FsAccessRule struct {
	Action Action   `json:"action"`
	Paths  []string `json:"paths,omitempty"`
	Ops    []string `json:"ops,omitempty"`
	RuleProvenance
}

func (r FsAccessRule) opAny(class string) bool {
	if len(r.Ops) == 0 {
		return true
	}
	for _, o := range r.Ops {
		if o == class {
			return true
		}
		// A readwrite open exercises both classes, so a rule naming either
		// matches — mirroring the AUTH path, which checks the read and write
		// bits independently.
		if class == "readwrite" && (o == "read" || o == "write") {
			return true
		}
	}
	return false
}

func (r FsAccessRule) pathAny(canonicalPath string) bool {
	if len(r.Paths) == 0 {
		return true
	}
	return pathMatches(r.Paths, canonicalPath)
}

// validateFsAccessRule checks one rule's action, path patterns, and op classes.
// Same caps as net rules — HOT PATH: the endpoint evaluates per file op.
//
// knownOpsOnly rejects an op class this engine doesn't know.
// ValidateFsAccessRules sets it. ParseApplications doesn't: a stored file
// may name a class added after this engine, and rejecting it would drop
// the whole file. An unknown class is harmless there: opAny never matches
// it, so such a rule can only fail to block, never over-block.
func validateFsAccessRule(r FsAccessRule, knownOpsOnly bool) error {
	switch r.Action {
	case ActionAllow, ActionDeny:
	default:
		return fmt.Errorf("action must be allow or deny, got %q", r.Action)
	}
	if len(r.Paths) > maxPatternsPerField || len(r.Ops) > maxPatternsPerField {
		return fmt.Errorf("too many patterns in a field (max %d)", maxPatternsPerField)
	}
	for _, p := range r.Paths {
		if len(p) > maxPatternLen {
			return fmt.Errorf("path pattern too long (max %d)", maxPatternLen)
		}
		if err := ValidateFsPathPattern(p); err != nil {
			return fmt.Errorf("path %q: %w", p, err)
		}
	}
	for _, o := range r.Ops {
		if validFsOpClass(o) {
			continue
		}
		// "readwrite" is an event class, never a rule op, on either side.
		if knownOpsOnly || o == "" || o == "readwrite" || len(o) > maxPatternLen {
			return fmt.Errorf("op %q: must be one of %s", o, strings.Join(fsOpClasses, ", "))
		}
	}
	return nil
}

// ValidateFsAccessRules validates a slice of fs rules (exported for code that
// writes rules) and enforces the shared complexity caps. Only op classes this
// engine knows are accepted.
func ValidateFsAccessRules(rules []FsAccessRule) error {
	return validateFsAccessRules(rules, true)
}

func validateFsAccessRules(rules []FsAccessRule, knownOpsOnly bool) error {
	if len(rules) > maxAccessRules {
		return fmt.Errorf("too many fs_rules: %d (max %d)", len(rules), maxAccessRules)
	}
	for i, r := range rules {
		if err := validateFsAccessRule(r, knownOpsOnly); err != nil {
			return fmt.Errorf("fs_rules[%d]: %w", i, err)
		}
	}
	return nil
}

// fsRulesMatch is the first-match-wins walk over a rule chain: the verdict and the index of the rule that decided it
// (-1 when none matched).
func fsRulesMatch(rules []FsAccessRule, accessPath, opClass string) (Verdict, int) {
	p := canonicalFsPath(accessPath)
	for i := range rules {
		if rules[i].opAny(opClass) && rules[i].pathAny(p) {
			return actionVerdict(rules[i].Action), i
		}
	}
	return VerdictObserve, -1
}

// FsRuleMatch is the first-match-wins walk over rules for one operation:
// the verdict and the index of the deciding rule (-1 when none matched), with
// no mode applied. paths must already be absolute (home-expanded). A rule
// simulation can use it to count each rule's hits with the endpoint's own
// matching.
func FsRuleMatch(rules []FsAccessRule, accessPath, opClass string) (Verdict, int) {
	return fsRulesMatch(rules, accessPath, opClass)
}
