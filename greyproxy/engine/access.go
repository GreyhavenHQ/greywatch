package engine

import (
	"fmt"
	"net/url"
	"path"
	"strings"
)

// Network event allow/deny.
//
// An Application carries an app-wide DefaultAction plus an ordered list of
// AccessRules. Evaluation is first-match-wins over the rules, falling through to
// DefaultAction. Rules split into two tiers by which fields they constrain:
//
//   - connection-level: constrained only by Hosts — decidable from the SNI at
//     connection time, no MITM.
//   - request-level: names Methods or Paths — needs the decrypted request line,
//     so the flow must be MITM'd to evaluate it.

// Action is the network verdict of a rule.
//
//	observe — relay + log (the monitor-only behavior; default)
//	allow   — relay, no further checks
//	deny    — block
//	ask     — reserved; treated as observe until an endpoint prompt UX exists
type Action string

const (
	ActionObserve Action = "observe"
	ActionAllow   Action = "allow"
	ActionDeny    Action = "deny"
	ActionAsk     Action = "ask"
)

// Mode is the enforcement mode of a profile: off = rules inert (routine
// monitoring only), shadow = evaluate + report would_deny but relay anyway,
// enforce = block. Empty == off.
type Mode string

const (
	ModeOff     Mode = "off"
	ModeShadow  Mode = "shadow"
	ModeEnforce Mode = "enforce"
)

// Result labels stamped on a net event's `result` field (the event-schema enum
// widens to match). Observe is the routine no-op; the rest are enforcement
// outcomes, recorded so they can be audited.
const (
	ResultObserve           = "observe"
	ResultAllow             = "allow"
	ResultDeny              = "deny"
	ResultWouldDeny         = "would_deny"
	ResultDenyUnenforceable = "deny_unenforceable"
)

// AccessRule is one ordered allow/deny predicate over a flow. Present fields are
// AND'd; an empty field means "any". A rule constrained only by Hosts is
// connection-level; a rule naming Methods or Paths is request-level.
type AccessRule struct {
	Action  Action   `json:"action"`
	Hosts   []string `json:"hosts,omitempty"`   // exact host or leading "*." (engine host-match)
	Methods []string `json:"methods,omitempty"` // HTTP methods, case-insensitive
	Paths   []string `json:"paths,omitempty"`   // doublestar globs over the canonical URI path
	RuleProvenance
}

// RuleProvenance is what the endpoint needs to tell its user about a rule
// that blocked something.
type RuleProvenance struct {
	// Notify asks the endpoint to show its user a notification when this rule
	// blocks an operation (an enforced deny).
	Notify bool `json:"notify,omitempty"`
}

func (r AccessRule) requestLevel() bool { return len(r.Methods) > 0 || len(r.Paths) > 0 }

// Verdict is the outcome of evaluating an Application's access rules.
type Verdict int

const (
	VerdictObserve  Verdict = iota // relay + log (default monitor-only behavior)
	VerdictAllow                   // relay, no further checks
	VerdictDeny                    // block
	VerdictNeedMITM                // undecidable at connection time; MITM to finish
)

func (v Verdict) String() string {
	switch v {
	case VerdictAllow:
		return "allow"
	case VerdictDeny:
		return "deny"
	case VerdictNeedMITM:
		return "need_mitm"
	default:
		return "observe"
	}
}

func actionVerdict(a Action) Verdict {
	switch a {
	case ActionAllow:
		return VerdictAllow
	case ActionDeny:
		return VerdictDeny
	default: // observe, ask, "" → observe
		return VerdictObserve
	}
}

func (r AccessRule) hostAny(host string) bool {
	if len(r.Hosts) == 0 {
		return true
	}
	return hostMatches(r.Hosts, canonicalHost(host))
}

func (r AccessRule) methodAny(method string) bool {
	if len(r.Methods) == 0 {
		return true
	}
	for _, m := range r.Methods {
		if strings.EqualFold(m, method) {
			return true
		}
	}
	return false
}

func (r AccessRule) pathAny(reqPath string) bool {
	if len(r.Paths) == 0 {
		return true
	}
	cp := canonicalRequestPath(reqPath)
	for _, p := range r.Paths {
		if globMatch(p, cp) {
			return true
		}
	}
	return false
}

// matchesHTTP is the full match with the decrypted request line available.
func (r AccessRule) matchesHTTP(host, method, reqPath string) bool {
	return r.hostAny(host) && r.methodAny(method) && r.pathAny(reqPath)
}

// ConnRuleMatch is the connection-time verdict (first match wins, then
// DefaultAction) and the index of the deciding rule: -1 when DefaultAction
// decided. For VerdictNeedMITM it is the first request-level
// rule whose host matches, the one that needs the request to decide.
// A rule simulation can use it to count each rule's hits with the endpoint's
// own matching.
func (a *Application) ConnRuleMatch(host string) (Verdict, int) {
	for i := range a.AccessRules {
		r := &a.AccessRules[i]
		if r.requestLevel() {
			if r.hostAny(host) {
				return VerdictNeedMITM, i
			}
			continue // host-scoped and this host doesn't match → rule irrelevant
		}
		if r.hostAny(host) {
			return actionVerdict(r.Action), i
		}
	}
	return actionVerdict(a.DefaultAction), -1
}

// HTTPRuleMatch is the request-time verdict (first match wins, then
// DefaultAction) and the index of the rule that decided it, or -1 when
// DefaultAction decided.
func (a *Application) HTTPRuleMatch(host, method, reqPath string) (Verdict, int) {
	for i := range a.AccessRules {
		if a.AccessRules[i].matchesHTTP(host, method, reqPath) {
			return actionVerdict(a.AccessRules[i].Action), i
		}
	}
	return actionVerdict(a.DefaultAction), -1
}

// rule returns a copy of the app's access rule i, nil for -1.
func (a *Application) rule(i int) *AccessRule {
	if i < 0 {
		return nil
	}
	r := a.AccessRules[i]
	return &r
}

// NeedsMITM reports whether enforcing this app's rules requires interception:
// true when any request-level rule exists (method/path are only visible after
// decryption). The endpoint uses this to MITM a flow it would otherwise pass
// through, so a request-level rule can actually be evaluated.
func (a *Application) NeedsMITM() bool {
	for i := range a.AccessRules {
		if a.AccessRules[i].requestLevel() {
			return true
		}
	}
	return false
}

// canonicalRequestPath normalizes a request target for glob matching: it drops
// the query/fragment, percent-decodes, and cleans "." / ".." segments. Without
// this a deny rule is trivially bypassable (/%2e%2e/admin, /admin/, //admin).
// Case is preserved — URL paths are case-sensitive.
func canonicalRequestPath(target string) string {
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	if dec, err := url.PathUnescape(target); err == nil {
		target = dec
	}
	if target == "" {
		return "/"
	}
	if !strings.HasPrefix(target, "/") {
		target = "/" + target
	}
	// path.Clean resolves . and .. and collapses // (it also stops .. at root,
	// so /a/../../etc → /etc, not an escape). It drops a trailing slash, which
	// is fine — patterns like /admin/** still match /admin.
	return path.Clean(target)
}

// validateAccessRule checks one rule's action, host patterns, and path globs.
// Method tokens must be non-empty. Reused by ParseApplications and by
// ValidateAccessRules.
func validateAccessRule(r AccessRule) error {
	switch r.Action {
	case ActionAllow, ActionDeny:
	default:
		return fmt.Errorf("action must be allow or deny, got %q", r.Action)
	}
	if len(r.Hosts) > maxPatternsPerField || len(r.Methods) > maxPatternsPerField || len(r.Paths) > maxPatternsPerField {
		return fmt.Errorf("too many patterns in a field (max %d)", maxPatternsPerField)
	}
	for _, h := range r.Hosts {
		if len(h) > maxPatternLen {
			return fmt.Errorf("host pattern too long (max %d)", maxPatternLen)
		}
		if err := ValidateHostPattern(h); err != nil {
			return fmt.Errorf("host %q: %w", h, err)
		}
	}
	for _, p := range r.Paths {
		if len(p) > maxPatternLen {
			return fmt.Errorf("path pattern too long (max %d)", maxPatternLen)
		}
		if err := validateGlob(p); err != nil {
			return fmt.Errorf("path %q: %w", p, err)
		}
	}
	for _, m := range r.Methods {
		if strings.TrimSpace(m) == "" {
			return fmt.Errorf("method must be non-empty")
		}
	}
	return nil
}

// Generous complexity caps: far above any real config, they turn an
// accidental fat import into a clear write-time error rather than per-request
// latency. HTTPRuleMatch runs on the hot path (per request), so bound rules ×
// patterns.
const (
	maxAccessRules      = 256
	maxPatternsPerField = 64
	maxPatternLen       = 512
)

// ValidateAccessRules validates a slice of rules (exported for code that
// stores the rules as raw JSON and validates before persisting) and enforces
// the complexity caps.
func ValidateAccessRules(rules []AccessRule) error {
	if len(rules) > maxAccessRules {
		return fmt.Errorf("too many access_rules: %d (max %d)", len(rules), maxAccessRules)
	}
	for i, r := range rules {
		if err := validateAccessRule(r); err != nil {
			return fmt.Errorf("access_rules[%d]: %w", i, err)
		}
	}
	return nil
}

// ValidateMode checks an enforcement_mode string; "" (== off) is allowed.
func ValidateMode(m string) error {
	switch Mode(m) {
	case "", ModeOff, ModeShadow, ModeEnforce:
		return nil
	default:
		return fmt.Errorf("enforcement_mode must be one of off, shadow, enforce")
	}
}

// HTTPDecisionRule is the request-level analogue of ConnDecisionRule, evaluated
// in the pre-forward MITM hold hook once the decrypted request line is
// available: whether to block the request (enforce + deny → 403), the result
// label, and the rule that decided it (nil for observe and for the app's
// DefaultAction). off → observe; shadow + deny → would_deny (forward,
// report); enforce + deny → deny (block).
func (a *Application) HTTPDecisionRule(host, method, reqPath string) (block bool, result string, rule *AccessRule) {
	if a.EnforcementMode != ModeShadow && a.EnforcementMode != ModeEnforce {
		return false, ResultObserve, nil
	}
	v, i := a.HTTPRuleMatch(host, method, reqPath)
	switch v {
	case VerdictDeny:
		if a.EnforcementMode == ModeEnforce {
			return true, ResultDeny, a.rule(i)
		}
		return false, ResultWouldDeny, a.rule(i)
	case VerdictAllow:
		return false, ResultAllow, a.rule(i)
	default:
		return false, ResultObserve, nil
	}
}

// ConnDecisionRule maps the connection verdict + EnforcementMode to what the
// endpoint does at connection time, with the rule that decided it (nil for
// observe and for the app's DefaultAction): off → observe; shadow + deny →
// would_deny (relay, report); enforce + deny → deny (block).
func (a *Application) ConnDecisionRule(host string) (block bool, result string, rule *AccessRule) {
	if a.EnforcementMode != ModeShadow && a.EnforcementMode != ModeEnforce {
		return false, ResultObserve, nil // off / unset: rules inert
	}
	v, i := a.ConnRuleMatch(host)
	switch v {
	case VerdictDeny:
		if a.EnforcementMode == ModeEnforce {
			return true, ResultDeny, a.rule(i)
		}
		return false, ResultWouldDeny, a.rule(i) // shadow: report, don't block
	case VerdictAllow:
		return false, ResultAllow, a.rule(i)
	default: // Observe, NeedMITM (the request tier decides on the intercepted flow)
		return false, ResultObserve, nil
	}
}
