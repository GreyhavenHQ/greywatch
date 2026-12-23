// Package secretscan finds credentials in text: the local check for secrets
// sent to an LLM. It reports the kind of each secret and a
// fingerprint, never the secret itself.
package secretscan

import (
	"crypto/sha256"
	"regexp"
	"strings"
)

// Finding is one secret: its kind ("GitHub token") and a fingerprint
// (the first 8 bytes of its SHA-256) to tell repeats apart.
type Finding struct {
	Kind        string
	Fingerprint [8]byte
}

type pattern struct {
	kind  string
	hints []string // literals one of which a match contains (a cheap check first)
	re    *regexp.Regexp
}

// pre is the start of a token: the text start, a non-word character, or a
// JSON escape (prompts are JSON: a token at a line start follows "\n").
const pre = `(?:^|[^A-Za-z0-9_]|\\[nrt])`

// patterns are credential formats with a fixed shape (few false
// positives). Each regexp has one group: the secret.
var patterns = []pattern{
	{"private key", []string{"PRIVATE KEY"}, regexp.MustCompile(`(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:\\n|\s)+[A-Za-z0-9+/=\\ \n\r:,-]{64,})`)},
	{"Anthropic API key", []string{"sk-ant-"}, regexp.MustCompile(pre + `(sk-ant-(?:api|admin|oat|ort)\d{2}-[A-Za-z0-9_\-]{30,})`)},
	{"OpenAI API key", []string{"T3BlbkFJ"}, regexp.MustCompile(pre + `(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})`)},
	{"GitHub token", []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}, regexp.MustCompile(pre + `(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})`)},
	{"GitLab token", []string{"glpat-"}, regexp.MustCompile(pre + `(glpat-[A-Za-z0-9_\-]{20,})`)},
	{"Slack token", []string{"xox"}, regexp.MustCompile(pre + `(xox[abprs]-[0-9]{6,}-[A-Za-z0-9\-]{10,})`)},
	{"AWS access key", []string{"AKIA", "ASIA"}, regexp.MustCompile(pre + `((?:AKIA|ASIA)[0-9A-Z]{16})\b`)},
	{"Google API key", []string{"AIza"}, regexp.MustCompile(pre + `(AIza[0-9A-Za-z_\-]{35})`)},
	{"Stripe key", []string{"_live_"}, regexp.MustCompile(pre + `((?:sk|rk)_live_[0-9A-Za-z]{24,})`)},
	{"npm token", []string{"npm_"}, regexp.MustCompile(pre + `(npm_[A-Za-z0-9]{36})\b`)},
	{"Hugging Face token", []string{"hf_"}, regexp.MustCompile(pre + `(hf_[A-Za-z0-9]{34,})`)},
	{"JSON web token", []string{"eyJ"}, regexp.MustCompile(pre + `(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{20,})`)},
}

func (p pattern) maybe(text string) bool {
	for _, h := range p.hints {
		if strings.Contains(text, h) {
			return true
		}
	}
	return false
}

// MaxScan bounds the bytes of one text that are scanned.
const MaxScan = 4 << 20

// Find returns the secrets in text, each once, in pattern order.
func Find(text string) []Finding {
	if len(text) > MaxScan {
		text = text[:MaxScan]
	}
	var out []Finding
	seen := map[[8]byte]bool{}
	for _, p := range patterns {
		if !p.maybe(text) {
			continue
		}
		for _, m := range p.re.FindAllStringSubmatch(text, 64) {
			v := m[1]
			if placeholder(v) {
				continue
			}
			var fp [8]byte
			sum := sha256.Sum256([]byte(v))
			copy(fp[:], sum[:8])
			if !seen[fp] {
				seen[fp] = true
				out = append(out, Finding{Kind: p.kind, Fingerprint: fp})
			}
		}
	}
	return out
}

// placeholder: documentation and test values (AKIAIOSFODNN7EXAMPLE, ghp_xxxx…,
// a run of one character) and already redacted text.
func placeholder(v string) bool {
	u := strings.ToUpper(v)
	if strings.Contains(u, "EXAMPLE") || strings.Contains(u, "XXXXXXXX") || strings.Contains(u, "REDACTED") ||
		strings.Contains(u, "00000000") || strings.Contains(u, "12345678") {
		return true
	}
	distinct := map[rune]bool{}
	for _, r := range v {
		distinct[r] = true
	}
	return len(distinct) < 8
}

// Label is the flag label for findings: "Secret in prompt: GitHub token",
// with the other kinds after it.
func Label(fs []Finding) string {
	var kinds []string
	seen := map[string]bool{}
	for _, f := range fs {
		if !seen[f.Kind] {
			seen[f.Kind] = true
			kinds = append(kinds, f.Kind)
		}
	}
	return "Secret in prompt: " + strings.Join(kinds, ", ")
}

// Redact returns text with each secret replaced by repl(its length);
// placeholders are kept. Text past MaxScan is returned as is.
func Redact(text string, repl func(n int) string) string {
	if len(text) > MaxScan {
		return Redact(text[:MaxScan], repl) + text[MaxScan:]
	}
	for _, p := range patterns {
		if !p.maybe(text) {
			continue
		}
		ms := p.re.FindAllStringSubmatchIndex(text, -1)
		if len(ms) == 0 {
			continue
		}
		var b strings.Builder
		last := 0
		for _, m := range ms {
			s, e := m[2], m[3]
			if s < 0 || placeholder(text[s:e]) {
				continue
			}
			b.WriteString(text[last:s])
			b.WriteString(repl(e - s))
			last = e
		}
		b.WriteString(text[last:])
		text = b.String()
	}
	return text
}
