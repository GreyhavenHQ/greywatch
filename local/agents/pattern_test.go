package agents

import (
	"math/rand"
	"testing"
)

// The compiled pattern matches exactly as glob, on the built-in patterns
// and on random ones.
func TestPatternMatchesGlob(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	alpha := []byte("ab/.*?")
	gen := func(n int, wild bool) string {
		b := make([]byte, rnd.Intn(n+1))
		for i := range b {
			c := alpha[rnd.Intn(len(alpha))]
			if !wild && (c == '*' || c == '?') {
				c = 'a'
			}
			b[i] = c
		}
		return string(b)
	}
	var pats []string
	for _, d := range Builtin() {
		pats = append(pats, d.Own...)
	}
	pats = append(pats, alwaysAllowed...)
	pats = append(pats, "*", "**", "", "a", "*a", "a*", "*a*", "**a**", "a*b", "?", "*?*")
	for i := 0; i < 3000; i++ {
		pats = append(pats, gen(6, true))
	}
	strs := []string{"", "a", "/Users/u/.claude/projects/p/1.jsonl", "/tmp/x", "/private/var/folders/x/T/y", "/repo/src/a.go", "/Users/u/.aider.chat.history.md"}
	for i := 0; i < 300; i++ {
		strs = append(strs, gen(8, false))
	}
	for _, p := range pats {
		c := compilePattern(p)
		for _, s := range strs {
			if got, want := c.match(s), glob(p, s); got != want {
				t.Fatalf("pattern %q (kind %c) on %q: %v, glob %v", p, c.kind, s, got, want)
			}
		}
	}
}

func BenchmarkIsOwnPath(b *testing.B) {
	s := NewSet(nil)
	p := "/Users/u/work/project/node_modules/some-package/dist/lib/index.js"
	for i := 0; i < b.N; i++ {
		s.IsOwnPath("claude-code", p)
	}
}
