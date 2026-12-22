package secretscan

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// fake builds a random-looking value of n characters (no real secret is
// written in this file).
func fake(n int) string {
	const a = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY"
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteByte(a[(i*7+3)%len(a)])
	}
	return b.String()
}

func TestFind(t *testing.T) {
	gh := "ghp" + "_" + fake(36)
	cases := []struct {
		name, text string
		want       []string
	}{
		{"github in json", `{"content":"token is ` + gh + `"}`, []string{"GitHub token"}},
		{"github twice", gh + " and " + gh, []string{"GitHub token"}},
		{"anthropic", "key=" + "sk-ant-" + "api03-" + fake(90), []string{"Anthropic API key"}},
		{"openai", "sk-" + "proj-" + fake(40) + "T3Blbk" + "FJ" + fake(40), []string{"OpenAI API key"}},
		{"aws", "AKIA" + "Q4M7RT2XW9ZK3N8P", []string{"AWS access key"}},
		{"aws doc example", "AKIA" + "IOSFODNN7EXAMPLE", nil},
		{"private key escaped in json", `"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"`, []string{"private key"}},
		{"slack", "xox" + "b-" + "470912358861-" + fake(24), []string{"Slack token"}},
		{"jwt", "eyJ" + fake(20) + ".eyJ" + fake(30) + "." + fake(43), []string{"JSON web token"}},
		{"placeholder x", "ghp" + "_" + strings.Repeat("x", 36), nil},
		{"redacted", "[redacted:12]", nil},
		{"prose", "use the sk- prefix and AKIA keys; github_pat_ tokens are long", nil},
		// Prompts are JSON: a token at a line start follows an escaped
		// newline (\b missed these).
		{"after escaped newline", `{"content":"my token:\n` + gh + `"}`, []string{"GitHub token"}},
		{"after escaped tab", `\t` + "AKIA" + "Q4M7RT2XW9ZK3N8P", []string{"AWS access key"}},
		{"glued to a word", "x" + gh, nil},
		{"claude oauth", "sk-ant-" + "oat01-" + fake(60), []string{"Anthropic API key"}},
		{"two kinds", gh + " " + "AKIA" + "Q4M7RT2XW9ZK3N8P", []string{"GitHub token", "AWS access key"}},
	}
	for _, c := range cases {
		var got []string
		for _, f := range Find(c.text) {
			got = append(got, f.Kind)
		}
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	// A large prompt without hints costs little (no regexp runs).
	big := strings.Repeat("lorem ipsum dolor sit amet, ", 80000) // about 2 MiB
	start := time.Now()
	if len(Find(big)) != 0 {
		t.Fatal("finding in filler")
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Errorf("2 MiB without hints took %v", d)
	}
	if l := Label(Find(gh + " " + gh[:4] + fake(40))); l != "Secret in prompt: GitHub token" {
		t.Errorf("label %q", l)
	}
}

func TestRedact(t *testing.T) {
	tok := "gh" + "p_" + "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xYz7Kq"
	repl := func(n int) string { return "[r:" + strconv.Itoa(n) + "]" }
	for in, want := range map[string]string{
		"/a/" + tok + "/b?x=" + tok: "/a/[r:40]/b?x=[r:40]",
		"/a/AKIAIOSFODNN7EXAMPLE/b": "/a/AKIAIOSFODNN7EXAMPLE/b", // a placeholder stays
		"/plain/path":               "/plain/path",
		"":                          "",
	} {
		if got := Redact(in, repl); got != want {
			t.Fatalf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}
