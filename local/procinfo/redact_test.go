package procinfo

import (
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRedact(t *testing.T) {
	tok := "ghp_" + strings.Repeat("a", 36)
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"nil", nil, nil},
		{"plain", []string{"/usr/bin/git", "status", "--short"}, []string{"/usr/bin/git", "status", "--short"}},
		{"flag next", []string{"gh", "--token", "abc123", "x"}, []string{"gh", "--token", "[redacted:6]", "x"}},
		{"flag eq", []string{"tool", "--password=hunter2"}, []string{"tool", "--password=[redacted:7]"}},
		{"single dash eq", []string{"tool", "-apiKey=xyz"}, []string{"tool", "-apiKey=[redacted:3]"}},
		{"api-key words", []string{"tool", "--openai-api-key", "k"}, []string{"tool", "--openai-api-key", "[redacted:1]"}},
		{"next is a flag", []string{"tool", "--password", "--verbose"}, []string{"tool", "--password", "--verbose"}},
		{"not secret: max-tokens", []string{"llm", "--max-tokens", "4096"}, []string{"llm", "--max-tokens", "4096"}},
		{"not secret: password-file", []string{"tool", "--password-file", "/etc/pw"}, []string{"tool", "--password-file", "/etc/pw"}},
		{"not secret: author", []string{"git", "commit", "--author", "A <a@b>"}, []string{"git", "commit", "--author", "A <a@b>"}},
		{"not secret: no-auth", []string{"tool", "--no-auth", "http://x"}, []string{"tool", "--no-auth", "http://x"}},
		{"mysql attached", []string{"/usr/bin/mysql", "-uroot", "-psecret", "db"}, []string{"/usr/bin/mysql", "-uroot", "-p[redacted:6]", "db"}},
		{"mysql prompt", []string{"mysql", "-p", "db"}, []string{"mysql", "-p", "db"}},
		{"sshpass", []string{"sshpass", "-p", "pw1", "ssh", "host"}, []string{"sshpass", "-p", "[redacted:3]", "ssh", "host"}},
		{"redis", []string{"redis-cli", "-a", "pw2"}, []string{"redis-cli", "-a", "[redacted:3]"}},
		{"psql -p is a port", []string{"psql", "-p", "5432"}, []string{"psql", "-p", "5432"}},
		{"curl user", []string{"curl", "--user=me:pw3"}, []string{"curl", "--user=me:[redacted:3]"}},
		{"curl -u", []string{"curl", "-u", "me:pw3", "https://h"}, []string{"curl", "-u", "me:[redacted:3]", "https://h"}},
		{"env assign", []string{"env", "GITHUB_TOKEN=abcd", "PATH=/bin", "cmd"}, []string{"env", "GITHUB_TOKEN=[redacted:4]", "PATH=/bin", "cmd"}},
		{"header", []string{"curl", "-H", "Authorization: Bearer abcdefgh123"}, []string{"curl", "-H", "Authorization: [redacted:18]"}},
		{"x-api-key header", []string{"curl", "-H", "x-api-key: k1"}, []string{"curl", "-H", "x-api-key: [redacted:2]"}},
		{"bearer inline", []string{"sh", "-c", "curl -H 'auth: Bearer abcdefgh1234' x"}, []string{"sh", "-c", "curl -H 'auth: Bearer [redacted:12]' x"}},
		{"github token", []string{"git", "clone", "https://" + tok + "@github.com/a/b"}, []string{"git", "clone", "https://[redacted:40]@github.com/a/b"}},
		{"url password", []string{"psql", "postgres://u:pw4@db/x"}, []string{"psql", "postgres://u:[redacted:3]@db/x"}},
		{"url query", []string{"curl", "https://h/p?api_key=k5&x=1"}, []string{"curl", "https://h/p?api_key=[redacted:2]&x=1"}},
		{"jwt", []string{"tool", jwt}, []string{"tool", "[redacted:" + itoa(len(jwt)) + "]"}},
		{"anthropic", []string{"tool", "key=sk-ant-api03-abcdefghij"}, []string{"tool", "key=[redacted:" + itoa(len("sk-ant-api03-abcdefghij")) + "]"}},
		{"openai", []string{"tool", "sk-proj-abcdefghijklmnop"}, []string{"tool", "[redacted:24]"}},
		{"slack", []string{"tool", "xoxb-1234567890-abc"}, []string{"tool", "[redacted:19]"}},
		{"aws", []string{"tool", "AKIAABCDEFGHIJKLMNOP"}, []string{"tool", "[redacted:20]"}},
		{"github pat", []string{"tool", "github_pat_" + strings.Repeat("B", 30)}, []string{"tool", "[redacted:41]"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Redact(c.in)
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("Redact(%q)\n got %q\nwant %q", c.in, got, c.want)
			}
		})
	}
}

func itoa(n int) string {
	var b []byte
	for n > 0 || len(b) == 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestRedactCuts(t *testing.T) {
	in := make([]string, 100)
	for i := range in {
		in[i] = "a"
	}
	in[1] = strings.Repeat("é", 2000) // 4000 bytes, 2-byte runes
	got := Redact(in)
	if len(got) != MaxArgs {
		t.Fatalf("len %d", len(got))
	}
	if len(got[1]) > MaxArgBytes || !utf8.ValidString(got[1]) || !strings.HasSuffix(got[1], "…") {
		t.Fatalf("cut arg: %d bytes, valid %v", len(got[1]), utf8.ValidString(got[1]))
	}
	// A secret past the cut point is redacted before the cut, not left half.
	long := strings.Repeat("x", 1010) + " ghp_" + strings.Repeat("z", 36)
	got = Redact([]string{"tool", long})
	if strings.Contains(got[1], "ghp_") || strings.Contains(got[1], "zzzz") && !strings.Contains(got[1], "[redacted") {
		t.Fatalf("token survived the cut: %q", got[1][1000:])
	}
	// The input is not modified.
	src := []string{"gh", "--token", "abc"}
	_ = Redact(src)
	if src[2] != "abc" {
		t.Fatal("input modified")
	}
}
