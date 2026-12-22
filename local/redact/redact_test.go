package redact

import "testing"

func TestIsSensitiveHeader(t *testing.T) {
	for _, h := range []string{
		"Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie",
		"X-Api-Key", "X-Goog-Api-Key", "Dd-Api-Key", "apikey", "Api-Key", "X-Api_Key",
		"X-Auth-Token", "X-Amz-Security-Token", "Private-Token", "X-Csrf-Token", "X-Xsrf-Token",
		"X-Client-Secret", "X-Password", "X-Amz-Credential", "X-Authorization",
		"X-Claude-Code-Signature", "X-Hub-Signature-256", "Ocp-Apim-Subscription-Key", "X-Functions-Key",
	} {
		if !IsSensitiveHeader(h) {
			t.Errorf("%q not sensitive", h)
		}
	}
	for _, h := range []string{
		"Content-Type", "User-Agent", "Anthropic-Version", "Anthropic-Beta", "X-Claude-Code-Session-Id",
		"Anthropic-Ratelimit-Tokens-Remaining", "X-Ratelimit-Remaining-Tokens",
		"Access-Control-Allow-Credentials", "Www-Authenticate", "Request-Id",
	} {
		if IsSensitiveHeader(h) {
			t.Errorf("%q sensitive, but carries no credential", h)
		}
	}
}

func TestHeaders(t *testing.T) {
	in := map[string][]string{
		"X-Api-Key":    {"sk-123456"},
		"Cookie":       {"a=1", "b=22"},
		"Content-Type": {"application/json"},
	}
	out := Headers(in)
	if got := out["X-Api-Key"][0]; got != "[redacted:9]" {
		t.Errorf("X-Api-Key = %q", got)
	}
	if got := out["Cookie"]; got[0] != "[redacted:3]" || got[1] != "[redacted:4]" {
		t.Errorf("Cookie = %v", got)
	}
	if out["Content-Type"][0] != "application/json" {
		t.Error("Content-Type changed")
	}
	if in["X-Api-Key"][0] != "sk-123456" {
		t.Error("input modified")
	}
	out["Content-Type"][0] = "x"
	if in["Content-Type"][0] != "application/json" {
		t.Error("output shares slices with input")
	}
	if Headers(nil) != nil {
		t.Error("nil should stay nil")
	}
}

func TestURI(t *testing.T) {
	cases := map[string]string{
		"/v1/messages":                         "/v1/messages",
		"/v1/models?key=AIzaSyABC&alt=json":    "/v1/models?key=[redacted:9]&alt=json",
		"/cb?code=1&access_token=abc#frag":     "/cb?code=1&access_token=[redacted:3]#frag",
		"/s3?X-Amz-Signature=deadbeef&a=b":     "/s3?X-Amz-Signature=[redacted:8]&a=b",
		"/q?API%5Fkey=zz":                      "/q?API%5Fkey=[redacted:2]",
		"/q?keyboard=1&monkey=2&flag":          "/q?keyboard=1&monkey=2&flag",
		"/q?token=":                            "/q?token=[redacted:0]",
		"/q?a=1&sig=xyz&sig=uvw":               "/q?a=1&sig=[redacted:3]&sig=[redacted:3]",
		"https://h/x?password=p%40ss&next=/y?": "https://h/x?password=[redacted:6]&next=/y?",
	}
	for in, want := range cases {
		if got := URI(in); got != want {
			t.Errorf("URI(%q) = %q, want %q", in, got, want)
		}
	}
}

// Redacting twice keeps the first lengths.
func TestRedactTwice(t *testing.T) {
	h := map[string][]string{"Authorization": {"Basic dXNlcjpwYXNz"}}
	if got := Headers(Headers(h))["Authorization"][0]; got != "[redacted:18]" {
		t.Fatalf("headers: %q", got)
	}
	u := "/x?password=hunter2&q=1"
	if got := URI(URI(u)); got != "/x?password=[redacted:7]&q=1" {
		t.Fatalf("uri: %q", got)
	}
	tok := "gh" + "p_" + "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xYz7Kq"
	if got := StoredURI(StoredURI("/r/" + tok)); got != "/r/[redacted:40]" {
		t.Fatalf("stored: %q", got)
	}
}
