package plainhttp

import (
	"net/http"
	"strings"
	"testing"
)

// A plain frame leaves the capture redacted, with the fact that a
// credential was sent (raw credentials crossed to the host
// app).
func TestFrameRedacts(t *testing.T) {
	tok := "gh" + "p_" + "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xYz7Kq"
	fr := Frame(Txn{
		Method: "GET", Host: "h.test", URI: "/r/" + tok + "?password=hunter2&q=1",
		RequestHeaders:  http.Header{"Authorization": {"Basic dXNlcjpwYXNz"}, "Accept": {"*/*"}},
		ResponseHeaders: http.Header{"Set-Cookie": {"sid=abc"}},
	}, "b:1:1", "10.0.0.1", 80, nil)
	p := fr.Payload
	if !p.Plain || !p.PlainSecret {
		t.Fatalf("plain %v secret %v", p.Plain, p.PlainSecret)
	}
	if strings.Contains(p.URI, tok) || strings.Contains(p.URI, "hunter2") || !strings.Contains(p.URI, "q=1") {
		t.Fatalf("uri %q", p.URI)
	}
	if p.RequestHeaders["Authorization"][0] != "[redacted:18]" || p.RequestHeaders["Accept"][0] != "*/*" ||
		p.ResponseHeaders["Set-Cookie"][0] != "[redacted:7]" {
		t.Fatalf("headers %v %v", p.RequestHeaders, p.ResponseHeaders)
	}
	if fr := Frame(Txn{Method: "GET", Host: "h.test", URI: "/x?q=1"}, "b:1:1", "", 80, nil); fr.Payload.PlainSecret {
		t.Fatal("secret without one")
	}
}
