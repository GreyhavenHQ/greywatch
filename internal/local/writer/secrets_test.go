package writer

import (
	"bytes"
	"compress/gzip"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

func TestSecretFlag(t *testing.T) {
	tok := "gh" + "p_" + "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xYz7Kq"
	other := "AKIA" + "Q4M7RT2XW9ZK3N8P"
	var m secretMemo
	call := func(conv, body string) *store.DissectedRow {
		d := &store.DissectedRow{ConversationID: conv}
		m.check(d, []byte(body), nil)
		return d
	}
	if d := call("c1", `{"messages":["hello"]}`); d.FlagLevel != 0 {
		t.Fatalf("clean call flagged: %+v", d)
	}
	if d := call("c1", `{"messages":["hello","`+tok+`"]}`); d.FlagLevel != 2 || d.FlagRuleLabel != "Secret in prompt: GitHub token" {
		t.Fatalf("first call with the secret: %+v", d)
	}
	// The next call repeats the history: not flagged again.
	if d := call("c1", `{"messages":["hello","`+tok+`","ok"]}`); d.FlagLevel != 0 {
		t.Fatalf("repeat flagged: %+v", d)
	}
	// A new secret in the same conversation: flagged, named alone.
	if d := call("c1", `{"messages":["`+tok+`","`+other+`"]}`); d.FlagLevel != 2 || d.FlagRuleLabel != "Secret in prompt: AWS access key" {
		t.Fatalf("new secret: %+v", d)
	}
	// Another conversation: flagged again.
	if d := call("c2", tok); d.FlagLevel != 2 {
		t.Fatalf("other conversation: %+v", d)
	}
	// No conversation id: every call.
	if d := call("", tok); d.FlagLevel != 2 {
		t.Fatalf("no conversation: %+v", d)
	}
	// The tail of a cut body is scanned too.
	d := &store.DissectedRow{ConversationID: "c4"}
	m.check(d, []byte("head"), []byte(tok))
	if d.FlagLevel != 2 {
		t.Fatalf("tail: %+v", d)
	}
}

// A gzip request body is decoded before the scan.
func TestSecretInGzipRequest(t *testing.T) {
	st, w := setup(t, Options{})
	tok := "gh" + "p_" + "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xYz7Kq"
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(`{"messages":[{"role":"user","content":"use \n` + tok + `"}]}`))
	_ = zw.Close()
	f := anthropicFrame("ignored")
	f.Payload.RequestHeaders["Content-Encoding"] = []string{"gzip"}
	f.Payload.RequestBody = buf.Bytes()
	f.Payload.Dissected = &endpointwire.Dissected{Provider: "anthropic", ConversationID: "gz-conv", Model: "m"}
	stop := run(w)
	w.HTTP(f)
	stop()
	convs, err := st.Conversations(store.Query{})
	if err != nil || len(convs) != 1 || convs[0].MaxFlagLevel != 2 {
		t.Fatalf("conversations = %+v, %v", convs, err)
	}
}

// Plain HTTP rows: plain_secret is decided before
// redaction, and the stored headers and URI are still redacted.
func TestPlainSecret(t *testing.T) {
	st, w := setup(t, Options{NoDissect: true})
	tok := "gh" + "p_" + "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xYz7Kq"
	frame := func(i int, plain bool, uri string, h map[string][]string) endpointwire.HTTPTxnFrame {
		return endpointwire.HTTPTxnFrame{
			TS: t0.UnixMilli() + int64(i), SessionID: "b:1:1",
			Payload: endpointwire.HTTPTxnPayload{
				Method: "GET", Host: "plain.example", URI: uri, Proto: "HTTP/1.1", StatusCode: 200,
				RequestHeaders: h, Plain: plain,
			},
		}
	}
	cases := []struct {
		plain, secret bool
		uri           string
		h             map[string][]string
	}{
		{true, true, "/a", map[string][]string{"Authorization": {"Basic dXNlcjpwYXNz"}}},
		{true, true, "/b", map[string][]string{"cookie": {"sid=abc"}}},
		{true, true, "/c", map[string][]string{"Proxy-Authorization": {"Basic eDp5"}}},
		{true, true, "/d?access_token=" + tok, nil},         // a token in a redacted parameter
		{true, true, "/repos/" + tok + "/x", nil},           // a token in the path
		{true, true, "/login?user=u&password=hunter2", nil}, // a generic secret parameter (redaction's list)
		{true, true, "/x?api_key=abc", nil},
		{true, false, "/e?q=hello", map[string][]string{"X": {"1"}}},
		{true, true, "/h", map[string][]string{"X-Api-Key": {"k1"}}},             // any header the redaction hides
		{true, false, "/f", map[string][]string{"Cookie": {" "}}},                // an empty value
		{false, false, "/g", map[string][]string{"Authorization": {"Bearer x"}}}, // TLS: never plain_secret
	}
	stop := run(w)
	for i, c := range cases {
		w.HTTP(frame(i, c.plain, c.uri, c.h))
	}
	stop()
	evs, _, err := st.HTTP(store.Query{Limit: 100})
	if err != nil || len(evs) != len(cases) {
		t.Fatalf("%d rows, %v", len(evs), err)
	}
	for i, c := range cases {
		e := evs[len(evs)-1-i] // newest first
		if e.Plain != c.plain || e.PlainSecret != c.secret {
			t.Fatalf("case %d (%s): plain %v secret %v", i, c.uri, e.Plain, e.PlainSecret)
		}
		if i == 3 && e.URI != "/d?access_token=[redacted:40]" {
			t.Fatalf("uri not redacted: %q", e.URI)
		}
		if i == 4 && e.URI != "/repos/[redacted:40]/x" {
			t.Fatalf("path token not redacted: %q", e.URI)
		}
		if i == 0 {
			ct, err := st.HTTPContent(e.Ref)
			if err != nil || ct.RequestHeaders["Authorization"][0] != "[redacted:18]" || !ct.Plain {
				t.Fatalf("headers not redacted: %+v %v", ct, err)
			}
		}
	}
}

// A frame redacted where it was built keeps the flag through PlainSecret.
func TestPlainSecretFromFrame(t *testing.T) {
	st, w := setup(t, Options{NoDissect: true})
	stop := run(w)
	w.HTTP(endpointwire.HTTPTxnFrame{
		TS: t0.UnixMilli(), SessionID: "b:1:1",
		Payload: endpointwire.HTTPTxnPayload{
			Method: "GET", Host: "plain.example", URI: "/r/[redacted:40]", Proto: "HTTP/1.1", StatusCode: 200,
			Plain: true, PlainSecret: true,
		},
	})
	stop()
	evs, _, err := st.HTTP(store.Query{Limit: 10})
	if err != nil || len(evs) != 1 || !evs[0].PlainSecret || evs[0].URI != "/r/[redacted:40]" {
		t.Fatalf("%+v %v", evs, err)
	}
}
