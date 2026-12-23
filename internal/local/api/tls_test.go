package api

import (
	"encoding/json"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// GET /v1/tls and /v1/tls/conn: metadata, open to AI
// requests with AI access on and AI content off.
func TestTLSAPI(t *testing.T) {
	e := newAIEnv(t)
	at := e.now.Add(-time.Minute).UnixMilli()
	b := store.Batch{Net: []store.NetRow{{
		TS: at, Session: "b:10:1", ConnID: "c1", DestIP: "1.2.3.4", DestPort: 443, Domain: "api.anthropic.com",
		Protocol: "tcp", Result: "observe", Phase: "close",
		TLS: &store.TLSRow{Posture: "classical", Version: 0x0304, Group: 0x001d, Summary: "TLS 1.3, x25519 (not post-quantum)", Info: `{"posture":"classical","leg":"passthrough","version":772,"group":29,"offered":[29,23]}`, AIHost: true},
	}}}
	if err := e.st.Write(&b); err != nil {
		t.Fatal(err)
	}
	rng := fmt.Sprintf("from=%d&to=%d", e.now.Add(-time.Hour).UnixMilli(), e.now.Add(time.Minute).UnixMilli())
	var p TLSHostPage
	r := e.call("GET", "/v1/tls?"+rng, nil, nil)
	if r.code != 200 || json.Unmarshal([]byte(r.body), &p) != nil || len(p.Items) != 1 || p.Items[0].Posture != "classical" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if r := e.call("GET", "/v1/tls?posture=bogus", nil, nil); r.code != 400 {
		t.Fatalf("bad posture: %d", r.code)
	}
	a := p.Items[0].Apps[0]
	path := fmt.Sprintf("/v1/tls/conn?ts=%d&session=%s&conn=%s", a.LastTS, url.QueryEscape(a.Session), url.QueryEscape(a.Conn))
	var c store.TLSConn
	if r := e.call("GET", path, nil, nil); r.code != 200 || json.Unmarshal([]byte(r.body), &c) != nil || !c.Alert || c.Host != "api.anthropic.com" {
		t.Fatalf("conn: %d %s", r.code, r.body)
	}
	if r := e.call("GET", "/v1/tls/conn?ts=1&session=x&conn=y", nil, nil); r.code != 404 {
		t.Fatalf("missing: %d", r.code)
	}
	if r := e.call("GET", "/v1/tls/conn", nil, nil); r.code != 400 {
		t.Fatalf("no params: %d", r.code)
	}
	if c.Explain == nil || c.Explain.Group != "x25519" || c.Explain.Cause == "" {
		t.Fatalf("explain %+v", c.Explain)
	}
	// Accepting the host: its connection no longer flags.
	st := e.st.Settings()
	st.PQIgnoreHosts = []string{"API.Anthropic.com.", "api.anthropic.com", " "}
	if r := e.call("PUT", "/v1/settings", st, nil); r.code != 200 {
		t.Fatalf("settings: %d %s", r.code, r.body)
	}
	c = store.TLSConn{}
	if r := e.call("GET", path, nil, nil); r.code != 200 || json.Unmarshal([]byte(r.body), &c) != nil || c.Alert {
		t.Fatalf("after accept: %d %s", r.code, r.body)
	}
	if got := e.st.Settings().PQIgnoreHosts; len(got) != 1 || got[0] != "api.anthropic.com" || !e.st.PQIgnored("API.ANTHROPIC.COM") {
		t.Fatalf("normal form: %v", got)
	}
	e.setAI(t, true, false, 0)
	if r := e.call("GET", "/v1/tls?"+rng, nil, map[string]string{}); r.code != 200 {
		t.Fatalf("ai: %d %s", r.code, r.body)
	}
	if r := e.call("GET", path, nil, map[string]string{}); r.code != 200 {
		t.Fatalf("ai conn: %d %s", r.code, r.body)
	}
}

// GET /v1/http/{day}/{id}/tls: the key exchange recorded with one HTTP
// request (no "at risk" part); open to AI requests (metadata).
func TestHTTPTLSAPI(t *testing.T) {
	e := newAIEnv(t)
	at := e.now.Add(-time.Minute).UnixMilli()
	b := store.Batch{HTTP: []store.HTTPRow{
		{
			TS: at, Session: "b:10:1", Method: "POST", Host: "api.anthropic.com", URI: "/v1/messages", Proto: "HTTP/2.0",
			DestIP: "1.2.3.4", DestPort: 443, TLSInfo: `{"posture":"classical","leg":"mitm","version":772,"group":29,"offered":[29]}`,
		},
		{TS: at + 1, Session: "b:10:1", Method: "GET", Host: "plain.example", URI: "/", Proto: "HTTP/1.1", Plain: true},
	}}
	if err := e.st.Write(&b); err != nil {
		t.Fatal(err)
	}
	evs, _, err := e.st.HTTP(store.Query{})
	if err != nil || len(evs) != 2 {
		t.Fatalf("%+v %v", evs, err)
	}
	var withTLS, plain store.HTTPEvent
	for _, ev := range evs {
		if ev.Plain {
			plain = ev
		} else {
			withTLS = ev
		}
	}
	var c store.TLSConn
	path := fmt.Sprintf("/v1/http/%s/%d/tls", withTLS.Day, withTLS.ID)
	if r := e.call("GET", path, nil, nil); r.code != 200 || json.Unmarshal([]byte(r.body), &c) != nil ||
		c.Posture != "classical" || c.Explain == nil || c.Explain.Group != "x25519" || c.Risk != nil {
		t.Fatalf("detail: %d %s", r.code, r.body)
	}
	if r := e.call("GET", fmt.Sprintf("/v1/http/%s/%d/tls", plain.Day, plain.ID), nil, nil); r.code != 404 {
		t.Fatalf("plain: %d %s", r.code, r.body)
	}
	if r := e.call("GET", "/v1/http/nope/1/tls", nil, nil); r.code != 400 {
		t.Fatalf("bad day: %d", r.code)
	}
	e.setAI(t, true, false, 0)
	if r := e.call("GET", path, nil, map[string]string{}); r.code != 200 {
		t.Fatalf("ai: %d %s", r.code, r.body)
	}
}
