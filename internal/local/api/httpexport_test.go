package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

type harFile struct {
	Log struct {
		Version string
		Entries []harEntry
	}
}

func exportRow(n int, exe, reqID string, c *store.HTTPContent) store.HTTPRow {
	return store.HTTPRow{
		TS: ms(t0) + int64(n), Session: "s-" + exe, RequestID: reqID, Method: "POST", Host: "api.example", URI: fmt.Sprintf("/v1/%d?a=b", n),
		Proto: "HTTP/2.0", Status: 200, DurationMs: 5, Origin: store.Origin{Exe: exe}, Content: c,
	}
}

func getHAR(t *testing.T, e *env, query string) []harEntry {
	t.Helper()
	code, body := e.do(t, "GET", "/v1/http/export?"+query, nil)
	var f harFile
	if err := json.Unmarshal(body, &f); code != 200 || err != nil || f.Log.Version != "1.2" {
		t.Fatalf("%s: %d %v %.200s", query, code, err, body)
	}
	return f.Log.Entries
}

func TestHTTPExport(t *testing.T) {
	old := exportPage
	exportPage = 2 // the rows need several pages
	t.Cleanup(func() { exportPage = old })
	e := newEnv(t, nil)
	json1 := map[string][]string{"Content-Type": {"application/json"}}
	cut := exportRow(5, "node", "r5", &store.HTTPContent{
		RequestHeaders: json1, RequestBody: []byte("caf\xc3"), RequestBodyTail: []byte("\xa9 end"), ResponseBody: []byte{0xff, 0x00},
	})
	cut.ReqTruncated = true
	if err := e.st.Write(&store.Batch{HTTP: []store.HTTPRow{
		exportRow(1, "node", "r1", &store.HTTPContent{RequestHeaders: json1, RequestBody: []byte(`{"q":1}`), ResponseBody: []byte("one")}),
		exportRow(2, "claude", "r2", &store.HTTPContent{ResponseBody: []byte("not node")}),
		exportRow(3, "node", "r3", &store.HTTPContent{ResponseBody: []byte("half")}),
		exportRow(4, "node", "r3", &store.HTTPContent{ResponseBody: []byte("half and whole")}),
		cut,
		exportRow(6, "node", "", nil),
		exportRow(7, "node-gyp", "r7", nil),
	}}); err != nil {
		t.Fatal(err)
	}
	got := getHAR(t, e, "exe=node")
	var urls []string
	for _, x := range got {
		urls = append(urls, strings.TrimPrefix(x.Request.URL, "https://api.example/v1/"))
	}
	if s := strings.Join(urls, " "); s != "6?a=b 5?a=b 4?a=b 1?a=b" {
		t.Fatalf("entries %q: want node's requests, newest first, one per request id", s)
	}
	c := got[1]
	if p := c.Request.PostData; p == nil || p.Text != "caf" || p.Encoding != "" || p.Tail != " end" || !p.Truncated || c.Request.BodySize != -1 {
		t.Errorf("cut request: %+v", c.Request.PostData)
	}
	if r := c.Response.Content; r.Encoding != "base64" || r.Text != base64.StdEncoding.EncodeToString([]byte{0xff, 0x00}) || r.Size != 2 {
		t.Errorf("binary response: %+v", r)
	}
	if got[2].Response.Content.Text != "half and whole" {
		t.Errorf("streamed response: %q, want the newest copy", got[2].Response.Content.Text)
	}
	one := got[3]
	if one.Request.PostData.Text != `{"q":1}` || one.Request.PostData.MimeType != "application/json" || one.Response.Content.Text != "one" ||
		one.Program != "node" || len(one.Request.QueryString) != 1 || one.Request.QueryString[0] != (harName{"a", "b"}) {
		t.Errorf("entry: %+v", one)
	}
	for q, want := range map[string]int{
		"": 6, "exe=node&match=contains": 5, "session=s-claude": 1, "host=api.example&exe=claude": 1,
		fmt.Sprintf("exe=node&from=%d&to=%d", ms(t0)+1, ms(t0)+2): 1,
	} {
		if n := len(getHAR(t, e, q)); n != want {
			t.Errorf("%q: %d entries, want %d", q, n, want)
		}
	}
	if code, body := e.do(t, "GET", "/v1/http/export?exe=nobody", nil); code != 404 || !strings.Contains(string(body), "nothing_to_export") {
		t.Errorf("no match: %d %s", code, body)
	}
}

// A compressed body that the decoder cuts is not shown as whole.
func TestHTTPExportMarksACutDecode(t *testing.T) {
	e := newEnv(t, nil)
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	_, _ = w.Write(bytes.Repeat([]byte("a"), 9<<20))
	_ = w.Close()
	gz := map[string][]string{"Content-Encoding": {"gzip"}}
	var small bytes.Buffer
	w = gzip.NewWriter(&small)
	_, _ = w.Write([]byte("whole"))
	_ = w.Close()
	if err := e.st.Write(&store.Batch{HTTP: []store.HTTPRow{
		exportRow(1, "node", "r1", &store.HTTPContent{RequestHeaders: gz, RequestBody: small.Bytes(), ResponseHeaders: gz, ResponseBody: small.Bytes()}),
		exportRow(2, "node", "r2", &store.HTTPContent{RequestHeaders: gz, RequestBody: z.Bytes(), ResponseHeaders: gz, ResponseBody: z.Bytes()}),
	}}); err != nil {
		t.Fatal(err)
	}
	got := getHAR(t, e, "")
	if p, r := got[0].Request.PostData, got[0].Response.Content; len(p.Text) != 8<<20 || !p.Truncated || len(r.Text) != 8<<20 || !r.Truncated {
		t.Errorf("cut: request %d bytes, _truncated %v; response %d bytes, _truncated %v", len(p.Text), p.Truncated, len(r.Text), r.Truncated)
	}
	if p, r := got[1].Request.PostData, got[1].Response.Content; p.Text != "whole" || p.Truncated || r.Text != "whole" || r.Truncated {
		t.Errorf("whole: %+v %+v", p, r)
	}
}

// The export needs the unlock, and AI requests never get it.
func TestHTTPExportIsGuarded(t *testing.T) {
	var locked atomic.Bool
	locked.Store(true)
	e := newEnv(t, func(c *Config) {
		c.Unlock = func(context.Context) error {
			if locked.Load() {
				return errors.New("user did not confirm")
			}
			return nil
		}
	})
	if err := e.st.Write(&store.Batch{HTTP: []store.HTTPRow{exportRow(1, "node", "r1", &store.HTTPContent{ResponseBody: []byte("secret")})}}); err != nil {
		t.Fatal(err)
	}
	if code, body := e.do(t, "GET", "/v1/http/export", nil); code != 403 || strings.Contains(string(body), "secret") {
		t.Fatalf("locked: %d %s", code, body)
	}
	locked.Store(false)
	st := e.st.Settings()
	st.AIAccess, st.AIContent = true, true
	if err := e.st.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "http://local/v1/http/export", nil)
	req.Header.Set(HeaderClient, "mcp")
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 403 {
		t.Fatalf("AI request: %d, want 403", resp.StatusCode)
	}
}
