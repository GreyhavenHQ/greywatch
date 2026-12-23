package netcap

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
)

// plainServer answers every request with its path as text.
func plainServer(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Set-Cookie", "sid=1")
		if r.URL.Path == "/chunked" {
			w.(http.Flusher).Flush() // no Content-Length: chunked
		}
		_, _ = fmt.Fprintf(w, "path=%s", r.URL.Path)
	}))
	t.Cleanup(s.Close)
	return s
}

// keepAlive sends two requests on one connection and reads both answers.
func keepAlive(t *testing.T, c *Capture, addr string) {
	t.Helper()
	conn := intercept(t, c)(addr)
	defer func() { _ = conn.Close() }()
	br := bufio.NewReader(conn)
	_, _ = fmt.Fprintf(conn, "GET /one?token=abc HTTP/1.1\r\nHost: plain.test\r\nAuthorization: Basic dTpw\r\n\r\n")
	for i, path := range []string{"/one", "/chunked"} {
		if i == 1 {
			_, _ = fmt.Fprintf(conn, "POST /chunked HTTP/1.1\r\nHost: plain.test\r\nContent-Type: application/json\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"a\":1}")
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) != "path="+path {
			t.Fatalf("response %q", body)
		}
	}
}

// A passthrough plain HTTP flow gives one local HTTP frame per request,
// marked plain, with the headers as sent; bodies only where the profile
// wants them.
func TestPlainHTTPFrames(t *testing.T) {
	srv := plainServer(t)
	addr := srv.Listener.Addr().String()
	for _, tc := range []struct {
		name, layer string
		bodies      bool
	}{
		{"default profile: no bodies", "default", false},
		{"bodies for the host", fmt.Sprintf(`{"version":1,"profiles":[{"id":"self","rules":[{"path":%q}],"capture_bodies":true,"body_hosts":["plain.test"]}]}`, selfPath), true},
		{"bodies for another host", fmt.Sprintf(`{"version":1,"profiles":[{"id":"self","rules":[{"path":%q}],"capture_bodies":true,"body_hosts":["other.test"]}]}`, selfPath), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recSink{}
			c := localCapture(t, sink, tc.layer)
			keepAlive(t, c, addr)
			waitFor(t, func() bool { sink.mu.Lock(); defer sink.mu.Unlock(); return len(sink.http) >= 2 })
			sink.mu.Lock()
			defer sink.mu.Unlock()
			if len(sink.http) != 2 {
				t.Fatalf("%d frames", len(sink.http))
			}
			for i, fr := range sink.http {
				p := fr.Payload
				if !p.Plain || fr.Local == nil || fr.Local.UID != uint32(os.Getuid()) || p.StatusCode != 200 || p.Host != "plain.test" || p.RequestID == "" || p.DestPort == 0 || p.Proto != "HTTP/1.1" {
					t.Fatalf("frame %d: %+v local %+v", i, fr, fr.Local)
				}
				if p.ResponseHeaders["Set-Cookie"] == nil {
					t.Fatalf("frame %d response headers %v", i, p.ResponseHeaders)
				}
				if (p.ResponseBody != nil) != tc.bodies {
					t.Fatalf("frame %d bodies %q / %q, want bodies=%v", i, p.RequestBody, p.ResponseBody, tc.bodies)
				}
			}
			first, second := sink.http[0].Payload, sink.http[1].Payload
			// Redacted where the frame is built; the flag says a credential was sent.
			if first.URI != "/one?token=[redacted:3]" || first.RequestHeaders["Authorization"][0] != "[redacted:10]" || !first.PlainSecret ||
				second.Method != "POST" || second.URI != "/chunked" || second.PlainSecret {
				t.Fatalf("frames %+v / %+v", first, second)
			}
			if tc.bodies && (string(second.RequestBody) != `{"a":1}` || string(second.ResponseBody) != "path=/chunked") {
				t.Fatalf("bodies %q / %q", second.RequestBody, second.ResponseBody)
			}
		})
	}
	// Without a local layer the flow has no owner store: nothing.
	sink := &recSink{}
	c := localCapture(t, sink, "")
	keepAlive(t, c, addr)
	waitQuiet()
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.http) != 0 {
		t.Fatalf("no layer: %d frames", len(sink.http))
	}
}

// Bytes that stop being HTTP stop the reader (audited), not the relay.
func TestPlainHTTPStopsOnGarbage(t *testing.T) {
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hj, _ := w.(http.Hijacker)
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		// Then echo whatever the client sends, as a non-HTTP protocol.
		buf := make([]byte, 64)
		n, _ := brw.Read(buf)
		_, _ = conn.Write(buf[:n])
	}))
	defer echo.Close()
	sink := &recSink{}
	c := localCapture(t, sink, "default")
	var mu sync.Mutex
	var audits []audit.Event
	c.SetLocalAudit(func(_ uint32, e audit.Event) { mu.Lock(); audits = append(audits, e); mu.Unlock() })
	conn := intercept(t, c)(echo.Listener.Addr().String())
	defer func() { _ = conn.Close() }()
	br := bufio.NewReader(conn)
	_, _ = fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: plain.test\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(io.LimitReader(resp.Body, 2))
	_, _ = fmt.Fprint(conn, "\x00\x01not http\r\n")
	got := make([]byte, 12)
	if _, err := io.ReadFull(br, got); err != nil || !strings.Contains(string(got), "not http") {
		t.Fatalf("relay after the stop: %q %v", got, err)
	}
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, e := range audits {
			if e.Reason == audit.PlainHTTPStopped && strings.HasPrefix(e.Detail, "malformed") && e.Host == "plain.test" {
				return true
			}
		}
		return false
	})
	waitFor(t, func() bool { sink.mu.Lock(); defer sink.mu.Unlock(); return len(sink.http) == 1 })
}
