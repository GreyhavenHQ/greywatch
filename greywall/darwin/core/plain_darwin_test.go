package main

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// plainFlow runs a whole flow (sniff, dial, relay) of signing id app to
// srv through connectAndRelay: the client side is the host's queue and its
// write hook. It returns what the client received once the flow closed.
func plainFlow(t *testing.T, srv *httptest.Server, requests ...string) string {
	return plainFlowSteps(t, srv, "", requests...)
}

// plainFlowSteps is plainFlow; each request after the first is sent once
// the client received wait.
func plainFlowSteps(t *testing.T, srv *httptest.Server, wait string, requests ...string) string {
	t.Helper()
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	signing := "com.example.plain"
	fs := newTestFlow(nil)
	fs.uid = localUID
	fs.pid, fs.pidVersion = 4343, 1
	fs.dstIP = host
	fs.dstPort, _ = strconv.Atoi(port)
	fs.setProfile(appProfile{SigningID: &signing}, "")
	var mu sync.Mutex
	var got bytes.Buffer
	closed := make(chan struct{})
	withHostHooks(t, func(_ uint64, data []byte) {
		mu.Lock()
		got.Write(data)
		mu.Unlock()
		if len(data) > 0 {
			select {
			case fs.writeDone <- struct{}{}:
			default:
			}
		}
	}, func(uint64) { close(closed) })
	flowsMu.Lock()
	flows[fs.id] = fs
	flowsMu.Unlock()
	go fs.connectAndRelay(nil)
	for i, r := range requests {
		if i > 0 && wait != "" {
			waitFor(t, "response", func() bool { mu.Lock(); defer mu.Unlock(); return strings.Contains(got.String(), wait) })
		}
		fs.outbound <- []byte(r)
	}
	<-closed
	<-fs.plain.Load().Done()
	mu.Lock()
	defer mu.Unlock()
	return got.String()
}

func plainTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "path=%s", r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	return srv
}

const plainReqs = "GET /a?k=1 HTTP/1.1\r\nHost: plain.test\r\nCookie: sid=1\r\n\r\n" +
	"POST /b HTTP/1.1\r\nHost: plain.test\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"

// A plain HTTP flow of a user with a local layer gives one local frame per
// request, marked plain, headers as sent, no bodies under the default
// profile (plain.test is not an AI host).
func TestPlainHTTPFramesDefaultProfile(t *testing.T) {
	resetHTTPTxnBuf()
	withLocalEngine(t)
	withLocalLayer(t)
	srv := plainTestServer(t)
	out := plainFlow(t, srv, plainReqs)
	if !strings.Contains(out, "path=/a") || !strings.Contains(out, "path=/b") {
		t.Fatalf("client got %q", out)
	}
	frames := drainHTTPFrames(t)
	if len(frames) != 2 {
		t.Fatalf("%d frames", len(frames))
	}
	for i, f := range frames {
		p := f.Payload
		if !p.Plain || f.Local == nil || f.Local.UID != localUID || f.Local.Profile != profile.DefaultID ||
			p.Host != "plain.test" || p.StatusCode != 200 || p.RequestBody != nil || p.ResponseBody != nil || p.Proto != "HTTP/1.1" || p.DestIP == "" {
			t.Fatalf("frame %d: %+v local %+v", i, f, f.Local)
		}
	}
	if frames[0].Payload.URI != "/a?k=1" || frames[0].Payload.RequestHeaders["Cookie"][0] != "[redacted:5]" || !frames[0].Payload.PlainSecret ||
		frames[1].Payload.Method != "POST" {
		t.Fatalf("frames %+v", frames)
	}
	if f := frames[0]; f.SessionID != sessionID(4343, 1) {
		t.Fatalf("session %q", f.SessionID)
	}
}

// A profile that wants the host's bodies gets them.
func TestPlainHTTPBodies(t *testing.T) {
	resetHTTPTxnBuf()
	withLocalEngine(t)
	f, err := profile.Parse([]byte(`{"version":1,"profiles":[{"id":"plainapp","rules":[{"signing_id":"com.example.plain"}],"capture_bodies":true,"body_hosts":["plain.test"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	l, err := profile.Compile(f, profile.Options{Home: "/Users/dev"})
	if err != nil {
		t.Fatal(err)
	}
	localLayers.Set(localUID, l)
	t.Cleanup(func() { localLayers.Set(localUID, nil) })
	plainFlow(t, plainTestServer(t), plainReqs)
	frames := drainHTTPFrames(t)
	if len(frames) != 2 {
		t.Fatalf("%d frames", len(frames))
	}
	if p := frames[1].Payload; string(p.RequestBody) != "{}" || string(p.ResponseBody) != "path=/b" || frames[1].Local.Profile != "plainapp" {
		t.Fatalf("bodies %q / %q local %+v", p.RequestBody, p.ResponseBody, frames[1].Local)
	}
}

// Without a local layer nothing is read and no frame is made.
func TestPlainHTTPNoLayerNoFrames(t *testing.T) {
	resetHTTPTxnBuf()
	withLocalEngine(t)
	srv := plainTestServer(t)
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	signing := "com.example.plain"
	fs := newTestFlow(nil)
	fs.uid = localUID
	fs.dstIP = host
	fs.dstPort, _ = strconv.Atoi(port)
	fs.setProfile(appProfile{SigningID: &signing}, "")
	closed := make(chan struct{})
	withHostHooks(t, func(_ uint64, data []byte) {
		if len(data) > 0 {
			select {
			case fs.writeDone <- struct{}{}:
			default:
			}
		}
	}, func(uint64) { close(closed) })
	go fs.connectAndRelay(nil)
	fs.outbound <- []byte(plainReqs)
	<-closed
	if fs.plain.Load() != nil {
		t.Fatal("reader started without a local layer")
	}
	if frames := drainHTTPFrames(t); len(frames) != 0 {
		t.Fatalf("%d frames", len(frames))
	}
}

// Bytes that stop being HTTP stop the reader (audited), not the relay.
func TestPlainHTTPStopAudited(t *testing.T) {
	resetHTTPTxnBuf()
	auditBuf.Drain()
	withLocalEngine(t)
	withLocalLayer(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		buf := make([]byte, 64)
		n, _ := brw.Read(buf)
		_, _ = conn.Write(buf[:n])
	}))
	t.Cleanup(srv.Close)
	out := plainFlowSteps(t, srv, "ok", "GET / HTTP/1.1\r\nHost: plain.test\r\n\r\n", "\x00\x01not http\r\n")
	if !strings.Contains(out, "not http") {
		t.Fatalf("relay after the stop: %q", out)
	}
	if frames := drainHTTPFrames(t); len(frames) != 1 {
		t.Fatalf("%d frames", len(frames))
	}
	var found bool
	for _, e := range drainAuditEvents(t) {
		if e.Reason == audit.PlainHTTPStopped && e.Host == "plain.test" && strings.HasPrefix(e.Detail, "malformed") {
			found = true
		}
	}
	if !found {
		t.Fatal("no plain_http_stopped audit")
	}
}
