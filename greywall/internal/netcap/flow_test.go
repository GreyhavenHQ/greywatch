package netcap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/attribution"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/mitm"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// selfResolver attributes every flow to this test process.
type selfResolver struct{}

func (selfResolver) Lookup(_, _ netip.AddrPort) (attribution.Result, bool) {
	return attribution.Result{PID: os.Getpid()}, true
}
func (selfResolver) Name() string { return "self" }

// noResolver attributes nothing (only a Hint owner can).
type noResolver struct{}

func (noResolver) Lookup(_, _ netip.AddrPort) (attribution.Result, bool) {
	return attribution.Result{}, false
}
func (noResolver) Name() string { return "none" }

// selfPath is the test process's identity path: a fixed, canonical rule path
// on every platform.
const selfPath = "/opt/greywatch-test/selftest"

// selfProcs identifies only this test process, by selfPath, with
// a fixed start time; the platform packages test their real process layers.
type selfProcs struct{}

const selfStart = 1000

func (selfProcs) Stat(pid int) (uint64, error) {
	if pid != os.Getpid() {
		return 0, os.ErrNotExist
	}
	return selfStart, nil
}

func (selfProcs) SessionID(pid int, start uint64) string { return fmt.Sprintf("%d-%d", pid, start) }

func (selfProcs) StartedAfter(uint64, time.Time) bool { return false }

func (selfProcs) Resolve(pid int) (engine.Identity, bool) {
	if pid != os.Getpid() {
		return engine.Identity{}, false
	}
	return engine.Identity{Path: selfPath, CDHash: "cd-self"}, true
}

type recSink struct {
	mu   sync.Mutex
	net  []endpointwire.NetEventFrame
	http []endpointwire.HTTPTxnFrame
}

func (s *recSink) NetEvent(f endpointwire.NetEventFrame) {
	s.mu.Lock()
	s.net = append(s.net, f)
	s.mu.Unlock()
}

func (s *recSink) HTTPTxn(f endpointwire.HTTPTxnFrame) {
	s.mu.Lock()
	s.http = append(s.http, f)
	s.mu.Unlock()
}

// intercept simulates the nftables redirect: the returned dial function opens
// a client socket to a local acceptor whose accepted side is fed to
// ServeConn with the requested original destination.
func intercept(t *testing.T, c *Capture) func(dst string) net.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	pending := make(chan netip.AddrPort, 8)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			dst := <-pending
			go c.ServeConn(conn, dst)
		}
	}()
	return func(dst string) net.Conn {
		pending <- netip.MustParseAddrPort(dst)
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
}

// selfProfile is a local layer file with one profile, "self", that matches
// this test process by selfPath; extra is more profile JSON (",\"k\":v").
func selfProfile(extra string) string {
	return fmt.Sprintf(`{"version":1,"profiles":[{"id":"self","rules":[{"path":%q}]%s}]}`, selfPath, extra)
}

// compileLayer compiles a local layer file; "default" is the built-in
// default profile alone.
func compileLayer(t *testing.T, layerJSON string) *profile.Layer {
	t.Helper()
	var f *profile.File
	if layerJSON != "default" {
		var err error
		if f, err = profile.Parse([]byte(layerJSON)); err != nil {
			t.Fatal(err)
		}
	}
	l, err := profile.Compile(f, profile.Options{Home: "/nonexistent"})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// useLayer gives every owner the local layer compiled from layerJSON.
func useLayer(t *testing.T, c *Capture, layerJSON string) {
	t.Helper()
	l := compileLayer(t, layerJSON)
	c.SetLocalLayers(func(uint32) *profile.Layer { return l })
}

func newCapture(t *testing.T, sink Sink) *Capture {
	t.Helper()
	c, err := New(Options{ProxyPort: 1}, selfResolver{}, selfProcs{}, nil, sink)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPassthroughHTTP(t *testing.T) {
	sink := &recSink{}
	c := newCapture(t, sink)
	useLayer(t, c, selfProfile(""))
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello %s", r.Host)
	}))
	defer upstream.Close()

	dial := intercept(t, c)
	conn := dial(upstream.Listener.Addr().String())
	fmt.Fprintf(conn, "GET /x HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
	body, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close() // the flow ends (and reports) once the client side is gone
	if want := "hello example.test"; !contains(string(body), want) {
		t.Fatalf("body %q lacks %q", body, want)
	}
	if runtime.GOOS != "linux" {
		t.Skip("attribution assertions need /proc")
	}
	waitFor(t, func() bool { sink.mu.Lock(); defer sink.mu.Unlock(); return len(sink.net) >= 1 })
	sink.mu.Lock()
	defer sink.mu.Unlock()
	ev := sink.net[0]
	if ev.Local == nil || ev.Local.Profile != "self" || ev.Local.Result != "" || ev.Payload.Domain != "example.test" || ev.Payload.Protocol != "tcp" || ev.Payload.Result != "observe" {
		t.Fatalf("net event %+v local %+v", ev, ev.Local)
	}
	if ev.Payload.BytesIn == 0 || ev.Payload.BytesOut == 0 {
		t.Fatalf("byte counts not accounted: %+v", ev.Payload)
	}
	if ev.SessionID == "" {
		t.Fatal("net event must carry the flow session id")
	}
	if len(sink.net) != 1 {
		t.Fatalf("%d net events for one flow, want 1", len(sink.net))
	}
}

func TestMITMCapturesTransaction(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	sink := &recSink{}
	c := newCapture(t, sink)
	useLayer(t, c, selfProfile(`,"capture_bodies":true,"body_hosts":["example.com"]`))
	certPEM, keyPEM, err := mitm.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"path":%q}`, r.URL.Path)
	}))
	defer upstream.Close()
	// The engine dials the real upstream and verifies it; the httptest cert is
	// self-signed, so enable MITM with it as the upstream root (EnableMITM is
	// idempotent per CA, so this must be the first enable).
	c.SetMITMCA(certPEM, keyPEM)
	pool := x509.NewCertPool()
	pool.AddCert(upstream.Certificate())
	if err := c.eng.EnableMITM(certPEM, keyPEM, pool); err != nil {
		t.Fatal(err)
	}
	c.mitmAllowed.Store(true)
	if !c.MITMRunning() {
		t.Fatal("mitm should be running")
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("bad CA pem")
	}
	dial := intercept(t, c)
	raw := dial(upstream.Listener.Addr().String())
	tconn := tls.Client(raw, &tls.Config{ServerName: "example.com", RootCAs: roots, MinVersion: tls.VersionTLS12})
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("handshake through mitm: %v", err)
	}
	// The forged leaf must be issued by our CA, not the upstream's.
	if issuer := tconn.ConnectionState().PeerCertificates[0].Issuer.CommonName; issuer != mitm.CommonName {
		t.Fatalf("leaf issuer %q, want %q", issuer, mitm.CommonName)
	}
	fmt.Fprintf(tconn, "GET /secret/path HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	body, _ := io.ReadAll(tconn)
	if !contains(string(body), `"/secret/path"`) {
		t.Fatalf("response %q", body)
	}
	tconn.Close()
	waitFor(t, func() bool { sink.mu.Lock(); defer sink.mu.Unlock(); return len(sink.http) >= 1 })
	sink.mu.Lock()
	defer sink.mu.Unlock()
	tx := sink.http[0]
	if tx.Local == nil || tx.Local.Profile != "self" || tx.Payload.Host != "example.com" || tx.Payload.URI != "/secret/path" || tx.Payload.StatusCode != 200 {
		b, _ := json.Marshal(tx)
		t.Fatalf("txn %s", b)
	}
	if tx.SessionID == "" {
		t.Fatal("transaction must carry the flow session id")
	}
}

func TestDenyRefusesFlow(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	sink := &recSink{}
	c := newCapture(t, sink)
	useLayer(t, c, selfProfile(`,"enforcement_mode":"enforce","default_action":"deny"`))
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "should not be reached") }))
	defer upstream.Close()
	dial := intercept(t, c)
	conn := dial(upstream.Listener.Addr().String())
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n")
	body, _ := io.ReadAll(conn)
	if len(body) != 0 {
		t.Fatalf("denied flow relayed data: %q", body)
	}
	waitFor(t, func() bool { sink.mu.Lock(); defer sink.mu.Unlock(); return len(sink.net) >= 1 })
	sink.mu.Lock()
	defer sink.mu.Unlock()
	ev := sink.net[0]
	if ev.Local == nil || ev.Local.Result != "deny" || ev.Local.Rule != "local:self/default" || ev.Payload.Domain != "blocked.test" {
		t.Fatalf("net event %+v local %+v, want a local deny", ev.Payload, ev.Local)
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0) }

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

// The owner the redirect recorded is used before the resolver, and rejected
// when its start time says the pid was reused.
func TestRedirectOwnerHint(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	defer upstream.Close()
	dst := netip.MustParseAddrPort(upstream.Listener.Addr().String())

	for _, tc := range []struct {
		name       string
		start      uint64
		attributed bool
	}{
		{"matching start time", selfStart, true},
		{"unknown start time", 0, true},
		{"reused pid", selfStart + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recSink{}
			c, err := New(Options{ProxyPort: 1}, noResolver{}, selfProcs{}, nil, sink)
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				server, err := ln.Accept()
				if err != nil {
					return
				}
				c.Serve(server, netip.MustParseAddrPort(server.RemoteAddr().String()), dst,
					Hint{Owner: attribution.Result{PID: os.Getpid(), StartTime: tc.start}, OwnerKnown: true})
			}()
			client, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(client, "GET / HTTP/1.1\r\nHost: hint.test\r\nConnection: close\r\n\r\n")
			_, _ = io.ReadAll(client)
			client.Close()
			<-done
			if got := c.stats.attributed.Load() == 1; got != tc.attributed {
				t.Fatalf("attributed=%v want %v (unattributed=%d)", got, tc.attributed, c.stats.unattributed.Load())
			}
		})
	}
}

// The hint's dial-context decorator reaches the engine's upstream dial.
func TestHintDecoratesDialContext(t *testing.T) {
	type key struct{}
	var seen atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	defer upstream.Close()
	c, err := New(Options{ProxyPort: 1, Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if ctx.Value(key{}) == "decorated" {
			seen.Store(true)
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}, selfResolver{}, selfProcs{}, nil, &recSink{})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		server, err := ln.Accept()
		if err != nil {
			return
		}
		c.Serve(server, netip.MustParseAddrPort(server.RemoteAddr().String()), netip.MustParseAddrPort(upstream.Listener.Addr().String()),
			Hint{DialContext: func(ctx context.Context) context.Context { return context.WithValue(ctx, key{}, "decorated") }})
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(client, "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
	body, _ := io.ReadAll(client)
	client.Close()
	if !contains(string(body), "ok") || !seen.Load() {
		t.Fatalf("body %q, decorated dial %v", body, seen.Load())
	}
}

// A connection accepted after Stop is closed at once instead of running a
// flow nothing will ever stop.
func TestServeAfterStopIsRefused(t *testing.T) {
	c := newCapture(t, &recSink{})
	c.Stop()
	client, peer := net.Pipe()
	defer peer.Close()
	done := make(chan struct{})
	go func() {
		c.ServeConn(&pipeAddrConn{client}, netip.MustParseAddrPort("192.0.2.1:443"))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ServeConn after Stop did not return")
	}
	if n := c.OpenFlows(); n != 0 {
		t.Fatalf("%d flows registered after Stop", n)
	}
	if _, err := peer.Write([]byte("x")); err == nil {
		t.Fatal("client connection left open")
	}
}

// pipeAddrConn gives a net.Pipe end the TCP addresses ServeConn parses.
type pipeAddrConn struct{ net.Conn }

func (pipeAddrConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}
}

// A ClientHello or HTTP request line cut short at the sniff deadline keeps its
// protocol (tls / http without a host); only bytes that look like neither are
// "other".
func TestCollectSniffKeepsProtocolAtDeadline(t *testing.T) {
	for _, c := range []struct {
		name     string
		bytes    []byte
		want     string
		complete bool // "other" is decided at once; a cut tls / http isn't
	}{
		// A handshake record announcing 512 bytes, cut after the ClientHello header.
		{"partial ClientHello", []byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03}, "tls", false},
		{"partial HTTP request line", []byte("GET /index.ht"), "http", false},
		{"other bytes", []byte("SSH-2.0-OpenSSH"), "other", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			go func() { _, _ = client.Write(c.bytes) }() // then stalls past the deadline
			f := &flow{client: server}
			host, proto, complete := f.collectSniff()
			if host != "" || proto != c.want || complete != c.complete {
				t.Fatalf("host=%q proto=%q complete=%v, want proto %q complete=%v", host, proto, complete, c.want, c.complete)
			}
		})
	}
}

// An incomplete ClientHello is never intercepted: its server name is
// unknown, and an empty one would pass the bypass list and the profile's
// hosts (a cert-pinned bypass host would get a forged certificate).
func TestShouldMITMNeedsCompleteClientHello(t *testing.T) {
	c := newCapture(t, &recSink{})
	l := compileLayer(t, selfProfile(`,"capture_bodies":true,"exclude_hosts":["excluded.test"]`))
	certPEM, keyPEM, err := mitm.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	c.SetMITMCA(certPEM, keyPEM)
	if err := c.eng.EnableMITM(certPEM, keyPEM, nil); err != nil {
		t.Fatal(err)
	}
	c.mitmAllowed.Store(true)
	if !c.MITMRunning() {
		t.Fatal("mitm should be running")
	}
	c.bypass.Store(mitm.NewBypassList([]string{"pinned.test"}))
	f := &flow{c: c, done: make(chan struct{})}
	id := engine.Identity{Path: selfPath, CDHash: "cd-self"}
	for _, tc := range []struct {
		name     string
		host     string
		complete bool
		want     bool
	}{
		{"complete, host with bodies", "api.test", true, true},
		{"complete, bypassed host", "pinned.test", true, false},
		{"complete, excluded host", "excluded.test", true, false},
		{"incomplete ClientHello", "", false, false},
	} {
		if got := f.shouldMITM(id, true, tc.host, "tls", tc.complete, l.Flow(id, tc.host)); got != tc.want {
			t.Errorf("%s: shouldMITM=%v, want %v", tc.name, got, tc.want)
		}
	}
}
