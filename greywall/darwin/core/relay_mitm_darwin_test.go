package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

func strptr(s string) *string { return &s }

func withEngine(t *testing.T, e *engine.Engine) {
	t.Helper()
	orig := proxyEngine
	proxyEngine = e
	t.Cleanup(func() { proxyEngine = orig })
}

// mustEngine builds an engine, optionally MITM-enabled.
func mustEngine(t *testing.T, mitm bool, opts ...func(*engine.Config)) *engine.Engine {
	t.Helper()
	var cfg engine.Config
	if mitm {
		_, _, caCertPEM, caKeyPEM := genCA(t)
		cfg.MITMCACertPEM, cfg.MITMCAKeyPEM = caCertPEM, caKeyPEM
	}
	for _, o := range opts {
		o(&cfg)
	}
	e, err := engine.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// curlProfile is a profile file with the default profile off and one "curl"
// profile for /usr/bin/* with the given extra fields.
func curlProfile(fields string) string {
	return `{"version":1,"default_profile":{"disabled":true},"profiles":[{"id":"curl","rules":[{"path":"/usr/bin/*"}]` + fields + `}]}`
}

func TestShouldMITM(t *testing.T) {
	bodies := curlProfile(`,"capture_bodies":true`)
	// Scoped to *.claude.ai minus telemetry.claude.ai.
	filtered := curlProfile(`,"capture_bodies":true,"monitor_hosts":["*.claude.ai"],"exclude_hosts":["telemetry.claude.ai"]`)
	// Reports every host, wants the bodies of one.
	bodyHosts := curlProfile(`,"capture_bodies":true,"body_hosts":["api.claude.ai"]`)
	// Metadata only: no bodies, no rules.
	metadata := curlProfile(``)
	// No bodies, but a request rule (shadow / enforce) needs the decrypted request.
	shadowReq := curlProfile(`,"enforcement_mode":"shadow","access_rules":[{"action":"deny","hosts":["x.com"],"methods":["POST"]}]`)
	enforceReq := curlProfile(`,"enforcement_mode":"enforce","access_rules":[{"action":"deny","hosts":["x.com"],"methods":["POST"]}]`)
	const defaultOnly = `{"version":1}`
	inProfile := appProfile{Path: strptr("/usr/bin/curl")}
	other := appProfile{Path: strptr("/opt/app")}

	cases := []struct {
		name    string
		engine  *engine.Engine
		layer   string // "" = the user has no local layer
		profile appProfile
		host    string
		proto   string
		want    bool
	}{
		{"bodies wanted tls with mitm", mustEngine(t, true), bodies, inProfile, "x.com", "tls", true},
		{"program outside the profile", mustEngine(t, true), bodies, other, "x.com", "tls", false},
		{"no local layer", mustEngine(t, true), "", inProfile, "x.com", "tls", false},
		{"bodies wanted but http", mustEngine(t, true), bodies, inProfile, "x.com", "http", false},
		{"bodies wanted tls but mitm off", mustEngine(t, false), bodies, inProfile, "x.com", "tls", false},
		{"nil engine", nil, bodies, inProfile, "x.com", "tls", false},
		{"host in allowlist intercepted", mustEngine(t, true), filtered, inProfile, "api.claude.ai", "tls", true},
		{"host outside allowlist passthrough", mustEngine(t, true), filtered, inProfile, "x.com", "tls", false},
		{"excluded host passthrough", mustEngine(t, true), filtered, inProfile, "telemetry.claude.ai", "tls", false},
		{"body host intercepted", mustEngine(t, true), bodyHosts, inProfile, "api.claude.ai", "tls", true},
		{"host outside body hosts passthrough", mustEngine(t, true), bodyHosts, inProfile, "x.com", "tls", false},
		{"metadata-only profile passthrough", mustEngine(t, true), metadata, inProfile, "x.com", "tls", false},
		{"shadow request rule intercepted", mustEngine(t, true), shadowReq, inProfile, "x.com", "tls", true},
		{"enforce request rule intercepted", mustEngine(t, true), enforceReq, inProfile, "x.com", "tls", true},
		{"default profile AI host intercepted", mustEngine(t, true), defaultOnly, other, "api.anthropic.com", "tls", true},
		{"default profile other host passthrough", mustEngine(t, true), defaultOnly, other, "x.com", "tls", false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withEngine(t, c.engine)
			if c.layer != "" {
				withLayerJSON(t, c.layer)
			}
			fs := newTestFlow(nil)
			fs.uid = localUID
			fs.pid, fs.pidVersion = 4242, 7
			fs.setProfile(c.profile, "cd")
			close(fs.identityDone) // identity already resolved
			fs.resolveLocal(c.host)
			defer fs.releaseLocalSession()
			if got := fs.shouldMITM(c.host, c.proto); got != c.want {
				t.Fatalf("shouldMITM = %v, want %v", got, c.want)
			}
		})
	}
}

// waitIdentity reports false (and blocks for the deadline) when identity never
// resolves, true as soon as it does.
func TestWaitIdentityDeadline(t *testing.T) {
	fs := newTestFlow(nil)
	start := time.Now()
	if fs.waitIdentity(30 * time.Millisecond) {
		t.Fatal("waitIdentity returned true without identity resolving")
	}
	if elapsed := time.Since(start); elapsed < 25*time.Millisecond {
		t.Fatalf("waitIdentity returned too early: %v", elapsed)
	}

	fs2 := newTestFlow(nil)
	close(fs2.identityDone)
	if !fs2.waitIdentity(time.Second) {
		t.Fatal("waitIdentity returned false after identity resolved")
	}
}

// Full path: connectAndRelay sniffs TLS, gates on the identity's local
// profile, and intercepts the flow end-to-end, emitting a full-URL
// transaction and its tagged HTTP frame.
func TestConnectAndRelayMITMsProfileFlow(t *testing.T) {
	const sni = "svc.test.internal"

	mitmCACert, _, caCertPEM, caKeyPEM := genCA(t)
	upCACert, upCAKey, _, _ := genCA(t)
	upHost, upPort := upstreamTLS(t, genLeaf(t, upCACert, upCAKey, sni))
	upRoots := x509.NewCertPool()
	upRoots.AddCert(upCACert)

	var (
		mu sync.Mutex
		tx []engine.Transaction
	)
	e, err := engine.New(engine.Config{
		MITMCACertPEM:       caCertPEM,
		MITMCAKeyPEM:        caKeyPEM,
		MITMUpstreamRootCAs: upRoots,
		OnTransaction: func(t engine.Transaction) {
			// The frame first: the test reads the frames as soon as it
			// sees the transaction.
			onTransaction(t)
			mu.Lock()
			tx = append(tx, t)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	withEngine(t, e)
	withLayerJSON(t, curlProfile(`,"capture_bodies":true`))
	resetHTTPTxnBuf()

	fs := newTestFlow(nil)
	fs.uid = localUID
	fs.pid, fs.pidVersion = 4243, 3
	fs.dstIP, fs.dstPort = upHost, upPort
	fs.setProfile(appProfile{Path: strptr("/usr/bin/curl")}, "cd")

	// Bridge a real tls.Client to the flow through the host callbacks.
	clientLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientLn.Close() })
	svcCh := make(chan net.Conn, 1)
	go func() {
		if c, err := clientLn.Accept(); err == nil {
			svcCh <- c
		}
	}()
	raw, err := net.Dial("tcp", clientLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	svc := <-svcCh
	defer svc.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := svc.Read(buf)
			if n > 0 {
				select {
				case fs.outbound <- append([]byte(nil), buf[:n]...):
				case <-fs.done:
					return
				}
			}
			if err != nil {
				fs.clientDoneOnce.Do(func() { close(fs.clientDone) })
				return
			}
		}
	}()
	withHostHooks(t, func(id uint64, data []byte) {
		if data == nil {
			if cw, ok := svc.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			return
		}
		_, _ = svc.Write(data)
		go func() {
			select {
			case fs.writeDone <- struct{}{}:
			case <-fs.done:
			}
		}()
	}, func(uint64) { _ = svc.Close() })

	// Empty token: resolveIdentityAsync closes identityDone without overwriting
	// the pre-set profile.
	relayDone := make(chan struct{})
	go func() { fs.connectAndRelay(nil); close(relayDone) }()
	// Wait for the goroutine (including its deferred closeAndNotify, which reads
	// the global host hooks) to fully return before t.Cleanup restores them.
	t.Cleanup(func() {
		select {
		case <-relayDone:
		case <-time.After(2 * time.Second):
			t.Error("connectAndRelay goroutine did not return")
		}
	})

	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(mitmCACert)
	tconn := tls.Client(raw, &tls.Config{ServerName: sni, RootCAs: clientRoots})
	_ = tconn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("client handshake (not intercepted?): %v", err)
	}
	if _, err := io.WriteString(tconn, "GET /hello HTTP/1.1\r\nHost: "+sni+"\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tconn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hi" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(tx)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tx) != 1 {
		t.Fatalf("got %d transactions, want 1: %+v", len(tx), tx)
	}
	if got := tx[0]; got.Host != sni || got.SessionID != sessionID(fs.pid, fs.pidVersion) || !strings.Contains(got.URI, "/hello") {
		t.Fatalf("transaction = %+v", got)
	}
	frames := drainHTTPFrames(t)
	if len(frames) != 1 {
		t.Fatalf("got %d HTTP frames, want 1", len(frames))
	}
	if l := frames[0].Local; l == nil || l.Profile != "curl" || l.UID != localUID || l.ExePath != "/usr/bin/curl" {
		t.Fatalf("local tag = %+v, want profile curl of uid %d", l, localUID)
	}
	if p := frames[0].Payload; p.Host != sni || !strings.Contains(p.URI, "/hello") || p.StatusCode != 200 {
		t.Fatalf("frame payload = %+v", p)
	}
}
