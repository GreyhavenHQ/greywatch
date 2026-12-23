package sniffing

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	tls_util "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/util/tls"
	xrecorder "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/recorder"
)

// startTLSClientTCP is startTLSClient over a real loopback TCP connection:
// a close with unread received data sends a TCP reset there, which
// net.Pipe does not show.
func startTLSClientTCP(t *testing.T, serverName string, rootCAs *x509.CertPool) (serverSide net.Conn, client *tls.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
		close(accepted)
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	if server == nil {
		t.Fatal("accept failed")
	}
	return server, tls.Client(raw, &tls.Config{ServerName: serverName, RootCAs: rootCAs})
}

// A request that the hold hook denies gets the 403 with
// X-Greywatch-Blocked, also when it has a body the proxy did not read. The
// 403 is written, the rest of the body is read and dropped (bounded), and
// only then the connection closes; a close with the body unread reset the
// connection and the client lost the 403.
func TestHoldDenyWithBodyGets403(t *testing.T) {
	origHoldHook := GlobalHTTPRequestHoldHook
	GlobalHTTPRequestHoldHook = func(context.Context, HTTPRequestHoldInfo) error { return errors.New("denied") }
	defer func() { GlobalHTTPRequestHoldHook = origHoldHook }()
	denyWithBody(t, "policy")
}

// The middleware deny path has the same shape (no hook sets it today). A
// hold hook that allows is set too, as in every greywatch build: it selects
// the deferred TLS path (without one the sniffer takes another path).
func TestMiddlewareDenyWithBodyGets403(t *testing.T) {
	origHoldHook := GlobalHTTPRequestHoldHook
	GlobalHTTPRequestHoldHook = func(context.Context, HTTPRequestHoldInfo) error { return nil }
	defer func() { GlobalHTTPRequestHoldHook = origHoldHook }()
	origMW := GlobalMitmRequestMiddlewareHook
	GlobalMitmRequestMiddlewareHook = func(context.Context, *http.Request, string) error { return errors.New("denied") }
	defer func() { GlobalMitmRequestMiddlewareHook = origMW }()
	denyWithBody(t, "")
}

// denyWithBody sends POSTs of several body sizes that a hook denies and
// checks each gets the 403 (with X-Greywatch-Blocked: blocked, when set)
// and that none reached the upstream.
func denyWithBody(t *testing.T, blocked string) {
	t.Helper()

	ca, caKey := generateTestCA(t)
	caPool := x509.NewCertPool()
	caPool.AddCert(ca)
	upstreamCert, err := tls_util.GenerateCertificate("example.com", 24*time.Hour, ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	var reached sync.Mutex
	reachedN := 0
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Lock()
		reachedN++
		reached.Unlock()
	}))
	upstream.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{upstreamCert.Cert.Raw}, PrivateKey: upstreamCert.Key}}}
	upstream.StartTLS()
	defer upstream.Close()
	for _, size := range []int{0, 16 << 10, 1 << 20, 32 << 20} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			for run := range 5 {
				s := newTestSniffer(ca, caKey)
				serverSide, client := startTLSClientTCP(t, "example.com", caPool)
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				var wg sync.WaitGroup
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer serverSide.Close() // as the handler does when HandleTLS returns
					_ = s.HandleTLS(ctx, "tcp", serverSide,
						WithDial(func(ctx context.Context, network, address string) (net.Conn, error) {
							return net.Dial("tcp", upstream.Listener.Addr().String())
						}),
						WithRecorderObject(&xrecorder.HandlerRecorderObject{Host: "example.com:443"}),
						WithLog(testLog),
					)
				}()
				if err := client.Handshake(); err != nil {
					t.Fatalf("handshake: %v", err)
				}
				req, _ := http.NewRequest("POST", "https://example.com/upload", bytes.NewReader(make([]byte, size)))
				go func() { _ = req.Write(client) }() // may fail once the proxy closes
				_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
				resp, err := http.ReadResponse(bufio.NewReader(client), req)
				if err != nil {
					t.Fatalf("run %d: no response: %v", run, err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Greywatch-Blocked") != blocked {
					t.Fatalf("run %d: status %d, X-Greywatch-Blocked %q", run, resp.StatusCode, resp.Header.Get("X-Greywatch-Blocked"))
				}
				client.Close()
				cancel()
				wg.Wait()
			}
		})
	}
	reached.Lock()
	defer reached.Unlock()
	if reachedN != 0 {
		t.Fatalf("%d denied requests reached the upstream", reachedN)
	}
}
