package sniffing

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	tls_util "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/util/tls"
	xrecorder "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/recorder"
)

// handshakeSNI runs one client handshake with the given SNI through the
// sniffer's deferred path (a hold hook is set, as in every greywatch
// build), so its GetCertificate forges and caches a leaf.
func handshakeSNI(t *testing.T, s *Sniffer, upstream string, sni string) error {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.HandleTLS(ctx, "tcp", serverConn,
			WithDial(func(ctx context.Context, network, address string) (net.Conn, error) {
				return net.Dial("tcp", upstream)
			}),
			WithRecorderObject(&xrecorder.HandlerRecorderObject{Host: "example.com:443"}),
			WithLog(testLog))
		_ = serverConn.Close()
	}()
	c := tls.Client(clientConn, &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	err := c.Handshake()
	_ = c.Close()
	<-done
	return err
}

// The cache key is the client's raw SNI, but the name
// check ran on the name with its ":port" removed, so "host:<garbage>"
// passed and was cached under its full length.
func TestLeafCacheKeyLength(t *testing.T) {
	origHold := GlobalHTTPRequestHoldHook
	GlobalHTTPRequestHoldHook = func(context.Context, HTTPRequestHoldInfo) error { return nil }
	defer func() { GlobalHTTPRequestHoldHook = origHold }()
	ca, caKey := generateTestCA(t)
	s := newTestSniffer(ca, caKey)
	upCert, err := tls_util.GenerateCertificate("api.example.test", 24*time.Hour, ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{upCert.Cert.Raw}, PrivateKey: upCert.Key}}}
	up.StartTLS()
	defer up.Close()
	upstream := up.Listener.Addr().String()

	long := "a.example:" + strings.Repeat("x", 12000)
	_ = handshakeSNI(t, s, upstream, long)
	if _, err := s.CertPool.Get(long); !errors.Is(err, tls_util.ErrCertNotFound) {
		t.Fatalf("a leaf is cached under a %d-byte key", len(long))
	}
	// A normal name still gets and keeps its leaf.
	if err := handshakeSNI(t, s, upstream, "api.example.test"); err != nil {
		t.Fatalf("normal name: %v", err)
	}
	if _, err := s.CertPool.Get("api.example.test"); err != nil {
		t.Fatalf("normal name not cached: %v", err)
	}
}
