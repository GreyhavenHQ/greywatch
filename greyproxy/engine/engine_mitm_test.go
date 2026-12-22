package engine

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func genCA(t *testing.T) (cert *x509.Certificate, key *ecdsa.PrivateKey, certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return cert, key, certPEM, keyPEM
}

func genLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, dnsName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func upstreamTLS(t *testing.T, leaf tls.Certificate) (host string, port int) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{leaf}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi")
			}()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ = strconv.Atoi(p)
	return h, port
}

// Handle MITMs a matched flow and reports a transaction attributed to its app.
func TestEngineHandleMITM(t *testing.T) {
	const sni = "svc.test.internal"

	mitmCACert, _, caCertPEM, caKeyPEM := genCA(t)
	upCACert, upCAKey, _, _ := genCA(t)
	upLeaf := genLeaf(t, upCACert, upCAKey, sni)
	upHost, upPort := upstreamTLS(t, upLeaf)
	upRoots := x509.NewCertPool()
	upRoots.AddCert(upCACert)

	var (
		mu sync.Mutex
		tx []Transaction
	)
	eng, err := New(Config{
		MITMCACertPEM:       caCertPEM,
		MITMCAKeyPEM:        caKeyPEM,
		MITMUpstreamRootCAs: upRoots,
		OnTransaction:       func(t Transaction) { mu.Lock(); tx = append(tx, t); mu.Unlock() },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !eng.MITMEnabled() {
		t.Fatal("MITMEnabled = false, want true")
	}

	flow := Flow{IP: upHost, Port: upPort, Identity: Identity{Path: "/usr/bin/curl"}, LocalCapture: func(string) bool { return true }}
	// The MITM upstream dial uses the flow's own dialer.
	var flowDials atomic.Int32
	flow.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		flowDials.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	t.Cleanup(func() {
		if flowDials.Load() == 0 {
			t.Error("the MITM upstream dial did not use Flow.Dialer")
		}
	})

	clientLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientLn.Close() })

	handleErr := make(chan error, 1)
	go func() {
		conn, err := clientLn.Accept()
		if err != nil {
			handleErr <- err
			return
		}
		handleErr <- eng.Handle(context.Background(), conn, flow)
	}()

	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(mitmCACert)

	raw, err := net.Dial("tcp", clientLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	tconn := tls.Client(raw, &tls.Config{ServerName: sni, RootCAs: clientRoots})
	_ = tconn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("client handshake (forged leaf rejected?): %v", err)
	}
	if _, err := io.WriteString(tconn, "GET /hello HTTP/1.1\r\nHost: "+sni+"\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tconn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hi" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}

	select {
	case err := <-handleErr:
		if err != nil && err != io.EOF {
			t.Fatalf("Handle: %v", err)
		}
	case <-time.After(3 * time.Second):
	}

	mu.Lock()
	defer mu.Unlock()
	if len(tx) != 1 {
		t.Fatalf("got %d transactions, want 1: %+v", len(tx), tx)
	}
	got := tx[0]
	if got.Identity.Path != "/usr/bin/curl" {
		t.Errorf("identity = %+v, want the flow's", got.Identity)
	}
	if got.Method != "GET" || got.StatusCode != 200 {
		t.Errorf("method/status = %q/%d", got.Method, got.StatusCode)
	}
	if !strings.Contains(got.URI, "/hello") {
		t.Errorf("URI = %q, want it to contain /hello", got.URI)
	}
}

func TestEngineHandleWithoutMITM(t *testing.T) {
	eng, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if eng.MITMEnabled() {
		t.Fatal("MITMEnabled = true with no CA")
	}
	client, _ := net.Pipe()
	defer func() { _ = client.Close() }()
	if err := eng.Handle(context.Background(), client, Flow{IP: "127.0.0.1", Port: 1}); err != ErrMITMNotConfigured {
		t.Fatalf("Handle err = %v, want ErrMITMNotConfigured", err)
	}
}

// EnableMITM with the same CA keeps the existing interceptor (and its leaf
// cache); a different CA rebuilds it.
func TestEnableMITMIdempotent(t *testing.T) {
	eng, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	_, _, certPEM, keyPEM := genCA(t)
	if err := eng.EnableMITM(certPEM, keyPEM, nil); err != nil {
		t.Fatal(err)
	}
	ic1 := eng.mitm.Load()
	if err := eng.EnableMITM(certPEM, keyPEM, nil); err != nil {
		t.Fatal(err)
	}
	if eng.mitm.Load() != ic1 {
		t.Fatal("EnableMITM rebuilt the interceptor for the same CA")
	}

	_, _, certPEM2, keyPEM2 := genCA(t)
	if err := eng.EnableMITM(certPEM2, keyPEM2, nil); err != nil {
		t.Fatal(err)
	}
	if eng.mitm.Load() == ic1 {
		t.Fatal("EnableMITM did not rebuild for a different CA")
	}
}

func TestNewRejectsBadMITMCA(t *testing.T) {
	if _, err := New(Config{MITMCACertPEM: []byte("x"), MITMCAKeyPEM: []byte("y")}); err == nil {
		t.Fatal("expected error for malformed MITM CA")
	}
}

// EnableMITM turns interception on after construction.
func TestEnableMITMAfterConstruction(t *testing.T) {
	eng, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if eng.MITMEnabled() {
		t.Fatal("MITMEnabled true before EnableMITM")
	}
	_, _, certPEM, keyPEM := genCA(t)
	if err := eng.EnableMITM(certPEM, keyPEM, nil); err != nil {
		t.Fatal(err)
	}
	if !eng.MITMEnabled() {
		t.Fatal("MITMEnabled false after EnableMITM")
	}
	if err := eng.EnableMITM([]byte("bad"), []byte("bad"), nil); err == nil {
		t.Fatal("expected error for malformed CA")
	}
}
