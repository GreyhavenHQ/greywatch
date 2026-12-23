package mitm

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
	"strings"
	"sync"
	"testing"
	"time"
)

// genCA returns a self-signed CA: its parsed cert/key (for signing leaves) plus
// the cert and key in PEM form (for feeding mitm.New).
func genCA(t *testing.T) (caCert *x509.Certificate, caKey *ecdsa.PrivateKey, certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test mitm ca"},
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
	cert, err := x509.ParseCertificate(der)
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

// genLeaf signs a leaf cert for dnsName with the given CA, returning a usable
// tls.Certificate (leaf + key).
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
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: nil}
}

// upstreamTLS starts a TLS server that answers any HTTP/1.1 request with a fixed
// 200 response and returns its address. The handler records the request path it
// saw so the test can confirm the request was actually forwarded decrypted.
func upstreamTLS(t *testing.T, leaf tls.Certificate, gotPath chan<- string) string {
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
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				select {
				case gotPath <- req.URL.Path:
				default:
				}
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi")
			}()
		}
	}()
	return ln.Addr().String()
}

// End-to-end: a real TLS client hits the interceptor, which forges a leaf,
// decrypts, forwards to the upstream TLS server, and reports the round-trip.
func TestInterceptorHandleTLS(t *testing.T) {
	const sni = "svc.test.internal"

	mitmCACert, mitmCAKey, caCertPEM, caKeyPEM := genCA(t)
	_ = mitmCACert
	_ = mitmCAKey

	// Separate CA for the upstream so we exercise UpstreamRootCAs (not system roots).
	upCACert, upCAKey, _, _ := genCA(t)
	upLeaf := genLeaf(t, upCACert, upCAKey, sni)
	gotPath := make(chan string, 1)
	upAddr := upstreamTLS(t, upLeaf, gotPath)

	upRoots := x509.NewCertPool()
	upRoots.AddCert(upCACert)

	var (
		mu sync.Mutex
		tx []Transaction
	)
	ic, err := New(Config{
		CACertPEM:        caCertPEM,
		CAKeyPEM:         caKeyPEM,
		UpstreamRootCAs:  upRoots,
		LeafOrganization: "Greywall",
		LeafCRLURL:       "http://127.0.0.1:44344/greywatch.crl",
	})
	if err != nil {
		t.Fatal(err)
	}
	onTx := func(t Transaction) { mu.Lock(); tx = append(tx, t); mu.Unlock() }

	// Client <-> interceptor over a localhost TCP pair.
	clientLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientLn.Close() })

	dialUpstream := func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", upAddr)
	}

	handleErr := make(chan error, 1)
	go func() {
		conn, err := clientLn.Accept()
		if err != nil {
			handleErr <- err
			return
		}
		handleErr <- ic.HandleTLS(context.Background(), conn, dialUpstream, onTx)
	}()

	// The client trusts the MITM CA, so the forged leaf must validate.
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(mitmCACert)

	raw, err := net.Dial("tcp", clientLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tconn := tls.Client(raw, &tls.Config{ServerName: sni, RootCAs: clientRoots})
	_ = tconn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("client handshake (forged leaf rejected?): %v", err)
	}
	// The forged leaf carries the configured Organization, not "GOST".
	leaf := tconn.ConnectionState().PeerCertificates[0]
	if got := leaf.Subject.Organization; len(got) != 1 || got[0] != "Greywall" {
		t.Errorf("forged leaf Organization = %v, want [Greywall]", got)
	}
	if got := leaf.CRLDistributionPoints; len(got) != 1 || got[0] != "http://127.0.0.1:44344/greywatch.crl" {
		t.Errorf("forged leaf CRL distribution points = %v", got)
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
	if p := <-gotPath; p != "/hello" {
		t.Fatalf("upstream saw path %q, want /hello", p)
	}

	select {
	case err := <-handleErr:
		if err != nil && err != io.EOF {
			t.Fatalf("HandleTLS: %v", err)
		}
	case <-time.After(3 * time.Second):
		// HandleTLS may stay open until conns close; that's fine.
	}

	mu.Lock()
	defer mu.Unlock()
	if len(tx) != 1 {
		t.Fatalf("got %d transactions, want 1: %+v", len(tx), tx)
	}
	got := tx[0]
	if got.Method != "GET" {
		t.Errorf("Method = %q, want GET", got.Method)
	}
	if got.StatusCode != 200 {
		t.Errorf("StatusCode = %d, want 200", got.StatusCode)
	}
	if !strings.Contains(got.URI, "/hello") {
		t.Errorf("URI = %q, want it to contain /hello", got.URI)
	}
	if got.Host == "" {
		t.Errorf("Host is empty")
	}
}

func TestNewChecksLeafCRLURL(t *testing.T) {
	_, _, certPEM, keyPEM := genCA(t)
	for _, u := range []string{"", "http://127.0.0.1:44344/greywatch.crl", "http://crl.example.com/a%20b/ca.crl"} {
		if _, err := New(Config{CACertPEM: certPEM, CAKeyPEM: keyPEM, LeafCRLURL: u}); err != nil {
			t.Errorf("%q: %v", u, err)
		}
	}
	for _, u := range []string{"http://ä.example/ca.crl", "http://h/a b\n", "127.0.0.1:44344/greywatch.crl", "/greywatch.crl", "ldap://h/x", "http:///x",
		"https://crl.example.com/ca.crl", "http://h/a b", `http://h/a"b`} {
		if _, err := New(Config{CACertPEM: certPEM, CAKeyPEM: keyPEM, LeafCRLURL: u}); err == nil {
			t.Errorf("%q: accepted", u)
		}
	}
}

func TestNewRejectsBadCA(t *testing.T) {
	if _, err := New(Config{CACertPEM: []byte("nope"), CAKeyPEM: []byte("nope")}); err == nil {
		t.Fatal("expected error for malformed CA PEM")
	}
	_, _, certPEM, _ := genCA(t)
	if _, err := New(Config{CACertPEM: certPEM, CAKeyPEM: []byte("nope")}); err == nil {
		t.Fatal("expected error for malformed key PEM")
	}
}
