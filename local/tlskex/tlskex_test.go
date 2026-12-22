package tlskex

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// tapConn copies what it reads into buf.
type tapConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *tapConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	c.buf.Write(b[:n])
	c.mu.Unlock()
	return n, err
}

func (c *tapConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.test"},
		Issuer:       pkix.Name{CommonName: "example.test"},
		DNSNames:     []string{"example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// handshake runs a real crypto/tls handshake over a pipe and returns the
// client's bytes (what the server read) and the server's (what the client
// read).
func handshake(t *testing.T, cc, sc *tls.Config) (clientBytes, serverBytes []byte, cs tls.ConnectionState) {
	t.Helper()
	a, b := tcpPair(t)
	ca, sb := &tapConn{Conn: a}, &tapConn{Conn: b}
	sc.Certificates = []tls.Certificate{testCert(t)}
	cc.InsecureSkipVerify = true
	cc.ServerName = "example.test"
	srv := tls.Server(sb, sc)
	cli := tls.Client(ca, cc)
	errc := make(chan error, 1)
	go func() {
		err := srv.Handshake()
		if err == nil {
			_, err = srv.Write([]byte("x")) // TLS 1.3: lets the client finish reading
		}
		errc <- err
	}()
	if err := cli.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	cs = cli.ConnectionState()
	// Close the pipe, not the TLS conns: a close_notify on a synchronous
	// pipe nobody reads would block.
	_ = a.Close()
	_ = b.Close()
	return sb.bytes(), ca.bytes(), cs
}

// tcpPair is a connected loopback pair (buffered, unlike net.Pipe: a
// HelloRetryRequest has both sides write at once).
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-ch
	if b == nil {
		t.Fatal("accept failed")
	}
	return a, b
}

func track(t *testing.T, clientBytes, serverBytes []byte, chunk int) *Tracker {
	t.Helper()
	tr := NewTracker(clientBytes)
	if tr == nil {
		t.Fatal("no ClientHello")
	}
	for len(serverBytes) > 0 {
		n := min(chunk, len(serverBytes))
		tr.Server(serverBytes[:n])
		serverBytes = serverBytes[n:]
	}
	return tr
}

func TestPostQuantum(t *testing.T) {
	cb, sb, cs := handshake(t, &tls.Config{}, &tls.Config{})
	if cs.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("go picked %v", cs.CurveID)
	}
	for _, chunk := range []int{1, 7, 1 << 20} {
		in := track(t, cb, sb, chunk).Info()
		if in.Posture != PosturePQ || in.Group != GroupX25519MLKEM768 || in.Version != VersionTLS13 {
			t.Fatalf("chunk %d: %+v", chunk, in)
		}
		if !OffersPQ(in.Offered) || in.ClientMax != VersionTLS13 || in.Cipher != cs.CipherSuite {
			t.Fatalf("chunk %d: %+v", chunk, in)
		}
		if in.Cert != nil {
			t.Fatal("TLS 1.3 certificate is encrypted")
		}
	}
}

func TestClassicalClientOffersNoPQ(t *testing.T) {
	cb, sb, _ := handshake(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}, &tls.Config{})
	in := track(t, cb, sb, 100).Info()
	if in.Posture != PostureClassical || in.Group != GroupX25519 || OffersPQ(in.Offered) {
		t.Fatalf("%+v", in)
	}
	if c := Cause(in); c == "" || !bytes.Contains([]byte(c), []byte("app did not offer")) {
		t.Fatalf("cause %q", c)
	}
	if s := Summary(in); s != "TLS 1.3, x25519 (not post-quantum)" {
		t.Fatalf("summary %q", s)
	}
}

func TestClassicalServer(t *testing.T) {
	// Explicit groups: Go's default order changed in 1.26.x (P-384 before
	// X25519), and with a P-384 second share this server would answer with
	// a HelloRetryRequest instead of picking a share.
	cb, sb, _ := handshake(t,
		&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}},
		&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}})
	in := track(t, cb, sb, 50).Info()
	if in.Posture != PostureClassical || !OffersPQ(in.Offered) {
		t.Fatalf("%+v", in)
	}
	if c := Cause(in); !bytes.Contains([]byte(c), []byte("server does not support")) {
		t.Fatalf("cause %q", c)
	}
}

func TestHelloRetryRequest(t *testing.T) {
	// The client sends a share for x25519 only; the server wants P-256.
	cb, sb, cs := handshake(t,
		&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},
		&tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}})
	if cs.CurveID != tls.CurveP256 {
		t.Fatalf("go picked %v", cs.CurveID)
	}
	in := track(t, cb, sb, 3).Info()
	if !in.HRR || in.Group != GroupSecp256r1 || in.Posture != PostureClassical {
		t.Fatalf("%+v", in)
	}
	// Cut after the HelloRetryRequest record: the retry's group is not a
	// pick, so the posture is unknown.
	n := 5 + (int(sb[3])<<8 | int(sb[4]))
	in = track(t, cb, sb[:n], 1<<20).Info()
	if !in.HRR || in.Group != 0 || in.Posture != PostureUnknown {
		t.Fatalf("hrr only: %+v", in)
	}
}

func TestTLS12(t *testing.T) {
	// The server's group is set: Go's default order changed in 1.26.x.
	cb, sb, _ := handshake(t, &tls.Config{}, &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519}})
	in := track(t, cb, sb, 64).Info()
	if in.Posture != PostureLegacy || in.Version != VersionTLS12 || in.Group != GroupX25519 {
		t.Fatalf("%+v", in)
	}
	if in.Cert == nil || in.Cert.Key != "ECDSA P-256" || in.Cert.Subject != "example.test" {
		t.Fatalf("cert %+v", in.Cert)
	}
	if c := Cause(in); !bytes.Contains([]byte(c), []byte("TLS 1.2 or older")) {
		t.Fatalf("cause %q", c)
	}
	// Only the ServerHello so far: nothing is published (a frame then kept a record without the group for good).
	tr := NewTracker(cb)
	tr.Server(sb[:5+(int(sb[3])<<8|int(sb[4]))])
	if got := tr.Info(); got.Version != 0 || got.Posture != PostureUnknown {
		t.Fatalf("mid-handshake %+v", got)
	}
	// A client that offers no TLS 1.3.
	cb, sb, _ = handshake(t, &tls.Config{MaxVersion: tls.VersionTLS12}, &tls.Config{})
	in = track(t, cb, sb, 64).Info()
	if in.Posture != PostureLegacy || in.ClientMax != VersionTLS12 {
		t.Fatalf("%+v", in)
	}
	if c := Cause(in); !bytes.Contains([]byte(c), []byte("app offered no TLS 1.3")) {
		t.Fatalf("cause %q", c)
	}
}

func TestNotTLS(t *testing.T) {
	if NewTracker([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")) != nil {
		t.Fatal("http is not TLS")
	}
	cb, _, _ := handshake(t, &tls.Config{}, &tls.Config{})
	if NewTracker(cb[:20]) != nil {
		t.Fatal("cut ClientHello")
	}
	var nilT *Tracker
	nilT.Server([]byte{1})
	if nilT.Info() != nil {
		t.Fatal("nil tracker")
	}
}

func TestServerGarbageStops(t *testing.T) {
	cb, _, _ := handshake(t, &tls.Config{}, &tls.Config{})
	tr := NewTracker(cb)
	tr.Server([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	if !tr.done.Load() || tr.Info().Posture != PostureUnknown {
		t.Fatalf("%+v", tr.Info())
	}
	// Bounded: a huge handshake message stops the parser.
	tr = NewTracker(cb)
	big := []byte{recHandshake, 3, 3, 0x40, 0x00, hsServerHello, 0xff, 0xff, 0xff}
	tr.Server(append(big, make([]byte, 0x4000)...))
	if !tr.done.Load() {
		t.Fatal("not stopped")
	}
}

func TestGroupNames(t *testing.T) {
	if GroupName(0x11EC) != "X25519MLKEM768" || GroupName(0x0a0a) != "GREASE" || GroupName(0x1234) != "0x1234" {
		t.Fatal("names")
	}
	if !IsPQ(GroupX25519Kyber768D00) || !IsDraft(GroupX25519Kyber768D00) || IsPQ(GroupX25519) {
		t.Fatal("pq")
	}
	in := Info(nil, &Server{Version: VersionTLS13, Group: GroupX25519Kyber768D00}, LegPassthrough)
	if Summary(in) != "TLS 1.3, X25519Kyber768Draft00 (post-quantum, draft)" {
		t.Fatal(Summary(in))
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte{recHandshake, 3, 1, 0, 4, hsClientHello, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ClientHelloRecords(b)
		_, _ = ParseClientHello(b)
		var p ServerParser
		p.Feed(b)
		_ = p.Result()
	})
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	h, err := os.ReadFile(filepath.Join("testdata", name+".hex"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(string(bytes.TrimSpace(h)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Real bytes (captured 2026-12-03): cloudflare.com (X25519MLKEM768),
// tls-v1-2.badssl.com:1012 (TLS 1.2, P-256), and macOS /usr/bin/curl 8.7.1
// (LibreSSL 3.3.6) ClientHello.
func TestRealHandshakes(t *testing.T) {
	in := track(t, fixture(t, "cloudflare.client"), fixture(t, "cloudflare.server"), 1460).Info()
	if in.Posture != PosturePQ || in.Group != GroupX25519MLKEM768 {
		t.Fatalf("cloudflare %+v", in)
	}
	in = track(t, fixture(t, "tls12.client"), fixture(t, "tls12.server"), 1460).Info()
	if in.Posture != PostureLegacy || in.Version != VersionTLS12 || in.Group != GroupSecp256r1 || in.Cert == nil {
		t.Fatalf("tls12 %+v", in)
	}
	if in.Cert.Subject == "" || in.Cert.Key == "" || in.Cert.SigAlg == "" {
		t.Fatalf("tls12 cert %+v", in.Cert)
	}
	c, ok := ClientHelloRecords(fixture(t, "curl.client"))
	if !ok || OffersPQ(c.Groups) || len(c.Groups) == 0 {
		t.Fatalf("curl %+v", c)
	}
}
