package dissector

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

// The parsers read bytes that a local process (ClientHello) or a remote
// server (ServerHello) chooses, inside the capture process. A panic there
// stopped capture for every user. They must return
// an error, never panic.

// realHellos returns a ClientHello and a ServerHello record from crypto/tls.
func realHellos(t testing.TB) (client, server []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fuzz.test"},
		DNSNames: []string{"fuzz.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	// Client -> c1 ... c2 -> server; record the first record each way.
	sc, ss := net.Pipe()
	defer sc.Close()
	defer ss.Close()
	clientRec := make(chan []byte, 1)
	serverRec := make(chan []byte, 1)
	go func() { // client side relay: c2 <-> sc, recording the first record each way
		clientRec <- copyFirstRecord(sc, c2)
		_, _ = io.Copy(sc, c2)
	}()
	go func() {
		serverRec <- copyFirstRecord(c2, sc)
		_, _ = io.Copy(c2, sc)
	}()
	go func() {
		srv := tls.Server(ss, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
		_ = srv.Handshake()
	}()
	go func() {
		cl := tls.Client(c1, &tls.Config{ServerName: "fuzz.test", InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
		_ = cl.Handshake()
	}()
	select {
	case client = <-clientRec:
	case <-time.After(5 * time.Second):
		t.Fatal("no ClientHello")
	}
	select {
	case server = <-serverRec:
	case <-time.After(5 * time.Second):
		t.Fatal("no ServerHello")
	}
	return client, server
}

// copyFirstRecord copies one TLS record from src to dst and returns it.
func copyFirstRecord(dst io.Writer, src io.Reader) []byte {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(src, hdr); err != nil {
		return nil
	}
	body := make([]byte, binary.BigEndian.Uint16(hdr[3:5]))
	if _, err := io.ReadFull(src, body); err != nil {
		return nil
	}
	rec := append(hdr, body...)
	_, _ = dst.Write(rec)
	return rec
}

func TestRealHellosParse(t *testing.T) {
	ch, sh := realHellos(t)
	ci, err := ParseClientHello(bytes.NewReader(ch))
	if err != nil {
		t.Fatalf("client hello: %v", err)
	}
	if ci.ServerName != "fuzz.test" || len(ci.SupportedProtos) != 2 {
		t.Fatalf("client hello info %+v", ci)
	}
	si, err := ParseServerHello(bytes.NewReader(sh))
	if err != nil {
		t.Fatalf("server hello: %v", err)
	}
	if si.Version != tls.VersionTLS13 {
		t.Fatalf("server hello info %+v", si)
	}
}

// handshakeRecord wraps a handshake message body in a record.
func handshakeRecord(msgType byte, body []byte) []byte {
	msg := append([]byte{msgType, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{22, 3, 1, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

// clientHelloBody builds a minimal ClientHello body around the given
// cipher-suite and compression bytes and extensions block.
func clientHelloBody(suites, comp, exts []byte) []byte {
	b := []byte{3, 3}
	b = append(b, make([]byte, 32)...) // random
	b = append(b, 0)                   // no session id
	b = append(b, suites...)
	b = append(b, comp...)
	return append(b, exts...)
}

func ext(typ uint16, data []byte) []byte {
	return append([]byte{byte(typ >> 8), byte(typ), byte(len(data) >> 8), byte(len(data))}, data...)
}

func extBlock(exts ...[]byte) []byte {
	var all []byte
	for _, e := range exts {
		all = append(all, e...)
	}
	return append([]byte{byte(len(all) >> 8), byte(len(all))}, all...)
}

var sni = ext(ExtServerName, []byte{0, 12, 0, 0, 9, 'f', 'u', 'z', 'z', '.', 't', 'e', 's', 't'})

// Malformed hellos and their neighbours: each must be an
// error (or, for an empty ALPN list, no protocols), not a panic.
func TestMalformedClientHellosDoNotPanic(t *testing.T) {
	okSuites := []byte{0, 2, 0x13, 0x01}
	okComp := []byte{1, 0}
	cases := map[string][]byte{
		"empty ALPN list":          handshakeRecord(ClientHello, clientHelloBody(okSuites, okComp, extBlock(sni, ext(ExtALPN, []byte{0, 0})))),
		"ALPN entry past the list": handshakeRecord(ClientHello, clientHelloBody(okSuites, okComp, extBlock(sni, ext(ExtALPN, []byte{0, 2, 5, 'h'})))),
		"ALPN no list length":      handshakeRecord(ClientHello, clientHelloBody(okSuites, okComp, extBlock(sni, ext(ExtALPN, []byte{0})))),
		"cipher suites too long":   handshakeRecord(ClientHello, clientHelloBody([]byte{0x40, 0x00, 0x13, 0x01}, okComp, extBlock(sni))),
		"cipher suites odd":        handshakeRecord(ClientHello, clientHelloBody([]byte{0, 3, 0x13, 0x01, 0x13}, okComp, extBlock(sni))),
		"compression too long":     handshakeRecord(ClientHello, clientHelloBody(okSuites, []byte{200, 0}, extBlock(sni))),
	}
	for name, rec := range cases {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("panic: %v", p)
				}
			}()
			info, err := ParseClientHello(bytes.NewReader(rec))
			if name == "empty ALPN list" {
				// Parsed as no protocols; the SNI is still read.
				if err != nil || info.ServerName != "fuzz.test" || len(info.SupportedProtos) != 0 {
					t.Fatalf("%+v %v", info, err)
				}
				return
			}
			if err == nil {
				t.Fatal("no error")
			}
		})
	}
	// The control: the same hello with a valid ALPN list parses.
	good := handshakeRecord(ClientHello, clientHelloBody(okSuites, okComp, extBlock(sni, ext(ExtALPN, []byte{0, 3, 2, 'h', '2'}))))
	info, err := ParseClientHello(bytes.NewReader(good))
	if err != nil || info.ServerName != "fuzz.test" || len(info.SupportedProtos) != 1 || info.SupportedProtos[0] != "h2" {
		t.Fatalf("control: %+v %v", info, err)
	}
}

func FuzzParseClientHello(f *testing.F) {
	ch, _ := realHellos(f)
	f.Add(ch)
	f.Add(handshakeRecord(ClientHello, clientHelloBody([]byte{0, 2, 0x13, 0x01}, []byte{1, 0}, extBlock(sni, ext(ExtALPN, []byte{0, 0})))))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseClientHello(bytes.NewReader(b))
	})
}

func FuzzParseServerHello(f *testing.F) {
	_, sh := realHellos(f)
	f.Add(sh)
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseServerHello(bytes.NewReader(b))
	})
}
