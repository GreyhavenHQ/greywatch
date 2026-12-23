package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

// hasGREASE reports whether a cipher list carries a GREASE value (0x?a?a),
// which Chrome sends and Go's crypto/tls never does.
func hasGREASE(suites []uint16) bool {
	for _, s := range suites {
		if s&0x0f0f == 0x0a0a && s>>8 == s&0xff {
			return true
		}
	}
	return false
}

// mimicRun sends one request from a Chrome-parroting client through the MITM
// and reports whether the upstream saw GREASE in the ClientHello.
func mimicRun(t *testing.T, mimic bool) bool {
	g, _ := mimicRunKex(t, mimic)
	return g
}

// mimicRunKex is mimicRun that also returns the key exchange the flow's
// OnTLSInfo hook received.
func mimicRunKex(t *testing.T, mimic bool) (bool, *endpointwire.TLSInfo) {
	t.Helper()
	const sni = "mimic.test"
	mitmCA, _, caPEM, keyPEM := genCA(t)
	upCA, upKey, _, _ := genCA(t)
	leaf := genLeaf(t, upCA, upKey, sni)
	var grease atomic.Bool
	var kex, txKex atomic.Pointer[endpointwire.TLSInfo]
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{leaf},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			grease.Store(hasGREASE(chi.CipherSuites))
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		br := bufio.NewReader(c)
		if _, err := http.ReadRequest(br); err == nil {
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
		}
	}()
	upHost, upPortS, _ := net.SplitHostPort(ln.Addr().String())
	upPort, _ := strconv.Atoi(upPortS)
	roots := x509.NewCertPool()
	roots.AddCert(upCA)
	eng, err := New(Config{
		MITMCACertPEM: caPEM, MITMCAKeyPEM: keyPEM, MITMUpstreamRootCAs: roots, MITMMimicClientHello: mimic,
		OnTransaction: func(tx Transaction) { txKex.Store(tx.TLS) },
	})
	if err != nil {
		t.Fatal(err)
	}
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = front.Close() }()
	go func() {
		c, err := front.Accept()
		if err != nil {
			return
		}
		_ = eng.Handle(context.Background(), c, Flow{
			IP: upHost, Port: upPort, OnTLSInfo: func(in *endpointwire.TLSInfo) { kex.Store(in) },
			LocalCapture: func(string) bool { return true }, // report the transactions
		})
	}()
	raw, err := net.Dial("tcp", front.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(mitmCA)
	uc := utls.UClient(raw, &utls.Config{ServerName: sni, RootCAs: clientRoots, NextProtos: []string{"http/1.1"}}, utls.HelloChrome_Auto)
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	if err := uc.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	_, _ = io.WriteString(uc, "GET / HTTP/1.1\r\nHost: "+sni+"\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(uc), nil)
	if err != nil {
		t.Fatalf("response: %v", err)
	}
	_ = resp.Body.Close()
	// The transaction carries its connection's key exchange.
	deadline := time.Now().Add(2 * time.Second)
	for txKex.Load() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if tx := txKex.Load(); tx == nil || tx != kex.Load() {
		t.Fatalf("transaction key exchange %+v, hook %+v", tx, kex.Load())
	}
	return grease.Load(), kex.Load()
}

func TestMimicClientHello(t *testing.T) {
	if mimicRun(t, false) {
		t.Fatal("plain Go upstream handshake sent GREASE")
	}
	if !mimicRun(t, true) {
		t.Fatal("mimicked upstream handshake did not carry the client's GREASE")
	}
}

// The upstream handshake's key exchange reaches the flow's hook: the copied
// ClientHello is leg mitm, crypto/tls's own is mitm_go (Go offers
// X25519MLKEM768, so the server picks it).
func TestMITMKexHook(t *testing.T) {
	_, in := mimicRunKex(t, false)
	if in == nil || in.Leg != "mitm_go" || in.Posture != "pq" || in.Group != uint16(tls.X25519MLKEM768) || in.Cert == nil || len(in.Offered) == 0 {
		t.Fatalf("go upstream: %+v", in)
	}
	_, in = mimicRunKex(t, true)
	if in == nil || in.Leg != "mitm" || in.Group == 0 || in.Cert == nil || len(in.Offered) == 0 {
		t.Fatalf("mimicked upstream: %+v", in)
	}
}
