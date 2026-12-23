package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// A client that rejects the MITM leaf (it does not trust our
// CA) is reported through Flow.OnTLSFailure with side "client".
func TestOnTLSFailureClientRejectsLeaf(t *testing.T) {
	_, _, caCertPEM, caKeyPEM := genCA(t)
	upCA, upKey, _, _ := genCA(t)
	upHost, upPort := upstreamTLS(t, genLeaf(t, upCA, upKey, "pinned.test"))
	upRoots := x509.NewCertPool()
	upRoots.AddCert(upCA)
	eng, err := New(Config{MITMCACertPEM: caCertPEM, MITMCAKeyPEM: caKeyPEM, MITMUpstreamRootCAs: upRoots})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var sides []string
	var errs []string
	flow := Flow{IP: upHost, Port: upPort, OnTLSFailure: func(side string, err error) {
		mu.Lock()
		sides = append(sides, side)
		errs = append(errs, err.Error())
		mu.Unlock()
	}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = eng.Handle(context.Background(), c, flow)
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// Empty root pool: the client refuses our leaf and sends an alert.
	c := tls.Client(raw, &tls.Config{ServerName: "pinned.test", RootCAs: x509.NewCertPool()})
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err == nil {
		t.Fatal("client accepted an untrusted leaf")
	}
	_ = raw.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sides) != 1 || sides[0] != "client" || !strings.Contains(errs[0], "remote error") {
		t.Fatalf("hook = %v %v", sides, errs)
	}
}
