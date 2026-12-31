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

// A client that trusts our leaf and sends a request is reported through
// Flow.OnTLSAccepted, once; one that only completes the handshake and
// closes is not.
func TestOnTLSAccepted(t *testing.T) {
	for _, sends := range []bool{true, false} {
		ca, _, caCertPEM, caKeyPEM := genCA(t)
		upCA, upKey, _, _ := genCA(t)
		upHost, upPort := upstreamTLS(t, genLeaf(t, upCA, upKey, "ok.test"))
		upRoots := x509.NewCertPool()
		upRoots.AddCert(upCA)
		eng, err := New(Config{MITMCACertPEM: caCertPEM, MITMCAKeyPEM: caKeyPEM, MITMUpstreamRootCAs: upRoots})
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		accepted, failed := 0, 0
		flow := Flow{IP: upHost, Port: upPort,
			OnTLSAccepted: func() { mu.Lock(); accepted++; mu.Unlock() },
			OnTLSFailure:  func(string, error) { mu.Lock(); failed++; mu.Unlock() },
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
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
		roots := x509.NewCertPool()
		roots.AddCert(ca)
		c := tls.Client(raw, &tls.Config{ServerName: "ok.test", RootCAs: roots})
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if err := c.Handshake(); err != nil {
			t.Fatalf("handshake: %v", err)
		}
		if sends {
			if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: ok.test\r\nConnection: close\r\n\r\n")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 1)
			_, _ = c.Read(buf) // the answer, or the end: the request was read
		}
		_ = c.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("handler did not return")
		}
		_ = ln.Close()
		mu.Lock()
		a, f := accepted, failed
		mu.Unlock()
		if sends && (a != 1 || f != 0) {
			t.Fatalf("request sent: accepted %d failed %d", a, f)
		}
		if !sends && a != 0 {
			t.Fatalf("nothing sent: accepted %d", a)
		}
	}
}
