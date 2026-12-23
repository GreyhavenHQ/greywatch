package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// A panic while one flow is handled ends that flow with an error; it does
// not stop the process. The upstream dialer runs in
// Handle's goroutine after the ClientHello is parsed, so a dialer that
// panics stands in for any parser fault on that path.
func TestHandleRecoversPanic(t *testing.T) {
	_, _, caCertPEM, caKeyPEM := genCA(t)
	eng, err := New(Config{
		MITMCACertPEM: caCertPEM,
		MITMCAKeyPEM:  caKeyPEM,
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			panic("dialer fault")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	handleErr := make(chan error, 1)
	go func() {
		handleErr <- eng.Handle(context.Background(), server, Flow{IP: "192.0.2.1", Port: 443, Identity: Identity{Path: "/usr/bin/curl"}})
	}()
	go func() {
		c := tls.Client(client, &tls.Config{ServerName: "svc.test.internal", InsecureSkipVerify: true})
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_ = c.Handshake()
	}()
	select {
	case err := <-handleErr:
		if err == nil || !strings.Contains(err.Error(), "while handling the flow: dialer fault") {
			t.Fatalf("Handle error = %v, want the recovered panic", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Handle did not return")
	}
	// The client side was closed with the flow.
	if _, err := server.Write([]byte("x")); err == nil {
		t.Fatal("flow connection left open")
	}
}

// The report's hello: valid SNI, empty ALPN list. Before the fix the
// ClientHello parser indexed an empty slice and the process stopped.
func TestHandleMalformedClientHello(t *testing.T) {
	_, _, caCertPEM, caKeyPEM := genCA(t)
	eng, err := New(Config{MITMCACertPEM: caCertPEM, MITMCAKeyPEM: caKeyPEM,
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("no upstream in this test")
		}})
	if err != nil {
		t.Fatal(err)
	}
	ext := func(typ uint16, data []byte) []byte {
		return append([]byte{byte(typ >> 8), byte(typ), byte(len(data) >> 8), byte(len(data))}, data...)
	}
	name := []byte("api.anthropic.com")
	sni := ext(0, append([]byte{0, byte(len(name) + 3), 0, 0, byte(len(name))}, name...))
	exts := append(sni, ext(16, []byte{0, 0})...) // ALPN with an empty list
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	msg := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	rec := append([]byte{22, 3, 1, byte(len(msg) >> 8), byte(len(msg))}, msg...)

	client, server := net.Pipe()
	defer client.Close()
	handleErr := make(chan error, 1)
	go func() {
		handleErr <- eng.Handle(context.Background(), server, Flow{IP: "192.0.2.1", Port: 443, Identity: Identity{Path: "/usr/bin/curl"}})
	}()
	go func() { _, _ = client.Write(rec); _, _ = io.Copy(io.Discard, client) }()
	select {
	case err := <-handleErr:
		if err != nil && strings.Contains(err.Error(), "panic") {
			t.Fatalf("Handle recovered a panic: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Handle did not return")
	}
}
