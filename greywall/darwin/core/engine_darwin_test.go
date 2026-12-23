package main

import (
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// collectSniff classifies the destination name from the client's first bytes.
func TestCollectSniffExtractsHost(t *testing.T) {
	fs := newTestFlow(nil)
	fs.outbound <- []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	host, proto := fs.collectSniff()
	if host != "example.com" || proto != "http" {
		t.Fatalf("collectSniff = %q/%q, want example.com/http", host, proto)
	}
}

// With no client bytes (server-speaks-first), collectSniff falls back to the
// deadline and returns an empty host so the flow still gets dialed.
func TestCollectSniffDeadline(t *testing.T) {
	fs := newTestFlow(nil)
	start := time.Now()
	host, _ := fs.collectSniff()
	if host != "" {
		t.Fatalf("host = %q, want empty on deadline", host)
	}
	if elapsed := time.Since(start); elapsed < sniffDeadline {
		t.Fatalf("returned after %v, want >= %v", elapsed, sniffDeadline)
	}
}

// dialUpstream dials through the engine when present: the conn takes the
// identity and the host (engine.FlowConn) and carries the bytes.
func TestDialUpstreamThroughEngine(t *testing.T) {
	orig := proxyEngine
	t.Cleanup(func() { proxyEngine = orig })
	proxyEngine, _ = engine.New(engine.Config{})

	host, port := echoListenerCore(t)
	fs := newTestFlow(nil)
	fs.dstIP, fs.dstPort = host, port
	conn, err := fs.dialUpstream()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, ok := conn.(engine.FlowConn); !ok {
		t.Fatalf("conn is %T, want an engine.FlowConn", conn)
	}
	fs.setUpstream(conn)
	cd := "com.anthropic.claude-code"
	fs.enrichUpstreamIdentity(appProfile{SigningID: &cd})
	fs.enrichUpstreamHost("api.anthropic.com")
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
}

// With no engine, dialUpstream falls back to a direct dial (fail-open).
func TestDialUpstreamFallbackDirect(t *testing.T) {
	orig := proxyEngine
	t.Cleanup(func() { proxyEngine = orig })
	proxyEngine = nil

	host, port := echoListenerCore(t)
	fs := newTestFlow(nil)
	fs.dstIP, fs.dstPort = host, port
	conn, err := fs.dialUpstream()
	if err != nil || conn == nil {
		t.Fatalf("fallback dial: conn=%v err=%v", conn, err)
	}
	_ = conn.Close()
}

func echoListenerCore(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(p)
	return h, port
}
