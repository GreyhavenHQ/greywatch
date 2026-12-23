package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// Read replays the sniffed bytes first, then live outbound chunks, then EOF on
// client half-close.
func TestClientConnReadReplayThenEOF(t *testing.T) {
	fs := newTestFlow(nil)
	fs.sniffer = []byte("HELLO")
	c := newClientConn(fs)

	fs.outbound <- []byte("world")
	close(fs.clientDone)

	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "HELLOworld" {
		t.Fatalf("Read = %q, want HELLOworld", got)
	}
}

// The MITM client conn feeds the net-event byte counters: Read bytes (client ->
// upstream, incl. the replayed sniff buffer) are bytes_out; Written bytes
// (upstream -> client) are bytes_in. This is what makes an intercepted flow's
// net event carry real byte counts instead of zeros.
func TestClientConnAccountsBytes(t *testing.T) {
	fs := newTestFlow(nil)
	fs.sniffer = []byte("HELLO") // 5 bytes, replayed on first Read
	withHostHooks(t, func(_ uint64, data []byte) {
		if data != nil {
			go func() { fs.writeDone <- struct{}{} }()
		}
	}, func(uint64) {})

	c := newClientConn(fs)
	fs.outbound <- []byte("world") // 5 more client bytes
	close(fs.clientDone)
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if _, err := c.Write([]byte("response!")); err != nil { // 9 bytes upstream -> client
		t.Fatalf("Write: %v", err)
	}

	if got := fs.bytesOut.Load(); got != 10 {
		t.Errorf("bytesOut = %d, want 10 (sniff 5 + outbound 5)", got)
	}
	if got := fs.bytesIn.Load(); got != 9 {
		t.Errorf("bytesIn = %d, want 9", got)
	}
}

// Write pushes bytes through the host callback and blocks until the host acks
// (fs.writeDone), the same backpressure pumpInbound uses; CloseWrite sends EOF.
func TestClientConnWriteBackpressureAndCloseWrite(t *testing.T) {
	var (
		mu     sync.Mutex
		writes [][]byte
		gotEOF bool
	)
	fs := newTestFlow(nil)
	withHostHooks(t, func(id uint64, data []byte) {
		mu.Lock()
		if data == nil {
			gotEOF = true
		} else {
			writes = append(writes, append([]byte(nil), data...))
		}
		mu.Unlock()
		if data != nil {
			// Emulate the host acking the flow.write asynchronously.
			go func() { fs.writeDone <- struct{}{} }()
		}
	}, func(uint64) {})

	c := newClientConn(fs)
	n, err := c.Write([]byte("resp"))
	if err != nil || n != 4 {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(writes) != 1 || string(writes[0]) != "resp" {
		t.Fatalf("writes = %q", writes)
	}
	if !gotEOF {
		t.Fatal("CloseWrite did not send EOF (nil write)")
	}
}

// Concurrent writes are serialized: each Write's payload reaches the host as one
// complete, non-interleaved chunk. Run with -race to catch data races.
func TestClientConnConcurrentWrites(t *testing.T) {
	fs := newTestFlow(nil)
	var mu sync.Mutex
	var got [][]byte
	withHostHooks(t, func(id uint64, data []byte) {
		if data == nil {
			return
		}
		mu.Lock()
		got = append(got, append([]byte(nil), data...))
		mu.Unlock()
		go func() { fs.writeDone <- struct{}{} }()
	}, func(uint64) {})

	c := newClientConn(fs)
	const n = 50
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = c.Write(bytes.Repeat([]byte{byte('A' + i%26)}, 8))
		}(i)
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(got) != n {
		t.Fatalf("got %d writes, want %d", len(got), n)
	}
	for _, g := range got {
		if len(g) != 8 {
			t.Fatalf("chunk len %d, want 8 (interleaved?): %q", len(g), g)
		}
		for _, b := range g {
			if b != g[0] {
				t.Fatalf("interleaved chunk: %q", g)
			}
		}
	}
}

// A read past the deadline returns a timeout error.
func TestClientConnReadDeadline(t *testing.T) {
	fs := newTestFlow(nil)
	c := newClientConn(fs)
	if err := c.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	_, err := c.Read(make([]byte, 8))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Read err = %v, want deadline exceeded", err)
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("err %v is not a net.Error timeout", err)
	}
}

// Close tears the flow down and notifies the host once.
func TestClientConnCloseTearsDown(t *testing.T) {
	var closed []uint64
	var mu sync.Mutex
	withHostHooks(t, func(uint64, []byte) {}, func(id uint64) {
		mu.Lock()
		closed = append(closed, id)
		mu.Unlock()
	})
	fs := newTestFlow(nil)
	c := newClientConn(fs)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-fs.done:
	default:
		t.Fatal("Close did not close fs.done")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(closed) != 1 || closed[0] != fs.id {
		t.Fatalf("hostClose calls = %v, want [%d]", closed, fs.id)
	}
}

// End-to-end: a real tls.Client, bridged to the adapter through the host
// callbacks, is terminated by engine.Handle, forwarded to an upstream TLS
// server, and reported as a transaction of the flow's session.
func TestClientConnMITMEndToEnd(t *testing.T) {
	const sni = "svc.test.internal"

	mitmCACert, _, caCertPEM, caKeyPEM := genCA(t)
	upCACert, upCAKey, _, _ := genCA(t)
	upHost, upPort := upstreamTLS(t, genLeaf(t, upCACert, upCAKey, sni))
	upRoots := x509.NewCertPool()
	upRoots.AddCert(upCACert)

	var (
		mu sync.Mutex
		tx []engine.Transaction
	)
	eng, err := engine.New(engine.Config{
		MITMCACertPEM:       caCertPEM,
		MITMCAKeyPEM:        caKeyPEM,
		MITMUpstreamRootCAs: upRoots,
		OnTransaction:       func(t engine.Transaction) { mu.Lock(); tx = append(tx, t); mu.Unlock() },
	})
	if err != nil {
		t.Fatal(err)
	}

	fs := newTestFlow(nil)
	fs.dstIP, fs.dstPort = upHost, upPort

	// Bridge: a localhost TCP pair stands in for the NE flow. svc is the host's
	// side; the client dials the other end and speaks real TLS.
	clientLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientLn.Close() })

	svcCh := make(chan net.Conn, 1)
	go func() {
		c, err := clientLn.Accept()
		if err != nil {
			return
		}
		svcCh <- c
	}()

	raw, err := net.Dial("tcp", clientLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	svc := <-svcCh
	defer svc.Close()

	// Host -> Go: feed client bytes off svc into the inbound queue.
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := svc.Read(buf)
			if n > 0 {
				select {
				case fs.outbound <- append([]byte(nil), buf[:n]...):
				case <-fs.done:
					return
				}
			}
			if err != nil {
				fs.clientDoneOnce.Do(func() { close(fs.clientDone) })
				return
			}
		}
	}()

	// Go -> Host: deliver adapter writes to svc, acking each like the real host.
	withHostHooks(t, func(id uint64, data []byte) {
		if data == nil {
			if cw, ok := svc.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			return
		}
		_, _ = svc.Write(data)
		go func() {
			select {
			case fs.writeDone <- struct{}{}:
			case <-fs.done:
			}
		}()
	}, func(uint64) { _ = svc.Close() })

	// LocalCapture: the flow's owner wants the transactions of every host.
	flow := engine.Flow{
		IP: upHost, Port: upPort, Identity: engine.Identity{Path: "/usr/bin/curl"},
		SessionID:    "boot:77:1",
		LocalCapture: func(string) bool { return true },
	}
	handled := make(chan struct{})
	go func() {
		defer close(handled)
		c := newClientConn(fs)
		_ = eng.Handle(context.Background(), c, flow)
		_ = c.Close()
	}()
	// Join the handler before the test returns: Close reads package globals
	// (proxyEngine via emitNetEvent) that sibling tests reassign.
	t.Cleanup(func() {
		_ = raw.Close()
		select {
		case <-handled:
		case <-time.After(5 * time.Second):
			t.Error("engine.Handle goroutine did not finish")
		}
	})

	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(mitmCACert)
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
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hi" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(tx)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tx) != 1 {
		t.Fatalf("got %d transactions, want 1: %+v", len(tx), tx)
	}
	got := tx[0]
	if got.SessionID != "boot:77:1" || got.Host != sni || got.Method != "GET" || got.StatusCode != 200 {
		t.Fatalf("transaction = %+v", got)
	}
	if !strings.Contains(got.URI, "/hello") {
		t.Errorf("URI = %q, want it to contain /hello", got.URI)
	}
}

// --- test cert/server helpers ---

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
				defer c.Close()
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
