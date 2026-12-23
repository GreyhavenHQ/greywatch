package sniffing

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"time"

	tls_util "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/util/tls"
	xrecorder "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/recorder"
)

func TestHandshakeTeeKeepsOnlyUntilStopAndCap(t *testing.T) {
	var out bytes.Buffer
	tee := newHandshakeTee(&out)
	big := bytes.Repeat([]byte("a"), maxHandshakeTee+100)
	if n, err := tee.Write(big); n != len(big) || err != nil {
		t.Fatalf("write: %d %v", n, err)
	}
	kept := tee.stop()
	if kept.Len() != maxHandshakeTee {
		t.Fatalf("kept %d bytes, want the cap %d", kept.Len(), maxHandshakeTee)
	}
	if _, err := tee.Write([]byte("after")); err != nil {
		t.Fatal(err)
	}
	if kept.Len() != maxHandshakeTee {
		t.Fatal("a write after stop was kept")
	}
	if out.Len() != len(big)+len("after") {
		t.Fatalf("passed through %d bytes, want %d", out.Len(), len(big)+len("after"))
	}
	if again := tee.stop(); again.Len() != 0 {
		t.Fatal("a second stop returned data")
	}
}

// heapMiB is the live heap after a full collection.
func heapMiB() float64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.HeapAlloc) / (1 << 20)
}

// After the handshake, bytes sent to the client must
// not be kept while the connection stays open. The upstream code kept a
// copy of all of them.
// Both handshake paths: terminateTLS (no hold hook) and terminateTLSDeferred
// (a hold hook is set, as in every greywatch build).
func TestHandleTLS_ResponseNotRetainedAfterHandshake(t *testing.T) {
	t.Run("direct", func(t *testing.T) { responseNotRetained(t, nil) })
	t.Run("deferred", func(t *testing.T) {
		responseNotRetained(t, func(context.Context, HTTPRequestHoldInfo) error { return nil })
	})
}

func responseNotRetained(t *testing.T, hold func(context.Context, HTTPRequestHoldInfo) error) {
	origHoldHook := GlobalHTTPRequestHoldHook
	GlobalHTTPRequestHoldHook = hold
	defer func() { GlobalHTTPRequestHoldHook = origHoldHook }()

	ca, caKey := generateTestCA(t)
	s := newTestSniffer(ca, caKey)
	upstreamCert, err := tls_util.GenerateCertificate("example.com", 24*time.Hour, ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	const size = 16 << 20
	body := bytes.Repeat([]byte("x"), size)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	upstream.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{upstreamCert.Cert.Raw}, PrivateKey: upstreamCert.Key}}}
	upstream.StartTLS()
	defer upstream.Close()

	caPool := x509.NewCertPool()
	caPool.AddCert(ca)
	serverSide, clientResult := startTLSClient(t, "example.com", caPool)
	ro := &xrecorder.HandlerRecorderObject{Host: "example.com:443"}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	handled := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(handled)
		_ = s.HandleTLS(ctx, "tcp", serverSide,
			WithDial(func(ctx context.Context, network, address string) (net.Conn, error) {
				return net.Dial("tcp", upstream.Listener.Addr().String())
			}),
			WithRecorderObject(ro),
			WithLog(testLog),
		)
	}()
	res := <-clientResult
	if res.err != nil {
		t.Fatalf("client handshake: %v", res.err)
	}
	before := heapMiB()

	req, _ := http.NewRequest("GET", "https://example.com/big", nil)
	_ = req.Write(res.conn)
	resp, err := http.ReadResponse(bufio.NewReader(res.conn), req)
	if err != nil {
		t.Fatal(err)
	}
	// Measure in the middle of the response, while the MITM is still
	// sending (net.Pipe is synchronous: it cannot run ahead of the reader).
	const mid = 12 << 20
	if _, err := io.CopyN(io.Discard, resp.Body, mid); err != nil {
		t.Fatal(err)
	}
	select {
	case <-handled:
		t.Fatal("HandleTLS returned before the response ended: nothing to measure")
	default:
	}
	grew := heapMiB() - before
	rest, _ := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if mid+rest != size {
		t.Fatalf("read %d bytes, want %d", mid+rest, size)
	}
	res.conn.Close()
	wg.Wait()

	if grew > 6 {
		t.Fatalf("live heap grew %.1f MiB after %d MiB were sent on an open connection", grew, mid>>20)
	}
	if ro.TLS == nil || ro.TLS.ServerHello == "" {
		t.Fatal("ServerHello no longer recorded")
	}
}
