package sniffing

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	tls_util "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/util/tls"
	xrecorder "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/recorder"
)

// With a hold hook set (every greywatch build), the
// request body must stream upstream. The upstream code read the whole body
// into memory before the hook and before any byte went upstream.
//
// The client sends the first MiB, then waits until the upstream has it
// before it sends the rest. With the whole body held first, the upstream
// never gets the first MiB and the test times out.
func TestHoldHookDoesNotBufferRequestBody(t *testing.T) {
	// mu guards what the hooks and the upstream handler record: they run on
	// other goroutines.
	var mu sync.Mutex
	var holds int
	var holdMethod, holdURI string
	origHoldHook := GlobalHTTPRequestHoldHook
	GlobalHTTPRequestHoldHook = func(_ context.Context, info HTTPRequestHoldInfo) error {
		mu.Lock()
		holds++
		holdMethod, holdURI = info.Method, info.URI
		mu.Unlock()
		return nil
	}
	defer func() { GlobalHTTPRequestHoldHook = origHoldHook }()
	// The recorded transaction still carries the body (the capped tee fills
	// while the body streams upstream).
	var recorded []byte
	var recordedOnce sync.Once
	origRTHook := GlobalHTTPRoundTripHook
	GlobalHTTPRoundTripHook = func(info HTTPRoundTripInfo) {
		recordedOnce.Do(func() {
			mu.Lock()
			recorded = append([]byte(nil), info.RequestBody...)
			mu.Unlock()
		})
	}
	defer func() { GlobalHTTPRoundTripHook = origRTHook }()

	ca, caKey := generateTestCA(t)
	s := newTestSniffer(ca, caKey)
	upstreamCert, err := tls_util.GenerateCertificate("example.com", 24*time.Hour, ca, caKey)
	if err != nil {
		t.Fatal(err)
	}

	const first = 1 << 20
	const total = 8 << 20
	body := bytes.Repeat([]byte("0123456789abcdef"), total/16)
	gotFirst := make(chan struct{})
	var gotSum [32]byte
	var gotLen int64
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, _ := io.CopyN(h, r.Body, first)
		close(gotFirst)
		m, _ := io.Copy(h, r.Body)
		mu.Lock()
		gotLen = n + m
		copy(gotSum[:], h.Sum(nil))
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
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
	wg.Add(1)
	go func() {
		defer wg.Done()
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
	defer res.conn.Close()

	pr, pw := io.Pipe()
	req, _ := http.NewRequest("POST", "https://example.com/upload", pr)
	req.ContentLength = total
	writeErr := make(chan error, 1)
	go func() { writeErr <- req.Write(res.conn) }()
	go func() {
		defer pw.Close()
		if _, err := pw.Write(body[:first]); err != nil {
			return
		}
		select {
		case <-gotFirst:
		case <-time.After(5 * time.Second):
			pw.CloseWithError(io.ErrUnexpectedEOF) // the proxy held the body
			return
		}
		_, _ = pw.Write(body[first:])
	}()

	select {
	case <-gotFirst:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream got no body byte before the client sent the whole body: the proxy holds the request body")
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("client write: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(res.conn), req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status %d", resp.StatusCode)
	}
	res.conn.Close()
	wg.Wait() // the round-trip hook runs after the response is relayed
	mu.Lock()
	defer mu.Unlock()
	if want := sha256.Sum256(body); gotLen != total || gotSum != want {
		t.Fatalf("upstream got %d bytes (sum match %v), want %d intact", gotLen, gotSum == want, total)
	}
	if len(recorded) == 0 || !bytes.HasPrefix(body, recorded[:min(len(recorded), 4096)]) {
		t.Fatalf("recorded request body: %d bytes, not the body's start", len(recorded))
	}
	if holds != 1 || holdMethod != "POST" || holdURI != "/upload" {
		t.Fatalf("hold hook: %d calls, %s %s", holds, holdMethod, holdURI)
	}
}
