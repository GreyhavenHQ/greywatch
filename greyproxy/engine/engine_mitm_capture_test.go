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
	"strings"
	"sync"
	"testing"
	"time"
)

// upstreamTLSEcho is like upstreamTLS but fully consumes the request body, so a
// MITM'd round-trip with a request body completes cleanly and the sniffer can
// record it. Responds 200 with a small text body.
func upstreamTLSEcho(t *testing.T, leaf tls.Certificate) (host string, port int) {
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
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, req.Body) // drain the body so the round-trip closes
				_ = req.Body.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi")
			}()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ = strconv.Atoi(p)
	return h, port
}

// upstreamTLSRespondBody is like upstreamTLSEcho but returns a caller-chosen
// response Content-Type and body, so a test can exercise response-body capture
// (gating + cap) independently of the request. The request body is drained.
func upstreamTLSRespondBody(t *testing.T, leaf tls.Certificate, respCT, respBody string) (host string, port int) {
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
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				_ = req.Body.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: "+respCT+
					"\r\nContent-Length: "+strconv.Itoa(len(respBody))+"\r\nConnection: close\r\n\r\n"+respBody)
			}()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ = strconv.Atoi(p)
	return h, port
}

// captureRoundTrip drives one MITM'd request through an engine configured with
// the given capture settings and returns the single Transaction observed.
// rawRequest is written verbatim after the TLS handshake. The upstream echoes a
// small text/plain "hi" response.
func captureRoundTrip(t *testing.T, cap MITMCaptureConfig, rawRequest string) Transaction {
	t.Helper()
	return captureRoundTripUp(t, cap, rawRequest, upstreamTLSEcho)
}

// captureRoundTripUp is captureRoundTrip with a caller-supplied upstream factory,
// letting a test control the response (Content-Type, body) for response-capture
// coverage.
func captureRoundTripUp(t *testing.T, cap MITMCaptureConfig, rawRequest string, upstream func(*testing.T, tls.Certificate) (string, int)) Transaction {
	t.Helper()
	return captureRoundTripCfg(t, cap, rawRequest, upstream, nil)
}

// captureRoundTripCfg is captureRoundTripUp with hooks to adjust the engine
// Config before New (e.g. to turn DissectLLM on) and the Engine after it.
func captureRoundTripCfg(t *testing.T, cap MITMCaptureConfig, rawRequest string, upstream func(*testing.T, tls.Certificate) (string, int), tune func(*Config), setup ...func(*Engine)) Transaction {
	t.Helper()
	txs := captureRoundTrips(t, cap, rawRequest, upstream, tune, nil, setup...)
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	return txs[0]
}

// captureRoundTrips is captureRoundTripCfg with a flow tweak, returning every
// transaction reported (possibly none).
func captureRoundTrips(t *testing.T, cap MITMCaptureConfig, rawRequest string, upstream func(*testing.T, tls.Certificate) (string, int), tune func(*Config), flowTune func(*Flow), setup ...func(*Engine)) []Transaction {
	t.Helper()
	const sni = "svc.test.internal"

	mitmCACert, _, caCertPEM, caKeyPEM := genCA(t)
	upCACert, upCAKey, _, _ := genCA(t)
	upLeaf := genLeaf(t, upCACert, upCAKey, sni)
	upHost, upPort := upstream(t, upLeaf)
	upRoots := x509.NewCertPool()
	upRoots.AddCert(upCACert)

	var (
		mu sync.Mutex
		tx []Transaction
	)
	cfg := Config{
		MITMCACertPEM:       caCertPEM,
		MITMCAKeyPEM:        caKeyPEM,
		MITMUpstreamRootCAs: upRoots,
		MITMCapture:         cap,
		OnTransaction:       func(tr Transaction) { mu.Lock(); tx = append(tx, tr); mu.Unlock() },
	}
	if tune != nil {
		tune(&cfg)
	}
	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range setup {
		fn(eng)
	}

	flow := Flow{IP: upHost, Port: upPort, Identity: Identity{Path: "/usr/bin/curl"}, LocalCapture: func(string) bool { return true }}
	if flowTune != nil {
		flowTune(&flow)
	}
	clientLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientLn.Close() })

	handleErr := make(chan error, 1)
	go func() {
		conn, err := clientLn.Accept()
		if err != nil {
			handleErr <- err
			return
		}
		handleErr <- eng.Handle(context.Background(), conn, flow)
	}()

	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(mitmCACert)
	raw, err := net.Dial("tcp", clientLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	tconn := tls.Client(raw, &tls.Config{ServerName: sni, RootCAs: clientRoots})
	_ = tconn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if _, err := io.WriteString(tconn, rawRequest); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tconn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	select {
	case err := <-handleErr:
		// The test only waits for the handler; its error (often the client
		// side closing) is not a failure, but it helps when a run goes wrong.
		if err != nil {
			t.Logf("handler: %v", err)
		}
	case <-time.After(3 * time.Second):
	}

	mu.Lock()
	defer mu.Unlock()
	return append([]Transaction(nil), tx...)
}

// With capture on, a POST round-trip surfaces the request body + headers, with
// Authorization redacted and the response headers attached.
func TestMITMCapture_HeadersAndBody(t *testing.T) {
	body := `{"k":"v"}`
	req := "POST /submit HTTP/1.1\r\nHost: svc.test.internal\r\n" +
		"Authorization: Bearer topsecret\r\nContent-Type: application/json\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body

	got := captureRoundTrip(t, MITMCaptureConfig{Headers: true, Bodies: true}, req)

	if got.Method != "POST" {
		t.Errorf("method = %q", got.Method)
	}
	if got.RequestID == "" {
		t.Error("RequestID should be set")
	}
	if got.RequestHeaders == nil {
		t.Fatal("RequestHeaders nil with Headers capture on")
	}
	if got.RequestHeaders.Get("Authorization") != "" {
		t.Errorf("Authorization not redacted: %q", got.RequestHeaders.Get("Authorization"))
	}
	if got.RequestHeaders.Get("Content-Type") != "application/json" {
		t.Errorf("Content-Type = %q", got.RequestHeaders.Get("Content-Type"))
	}
	if string(got.RequestBody) != body {
		t.Errorf("RequestBody = %q, want %q", got.RequestBody, body)
	}
	if got.RequestBodyTruncated {
		t.Error("body should not be marked truncated")
	}
	if got.ResponseHeaders.Get("Content-Type") != "text/plain" {
		t.Errorf("ResponseHeaders Content-Type = %q", got.ResponseHeaders.Get("Content-Type"))
	}
	// The upstream's text/plain "hi" reply is allowlisted, so it is captured too.
	if string(got.ResponseBody) != "hi" {
		t.Errorf("ResponseBody = %q, want %q", got.ResponseBody, "hi")
	}
	if got.ResponseBodyTruncated {
		t.Error("response body should not be marked truncated")
	}
}

// Capture off (zero config) keeps the historical metadata-only behavior: no
// headers, no body, even though the round-trip carried both.
func TestMITMCapture_DisabledByDefault(t *testing.T) {
	body := `{"k":"v"}`
	req := "POST /submit HTTP/1.1\r\nHost: svc.test.internal\r\nContent-Type: application/json\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body

	got := captureRoundTrip(t, MITMCaptureConfig{}, req)

	if got.RequestHeaders != nil || got.ResponseHeaders != nil {
		t.Error("headers captured despite capture being off")
	}
	if got.RequestBody != nil {
		t.Errorf("body captured despite capture being off: %q", got.RequestBody)
	}
	if got.ResponseBody != nil {
		t.Errorf("response body captured despite capture being off: %q", got.ResponseBody)
	}
	if got.Method != "POST" { // metadata still flows
		t.Errorf("method = %q", got.Method)
	}
}

// The response body is gated by the RESPONSE Content-Type, independently of the
// request: a JSON request drawing a binary reply captures the request body but
// not the response body (guards against reading the request CT for both).
func TestMITMCapture_ResponseBodyContentTypeGated(t *testing.T) {
	body := `{"k":"v"}`
	req := "POST /submit HTTP/1.1\r\nHost: svc.test.internal\r\nContent-Type: application/json\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body

	got := captureRoundTripUp(t, MITMCaptureConfig{Headers: true, Bodies: true}, req,
		func(t *testing.T, leaf tls.Certificate) (string, int) {
			return upstreamTLSRespondBody(t, leaf, "application/octet-stream", "\x00\x01binary\x02")
		})

	if string(got.RequestBody) != body {
		t.Errorf("request body should still be captured: %q", got.RequestBody)
	}
	if got.ResponseBody != nil {
		t.Errorf("binary response body should be skipped, got %q", got.ResponseBody)
	}
}

// A response body over the cap is truncated and flagged, using the same cap as
// the request body.
func TestMITMCapture_ResponseBodyCap(t *testing.T) {
	respBody := `{"data":"` + strings.Repeat("y", 200) + `"}`
	req := "GET /big HTTP/1.1\r\nHost: svc.test.internal\r\nConnection: close\r\n\r\n"

	got := captureRoundTripUp(t, MITMCaptureConfig{Bodies: true, MaxBodyBytes: 16}, req,
		func(t *testing.T, leaf tls.Certificate) (string, int) {
			return upstreamTLSRespondBody(t, leaf, "application/json", respBody)
		})

	if !got.ResponseBodyTruncated {
		t.Error("expected ResponseBodyTruncated=true")
	}
	if len(got.ResponseBody) != 16 {
		t.Errorf("response body len = %d, want 16", len(got.ResponseBody))
	}
}

// A non-allowlisted Content-Type skips body capture but still records headers.
func TestMITMCapture_BodyContentTypeGated(t *testing.T) {
	body := "\x00\x01binary\x02"
	req := "POST /upload HTTP/1.1\r\nHost: svc.test.internal\r\nContent-Type: application/octet-stream\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body

	got := captureRoundTrip(t, MITMCaptureConfig{Headers: true, Bodies: true}, req)

	if got.RequestBody != nil {
		t.Errorf("binary body should be skipped, got %q", got.RequestBody)
	}
	if got.RequestHeaders.Get("Content-Type") != "application/octet-stream" {
		t.Error("headers should still be captured for a gated body")
	}
}

// Bodies over the cap are truncated and flagged.
func TestMITMCapture_BodyCap(t *testing.T) {
	body := `{"data":"` + strings.Repeat("x", 200) + `"}`
	req := "POST /big HTTP/1.1\r\nHost: svc.test.internal\r\nContent-Type: application/json\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body

	got := captureRoundTrip(t, MITMCaptureConfig{Bodies: true, MaxBodyBytes: 16}, req)

	if !got.RequestBodyTruncated {
		t.Error("expected RequestBodyTruncated=true")
	}
	if len(got.RequestBody) != 16 {
		t.Errorf("body len = %d, want 16", len(got.RequestBody))
	}
}

// A flow's own limit replaces the engine's. With the largest one (2 MiB) a
// body one byte longer is still flagged, and the request keeps its real end.
func TestMITMCapture_FlowBodyLimit(t *testing.T) {
	const limit = 2 << 20
	for _, extra := range []int{0, 1, 200 << 10} {
		body := strings.Repeat("x", limit+extra-3) + "END"
		req := "POST /big HTTP/1.1\r\nHost: svc.test.internal\r\nContent-Type: application/json\r\n" +
			"Content-Length: " + strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body
		txs := captureRoundTrips(t, MITMCaptureConfig{Bodies: true, MaxBodyBytes: 16}, req,
			func(t *testing.T, leaf tls.Certificate) (string, int) {
				return upstreamTLSRespondBody(t, leaf, "application/json", body)
			}, nil, func(f *Flow) { f.MaxBodyBytes = limit })
		if len(txs) != 1 {
			t.Fatalf("+%d: %d transactions, want 1", extra, len(txs))
		}
		got, cut := txs[0], extra > 0
		if len(got.RequestBody) != limit || len(got.ResponseBody) != limit {
			t.Errorf("+%d: kept %d and %d bytes, want %d", extra, len(got.RequestBody), len(got.ResponseBody), limit)
		}
		if got.RequestBodyTruncated != cut || got.ResponseBodyTruncated != cut {
			t.Errorf("+%d: truncated %v and %v, want %v", extra, got.RequestBodyTruncated, got.ResponseBodyTruncated, cut)
		}
		if cut != strings.HasSuffix(string(got.RequestBodyTail), "END") {
			t.Errorf("+%d: tail of %d bytes does not end the body", extra, len(got.RequestBodyTail))
		}
	}
}
