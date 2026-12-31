package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// quicTestExe is the signing ID of the program that owns the test sessions.
const quicTestExe = "com.example.editor"

// withLocalSession installs the default local layer and records session as
// a flow of its user, so a captured transaction of the session gets a tag.
func withLocalSession(t *testing.T, session string) {
	t.Helper()
	withLocalLayer(t)
	retainSession(session, localUID, engine.Identity{SigningID: quicTestExe}, true)
	t.Cleanup(func() { releaseSession(session) })
}

// wantLocalTag fails unless the frame carries the default profile's tag of
// the test session's owner.
func wantLocalTag(t *testing.T, f endpointwire.HTTPTxnFrame) {
	t.Helper()
	if f.Local == nil || f.Local.Profile != profile.DefaultID || f.Local.UID != localUID || f.Local.Exe != quicTestExe {
		t.Fatalf("local tag = %+v, want the default profile's for uid %d, exe %s", f.Local, localUID, quicTestExe)
	}
}

// genTestCA makes a throwaway CA cert+key (PEM) for the MITM to forge leaves from.
func genTestCA(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-mitm-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

// setTestCA installs a throwaway MITM CA and returns a root pool that trusts it.
func setTestCA(t *testing.T) *x509.CertPool {
	t.Helper()
	certPEM, keyPEM := genTestCA(t)
	orig := mitmCA.Load()
	mitmCA.Store(&mitmCAPEM{cert: certPEM, key: keyPEM})
	t.Cleanup(func() { mitmCA.Store(orig) })
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("append test CA to pool")
	}
	return pool
}

// forgeLeaf mints a leaf for the SNI, chained to and verifiable against the CA.
func TestForgeLeaf(t *testing.T) {
	pool := setTestCA(t)
	leaf, err := forgeLeaf(mitmCA.Load(), "api.anthropic.com")
	if err != nil {
		t.Fatalf("forgeLeaf: %v", err)
	}
	crt, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if _, err := crt.Verify(x509.VerifyOptions{DNSName: "api.anthropic.com", Roots: pool}); err != nil {
		t.Fatalf("forged leaf does not verify against the CA: %v", err)
	}
}

// captureQUICTxn builds the same HTTPTxnFrame the TCP MITM emits and lands it in
// the shared drain buffer.
func TestCaptureQUICTxn(t *testing.T) {
	drainHTTPTxns() // clear any residue from other tests
	withLocalSession(t, "boot:5:5")

	req, _ := http.NewRequest(http.MethodPost, "https://claude.ai/api/organizations/o/chat_conversations/c/completion?x=1", nil)
	req.Host = "claude.ai"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-ant-secret") // must be redacted
	req.Header.Set("Cookie", "sessionKey=secret")           // must be redacted
	resp := &http.Response{StatusCode: 200, Header: http.Header{
		"Content-Type": {"text/event-stream"},
		"Set-Cookie":   {"sess=abc"}, // must be redacted
	}}

	captureQUICTxn(req, []byte(`{"prompt":"hi"}`), nil, resp, []byte("event: message_stop"),
		"1.2.3.4", 443, "boot:5:5", 42*time.Millisecond, nil)

	nd := drainHTTPTxns()
	if nd == nil {
		t.Fatal("no frame captured")
	}
	var f endpointwire.HTTPTxnFrame
	if err := json.Unmarshal([]byte(strings.SplitN(string(nd), "\n", 2)[0]), &f); err != nil {
		t.Fatalf("unmarshal frame: %v", err)
	}
	if f.Kind != endpointwire.HTTPTxnKind || f.Payload.Method != "POST" || f.Payload.Host != "claude.ai" {
		t.Fatalf("frame mismatch: kind=%q method=%q host=%q", f.Kind, f.Payload.Method, f.Payload.Host)
	}
	if f.SessionID != "boot:5:5" {
		t.Fatalf("session_id = %q, want boot:5:5", f.SessionID)
	}
	wantLocalTag(t, f)
	if f.Payload.StatusCode != 200 || f.Payload.Proto != "HTTP/3" || f.Payload.DestIP != "1.2.3.4" {
		t.Fatalf("frame fields: status=%d proto=%q dstip=%q", f.Payload.StatusCode, f.Payload.Proto, f.Payload.DestIP)
	}
	if string(f.Payload.RequestBody) != `{"prompt":"hi"}` || string(f.Payload.ResponseBody) != "event: message_stop" {
		t.Fatalf("bodies: req=%q resp=%q", f.Payload.RequestBody, f.Payload.ResponseBody)
	}
	if f.Payload.URI != "/api/organizations/o/chat_conversations/c/completion?x=1" {
		t.Fatalf("uri=%q", f.Payload.URI)
	}
	// Sensitive headers must be redacted (dropped), matching the TCP path.
	for k := range f.Payload.RequestHeaders {
		if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Cookie") {
			t.Fatalf("sensitive request header %q not redacted", k)
		}
	}
	if f.Payload.RequestHeaders["Content-Type"] == nil {
		t.Fatal("Content-Type should survive redaction")
	}
	for k := range f.Payload.ResponseHeaders {
		if strings.EqualFold(k, "Set-Cookie") {
			t.Fatal("Set-Cookie not redacted in response headers")
		}
	}
}

// A transaction the local layer does not own is dropped: its session is not
// one of a user with a local layer, or the layer does not match the host.
func TestCaptureQUICTxn_NoLocalTagDropped(t *testing.T) {
	drainHTTPTxns()
	withLayerJSON(t, `{"version":1,"default_profile":{"exclude_hosts":["skip.example"]}}`)
	retainSession("boot:6:6", localUID, engine.Identity{SigningID: quicTestExe}, true)
	t.Cleanup(func() { releaseSession("boot:6:6") })
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}

	for _, c := range []struct{ session, host string }{
		{"boot:7:7", "claude.ai"},    // unknown session
		{"boot:6:6", "skip.example"}, // host outside the profile's scope
	} {
		req, _ := http.NewRequest(http.MethodGet, "https://"+c.host+"/x", nil)
		req.Host = c.host
		captureQUICTxn(req, nil, nil, resp, nil, "1.2.3.4", 443, c.session, time.Millisecond, nil)
		if nd := drainHTTPTxns(); nd != nil {
			t.Fatalf("session %s host %s: captured %q, want nothing", c.session, c.host, nd)
		}
	}
}

// A non-allowlisted (binary) body is not captured — matches the mitm content-type
// gate — while an allowlisted one is.
func TestCaptureQUICTxn_BodyContentTypeGate(t *testing.T) {
	drainHTTPTxns()
	withLocalSession(t, "boot:1:1")
	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/x", nil)
	req.Host = "api.anthropic.com"
	req.Header.Set("Content-Type", "application/octet-stream") // not allowlisted
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"image/png"}}}

	captureQUICTxn(req, []byte("\x00\x01\x02binary"), nil, resp, []byte("\x89PNG..."),
		"1.2.3.4", 443, "boot:1:1", time.Millisecond, nil)

	nd := drainHTTPTxns()
	if nd == nil {
		t.Fatal("no frame captured")
	}
	var f endpointwire.HTTPTxnFrame
	if err := json.Unmarshal([]byte(strings.SplitN(string(nd), "\n", 2)[0]), &f); err != nil {
		t.Fatalf("unmarshal frame: %v", err)
	}
	if f.Payload.RequestBody != nil || f.Payload.ResponseBody != nil {
		t.Fatalf("binary bodies should be dropped: req=%q resp=%q", f.Payload.RequestBody, f.Payload.ResponseBody)
	}
}

// fillPattern returns an n-byte slice with a repeating, position-distinguishing
// pattern, so a mis-sliced tail (wrong offset/order) shows up as a mismatch
// rather than an accidental equal-bytes false pass.
func fillPattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

// A body that fits entirely within the head cap never touches the tail ring.
func TestCaptureSink_StreamFitsHead_NoTail(t *testing.T) {
	var buf bytes.Buffer
	s := newCaptureSink(&buf)
	src := fillPattern(quicBodyCap)
	if n, err := s.Write(src); err != nil || n != len(src) {
		t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(src))
	}
	if got := s.Tail(); got != nil {
		t.Errorf("Tail() = %d bytes, want nil (stream fit head budget)", len(got))
	}
	if !bytes.Equal(buf.Bytes(), src) {
		t.Errorf("head buffer lost data")
	}
}

// A body that overflows the head cap by more than the tail ring's capacity:
// Tail() must return the TRUE final quicTailCap bytes of the whole stream, not
// just whatever spilled past the head in one write.
func TestCaptureSink_Overflow_ReturnsTrueTail(t *testing.T) {
	overflow := quicTailCap + 5000
	src := fillPattern(quicBodyCap + 1 + overflow)
	var buf bytes.Buffer
	s := newCaptureSink(&buf)
	if n, err := s.Write(src); err != nil || n != len(src) {
		t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(src))
	}
	if !bytes.Equal(buf.Bytes(), src[:quicBodyCap+1]) {
		t.Errorf("head buffer wrong: got %d bytes", buf.Len())
	}
	want := src[len(src)-quicTailCap:]
	if got := s.Tail(); !bytes.Equal(got, want) {
		t.Errorf("Tail() wrong: got %d bytes, want the last %d bytes of the stream", len(got), quicTailCap)
	}
}

// The overflow past the head cap is smaller than the tail ring: Tail() returns
// a FULL final window, supplemented from the head so nothing on the head/tail
// seam is split. (This test previously asserted the opposite — exactly the
// overflow bytes — which is the boundary bug: see
// TestCaptureSinkTail_ShortOverflowSpansHeadBoundary for what that costs.) The
// window must never contain stale ring bytes, which is what the suffix
// comparison below rules out.
func TestCaptureSink_OverflowSmallerThanRing(t *testing.T) {
	overflow := 500
	src := fillPattern(quicBodyCap + 1 + overflow)
	var buf bytes.Buffer
	s := newCaptureSink(&buf)
	if _, err := s.Write(src); err != nil {
		t.Fatalf("Write: %v", err)
	}
	want := src[len(src)-quicTailCap:]
	if got := s.Tail(); !bytes.Equal(got, want) {
		t.Errorf("Tail() = %d bytes, want the last %d bytes of the stream", len(got), quicTailCap)
	}
}

// Many small writes exercise the ring wrap logic across the head/tail
// boundary and across multiple wraps of the ring itself.
func TestCaptureSink_TinyWrites_CrossingBoundary(t *testing.T) {
	overflow := quicTailCap + 777
	src := fillPattern(quicBodyCap + 1 + overflow)
	var buf bytes.Buffer
	s := newCaptureSink(&buf)
	for i := 0; i < len(src); i += 3 {
		end := i + 3
		if end > len(src) {
			end = len(src)
		}
		if _, err := s.Write(src[i:end]); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	want := src[len(src)-quicTailCap:]
	if got := s.Tail(); !bytes.Equal(got, want) {
		t.Errorf("Tail() wrong under tiny writes crossing the ring boundary")
	}
}

// captureQUICTxn must attach the sink's Tail() as RequestBodyTail when the
// request body was truncated and is identity-encoded.
func TestCaptureQUICTxn_RequestBodyTail(t *testing.T) {
	drainHTTPTxns()
	withLocalSession(t, "boot:9:9")
	overflow := quicTailCap + 321
	src := fillPattern(quicBodyCap + 1 + overflow)

	var reqCap bytes.Buffer
	sink := newCaptureSink(&reqCap)
	if _, err := sink.Write(src); err != nil {
		t.Fatalf("write: %v", err)
	}

	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/x", nil)
	req.Host = "api.anthropic.com"
	req.Header.Set("Content-Type", "application/json")
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}}

	captureQUICTxn(req, reqCap.Bytes(), sink, resp, nil, "1.2.3.4", 443, "boot:9:9", time.Millisecond, nil)

	nd := drainHTTPTxns()
	var f endpointwire.HTTPTxnFrame
	if err := json.Unmarshal([]byte(strings.SplitN(string(nd), "\n", 2)[0]), &f); err != nil {
		t.Fatalf("unmarshal frame: %v", err)
	}
	if !f.Payload.RequestBodyTruncated {
		t.Fatal("expected RequestBodyTruncated=true for an over-cap body")
	}
	want := src[len(src)-quicTailCap:]
	if !bytes.Equal(f.Payload.RequestBodyTail, want) {
		t.Fatalf("RequestBodyTail wrong: got %d bytes, want the last %d bytes of the stream", len(f.Payload.RequestBodyTail), quicTailCap)
	}
}

// A Content-Encoded (e.g. gzip) request body must not ship a tail: a
// mid-stream slice of a compressed stream can't be decoded on its own.
func TestCaptureQUICTxn_RequestBodyTail_ContentEncoded_NoTail(t *testing.T) {
	drainHTTPTxns()
	withLocalSession(t, "boot:9:10")
	src := fillPattern(quicBodyCap + 1001)

	var reqCap bytes.Buffer
	sink := newCaptureSink(&reqCap)
	if _, err := sink.Write(src); err != nil {
		t.Fatalf("write: %v", err)
	}

	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/x", nil)
	req.Host = "api.anthropic.com"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}}

	captureQUICTxn(req, reqCap.Bytes(), sink, resp, nil, "1.2.3.4", 443, "boot:9:10", time.Millisecond, nil)

	nd := drainHTTPTxns()
	var f endpointwire.HTTPTxnFrame
	if err := json.Unmarshal([]byte(strings.SplitN(string(nd), "\n", 2)[0]), &f); err != nil {
		t.Fatalf("unmarshal frame: %v", err)
	}
	if f.Payload.RequestBodyTail != nil {
		t.Fatalf("Content-Encoded body must not ship a tail, got %d bytes", len(f.Payload.RequestBodyTail))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A coalesced HTTP/3 request whose :authority the per-request gate denies is
// relayed to the client but never captured; an admitted one is captured. This
// is the QUIC analogue of the TCP MITM's per-transaction host gate.
func TestMITMHandler_PerRequestHostGate(t *testing.T) {
	drainHTTPTxns()
	withLocalSession(t, "boot:1:1")
	upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{}`)),
		}, nil
	})
	// Gate admits *.claude.ai, denies everything else.
	gate := func(host string) bool { return strings.HasSuffix(host, ".claude.ai") }
	h := mitmHandler("1.2.3.4", 443, "api.claude.ai", "boot:1:1", 0, gate, upstream, nil)

	for _, host := range []string{"api.claude.ai", "telemetry.evil.com"} {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+"/x", nil)
		req.Host = host
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	frames := drainHTTPTxns()
	var got []endpointwire.HTTPTxnFrame
	if frames != nil {
		for line := range strings.SplitSeq(strings.TrimSpace(string(frames)), "\n") {
			var f endpointwire.HTTPTxnFrame
			if err := json.Unmarshal([]byte(line), &f); err != nil {
				t.Fatalf("bad frame %q: %v", line, err)
			}
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("captured %d transactions, want only the in-scope one", len(got))
	}
	if got[0].Payload.Host != "api.claude.ai" {
		t.Fatalf("captured %s, want api.claude.ai", got[0].Payload.Host)
	}
	wantLocalTag(t, got[0])
}

// End-to-end: a real HTTP/3 client speaks QUIC to the MITM (which presents a
// forged leaf), the MITM round-trips to an injected upstream, relays the response
// back, and captures the transaction — the whole Phase-2 path in process.
func TestServeQUICMITM_EndToEnd(t *testing.T) {
	drainHTTPTxns()
	withLocalSession(t, "boot:5:5")
	pool := setTestCA(t)

	// Injected upstream: echoes a fixed reply, reports the request it saw over a
	// channel (synchronized — the handler runs on a separate quic-go goroutine).
	seen := make(chan string, 1)
	upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seen <- r.Method + " " + r.Host
		return &http.Response{
			StatusCode: 201,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		}, nil
	})

	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen mitm: %v", err)
	}
	mitmAddr := pc.LocalAddr().(*net.UDPAddr)
	go func() {
		_ = serveQUICMITM(pc, "127.0.0.1", 443, "api.anthropic.com", "boot:5:5", 0,
			func(string) bool { return true }, upstream, nil)
	}()
	t.Cleanup(func() { _ = pc.Close() })

	// HTTP/3 client trusting the forged CA, dialing the MITM's UDP socket.
	client := &http3.Transport{
		TLSClientConfig: &tls.Config{ServerName: "api.anthropic.com", RootCAs: pool, NextProtos: []string{http3.NextProtoH3}},
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error) {
			// Loopback, as the server (no host extension steering).
			lp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				return nil, err
			}
			return quic.DialEarly(ctx, lp, mitmAddr, tlsCfg, quicCfg)
		},
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{"model":"claude"}`))
	resp, err := client.RoundTrip(req)
	if err != nil {
		t.Fatalf("client roundtrip through mitm: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != 201 || string(body) != `{"ok":true}` {
		t.Fatalf("relayed response: status=%d body=%q", resp.StatusCode, body)
	}
	select {
	case got := <-seen:
		if got != "POST api.anthropic.com" {
			t.Fatalf("upstream saw %q, want %q", got, "POST api.anthropic.com")
		}
	case <-time.After(time.Second):
		t.Fatal("upstream RoundTrip was not invoked")
	}

	// The MITM captured the transaction into the shared pipeline.
	nd := drainHTTPTxns()
	if nd == nil {
		t.Fatal("MITM captured no transaction")
	}
	var f endpointwire.HTTPTxnFrame
	_ = json.Unmarshal([]byte(strings.SplitN(string(nd), "\n", 2)[0]), &f)
	if f.Payload.Method != "POST" || f.Payload.StatusCode != 201 || string(f.Payload.ResponseBody) != `{"ok":true}` {
		t.Fatalf("captured frame: method=%q status=%d resp=%q", f.Payload.Method, f.Payload.StatusCode, f.Payload.ResponseBody)
	}
	if f.SessionID != "boot:5:5" {
		t.Fatalf("captured session_id = %q, want boot:5:5 (threaded through serveQUICMITM → captureQUICTxn)", f.SessionID)
	}
	wantLocalTag(t, f)
}

// A response body larger than quicBodyCap must be relayed to the client in FULL —
// the capture cap must not bound the relay. Regression for the login-breaking
// truncation bug (mitmHandler used to forward only the first quicBodyCap bytes).
// The captured frame keeps only the bounded, truncation-flagged prefix.
func TestServeQUICMITM_LargeResponseNotTruncated(t *testing.T) {
	drainHTTPTxns()
	withLocalSession(t, "boot:5:5")
	pool := setTestCA(t)

	const bodyLen = quicBodyCap*2 + 123 // well over the 256 KB capture cap
	bigBody := strings.Repeat("a", bodyLen)
	upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(bigBody)),
		}, nil
	})

	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen mitm: %v", err)
	}
	mitmAddr := pc.LocalAddr().(*net.UDPAddr)
	go func() {
		_ = serveQUICMITM(pc, "127.0.0.1", 443, "api.anthropic.com", "boot:5:5", 0,
			func(string) bool { return true }, upstream, nil)
	}()
	t.Cleanup(func() { _ = pc.Close() })

	client := &http3.Transport{
		TLSClientConfig: &tls.Config{ServerName: "api.anthropic.com", RootCAs: pool, NextProtos: []string{http3.NextProtoH3}},
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error) {
			// Loopback, as the server (no host extension steering).
			lp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				return nil, err
			}
			return quic.DialEarly(ctx, lp, mitmAddr, tlsCfg, quicCfg)
		},
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.anthropic.com/big", nil)
	resp, err := client.RoundTrip(req)
	if err != nil {
		t.Fatalf("client roundtrip through mitm: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, _ := io.ReadAll(resp.Body)

	// The client must receive the FULL body, not the capture cap.
	if len(got) != bodyLen {
		t.Fatalf("client received %d bytes, want %d (relay must not be capped by quicBodyCap)", len(got), bodyLen)
	}
	if string(got) != bigBody {
		t.Fatal("relayed body content mismatch")
	}

	// Capture keeps only the bounded, truncation-flagged prefix.
	nd := drainHTTPTxns()
	if nd == nil {
		t.Fatal("no transaction captured")
	}
	var f endpointwire.HTTPTxnFrame
	_ = json.Unmarshal([]byte(strings.SplitN(string(nd), "\n", 2)[0]), &f)
	if len(f.Payload.ResponseBody) != quicBodyCap {
		t.Errorf("captured body = %d bytes, want %d (bounded capture)", len(f.Payload.ResponseBody), quicBodyCap)
	}
	if !f.Payload.ResponseBodyTruncated {
		t.Error("ResponseBodyTruncated = false, want true for an over-cap body")
	}
}

// anthropicBodyEndingInUserID builds a plausible Anthropic request body of
// exactly total bytes whose final field is the metadata.user_id the
// dissector reads the conversation id from. The id sits at the very end,
// which is the whole reason a tail is kept at all.
func anthropicBodyEndingInUserID(t *testing.T, total int, uuid string) []byte {
	t.Helper()
	const head = `{"model":"claude-opus-4","messages":[{"role":"user","content":"`
	tail := `"}],"metadata":{"user_id":"` + uuid + `"}}`
	pad := total - len(head) - len(tail)
	if pad < 0 {
		t.Fatalf("total %d is too small to hold the envelope (%d bytes)", total, len(head)+len(tail))
	}
	return []byte(head + strings.Repeat("x", pad) + tail)
}

// The boundary case the rolling ring alone cannot serve. When a body overflows
// the head cap by LESS than quicTailCap, the ring holds only those few overflow
// bytes, so anything straddling the head/tail seam — a session UUID, a JSON key,
// a string escape — is split across two buffers and complete in neither. A
// reader then finds no id in the tail and falls back to the synthetic
// boot:pid:pidversion key, splitting the conversation: exactly the failure this
// whole feature exists to prevent, reappearing in a narrow size band.
//
// The sizes sweep the band rather than testing one point, because the bug is a
// property of the band (overflow < quicTailCap) and a single delta could be
// passed by an off-by-one supplement.
func TestCaptureSinkTail_ShortOverflowSpansHeadBoundary(t *testing.T) {
	const uuid = "fb2d8ed9-8d80-430b-b823-be530ff15a27"
	needle := []byte(`"user_id":"` + uuid + `"`)

	for _, delta := range []int{1, 8, 32, 64, 4096, quicTailCap / 2, quicTailCap - 1, quicTailCap, quicTailCap + 321} {
		total := quicBodyCap + delta
		t.Run(fmt.Sprintf("overflow=%d", delta), func(t *testing.T) {
			src := anthropicBodyEndingInUserID(t, total, uuid)

			var reqCap bytes.Buffer
			sink := newCaptureSink(&reqCap)
			// Write in chunks, as a TeeReader would, so the result can't depend
			// on the body arriving as one convenient slice.
			for off := 0; off < len(src); off += 8192 {
				end := min(off+8192, len(src))
				if _, err := sink.Write(src[off:end]); err != nil {
					t.Fatalf("write: %v", err)
				}
			}

			got := sink.Tail()
			if len(got) == 0 {
				t.Fatal("an over-cap body must ship a tail")
			}
			if len(got) > quicTailCap {
				t.Fatalf("tail is %d bytes, over the %d cap", len(got), quicTailCap)
			}
			// The tail must be a contiguous FINAL window of the body: a reader
			// parses it as the body's end, so a gap or a reordering silently
			// corrupts what it reads.
			if !bytes.Equal(got, src[len(src)-len(got):]) {
				t.Fatal("tail is not a contiguous suffix of the body")
			}
			if !bytes.Contains(got, needle) {
				t.Errorf("tail (%d bytes) does not contain the complete user_id; "+
					"it is split across the head/tail boundary and a reader will fall back to a synthetic key",
					len(got))
			}
		})
	}
}

// The complement: a body that fits the head cap still ships NO tail. Supplying
// the final window from the head must not start manufacturing tails for bodies
// that were never truncated — that would double every in-cap request's payload.
func TestCaptureSinkTail_InCapBodyShipsNoTail(t *testing.T) {
	for _, total := range []int{1024, quicBodyCap - 1, quicBodyCap} {
		var reqCap bytes.Buffer
		sink := newCaptureSink(&reqCap)
		if _, err := sink.Write(fillPattern(total)); err != nil {
			t.Fatalf("write: %v", err)
		}
		if got := sink.Tail(); got != nil {
			t.Errorf("body of %d bytes (head cap %d) shipped a %d-byte tail; "+
				"capBody keeps the whole body, so there is nothing to recover",
				total, quicBodyCap, len(got))
		}
	}
}

// The other side of that boundary: capBody reports truncated=true the moment a
// body exceeds quicBodyCap, so quicBodyCap+1 MUST ship a tail. Keying the
// decision on "did anything reach the ring" instead of "did the shipped head
// lose anything" dropped the final byte of exactly this body — truncated, with
// nothing to recover it from.
func TestCaptureSinkTail_OneByteOverCapShipsTail(t *testing.T) {
	src := fillPattern(quicBodyCap + 1)
	var reqCap bytes.Buffer
	sink := newCaptureSink(&reqCap)
	if _, err := sink.Write(src); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, truncated := capBody(reqCap.Bytes()); !truncated {
		t.Fatal("precondition: capBody should report this body truncated")
	}
	got := sink.Tail()
	if len(got) == 0 {
		t.Fatal("a truncated body must ship a tail, however little the head lost")
	}
	if !bytes.Equal(got, src[len(src)-len(got):]) {
		t.Error("tail is not a contiguous suffix of the body")
	}
}
