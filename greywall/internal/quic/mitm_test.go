package quic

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

	quicgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

// genTestCA makes a throwaway CA (PEM) and a pool that trusts it.
func genTestCA(t *testing.T) (*CA, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-mitm-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	ca, err := ParseCA(certPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return ca, pool
}

func TestLeafVerifiesAgainstCA(t *testing.T) {
	ca, pool := genTestCA(t)
	leaf, err := ca.Leaf("api.anthropic.com")
	if err != nil {
		t.Fatal(err)
	}
	crt, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := crt.Verify(x509.VerifyOptions{DNSName: "api.anthropic.com", Roots: pool}); err != nil {
		t.Fatalf("forged leaf does not verify: %v", err)
	}
}

func TestFrameRedactsAndGatesBodies(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPost, "https://claude.ai/api/x?y=1", nil)
	req.Host = "claude.ai"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-ant-secret")
	req.Header.Set("Cookie", "sessionKey=secret")
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"image/png"}, "Set-Cookie": {"s=1"}}}
	f := Frame(Transaction{Request: req, RequestBody: []byte(`{"p":1}`), Response: resp, ResponseBody: []byte("\x89PNG"), DestIP: "1.2.3.4", DestPort: 443, Duration: time.Millisecond},
		FrameOptions{SessionID: "s1"})
	if f.SessionID != "s1" || f.Payload.Proto != "HTTP/3" || f.Payload.URI != "/api/x?y=1" || f.Payload.DestIP != "1.2.3.4" {
		t.Fatalf("frame %+v", f)
	}
	if string(f.Payload.RequestBody) != `{"p":1}` || f.Payload.ResponseBody != nil {
		t.Fatalf("bodies: req=%q resp=%q (png must be gated out)", f.Payload.RequestBody, f.Payload.ResponseBody)
	}
	for k := range f.Payload.RequestHeaders {
		if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Cookie") {
			t.Fatalf("%s not redacted", k)
		}
	}
	if _, ok := f.Payload.ResponseHeaders["Set-Cookie"]; ok {
		t.Fatal("Set-Cookie not redacted")
	}
	// A wider allowlist (protobuf agents) captures what the default drops.
	f = Frame(Transaction{Request: req, Response: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/grpc"}}}, ResponseBody: []byte("pb")},
		FrameOptions{ContentTypes: []string{"application/grpc"}})
	if string(f.Payload.ResponseBody) != "pb" {
		t.Fatalf("custom content types: %q", f.Payload.ResponseBody)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// serveTestMITM runs Serve on a loopback socket and returns an HTTP/3 client
// trusting the CA, and the channel the handler's captures arrive on.
func serveTestMITM(t *testing.T, upstream http.RoundTripper, gate Gate) (*http3.Transport, chan endpointwire.HTTPTxnFrame) {
	t.Helper()
	ca, pool := genTestCA(t)
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	frames := make(chan endpointwire.HTTPTxnFrame, 4)
	h := Handler("127.0.0.1", 443, "api.anthropic.com", 0, gate, nil, func(tx Transaction) {
		frames <- Frame(tx, FrameOptions{SessionID: "s"})
	}, upstream, t.Logf)
	go func() { _ = Serve(pc, ca, "api.anthropic.com", h) }()
	addr := pc.LocalAddr().(*net.UDPAddr)
	client := &http3.Transport{
		TLSClientConfig: &tls.Config{ServerName: "api.anthropic.com", RootCAs: pool, NextProtos: []string{http3.NextProtoH3}},
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, qcfg *quicgo.Config) (*quicgo.Conn, error) {
			// Bind to loopback like the server, so a host
			// network extension (the macOS CI runner) never steers the flow.
			lp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				return nil, err
			}
			return quicgo.DialEarly(ctx, lp, addr, tlsCfg, qcfg)
		},
	}
	t.Cleanup(func() { _ = client.Close() })
	return client, frames
}

func TestServeEndToEnd(t *testing.T) {
	seen := make(chan string, 1)
	client, frames := serveTestMITM(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		seen <- r.Method + " " + r.Host + " " + string(b)
		return &http.Response{StatusCode: 201, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
	}), func(string) bool { return true })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{"model":"claude"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 201 || string(body) != `{"ok":true}` {
		t.Fatalf("relayed %d %q", resp.StatusCode, body)
	}
	if got := <-seen; got != `POST api.anthropic.com {"model":"claude"}` {
		t.Fatalf("upstream saw %q", got)
	}
	select {
	case f := <-frames:
		if f.Payload.Method != "POST" || f.Payload.StatusCode != 201 || string(f.Payload.RequestBody) != `{"model":"claude"}` {
			t.Fatalf("captured %+v", f.Payload)
		}
		if _, err := json.Marshal(f); err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("nothing captured")
	}
}

// A request the gate rejects (a coalesced host outside the profile's scope) is
// relayed but not captured.
func TestServeGateSkipsCapture(t *testing.T) {
	client, frames := serveTestMITM(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("x"))}, nil
	}), func(string) bool { return false })
	req, _ := http.NewRequest(http.MethodGet, "https://api.anthropic.com/", nil)
	resp, err := client.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	select {
	case f := <-frames:
		t.Fatalf("captured despite the gate: %+v", f.Payload)
	case <-time.After(300 * time.Millisecond):
	}
}

// The capture cap never bounds the relay.
func TestServeLargeResponseNotTruncated(t *testing.T) {
	big := strings.Repeat("a", BodyCap*2+123)
	client, frames := serveTestMITM(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(big))}, nil
	}), func(string) bool { return true })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.anthropic.com/big", nil)
	resp, err := client.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(got) != big {
		t.Fatalf("client got %d bytes, want %d", len(got), len(big))
	}
	f := <-frames
	if len(f.Payload.ResponseBody) != BodyCap || !f.Payload.ResponseBodyTruncated {
		t.Fatalf("captured %d bytes truncated=%v", len(f.Payload.ResponseBody), f.Payload.ResponseBodyTruncated)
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
	s := NewCaptureSink(&buf)
	src := fillPattern(BodyCap)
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
// Tail() must return the TRUE final TailCap bytes of the whole stream, not
// just whatever spilled past the head in one write.
func TestCaptureSink_Overflow_ReturnsTrueTail(t *testing.T) {
	overflow := TailCap + 5000
	src := fillPattern(BodyCap + 1 + overflow)
	var buf bytes.Buffer
	s := NewCaptureSink(&buf)
	if n, err := s.Write(src); err != nil || n != len(src) {
		t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(src))
	}
	if !bytes.Equal(buf.Bytes(), src[:BodyCap+1]) {
		t.Errorf("head buffer wrong: got %d bytes", buf.Len())
	}
	want := src[len(src)-TailCap:]
	if got := s.Tail(); !bytes.Equal(got, want) {
		t.Errorf("Tail() wrong: got %d bytes, want the last %d bytes of the stream", len(got), TailCap)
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
	src := fillPattern(BodyCap + 1 + overflow)
	var buf bytes.Buffer
	s := NewCaptureSink(&buf)
	if _, err := s.Write(src); err != nil {
		t.Fatalf("Write: %v", err)
	}
	want := src[len(src)-TailCap:]
	if got := s.Tail(); !bytes.Equal(got, want) {
		t.Errorf("Tail() = %d bytes, want the last %d bytes of the stream", len(got), TailCap)
	}
}

// Many small writes exercise the ring wrap logic across the head/tail
// boundary and across multiple wraps of the ring itself.
func TestCaptureSink_TinyWrites_CrossingBoundary(t *testing.T) {
	overflow := TailCap + 777
	src := fillPattern(BodyCap + 1 + overflow)
	var buf bytes.Buffer
	s := NewCaptureSink(&buf)
	for i := 0; i < len(src); i += 3 {
		end := i + 3
		if end > len(src) {
			end = len(src)
		}
		if _, err := s.Write(src[i:end]); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	want := src[len(src)-TailCap:]
	if got := s.Tail(); !bytes.Equal(got, want) {
		t.Errorf("Tail() wrong under tiny writes crossing the ring boundary")
	}
}

// captureQUICTxn must attach the sink's Tail() as RequestBodyTail when the
// request body was truncated and is identity-encoded.
// anthropicBodyEndingInUserID builds a plausible Anthropic request body of
// exactly total bytes whose final field is the metadata.user_id the
// dissector reads the conversation id from. The id sits at the very end,
// which is the whole reason a tail is shipped at all.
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
// the head cap by LESS than TailCap, the ring holds only those few overflow
// bytes, so anything straddling the head/tail seam — a session UUID, a JSON key,
// a string escape — is split across two buffers and complete in neither. The dissector
// then finds no id in the tail and falls back to the synthetic
// boot:pid:pidversion key, splitting the conversation: exactly the failure this
// whole feature exists to prevent, reappearing in a narrow size band.
//
// The sizes sweep the band rather than testing one point, because the bug is a
// property of the band (overflow < TailCap) and a single delta could be
// passed by an off-by-one supplement.
func TestCaptureSinkTail_ShortOverflowSpansHeadBoundary(t *testing.T) {
	const uuid = "fb2d8ed9-8d80-430b-b823-be530ff15a27"
	needle := []byte(`"user_id":"` + uuid + `"`)

	for _, delta := range []int{1, 8, 32, 64, 4096, TailCap / 2, TailCap - 1, TailCap, TailCap + 321} {
		total := BodyCap + delta
		t.Run(fmt.Sprintf("overflow=%d", delta), func(t *testing.T) {
			src := anthropicBodyEndingInUserID(t, total, uuid)

			var reqCap bytes.Buffer
			sink := NewCaptureSink(&reqCap)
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
			if len(got) > TailCap {
				t.Fatalf("tail is %d bytes, over the %d cap", len(got), TailCap)
			}
			// The tail must be a contiguous FINAL window of the body: the dissector
			// parses it as the body's end, so a gap or a reordering silently
			// corrupts what it reads.
			if !bytes.Equal(got, src[len(src)-len(got):]) {
				t.Fatal("tail is not a contiguous suffix of the body")
			}
			if !bytes.Contains(got, needle) {
				t.Errorf("tail (%d bytes) does not contain the complete user_id; "+
					"it is split across the head/tail boundary and the dissector will fall back to a synthetic key",
					len(got))
			}
		})
	}
}

// The complement: a body that fits the head cap still ships NO tail. Supplying
// the final window from the head must not start manufacturing tails for bodies
// that were never truncated — that would double every in-cap request's payload.
func TestCaptureSinkTail_InCapBodyShipsNoTail(t *testing.T) {
	for _, total := range []int{1024, BodyCap - 1, BodyCap} {
		var reqCap bytes.Buffer
		sink := NewCaptureSink(&reqCap)
		if _, err := sink.Write(fillPattern(total)); err != nil {
			t.Fatalf("write: %v", err)
		}
		if got := sink.Tail(); got != nil {
			t.Errorf("body of %d bytes (head cap %d) shipped a %d-byte tail; "+
				"capBody keeps the whole body, so there is nothing to recover",
				total, BodyCap, len(got))
		}
	}
}

// The other side of that boundary: capBody reports truncated=true the moment a
// body exceeds BodyCap, so BodyCap+1 MUST ship a tail. Keying the
// decision on "did anything reach the ring" instead of "did the shipped head
// lose anything" dropped the final byte of exactly this body — truncated, with
// nothing to recover it from.
func TestCaptureSinkTail_OneByteOverCapShipsTail(t *testing.T) {
	src := fillPattern(BodyCap + 1)
	var reqCap bytes.Buffer
	sink := NewCaptureSink(&reqCap)
	if _, err := sink.Write(src); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, truncated := CapBody(reqCap.Bytes()); !truncated {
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

// A sink's own cap replaces BodyCap, for both bodies of the frame.
func TestFrameBodyLimit(t *testing.T) {
	const limit = BodyCap * 2
	var reqCap, respCap bytes.Buffer
	sink := NewCaptureSinkMax(&reqCap, limit)
	_, _ = sink.Write(fillPattern(limit + 10))
	_, _ = NewCaptureSinkMax(&respCap, limit).Write(fillPattern(limit))
	h := http.Header{"Content-Type": {"application/json"}}
	req := httptest.NewRequest(http.MethodPost, "https://h.example/x", nil)
	req.Header = h
	p := Frame(Transaction{
		Request: req, RequestBody: reqCap.Bytes(), RequestSink: sink,
		Response: &http.Response{StatusCode: 200, Header: h}, ResponseBody: respCap.Bytes(),
	}, FrameOptions{}).Payload
	if len(p.RequestBody) != limit || !p.RequestBodyTruncated || len(p.RequestBodyTail) != TailCap {
		t.Errorf("request: %d bytes, truncated %v, tail %d", len(p.RequestBody), p.RequestBodyTruncated, len(p.RequestBodyTail))
	}
	if len(p.ResponseBody) != limit || p.ResponseBodyTruncated {
		t.Errorf("response: %d bytes, truncated %v", len(p.ResponseBody), p.ResponseBodyTruncated)
	}
}
