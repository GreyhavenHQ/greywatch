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
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/panics"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// The HTTP/3 MITM (from darwin/core/quicmitm_darwin.go): terminate the
// client's QUIC connection with a leaf forged from the MITM CA, serve HTTP/3,
// round-trip each request to the real server and capture the transaction.
// Capture-only: requests and responses are relayed unchanged and in full.

// BodyCap is the default per-body capture cap (as the TCP MITM's); past the
// cap the body is cut and flagged truncated.
const BodyCap = 256 << 10

// CA is a parsed MITM CA.
type CA struct {
	pair tls.Certificate
	cert *x509.Certificate
}

// ParseCA parses the CA certificate and key (PEM).
func ParseCA(certPEM, keyPEM []byte) (*CA, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("quic mitm: parse CA: %w", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("quic mitm: parse CA cert: %w", err)
	}
	return &CA{pair: pair, cert: cert}, nil
}

// Leaf mints a short-lived leaf for sni signed by the CA, chain [leaf, ca],
// the QUIC analog of the leaf the TCP engine forges.
func (ca *CA) Leaf(sni string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.pair.PrivateKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("quic mitm: sign leaf: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.pair.Certificate[0]}, PrivateKey: key}, nil
}

// ForgeLeaf parses the CA and mints one leaf (callers that forge often keep
// a CA).
func ForgeLeaf(certPEM, keyPEM []byte, sni string) (tls.Certificate, error) {
	ca, err := ParseCA(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	return ca.Leaf(sni)
}

// CapBody caps a captured body at BodyCap, reporting whether it was cut.
func CapBody(b []byte) ([]byte, bool) { return capBody(b, BodyCap) }

func capBody(b []byte, limit int) ([]byte, bool) {
	if len(b) > limit {
		return b[:limit], true
	}
	return b, false
}

// redactedHeaders are dropped from captured headers, as the TCP MITM does
// (credentials: notably Authorization: Bearer <api key>).
var redactedHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
}

// DefaultBodyContentTypes gate body capture to textual payloads.
var DefaultBodyContentTypes = []string{"text/", "application/json"}

// RedactHeaders copies h without the credential headers.
func RedactHeaders(h http.Header) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, v := range h {
		if redactedHeaders[strings.ToLower(k)] {
			continue
		}
		out[k] = v
	}
	return out
}

// CaptureBody caps body when its Content-Type is allowed (types: prefixes;
// nil means DefaultBodyContentTypes); otherwise it isn't captured.
func CaptureBody(contentType string, body []byte, types []string) ([]byte, bool) {
	return captureBody(contentType, body, types, BodyCap)
}

func captureBody(contentType string, body []byte, types []string, limit int) ([]byte, bool) {
	if types == nil {
		types = DefaultBodyContentTypes
	}
	ct := strings.ToLower(contentType)
	for _, p := range types {
		if strings.HasPrefix(ct, p) {
			return capBody(body, limit)
		}
	}
	return nil, false
}

func reqID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Transaction is one reconstructed HTTP/3 round trip.
type Transaction struct {
	Request      *http.Request
	RequestBody  []byte // capped head (the sink's cap+1)
	RequestSink  *CaptureSink
	Response     *http.Response
	ResponseBody []byte
	DestIP       string
	DestPort     int
	Duration     time.Duration
}

// FrameOptions shape the frame a Transaction becomes.
type FrameOptions struct {
	SessionID string
	// ContentTypes gate body capture (nil: DefaultBodyContentTypes).
	ContentTypes []string
	// Dissect, when set, is the engine's own extraction of the round trip.
	Dissect func(engine.RoundTrip) *endpointwire.Dissected
}

// Frame builds the HTTPTxnFrame for tx: redacted headers, gated and capped
// bodies, and the request's true tail when an identity-encoded body was cut
// (a compressed slice can't be decoded), as the TCP MITM ships them.
func Frame(tx Transaction, o FrameOptions) endpointwire.HTTPTxnFrame {
	req, resp := tx.Request, tx.Response
	limit := tx.RequestSink.limit() // one cap for both bodies
	rb, rbt := captureBody(req.Header.Get("Content-Type"), tx.RequestBody, o.ContentTypes, limit)
	sb, sbt := captureBody(resp.Header.Get("Content-Type"), tx.ResponseBody, o.ContentTypes, limit)
	var reqTail []byte
	if rbt {
		if enc := strings.ToLower(strings.TrimSpace(req.Header.Get("Content-Encoding"))); enc == "" || enc == "identity" {
			reqTail = tx.RequestSink.Tail()
		}
	}
	var dissected *endpointwire.Dissected
	if o.Dissect != nil {
		dissected = o.Dissect(engine.RoundTrip{
			URL:             "https://" + req.Host + req.URL.RequestURI(),
			Method:          req.Method,
			Host:            req.Host,
			RequestHeaders:  req.Header,
			ResponseHeaders: resp.Header,
			RequestBody:     tx.RequestBody,
			RequestBodyTail: reqTail,
			ResponseBody:    tx.ResponseBody,
			Timestamp:       time.Now(),
			DurationMs:      tx.Duration.Milliseconds(),
		})
	}
	return endpointwire.HTTPTxnFrame{
		TS:        time.Now().UnixMilli(),
		Kind:      endpointwire.HTTPTxnKind,
		SessionID: o.SessionID,
		Payload: endpointwire.HTTPTxnPayload{
			RequestID:             reqID(),
			Method:                req.Method,
			Host:                  req.Host,
			URI:                   req.URL.RequestURI(),
			Proto:                 "HTTP/3",
			StatusCode:            resp.StatusCode,
			DurationMs:            tx.Duration.Milliseconds(),
			DestIP:                tx.DestIP,
			DestPort:              tx.DestPort,
			RequestHeaders:        RedactHeaders(req.Header),
			ResponseHeaders:       RedactHeaders(resp.Header),
			RequestBody:           rb,
			RequestBodyTruncated:  rbt,
			RequestBodyTail:       reqTail,
			ResponseBody:          sb,
			ResponseBodyTruncated: sbt,
			Dissected:             dissected,
		},
	}
}

// TailCap mirrors mitm.DefaultTailBodyBytes: the size of the rolling ring
// that keeps the true final bytes of a request body past the head cap.
const TailCap = 128 * 1024

// CaptureSink is an io.Writer that keeps at most its cap+1 head bytes in
// buf, silently discarding the rest, plus a rolling TailCap-byte tail of
// everything past the head so the true end of an over-cap body survives
// (request_body_tail). Used as the sink of an io.TeeReader so a body can be
// relayed in full while only a bounded prefix (+ tail) is captured (the head's
// +1 lets capBody still detect truncation). It MUST NOT return an error or a
// short write: a TeeReader propagates a sink write failure out of its Read,
// which would abort the io.Copy relaying the body to the client — the very
// truncation this fixes.
type CaptureSink struct {
	buf         *bytes.Buffer
	tailBuf     []byte
	tailPos     int
	tailWritten int
	total       int // every byte seen, including those discarded past the head
	max         int // the cap; 0: BodyCap
}

// NewCaptureSink is a sink with the default cap.
func NewCaptureSink(buf *bytes.Buffer) *CaptureSink { return NewCaptureSinkMax(buf, 0) }

// NewCaptureSinkMax is a sink with the cap max (<= 0: BodyCap).
func NewCaptureSinkMax(buf *bytes.Buffer, max int) *CaptureSink {
	return &CaptureSink{buf: buf, max: max}
}

func (s *CaptureSink) limit() int {
	if s == nil || s.max <= 0 {
		return BodyCap
	}
	return s.max
}

func (s *CaptureSink) Write(p []byte) (int, error) {
	s.total += len(p)
	c := p
	if room := s.limit() + 1 - s.buf.Len(); room > 0 {
		if len(c) > room {
			s.buf.Write(c[:room])
			c = c[room:]
		} else {
			s.buf.Write(c)
			c = nil
		}
	}
	if len(c) > 0 {
		s.writeTail(c)
	}
	return len(p), nil // always report the full write, never error
}

// writeTail records c into the rolling ring, keeping only the last
// TailCap bytes seen across all calls.
func (s *CaptureSink) writeTail(c []byte) {
	if s.tailBuf == nil {
		s.tailBuf = make([]byte, TailCap)
	}
	if len(c) >= TailCap {
		copy(s.tailBuf, c[len(c)-TailCap:])
		s.tailPos, s.tailWritten = 0, TailCap
		return
	}
	n := copy(s.tailBuf[s.tailPos:], c)
	copy(s.tailBuf, c[n:])
	s.tailPos = (s.tailPos + len(c)) % TailCap
	s.tailWritten += len(c)
	if s.tailWritten > TailCap {
		s.tailWritten = TailCap
	}
}

// Tail returns the final min(TailCap, total) bytes of the body in order, or
// nil when the body fit the SHIPPED head (the cap) and therefore
// already ends where the body ends.
//
// The window is supplemented from the head buffer whenever the ring holds fewer
// than TailCap bytes, so it OVERLAPS the head rather than starting exactly
// where the head stopped. That overlap is the point. A body overflowing the cap
// by less than TailCap leaves the ring holding only those few overflow
// bytes, which splits whatever sits on the seam — a session UUID, a JSON key, a
// string escape — across two buffers, complete in neither. The dissector reads the
// conversation id out of the body's end, so on that narrow size band it would
// find nothing and fall back to the synthetic boot:pid:pidversion key: the exact
// conversation split request_body_tail exists to prevent, reintroduced by the
// buffer geometry.
//
// The cost is that a body just over the cap now ships up to TailCap bytes
// it already sent in the head. That is bounded (the tail is never larger than
// TailCap, so head+tail stays ≤ cap+TailCap), it only applies
// to bodies that were truncated, and it is counted against the capture buffer's
// byte budget in frameSize — the alternative, supplementing by some "big
// enough" margin instead, needs a constant the endpoint cannot derive, because
// only the dissector knows how long the things it matches are.
func (s *CaptureSink) Tail() []byte {
	if s == nil || s.total <= s.limit() {
		return nil
	}
	ring := min(s.tailWritten, TailCap)
	head := s.buf.Bytes()
	fromHead := min(TailCap-ring, len(head))

	out := make([]byte, 0, fromHead+ring)
	out = append(out, head[len(head)-fromHead:]...)
	if s.tailWritten < TailCap {
		return append(out, s.tailBuf[:s.tailWritten]...)
	}
	out = append(out, s.tailBuf[s.tailPos:]...)
	return append(out, s.tailBuf[:s.tailPos]...)
}

// Gate re-evaluates the host scope for one request's :authority (which can
// differ from the connection's SNI on a coalesced HTTP/3 connection):
// whether to capture it.
type Gate func(host string) (capture bool)

// Handler reconstructs each HTTP/3 request on the terminated connection,
// round-trips it to upstream, relays the response, and hands each round trip
// the gate admits to onTxn. Relaying is lossless and streamed: a tee keeps
// only a bounded prefix (and the request's tail) for capture; capture never
// bounds the relay. hold, when set, decides each request first (request
// rules): true answers 403 without contacting the server. maxBody caps each
// captured body (<= 0: BodyCap). logf may be nil.
func Handler(dstIP string, dstPort int, sni string, maxBody int, gate Gate, hold func(*http.Request) bool, onTxn func(tx Transaction), upstream http.RoundTripper, logf func(string, ...any)) http.Handler {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		defer func() { _ = r.Body.Close() }()
		if hold != nil && hold(r) {
			http.Error(w, "blocked by policy", http.StatusForbidden)
			return
		}

		var reqCap bytes.Buffer
		reqSink := NewCaptureSinkMax(&reqCap, maxBody)
		// The MITM forwards to the server the client was talking to (its SNI,
		// dialed at the flow's original address): not attacker-chosen.
		out, err := http.NewRequestWithContext(r.Context(), r.Method, "https://"+sni+r.URL.RequestURI(), io.TeeReader(r.Body, reqSink)) //nolint:gosec // see above
		if err != nil {
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
		out.Header = r.Header.Clone()
		out.Host = r.Host
		out.ContentLength = r.ContentLength // keep framing; -1 (unknown) rides through

		resp, err := upstream.RoundTrip(out)
		if err != nil {
			logf("quic mitm upstream %s:%d roundtrip: %v", dstIP, dstPort, err)
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)

		var respCap bytes.Buffer
		if _, err := io.Copy(w, io.TeeReader(resp.Body, NewCaptureSinkMax(&respCap, maxBody))); err != nil {
			logf("quic mitm relay %s:%d: %v", dstIP, dstPort, err)
		}
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		if gate(r.Host) {
			onTxn(Transaction{
				Request: r, RequestBody: reqCap.Bytes(), RequestSink: reqSink,
				Response: resp, ResponseBody: respCap.Bytes(),
				DestIP: dstIP, DestPort: dstPort, Duration: time.Since(start),
			})
		}
	})
}

// NewUpstreamKex is NewUpstream that also hands each upstream connection's
// TLS state to onTLS once its handshake completes (the key exchange). onTLS nil: none.
func NewUpstreamKex(dstIP string, dstPort int, sni string, listen func() (net.PacketConn, error), onTLS func(tls.ConnectionState)) *http3.Transport {
	if listen == nil {
		listen = func() (net.PacketConn, error) { return net.ListenUDP("udp", nil) }
	}
	return &http3.Transport{
		TLSClientConfig: &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS13},
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, qcfg *quicgo.Config) (*quicgo.Conn, error) {
			addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(dstIP, strconv.Itoa(dstPort)))
			if err != nil {
				return nil, err
			}
			pc, err := listen()
			if err != nil {
				return nil, err
			}
			conn, err := quicgo.DialEarly(ctx, pc, addr, tlsCfg, qcfg)
			if err != nil {
				_ = pc.Close()
				return nil, err
			}
			// quic-go doesn't own a caller-supplied PacketConn: close it with
			// the connection, or each flow leaks a socket.
			go func() {
				<-conn.Context().Done()
				_ = pc.Close()
			}()
			if onTLS != nil {
				go func() {
					defer func() {
						if p := recover(); p != nil {
							panics.Log("quic upstream "+sni, "key exchange not recorded", p)
						}
					}()
					select {
					case <-conn.HandshakeComplete():
						onTLS(conn.ConnectionState().TLS)
					case <-conn.Context().Done():
					}
				}()
			}
			return conn, nil
		},
	}
}

// Serve terminates the client's QUIC connection on clientPC with leaves
// forged from ca (for the ClientHello's name, else sni) and serves h over
// HTTP/3. Blocks until clientPC is closed.
func Serve(clientPC net.PacketConn, ca *CA, sni string, h http.Handler) error {
	if ca == nil {
		return fmt.Errorf("quic mitm: CA not set")
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{http3.NextProtoH3},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := chi.ServerName
			if name == "" {
				name = sni
			}
			leaf, err := ca.Leaf(name)
			if err != nil {
				return nil, err
			}
			return &leaf, nil
		},
	}
	return (&http3.Server{Handler: h, TLSConfig: tlsCfg}).Serve(clientPC)
}
