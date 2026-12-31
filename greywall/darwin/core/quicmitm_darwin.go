package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/quic"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// The HTTP/3 MITM lives in internal/quic (shared across platforms); these are
// the macOS bindings: the in-memory CA, the shared capture buffer and the
// engine's dissectors.

const (
	quicBodyCap = quic.BodyCap
	quicTailCap = quic.TailCap
)

type captureSink = quic.CaptureSink

func newCaptureSink(buf *bytes.Buffer) *captureSink { return quic.NewCaptureSink(buf) }

func capBody(b []byte) ([]byte, bool) { return quic.CapBody(b) }

// forgeLeaf mints a leaf for sni from the in-memory MITM CA.
func forgeLeaf(ca *mitmCAPEM, sni string) (tls.Certificate, error) {
	return quic.ForgeLeaf(ca.cert, ca.key, sni)
}

// captureQUICTxn hands one HTTP/3 round trip to the shared capture buffer,
// dissected by the engine like a TCP transaction. kex is the upstream
// connection's key exchange (nil: none).
func captureQUICTxn(req *http.Request, reqBody []byte, reqSink *captureSink, resp *http.Response, respBody []byte, dstIP string, dstPort int, sessionID string, dur time.Duration, kex *endpointwire.TLSInfo) {
	var cache *endpointwire.TokenCache // device-only
	frame := quic.Frame(quic.Transaction{
		Request: req, RequestBody: reqBody, RequestSink: reqSink, Response: resp, ResponseBody: respBody,
		DestIP: dstIP, DestPort: dstPort, Duration: dur,
	}, quic.FrameOptions{
		SessionID: sessionID,
		Dissect: func(rt engine.RoundTrip) *endpointwire.Dissected {
			if proxyEngine == nil {
				return nil
			}
			d := proxyEngine.DissectRoundTrip(rt)
			if d != nil {
				cache = endpointwire.CacheOf(d.CacheReadTokens, d.CacheWriteTokens)
			}
			return dissectedFrame(d)
		},
	})
	// Tag per host, as the TCP OnTransaction does. A transaction of a host
	// no profile matched is dropped: every stored frame has an owner.
	host := req.Host
	if req.URL != nil && req.URL.Host != "" {
		host = req.URL.Host
	}
	frame.Local = httpLocalTag(sessionID, host)
	if frame.Local == nil {
		return
	}
	frame.Local.TLS = kex // device-only
	frame.Local.Cache = cache
	appendHTTPTxn(frame)
}

// mitmHandler is the shared HTTP/3 handler capturing into this process.
// maxBody caps each captured body; capture is the per-request host gate.
func mitmHandler(dstIP string, dstPort int, sni, sessionID string, maxBody int, capture func(host string) bool, upstream http.RoundTripper, kex *quic.Kex) http.Handler {
	return quic.Handler(dstIP, dstPort, sni, maxBody, capture, nil, func(tx quic.Transaction) {
		captureQUICTxn(tx.Request, tx.RequestBody, tx.RequestSink, tx.Response, tx.ResponseBody, dstIP, dstPort, sessionID, tx.Duration, kex.Info())
	}, upstream, func(format string, args ...any) { logf(catCore, format, args...) })
}

// boundIf is the interface the client bound the flow to (0 = none): the
// upstream QUIC socket is bound to the same one. The socket always comes
// from listenUDPOn, also without an interface, for its port selection.
func newQUICUpstream(dstIP string, dstPort int, sni string, boundIf uint32, onTLS func(tls.ConnectionState)) *http3.Transport {
	listen := func() (net.PacketConn, error) { return listenUDPOn(boundIf) }
	return quic.NewUpstreamKex(dstIP, dstPort, sni, listen, onTLS)
}

// serveQUICMITM terminates the client's QUIC connection with leaves from the
// in-memory CA and serves the capturing handler. Blocks until clientPC closes.
func serveQUICMITM(clientPC net.PacketConn, dstIP string, dstPort int, sni, sessionID string, maxBody int, capture func(host string) bool, upstream http.RoundTripper, kex *quic.Kex) error {
	pem := mitmCA.Load()
	if pem == nil {
		return fmt.Errorf("quic mitm: CA not set")
	}
	ca, err := quic.ParseCA(pem.cert, pem.key)
	if err != nil {
		return err
	}
	return quic.Serve(clientPC, ca, sni, mitmHandler(dstIP, dstPort, sni, sessionID, maxBody, capture, upstream, kex))
}
