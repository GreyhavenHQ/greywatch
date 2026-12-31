package sniffing

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostcore/bypass"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostcore/logger"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostcore/observer/stats"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostcore/recorder"
	xbypass "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/bypass"
	xctx "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/ctx"
	xio "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/io"
	xnet "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/net"
	xhttp "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/net/http"
	tls_util "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/util/tls"
	ws_util "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/util/ws"
	xstats "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/observer/stats"
	stats_wrapper "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/observer/stats/wrapper"
	xrecorder "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/recorder"
	dissector "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/tlsdissector"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
	"golang.org/x/time/rate"
)

const (
	DefaultReadTimeout = 30 * time.Second

	// DefaultBodySize is the default HTTP body or websocket frame size to record.
	DefaultBodySize = MaxBodySize
	// MaxBodySize is the maximum HTTP body or websocket frame size to record:
	// 2 MiB, the largest capture limit, and one byte more, so a capture with
	// that limit still sees that a longer body was cut.
	MaxBodySize = 2*1024*1024 + 1
	// TailBodySize is the rolling-tail budget for recorded request bodies: when a
	// request body exceeds the head record budget, the recorder additionally keeps
	// its final TailBodySize bytes (HTTPRoundTripInfo.RequestBodyTail). LLM clients
	// put threading metadata at the END of very large JSON bodies; without the tail
	// a truncated capture loses it permanently.
	TailBodySize = 128 * 1024 // 128 KiB
	// DeafultSampleRate is the default websocket sample rate (samples per second).
	DefaultSampleRate = 10.0
)

var (
	DefaultCertPool = tls_util.NewMemoryCertPool()
)

type HandleOptions struct {
	service string
	dial    func(ctx context.Context, network, address string) (net.Conn, error)
	dialTLS func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error)

	bypass         bypass.Bypass
	recorderObject *xrecorder.HandlerRecorderObject
	log            logger.Logger
}

type HandleOption func(opts *HandleOptions)

func WithService(service string) HandleOption {
	return func(opts *HandleOptions) {
		opts.service = service
	}
}

func WithDial(dial func(ctx context.Context, network, address string) (net.Conn, error)) HandleOption {
	return func(opts *HandleOptions) {
		opts.dial = dial
	}
}

func WithDialTLS(dialTLS func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error)) HandleOption {
	return func(opts *HandleOptions) {
		opts.dialTLS = dialTLS
	}
}

func WithBypass(bypass bypass.Bypass) HandleOption {
	return func(opts *HandleOptions) {
		opts.bypass = bypass
	}
}

func WithRecorderObject(ro *xrecorder.HandlerRecorderObject) HandleOption {
	return func(opts *HandleOptions) {
		opts.recorderObject = ro
	}
}

func WithLog(log logger.Logger) HandleOption {
	return func(opts *HandleOptions) {
		opts.log = log
	}
}

// HTTPRoundTripInfo contains decrypted HTTP request/response data from a MITM round-trip.
type HTTPRoundTripInfo struct {
	// RequestID uniquely identifies one MITM round-trip. Generated once per
	// request and threaded through both the middleware response hook and the
	// round-trip persistence hook so listeners can correlate decisions back
	// to the http_transactions row created for this request.
	RequestID      string
	Host           string
	Method         string
	URI            string
	Proto          string
	StatusCode     int
	RequestHeaders http.Header
	RequestBody    []byte
	// RequestBodyTail is the final TailBodySize bytes of a request body that
	// overflowed the recorder's head budget; nil when the body fit (RequestBody
	// already ends with the true tail) or body recording was off.
	RequestBodyTail        []byte
	ResponseHeaders        http.Header
	ResponseBody           []byte
	ContainerName          string
	DurationMs             int64
	SubstitutedCredentials []string
	SessionID              string

	// Phase distinguishes streaming-capture emits from the normal single
	// round-trip. Empty ("") for a completed non-streaming round-trip (the
	// default, backward-compatible). When streaming capture is enabled for a
	// long-lived response, interim snapshots carry "update" (RequestID stable,
	// ResponseBody grows) and the terminal snapshot carries "final". Consumers
	// that ignore Phase see the same completed round-trip as before.
	Phase string
}

// GlobalHTTPRoundTripHook is called (if set) after each MITM-intercepted HTTP round-trip.
// Set this from program initialization to record transactions to the database.
var GlobalHTTPRoundTripHook func(info HTTPRoundTripInfo)

// WebSocketFrameInfo contains a single WebSocket frame captured during MITM.
type WebSocketFrameInfo struct {
	Host          string
	URI           string
	From          string // "client" or "server"
	OpCode        int
	Fin           bool
	Rsv1          bool // true when permessage-deflate compression is active
	Payload       []byte
	ContainerName string
}

// GlobalWebSocketFrameHook is called (if set) after each MITM-intercepted WebSocket frame.
var GlobalWebSocketFrameHook func(info WebSocketFrameInfo)

// ErrRequestDenied is returned by the hold hook to indicate the request should be denied.
var ErrRequestDenied = errors.New("request denied")

// ErrNotHTTP is returned by HandleHTTP when the decrypted stream is not HTTP.
// The caller should fall back to raw piping.
var ErrNotHTTP = errors.New("not HTTP")

// HTTPRequestHoldInfo contains request details for the hold hook to evaluate.
// It has no body: the hook runs before the body is read.
type HTTPRequestHoldInfo struct {
	Host           string
	Method         string
	URI            string
	RequestHeaders http.Header
	ContainerName  string
	SessionID      string // endpoint flow session tag, from the ctx (may be empty)
}

// GlobalHTTPRequestHoldHook is called (if set) before forwarding a MITM-intercepted HTTP request upstream.
// Return nil to allow, ErrRequestDenied to send 403, or block until approval.
var GlobalHTTPRequestHoldHook func(ctx context.Context, info HTTPRequestHoldInfo) error

// GlobalMitmRequestMiddlewareHook is called (if set) after the hold hook passes
// but before credential substitution. It receives the mutable *http.Request.
// Return nil to allow unchanged. Return ErrRequestDenied to block with 403.
// Mutate req in place to rewrite.
var GlobalMitmRequestMiddlewareHook func(ctx context.Context, req *http.Request, containerName string) error

// MitmResponseDecision controls the MITM response path.
// nil = passthrough.
type MitmResponseDecision struct {
	Block         bool
	StatusCode    int
	BlockBody     string
	NewStatusCode int
	NewHeaders    http.Header
	NewBody       []byte
}

// GlobalMitmResponseHook is called (if set) after upstream responds but before
// writing the response to the client. It can block or rewrite the response.
var GlobalMitmResponseHook func(ctx context.Context, info HTTPRoundTripInfo) *MitmResponseDecision

// CredentialSubstitutionInfo holds the result of a credential substitution pass.
type CredentialSubstitutionInfo struct {
	Labels    []string
	SessionID string
}

// credentialSubstituterType is the function signature for the credential substituter hook.
type credentialSubstituterType = func(req *http.Request) *CredentialSubstitutionInfo

// globalCredentialSubstituter is called (if set) just before forwarding a request upstream.
// It modifies the request in-place, replacing credential placeholders with real values.
// Headers should already be cloned for storage before this point.
// Returns substitution info (labels and session ID) or nil if nothing was substituted.
// Access is synchronized via atomic.Pointer to prevent races between setup and request handling.
var globalCredentialSubstituter atomic.Pointer[credentialSubstituterType]

// SetGlobalCredentialSubstituter atomically sets the credential substitution hook.
func SetGlobalCredentialSubstituter(hook credentialSubstituterType) {
	if hook == nil {
		globalCredentialSubstituter.Store(nil)
	} else {
		globalCredentialSubstituter.Store(&hook)
	}
}

// getGlobalCredentialSubstituter atomically loads the credential substitution hook.
func getGlobalCredentialSubstituter() credentialSubstituterType {
	p := globalCredentialSubstituter.Load()
	if p == nil {
		return nil
	}
	return *p
}

// globalMitmEnabled controls whether MITM TLS interception is active. Default: enabled (1).
var globalMitmEnabled atomic.Int32

func init() {
	globalMitmEnabled.Store(1) // enabled by default
}

// SetGlobalMitmEnabled enables or disables MITM TLS interception globally.
func SetGlobalMitmEnabled(enabled bool) {
	if enabled {
		globalMitmEnabled.Store(1)
	} else {
		globalMitmEnabled.Store(0)
	}
}

// IsMitmEnabled returns whether MITM TLS interception is globally enabled.
func IsMitmEnabled() bool {
	return globalMitmEnabled.Load() != 0
}

type Sniffer struct {
	// MimicClientHello: see mimic.go.
	MimicClientHello    bool
	Websocket           bool
	WebsocketSampleRate float64

	Recorder        recorder.Recorder
	RecorderOptions *recorder.Options

	// MITM TLS termination
	Certificate        *x509.Certificate
	PrivateKey         crypto.PrivateKey
	NegotiatedProtocol string
	CertPool           tls_util.CertPool
	MitmBypass         bypass.Bypass

	// LeafOrganization, when set, is the Organization (O) put on forged leaf
	// certificates. Empty keeps the default ("GOST").
	LeafOrganization string
	// LeafCRLURL, when set, is the CRL distribution point on forged leaves
	// (see tls_util.LeafOptions.CRLURL).
	LeafCRLURL string

	ReadTimeout time.Duration

	// UpstreamRootCAs overrides the system root CAs when verifying upstream TLS certificates.
	UpstreamRootCAs *x509.CertPool

	// OnHTTPRoundTrip is called after each decrypted HTTP round-trip with request/response details.
	OnHTTPRoundTrip func(info HTTPRoundTripInfo)

	// StreamCaptureInterval, when > 0, enables incremental capture of long-lived
	// HTTP/2 responses: the response is relayed chunk-by-chunk (flushed to the
	// client) and OnHTTPRoundTrip fires on this cadence with the content captured
	// so far (Phase "update"), then once more at stream end (Phase "final"). This
	// is what lets a persistent streaming channel (e.g. Cursor's Connect-RPC chat
	// on a connection that never closes mid-session) be captured instead of only
	// at round-trip completion, which never arrives. 0 (default) keeps the
	// original single post-completion emit — no behavior change.
	StreamCaptureInterval time.Duration

	// OnMitmSkip is called when MITM is skipped for a TLS connection, before piping starts.
	OnMitmSkip func()
}

func (h *Sniffer) HandleHTTP(ctx context.Context, network string, conn net.Conn, opts ...HandleOption) error {
	var ho HandleOptions
	for _, opt := range opts {
		opt(&ho)
	}

	if h.ReadTimeout <= 0 {
		h.ReadTimeout = DefaultReadTimeout
	}

	pStats := xstats.Stats{}
	conn = stats_wrapper.WrapConn(conn, &pStats)

	br := bufio.NewReader(conn)

	// Peek at the first bytes to verify this is actually HTTP before attempting
	// to parse. After MITM TLS termination without ALPN, the decrypted stream
	// could be a non-HTTP protocol. In that case, fall back to raw piping.
	if hdr, err := br.Peek(5); err == nil && !isHTTP(string(hdr)) {
		return ErrNotHTTP
	}

	req, err := http.ReadRequest(br)
	if err != nil {
		return err
	}

	log := ho.log
	if log.IsLevelEnabled(logger.TraceLevel) {
		dump, _ := httputil.DumpRequest(req, false)
		log.Trace(string(dump))
	}

	ro := ho.recorderObject
	ro.HTTP = &xrecorder.HTTPRecorderObject{
		Host:   req.Host,
		Proto:  req.Proto,
		Scheme: req.URL.Scheme,
		Method: req.Method,
		URI:    req.RequestURI,
		Request: xrecorder.HTTPRequestRecorderObject{
			ContentLength: req.ContentLength,
			Header:        req.Header.Clone(),
		},
	}

	if clientIP := xhttp.GetClientIP(req); clientIP != nil {
		ro.ClientIP = clientIP.String()
		ctx = xctx.ContextWithSrcAddr(ctx, &net.TCPAddr{IP: clientIP})
	}

	// http/2
	if req.Method == "PRI" && len(req.Header) == 0 && req.URL.Path == "*" && req.Proto == "HTTP/2.0" {
		return h.serveH2(ctx, network, xnet.NewReadWriteConn(br, conn, conn), &ho)
	}

	host := req.Host
	if host != "" {
		if _, _, err := net.SplitHostPort(host); err != nil {
			host = net.JoinHostPort(strings.Trim(host, "[]"), "80")
		}
		ro.Host = host

		log = log.WithFields(map[string]any{
			"host": host,
		})

		if ho.bypass != nil && ho.bypass.Contains(ctx, network, host, bypass.WithService(ho.service)) {
			return xbypass.ErrBypass
		}
	}

	dial := ho.dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	cc, err := dial(ctx, network, host)
	if err != nil {
		return err
	}
	defer cc.Close()

	log = log.WithFields(map[string]any{"src": cc.LocalAddr().String(), "dst": cc.RemoteAddr().String()})

	ro.SrcAddr = cc.LocalAddr().String()
	ro.DstAddr = cc.RemoteAddr().String()
	ro.Time = time.Time{}

	client := &clientWatch{br: br, conn: conn}
	rw := xio.NewReadWriteCloser(client, conn, conn)
	shouldClose, err := h.httpRoundTrip(ctx, rw, cc, client, req, ro, &pStats, log)
	if err != nil || shouldClose {
		return err
	}

	for {
		// Before the wait: it already reads the next request.
		pStats.Reset()
		client.wait()

		req, err := http.ReadRequest(br)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		if log.IsLevelEnabled(logger.TraceLevel) {
			dump, _ := httputil.DumpRequest(req, false)
			log.Trace(string(dump))
		}

		if shouldClose, err := h.httpRoundTrip(ctx, rw, cc, client, req, ro, &pStats, log); err != nil || shouldClose {
			return err
		}
	}
}

func (h *Sniffer) serveH2(ctx context.Context, network string, conn net.Conn, ho *HandleOptions) error {
	const expectedBody = "SM\r\n\r\n"

	buf := make([]byte, len(expectedBody))
	n, err := io.ReadFull(conn, buf)
	if err != nil {
		return fmt.Errorf("h2: error reading client preface: %s", err)
	}
	if string(buf[:n]) != expectedBody {
		return errors.New("h2: invalid client preface")
	}

	ro := ho.recorderObject
	log := ho.log

	ro.Time = time.Time{}

	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, nw, addr string, cfg *tls.Config) (net.Conn, error) {
			if dial := ho.dialTLS; dial != nil {
				return dial(ctx, network, addr, cfg)
			}

			cc, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}

			log = log.WithFields(map[string]any{"src": cc.LocalAddr().String(), "dst": cc.RemoteAddr().String()})
			ro.SrcAddr = cc.LocalAddr().String()
			ro.DstAddr = cc.RemoteAddr().String()

			cc = tls.Client(cc, cfg)
			return cc, nil
		},
	}
	defer tr.CloseIdleConnections()

	(&http2.Server{}).ServeConn(conn, &http2.ServeConnOpts{
		Context:          ctx,
		SawClientPreface: true,
		Handler: &h2Handler{
			transport:             tr,
			recorder:              h.Recorder,
			recorderOptions:       h.RecorderOptions,
			recorderObject:        ro,
			log:                   log,
			onHTTPRoundTrip:       h.OnHTTPRoundTrip,
			streamCaptureInterval: h.StreamCaptureInterval,
		},
	})
	return nil
}

// Bounds of clientWatch.drain.
const (
	denyDrainBytes = 64 << 20
	denyDrainTime  = 2 * time.Second
)

func (h *Sniffer) httpRoundTrip(ctx context.Context, rw, cc io.ReadWriteCloser, client *clientWatch, req *http.Request, ro *xrecorder.HandlerRecorderObject, pStats stats.Stats, log logger.Logger) (close bool, err error) {
	close = true

	ro2 := &xrecorder.HandlerRecorderObject{}
	*ro2 = *ro
	ro = ro2

	// Correlate middleware decisions with the http_transactions row that
	// will be persisted at the end of this round-trip. Threaded via ctx
	// (for the request/response middleware hooks) and via HTTPRoundTripInfo
	// (for the persistence hook, which takes no ctx). Same id in both.
	requestID := NewRequestID()
	ctx = WithRequestID(ctx, requestID)
	ro.Time = time.Now()
	log.Infof("%s <-> %s", ro.RemoteAddr, req.Host)
	defer func() {
		if err != nil {
			ro.Err = err.Error()
		}
		ro.InputBytes = pStats.Get(stats.KindInputBytes)
		ro.OutputBytes = pStats.Get(stats.KindOutputBytes)
		ro.Duration = time.Since(ro.Time)
		if err := ro.Record(ctx, h.Recorder); err != nil {
			log.Errorf("record: %v", err)
		}

		log.WithFields(map[string]any{
			"duration":    time.Since(ro.Time),
			"inputBytes":  ro.InputBytes,
			"outputBytes": ro.OutputBytes,
		}).Infof("%s >-< %s", ro.RemoteAddr, req.Host)
	}()

	ro.HTTP = &xrecorder.HTTPRecorderObject{
		Host:   req.Host,
		Proto:  req.Proto,
		Scheme: req.URL.Scheme,
		Method: req.Method,
		URI:    req.RequestURI,
		Request: xrecorder.HTTPRequestRecorderObject{
			ContentLength: req.ContentLength,
			Header:        req.Header.Clone(),
		},
	}

	// HTTP/1.0
	if req.ProtoMajor == 1 && req.ProtoMinor == 0 {
		if strings.ToLower(req.Header.Get("Connection")) == "keep-alive" {
			req.Header.Del("Connection")
		} else {
			req.Header.Set("Connection", "close")
		}
	}

	var reqBody *xhttp.Body
	// rawBody is the client's body before the capture tee: a denied
	// request's rest is dropped from it, so the drop records nothing.
	rawBody := req.Body
	var upload *sendBody
	if rawBody != nil && rawBody != http.NoBody {
		upload = &sendBody{Reader: rawBody}
		req.Body = upload
	}
	captureBody := (h.RecorderOptions != nil && h.RecorderOptions.HTTPBody) || h.OnHTTPRoundTrip != nil || GlobalHTTPRequestHoldHook != nil || GlobalMitmRequestMiddlewareHook != nil || GlobalMitmResponseHook != nil
	if captureBody {
		if req.Body != nil {
			bodySize := DefaultBodySize
			if opts := h.RecorderOptions; opts != nil && opts.MaxBodySize > 0 {
				bodySize = opts.MaxBodySize
			}
			if bodySize > MaxBodySize {
				bodySize = MaxBodySize
			}
			reqBody = xhttp.NewBodyWithTail(req.Body, bodySize, TailBodySize)
			req.Body = reqBody
		}
	}

	// Request-level hold: evaluate before forwarding upstream
	if GlobalHTTPRequestHoldHook != nil {
		containerName := string(xctx.ClientIDFromContext(ctx))
		if containerName == "" {
			containerName = ro.ClientID
		}
		// The hook gets the request
		// line and headers, not the body. The upstream code read the whole
		// body into memory first (no cap) so the hook could see it: every
		// intercepted upload was held whole in the capture process before a
		// byte went upstream. The only hook (engine.holdDecision) decides on
		// host, method and URI. The body now streams upstream through the
		// capped tee (reqBody), as without a hook.
		holdInfo := HTTPRequestHoldInfo{
			Host:           req.Host,
			Method:         req.Method,
			URI:            req.RequestURI,
			RequestHeaders: req.Header.Clone(),
			ContainerName:  containerName,
			SessionID:      string(xctx.FlowSessionIDFromContext(ctx)),
		}
		if holdErr := GlobalHTTPRequestHoldHook(ctx, holdInfo); holdErr != nil {
			// Request denied — send an informative 403 so the client can tell it
			// was blocked by policy here, not by the upstream (proposal Q5).
			const denyBody = `{"error":"blocked by greywatch policy"}`
			denyResp := &http.Response{
				StatusCode: http.StatusForbidden,
				Proto:      req.Proto,
				ProtoMajor: req.ProtoMajor,
				ProtoMinor: req.ProtoMinor,
				Header: http.Header{
					"Content-Type":        {"application/json"},
					"X-Greywatch-Blocked": {"policy"},
				},
				Body: io.NopCloser(strings.NewReader(denyBody)),
			}
			denyResp.ContentLength = int64(len(denyBody))
			denyResp.Write(rw)
			client.drain(rawBody)
			close = true
			return
		}
	}

	// Middleware request hook: can block OR rewrite in one call
	if mwHook := GlobalMitmRequestMiddlewareHook; mwHook != nil {
		containerName := string(xctx.ClientIDFromContext(ctx))
		if containerName == "" {
			containerName = ro.ClientID
		}
		if mwErr := mwHook(ctx, req, containerName); mwErr != nil {
			// Request denied -- send 403 to client
			denyResp := &http.Response{
				StatusCode: http.StatusForbidden,
				Proto:      req.Proto,
				ProtoMajor: req.ProtoMajor,
				ProtoMinor: req.ProtoMinor,
				Header:     http.Header{"Content-Type": {"text/plain"}},
				Body:       io.NopCloser(strings.NewReader("Request denied by middleware")),
			}
			denyResp.ContentLength = 28
			denyResp.Write(rw)
			client.drain(rawBody)
			close = true
			return
		}
		// If no error, req may have been mutated (rewritten) -- proceed
	}

	// Credential substitution: swap placeholders with real credentials.
	// Headers were already cloned for storage, so this only affects the upstream request.
	var subInfo *CredentialSubstitutionInfo
	if credSub := getGlobalCredentialSubstituter(); credSub != nil {
		subInfo = credSub(req)
	}

	// For WebSocket upgrades, rewrite Sec-Websocket-Extensions to force no-context-takeover
	// on both sides. This ensures each compressed frame can be decompressed independently,
	// matching the behaviour of mitmproxy. Without this, permessage-deflate uses a shared
	// deflate context across frames, making per-frame decompression impossible.
	if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		ext := req.Header.Get("Sec-Websocket-Extensions")
		if strings.Contains(strings.ToLower(ext), "permessage-deflate") {
			req.Header.Set("Sec-Websocket-Extensions",
				"permessage-deflate; client_no_context_takeover; server_no_context_takeover")
		}
	}

	x := h.send(cc, req, upload, client)
	// The hooks and the recorder get the request's body, which belongs to
	// the send until that ends.
	sent := false
	keepBody := func() {
		sent = true
		if reqBody != nil {
			ro.HTTP.Request.Body = reqBody.Content()
			ro.HTTP.Request.ContentLength = reqBody.Length()
		}
	}
	defer func() {
		if err != nil && !sent && x.sentWithin(0) {
			keepBody()
		}
	}()
	resp, err := x.answer(rw, req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	// A refusal while the upload still runs, or any answer after the upload
	// failed: the client gets the answer, and the connection ends with it,
	// because the server does not take the rest of the body. Any other early
	// answer goes along with the upload, which goes on to its end. Two cases
	// are a refusal too (a redirect of a client that waits for 100 Continue):
	// the server ends the connection first, or it said that it closes and
	// the client sends nothing for ReadTimeout.
	grace := time.Duration(0)
	if resp.StatusCode >= http.StatusBadRequest {
		grace = uploadEndTime
	}
	ended := x.sentWithin(grace)
	refused := ended && x.err != nil || !ended && resp.StatusCode >= http.StatusBadRequest
	if refused {
		resp.Close = true
	}
	// answered: the answer's body was read to its end, so the server's
	// connection is free to be watched.
	awaitSent := func(answered bool) {
		if sent {
			return
		}
		if !refused && answered {
			// The answer is with the client already, so only the close
			// tells it that the rest of the body has no reader.
			idle := time.Duration(0)
			if resp.Close {
				idle = h.ReadTimeout
			}
			refused = x.uploadOver(idle)
		}
		if refused {
			// These end the send: its write fails, or its read times out.
			_ = cc.Close()
			_ = client.conn.SetReadDeadline(time.Now().Add(denyDrainTime))
			if !x.sentWithin(2 * denyDrainTime) {
				reqBody = nil
				return
			}
			client.drain(rawBody)
		} else {
			<-x.sent
		}
		keepBody()
	}
	// The response hook gets the whole request, so with it an early answer
	// waits for the end of the upload. Nothing sets this hook today.
	if !refused && (resp.StatusCode == http.StatusSwitchingProtocols || GlobalMitmResponseHook != nil) {
		awaitSent(false)
	}

	ro.HTTP.StatusCode = resp.StatusCode
	ro.HTTP.Response.Header = resp.Header
	ro.HTTP.Response.ContentLength = resp.ContentLength

	if log.IsLevelEnabled(logger.TraceLevel) {
		dump, _ := httputil.DumpResponse(resp, false)
		log.Trace(string(dump))
	}

	if resp.StatusCode == http.StatusSwitchingProtocols {
		// Fire round-trip hooks for the 101 Upgrade so it gets recorded
		if h.OnHTTPRoundTrip != nil || GlobalHTTPRoundTripHook != nil {
			containerName := string(xctx.ClientIDFromContext(ctx))
			if containerName == "" {
				containerName = ro.ClientID
			}
			info := HTTPRoundTripInfo{
				RequestID:       requestID,
				Host:            req.Host,
				Method:          req.Method,
				URI:             req.RequestURI,
				Proto:           req.Proto,
				StatusCode:      resp.StatusCode,
				RequestHeaders:  ro.HTTP.Request.Header,
				ResponseHeaders: resp.Header,
				ContainerName:   containerName,
				DurationMs:      time.Since(ro.Time).Milliseconds(),
			}
			if subInfo != nil {
				info.SubstitutedCredentials = subInfo.Labels
				info.SessionID = subInfo.SessionID
			}
			if reqBody != nil {
				info.RequestBody = reqBody.Content()
				info.RequestBodyTail = reqBody.Tail()
			}
			if h.OnHTTPRoundTrip != nil {
				h.OnHTTPRoundTrip(info)
			}
			if GlobalHTTPRoundTripHook != nil {
				GlobalHTTPRoundTripHook(info)
			}
		}
		h.handleUpgradeResponse(ctx, rw, cc, req, resp, ro, log)
		return
	}

	// HTTP/1.0
	if req.ProtoMajor == 1 && req.ProtoMinor == 0 {
		if !resp.Close {
			resp.Header.Set("Connection", "keep-alive")
		}
		resp.ProtoMajor = req.ProtoMajor
		resp.ProtoMinor = req.ProtoMinor
	}

	var respBody *xhttp.Body
	if captureBody {
		bodySize := DefaultBodySize
		if opts := h.RecorderOptions; opts != nil && opts.MaxBodySize > 0 {
			bodySize = opts.MaxBodySize
		}
		if bodySize > MaxBodySize {
			bodySize = MaxBodySize
		}
		respBody = xhttp.NewBody(resp.Body, bodySize)
		resp.Body = respBody
	}

	// Middleware response hook: can block or rewrite before client sees it
	if mwRespHook := GlobalMitmResponseHook; mwRespHook != nil {
		containerName := string(xctx.ClientIDFromContext(ctx))
		if containerName == "" {
			containerName = ro.ClientID
		}
		// Build info with what we have so far
		mwInfo := HTTPRoundTripInfo{
			RequestID:       requestID,
			Host:            req.Host,
			Method:          req.Method,
			URI:             req.RequestURI,
			Proto:           req.Proto,
			StatusCode:      resp.StatusCode,
			RequestHeaders:  ro.HTTP.Request.Header,
			ResponseHeaders: resp.Header,
			ContainerName:   containerName,
			DurationMs:      time.Since(ro.Time).Milliseconds(),
		}
		if reqBody != nil && sent {
			mwInfo.RequestBody = reqBody.Content()
		}
		// Read response body for the hook if captured
		if respBody != nil {
			// Force reading so content is available
			bodyBuf := new(bytes.Buffer)
			bodyBuf.ReadFrom(resp.Body)
			mwInfo.ResponseBody = respBody.Content()
			// Reconstruct body for forwarding
			resp.Body = io.NopCloser(bodyBuf)
			resp.ContentLength = int64(bodyBuf.Len())
		}
		if decision := mwRespHook(ctx, mwInfo); decision != nil {
			if decision.Block {
				status := decision.StatusCode
				if status == 0 {
					status = http.StatusBadGateway
				}
				synthetic := &http.Response{
					StatusCode: status,
					Proto:      "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
					Header: http.Header{"Content-Type": {"text/plain"}},
					Body:   io.NopCloser(strings.NewReader(decision.BlockBody)),
				}
				synthetic.ContentLength = int64(len(decision.BlockBody))
				synthetic.Write(rw)
				close = true
				return
			}
			if decision.NewStatusCode != 0 {
				resp.StatusCode = decision.NewStatusCode
			}
			if decision.NewBody != nil {
				resp.Body = io.NopCloser(bytes.NewReader(decision.NewBody))
				resp.ContentLength = int64(len(decision.NewBody))
				resp.Header.Del("Content-Encoding")
				resp.Header.Del("Transfer-Encoding")
				resp.Header.Set("Content-Length", fmt.Sprint(len(decision.NewBody)))
			}
			for k, v := range decision.NewHeaders {
				resp.Header[k] = v
			}
		}
	}

	bw := bufio.NewWriterSize(rw, 8192)
	err = resp.Write(bw)
	if fErr := bw.Flush(); err == nil {
		err = fErr
	}

	if respBody != nil {
		ro.HTTP.Response.Body = respBody.Content()
		ro.HTTP.Response.ContentLength = respBody.Length()
	}

	if err == nil {
		awaitSent(true)
	}
	if err != nil {
		err = fmt.Errorf("write response: %w", err)
		return
	}

	if h.OnHTTPRoundTrip != nil || GlobalHTTPRoundTripHook != nil {
		containerName := string(xctx.ClientIDFromContext(ctx))
		if containerName == "" {
			containerName = ro.ClientID
		}
		info := HTTPRoundTripInfo{
			RequestID:       requestID,
			Host:            req.Host,
			Method:          req.Method,
			URI:             req.RequestURI,
			Proto:           req.Proto,
			StatusCode:      resp.StatusCode,
			RequestHeaders:  ro.HTTP.Request.Header,
			ResponseHeaders: ro.HTTP.Response.Header,
			ContainerName:   containerName,
			DurationMs:      time.Since(ro.Time).Milliseconds(),
		}
		if subInfo != nil {
			info.SubstitutedCredentials = subInfo.Labels
			info.SessionID = subInfo.SessionID
		}
		if reqBody != nil {
			info.RequestBody = reqBody.Content()
			info.RequestBodyTail = reqBody.Tail()
		}
		if respBody != nil {
			info.ResponseBody = respBody.Content()
		}
		if h.OnHTTPRoundTrip != nil {
			h.OnHTTPRoundTrip(info)
		}
		if GlobalHTTPRoundTripHook != nil {
			GlobalHTTPRoundTripHook(info)
		}
	}

	if resp.ContentLength >= 0 {
		close = resp.Close || refused || x.err != nil
	}

	return
}

func upgradeType(h http.Header) string {
	if !httpguts.HeaderValuesContainsToken(h["Connection"], "Upgrade") {
		return ""
	}
	return h.Get("Upgrade")
}

func (h *Sniffer) handleUpgradeResponse(ctx context.Context, rw, cc io.ReadWriteCloser, req *http.Request, res *http.Response, ro *xrecorder.HandlerRecorderObject, log logger.Logger) error {
	reqUpType := upgradeType(req.Header)
	resUpType := upgradeType(res.Header)
	if !strings.EqualFold(reqUpType, resUpType) {
		return fmt.Errorf("backend tried to switch protocol %q when %q was requested", resUpType, reqUpType)
	}

	res.Body = nil
	if err := res.Write(rw); err != nil {
		return fmt.Errorf("response write: %v", err)
	}

	if reqUpType == "websocket" && h.Websocket {
		return h.sniffingWebsocketFrame(ctx, rw, cc, ro, log)
	}

	// return xnet.Transport(rw, cc)
	return xnet.Pipe(ctx, rw, cc)
}

func (h *Sniffer) sniffingWebsocketFrame(ctx context.Context, rw, cc io.ReadWriter, ro *xrecorder.HandlerRecorderObject, log logger.Logger) error {
	errc := make(chan error, 1)

	sampleRate := h.WebsocketSampleRate
	if sampleRate == 0 {
		sampleRate = DefaultSampleRate
	}
	if sampleRate < 0 {
		sampleRate = math.MaxFloat64
	}

	containerName := string(xctx.ClientIDFromContext(ctx))

	go func() {
		ro2 := &xrecorder.HandlerRecorderObject{}
		*ro2 = *ro
		ro := ro2

		limiter := rate.NewLimiter(rate.Limit(sampleRate), int(sampleRate))

		buf := &bytes.Buffer{}
		for {
			start := time.Now()

			if err := h.copyWebsocketFrame(cc, rw, buf, "client", ro, containerName); err != nil {
				errc <- err
				return
			}

			if limiter.Allow() {
				ro.Duration = time.Since(start)
				ro.Time = time.Now()
				if err := ro.Record(ctx, h.Recorder); err != nil {
					log.Errorf("record: %v", err)
				}
			}
		}
	}()

	go func() {
		ro2 := &xrecorder.HandlerRecorderObject{}
		*ro2 = *ro
		ro := ro2

		limiter := rate.NewLimiter(rate.Limit(sampleRate), int(sampleRate))

		buf := &bytes.Buffer{}
		for {
			start := time.Now()

			if err := h.copyWebsocketFrame(rw, cc, buf, "server", ro, containerName); err != nil {
				errc <- err
				return
			}

			if limiter.Allow() {
				ro.Duration = time.Since(start)
				ro.Time = time.Now()
				if err := ro.Record(ctx, h.Recorder); err != nil {
					log.Errorf("record: %v", err)
				}
			}
		}
	}()

	<-errc
	return nil
}

func (h *Sniffer) copyWebsocketFrame(w io.Writer, r io.Reader, buf *bytes.Buffer, from string, ro *xrecorder.HandlerRecorderObject, containerName string) (err error) {
	fr := ws_util.Frame{}
	if _, err = fr.ReadFrom(r); err != nil {
		return err
	}

	ws := &xrecorder.WebsocketRecorderObject{
		From:    from,
		Fin:     fr.Header.Fin,
		Rsv1:    fr.Header.Rsv1,
		Rsv2:    fr.Header.Rsv2,
		Rsv3:    fr.Header.Rsv3,
		OpCode:  int(fr.Header.OpCode),
		Masked:  fr.Header.Masked,
		MaskKey: fr.Header.MaskKey,
		Length:  fr.Header.PayloadLength,
	}
	capturePayload := (h.RecorderOptions != nil && h.RecorderOptions.HTTPBody) || h.OnHTTPRoundTrip != nil || GlobalHTTPRoundTripHook != nil || GlobalWebSocketFrameHook != nil
	if capturePayload {
		bodySize := DefaultBodySize
		if opts := h.RecorderOptions; opts != nil && opts.MaxBodySize > 0 {
			bodySize = opts.MaxBodySize
		}
		if bodySize > MaxBodySize {
			bodySize = MaxBodySize
		}

		buf.Reset()
		if _, err := io.Copy(buf, io.LimitReader(fr.Data, int64(bodySize))); err != nil {
			return err
		}
		// Make an independent copy before any unmasking: buf.Bytes() is the backing
		// array that will be re-used for forwarding via fr.Data below. Mutating it
		// in-place would send unmasked bytes to the server (still claiming Masked=true),
		// causing the server to XOR the already-unmasked data → garbage.
		payload := make([]byte, buf.Len())
		copy(payload, buf.Bytes())

		// Client→server frames are masked (RFC 6455 §5.3). Unmask the copy so the
		// captured payload is readable plaintext, not XOR-scrambled bytes.
		if fr.Header.Masked {
			mask := [4]byte{
				byte(fr.Header.MaskKey),
				byte(fr.Header.MaskKey >> 8),
				byte(fr.Header.MaskKey >> 16),
				byte(fr.Header.MaskKey >> 24),
			}
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}

		ws.Payload = payload
	}

	ro.Websocket = ws

	if GlobalWebSocketFrameHook != nil && ws.Payload != nil {
		uri := ""
		if ro.HTTP != nil {
			uri = ro.HTTP.URI
		}
		GlobalWebSocketFrameHook(WebSocketFrameInfo{
			Host:          ro.Host,
			URI:           uri,
			From:          from,
			OpCode:        int(fr.Header.OpCode),
			Fin:           fr.Header.Fin,
			Rsv1:          fr.Header.Rsv1,
			Payload:       ws.Payload,
			ContainerName: containerName,
		})
	}
	length := uint64(fr.Header.Length()) + uint64(fr.Header.PayloadLength)
	if from == "client" {
		ro.InputBytes = length
		ro.OutputBytes = 0
	} else {
		ro.InputBytes = 0
		ro.OutputBytes = length
	}

	fr.Data = io.MultiReader(bytes.NewReader(buf.Bytes()), fr.Data)
	if _, err := fr.WriteTo(w); err != nil {
		return err
	}

	return nil
}

func (h *Sniffer) HandleTLS(ctx context.Context, network string, conn net.Conn, opts ...HandleOption) error {
	var ho HandleOptions
	for _, opt := range opts {
		opt(&ho)
	}

	if h.ReadTimeout <= 0 {
		h.ReadTimeout = DefaultReadTimeout
	}

	buf := new(bytes.Buffer)
	clientHello, err := dissector.ParseClientHello(io.TeeReader(conn, buf))
	if err != nil {
		return err
	}

	log := ho.log

	ro := ho.recorderObject
	ro.TLS = &xrecorder.TLSRecorderObject{
		ServerName:  clientHello.ServerName,
		ClientHello: hex.EncodeToString(buf.Bytes()),
	}
	if len(clientHello.SupportedProtos) > 0 {
		ro.TLS.Proto = clientHello.SupportedProtos[0]
	}

	// ctx = xctx.ContextWithClientAddr(ctx, xctx.ClientAddr(ro.RemoteAddr))

	host := clientHello.ServerName
	if host != "" {
		if _, _, err := net.SplitHostPort(host); err != nil {
			host = net.JoinHostPort(strings.Trim(host, "[]"), "443")
		}
		ro.Host = host

		if ho.bypass != nil && ho.bypass.Contains(ctx, network, host, bypass.WithService(ho.service)) {
			return xbypass.ErrBypass
		}
	}

	dial := ho.dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	cc, err := dial(ctx, network, host)
	if err != nil {
		return err
	}
	defer cc.Close()

	log = log.WithFields(map[string]any{"src": cc.LocalAddr().String(), "dst": cc.RemoteAddr().String()})
	ro.SrcAddr = cc.LocalAddr().String()
	ro.DstAddr = cc.RemoteAddr().String()

	if !IsMitmEnabled() {
		ro.MitmSkipReason = "mitm_disabled"
	} else if h.Certificate != nil && h.PrivateKey != nil {
		if host == "" {
			host = ro.Host
		}
		if h.MitmBypass == nil || !h.MitmBypass.Contains(ctx, network, host, bypass.WithService(ho.service)) {
			return h.terminateTLS(ctx, network, xnet.NewReadWriteConn(io.MultiReader(buf, conn), conn, conn), cc, clientHello, &ho)
		}
		ro.MitmSkipReason = "mitm_bypass"
	} else {
		ro.MitmSkipReason = "no_cert"
	}

	if _, err := buf.WriteTo(cc); err != nil {
		return err
	}

	xio.SetReadDeadline(cc, time.Now().Add(h.ReadTimeout))
	serverHello, err := dissector.ParseServerHello(io.TeeReader(cc, buf))
	xio.SetReadDeadline(cc, time.Time{})

	if serverHello != nil {
		ro.TLS.CipherSuite = tls_util.CipherSuite(serverHello.CipherSuite).String()
		ro.TLS.CompressionMethod = serverHello.CompressionMethod
		if serverHello.Proto != "" {
			ro.TLS.Proto = serverHello.Proto
		}
		if serverHello.Version > 0 {
			ro.TLS.Version = tls_util.Version(serverHello.Version).String()
		}
	}

	if buf.Len() > 0 {
		ro.TLS.ServerHello = hex.EncodeToString(buf.Bytes())
	}

	if _, err := buf.WriteTo(conn); err != nil {
		return err
	}

	if h.OnMitmSkip != nil {
		h.OnMitmSkip()
	}

	log.Infof("%s <-> %s", ro.RemoteAddr, ro.Host)
	// xnet.Transport(conn, cc)
	xnet.Pipe(ctx, conn, cc)
	log.WithFields(map[string]any{
		"duration": time.Since(ro.Time),
	}).Infof("%s >-< %s", ro.RemoteAddr, ro.Host)

	return err
}

func (h *Sniffer) terminateTLS(ctx context.Context, network string, conn, cc net.Conn, clientHello *dissector.ClientHelloInfo, ho *HandleOptions) error {
	ro := ho.recorderObject
	log := ho.log

	// Deferred connect mode: if a hold hook is set, we do client-side TLS first
	// (without upstream) so we can read and evaluate HTTP requests before connecting.
	if GlobalHTTPRequestHoldHook != nil {
		return h.terminateTLSDeferred(ctx, network, conn, cc, clientHello, ho)
	}

	// Original flow: connect upstream first, then client
	nextProtos := clientHello.SupportedProtos
	if h.NegotiatedProtocol != "" {
		nextProtos = []string{h.NegotiatedProtocol}
	}

	cfg := &tls.Config{
		ServerName:   clientHello.ServerName,
		NextProtos:   nextProtos,
		CipherSuites: clientHello.CipherSuites,
		RootCAs:      h.UpstreamRootCAs,
	}
	if cfg.ServerName == "" {
		cfg.InsecureSkipVerify = true
	}
	var clientConn net.Conn
	var cs tls.ConnectionState
	mimicked := false
	// Read the server's key exchange.
	cc, kexTap := tapUpstream(ctx, cc)
	if h.MimicClientHello {
		if mc, info, ok := h.mimicUpstream(ctx, cc, cfg, ro.TLS.ClientHello); ok {
			if info.err != nil {
				reportTLSFailure(ctx, "upstream", info.err)
				return info.err
			}
			clientConn, mimicked = mc, true
			cs = tls.ConnectionState{CipherSuite: info.cipher, Version: info.version, NegotiatedProtocol: info.alpn}
			if info.leaf != nil {
				cs.PeerCertificates = []*x509.Certificate{info.leaf}
			}
		}
	}
	if !mimicked {
		tc := tls.Client(cc, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			reportTLSFailure(ctx, "upstream", err)
			return err
		}
		clientConn, cs = tc, tc.ConnectionState()
	}
	reportTLSInfo(ctx, kexTap, ro.TLS.ClientHello, mimicked, leafOf(cs.PeerCertificates))

	ro.TLS.CipherSuite = tls_util.CipherSuite(cs.CipherSuite).String()
	ro.TLS.Proto = cs.NegotiatedProtocol
	ro.TLS.Version = tls_util.Version(cs.Version).String()

	host := cfg.ServerName
	if host == "" {
		if len(cs.PeerCertificates) > 0 {
			host = cs.PeerCertificates[0].Subject.CommonName
		}
		if host == "" {
			host = ro.Host
		}
	}
	if h, _, _ := net.SplitHostPort(host); h != "" {
		host = h
	}

	negotiatedProtocol := cs.NegotiatedProtocol
	if h.NegotiatedProtocol != "" {
		negotiatedProtocol = h.NegotiatedProtocol
	}
	nextProtos = nil
	if negotiatedProtocol != "" {
		nextProtos = []string{negotiatedProtocol}
	}

	// cache the tls server handshake record (only during the handshake:
	// handshaketee.go).
	tee := newHandshakeTee(conn)
	conn = xnet.NewReadWriteConn(conn, tee, conn)

	serverConn := tls.Server(conn, &tls.Config{
		NextProtos: nextProtos,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			certPool := h.CertPool
			if certPool == nil {
				certPool = DefaultCertPool
			}
			serverName := chi.ServerName
			if serverName == "" {
				serverName = host
			}
			leaf, err := certPool.Get(serverName)
			if leaf != nil {
				pool := x509.NewCertPool()
				pool.AddCert(h.Certificate)
				if _, err = leaf.Cert.Verify(x509.VerifyOptions{
					DNSName: serverName,
					Roots:   pool,
				}); err != nil {
					log.Warnf("verify cached certificate for %s: %v", serverName, err)
					leaf = nil
				}
			}
			if leaf == nil {
				leaf, err = h.forgeLeaf(serverName)
				// Only cache a leaf we actually minted: the previous shape cached
				// the nil result of a failed mint, so one transient failure
				// poisoned that SNI for the life of the cache entry.
				if err != nil {
					return nil, err
				}
				certPool.Put(serverName, leaf)
			}

			// Serve [leaf, CA] so the client can build the chain, and complete
			// the handshake with the leaf's own key — the CA key is used only to
			// sign the leaf above, never per connection.
			return &tls.Certificate{
				Certificate: [][]byte{leaf.Cert.Raw, h.Certificate.Raw},
				PrivateKey:  leaf.Key,
			}, nil
		},
	})
	err := serverConn.HandshakeContext(ctx)
	wb := tee.stop()
	if record, _ := dissector.ReadRecord(wb); record != nil {
		wb.Reset()
		record.WriteTo(wb)
		ro.TLS.ServerHello = hex.EncodeToString(wb.Bytes())
	}
	if err != nil {
		reportTLSFailure(ctx, "client", err)
		return err
	}

	opts := []HandleOption{
		WithDial(func(ctx context.Context, network, address string) (net.Conn, error) {
			return clientConn, nil
		}),
		WithDialTLS(func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error) {
			return clientConn, nil
		}),
		WithRecorderObject(ro),
		WithLog(log),
	}
	if err := h.HandleHTTP(ctx, network, watchFirstRead(ctx, serverConn), opts...); err != nil && errors.Is(err, ErrNotHTTP) {
		// Decrypted stream is not HTTP (binary protocol over TLS).
		// Fall back to piping the decrypted connections.
		log.Debugf("MITM: decrypted stream is not HTTP, falling back to pipe")
		ro.MitmSkipReason = "non_http_after_tls"
		xnet.Pipe(ctx, serverConn, clientConn)
		return nil
	} else {
		return err
	}
}

// terminateTLSDeferred performs the client-side TLS handshake FIRST (without upstream),
// allowing us to read HTTP requests before deciding whether to connect upstream.
// This enables request-level hold/approval: the user sees the full HTTP request
// before any data reaches the destination.
func (h *Sniffer) terminateTLSDeferred(ctx context.Context, network string, conn, cc net.Conn, clientHello *dissector.ClientHelloInfo, ho *HandleOptions) error {
	ro := ho.recorderObject
	log := ho.log

	host := clientHello.ServerName
	if host == "" {
		host = ro.Host
	}
	if hostPart, _, _ := net.SplitHostPort(host); hostPart != "" {
		host = hostPart
	}

	// For deferred mode, force http/1.1 with the client.
	// HTTP/2 does not support WebSocket upgrades via 101 Switching Protocols,
	// so allowing h2 negotiation here would break WebSocket sniffing.
	// The upstream connection (lazy dial) negotiates its own ALPN independently.
	nextProtos := []string{"http/1.1"}

	ro.TLS.Proto = "http/1.1"

	// Step 1: TLS handshake with client (MITM) — no upstream connection yet.
	// The tee keeps the handshake only (handshaketee.go).
	tee := newHandshakeTee(conn)
	conn = xnet.NewReadWriteConn(conn, tee, conn)

	serverConn := tls.Server(conn, &tls.Config{
		NextProtos: nextProtos,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			certPool := h.CertPool
			if certPool == nil {
				certPool = DefaultCertPool
			}
			serverName := chi.ServerName
			if serverName == "" {
				serverName = host
			}
			leaf, err := certPool.Get(serverName)
			if leaf != nil {
				pool := x509.NewCertPool()
				pool.AddCert(h.Certificate)
				if _, err = leaf.Cert.Verify(x509.VerifyOptions{
					DNSName: serverName,
					Roots:   pool,
				}); err != nil {
					log.Warnf("verify cached certificate for %s: %v", serverName, err)
					leaf = nil
				}
			}
			if leaf == nil {
				leaf, err = h.forgeLeaf(serverName)
				if err != nil {
					return nil, err
				}
				certPool.Put(serverName, leaf)
			}
			return &tls.Certificate{
				Certificate: [][]byte{leaf.Cert.Raw, h.Certificate.Raw},
				PrivateKey:  leaf.Key,
			}, nil
		},
	})
	err := serverConn.HandshakeContext(ctx)
	wb := tee.stop()
	if err != nil {
		reportTLSFailure(ctx, "client", err)
		return err
	}
	if record, _ := dissector.ReadRecord(wb); record != nil {
		wb.Reset()
		record.WriteTo(wb)
		ro.TLS.ServerHello = hex.EncodeToString(wb.Bytes())
	}

	// Step 2: Lazy upstream connection — established on first dial
	var upstreamOnce sync.Once
	var upstreamConn net.Conn
	var upstreamErr error

	lazyDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		upstreamOnce.Do(func() {
			// TLS handshake with upstream — match what we negotiated with the client
			upstreamCfg := &tls.Config{
				ServerName:   clientHello.ServerName,
				NextProtos:   nextProtos,
				CipherSuites: clientHello.CipherSuites,
				RootCAs:      h.UpstreamRootCAs,
			}
			if upstreamCfg.ServerName == "" {
				upstreamCfg.InsecureSkipVerify = true
			}
			// Read the server's key exchange.
			cc, kexTap := tapUpstream(ctx, cc)
			if h.MimicClientHello {
				if mc, info, ok := h.mimicUpstream(ctx, cc, upstreamCfg, ro.TLS.ClientHello); ok {
					if info.err != nil {
						reportTLSFailure(ctx, "upstream", info.err)
						upstreamErr = info.err
						return
					}
					ro.TLS.CipherSuite = tls_util.CipherSuite(info.cipher).String()
					ro.TLS.Version = tls_util.Version(info.version).String()
					reportTLSInfo(ctx, kexTap, ro.TLS.ClientHello, true, info.leaf)
					upstreamConn = mc
					return
				}
			}
			tlsConn := tls.Client(cc, upstreamCfg)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				reportTLSFailure(ctx, "upstream", err)
				upstreamErr = err
				return
			}
			cs := tlsConn.ConnectionState()
			reportTLSInfo(ctx, kexTap, ro.TLS.ClientHello, false, leafOf(cs.PeerCertificates))
			ro.TLS.CipherSuite = tls_util.CipherSuite(cs.CipherSuite).String()
			ro.TLS.Version = tls_util.Version(cs.Version).String()
			upstreamConn = tlsConn
		})
		return upstreamConn, upstreamErr
	}

	// Step 3: HandleHTTP reads requests from the decrypted client connection
	// and forwards them via the lazy dialer
	opts := []HandleOption{
		WithDial(lazyDial),
		WithDialTLS(func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error) {
			return lazyDial(ctx, network, address)
		}),
		WithRecorderObject(ro),
		WithLog(log),
	}
	if err := h.HandleHTTP(ctx, network, watchFirstRead(ctx, serverConn), opts...); err != nil && errors.Is(err, ErrNotHTTP) {
		// Decrypted stream is not HTTP. Establish upstream and pipe raw bytes.
		log.Debugf("MITM: decrypted stream is not HTTP, falling back to pipe")
		ro.MitmSkipReason = "non_http_after_tls"
		upstream, dialErr := lazyDial(ctx, network, "")
		if dialErr != nil {
			return dialErr
		}
		xnet.Pipe(ctx, serverConn, upstream)
		return nil
	} else {
		return err
	}
}

type h2Handler struct {
	transport             http.RoundTripper
	recorder              recorder.Recorder
	recorderOptions       *recorder.Options
	recorderObject        *xrecorder.HandlerRecorderObject
	log                   logger.Logger
	onHTTPRoundTrip       func(info HTTPRoundTripInfo)
	streamCaptureInterval time.Duration
}

func (h *h2Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	log := h.log

	ro := &xrecorder.HandlerRecorderObject{}
	*ro = *h.recorderObject
	ro.Time = time.Now()

	// One id per HTTP/2 round-trip, mirroring the h1 path (line ~453). Without
	// it the HTTPRoundTripInfo below carries an empty RequestID, and every
	// HTTP/2 transaction would have no id.
	requestID := NewRequestID()

	var err error
	log.Infof("%s <-> %s", ro.RemoteAddr, r.Host)
	defer func() {
		ro.Duration = time.Since(ro.Time)
		if err != nil {
			ro.Err = err.Error()
		}
		if err := ro.Record(r.Context(), h.recorder); err != nil {
			log.Errorf("record: %v", err)
		}

		log.WithFields(map[string]any{
			"duration": time.Since(ro.Time),
		}).Infof("%s >-< %s", ro.RemoteAddr, r.Host)
	}()

	if clientIP := xhttp.GetClientIP(r); clientIP != nil {
		ro.ClientIP = clientIP.String()
	}
	ro.HTTP = &xrecorder.HTTPRecorderObject{
		Host:   r.Host,
		Proto:  r.Proto,
		Scheme: "https",
		Method: r.Method,
		URI:    r.RequestURI,
		Request: xrecorder.HTTPRequestRecorderObject{
			ContentLength: r.ContentLength,
			Header:        r.Header.Clone(),
		},
	}

	if log.IsLevelEnabled(logger.TraceLevel) {
		dump, _ := httputil.DumpRequest(r, false)
		log.Trace(string(dump))
	}

	url := r.URL
	url.Scheme = "https"
	url.Host = r.Host
	// The h2 server always hands us a non-nil r.Body. Forwarding it on a
	// zero-length request makes http2.Transport stream an unknown-length body
	// (no content-length, empty DATA + END_STREAM) — i.e. a GET-with-body, which
	// some upstreams reject or crash on (observed: Anthropic's claude.ai
	// /edge-api app_start edge Worker 500s). ContentLength == 0 means genuinely
	// zero bytes (h2 uses -1 for unknown-length bodies), so drop the body and send
	// a clean bodyless request, matching what a normal client emits.
	body := r.Body
	if r.ContentLength == 0 {
		body = http.NoBody
	}
	req := &http.Request{
		Method:        r.Method,
		URL:           url,
		Host:          r.Host,
		Header:        r.Header,
		Body:          body,
		ContentLength: r.ContentLength,
		Trailer:       r.Trailer,
	}

	var reqBody *xhttp.Body
	h2CaptureBody := (h.recorderOptions != nil && h.recorderOptions.HTTPBody) || h.onHTTPRoundTrip != nil || GlobalMitmRequestMiddlewareHook != nil || GlobalMitmResponseHook != nil
	if h2CaptureBody {
		// Skip the bodyless case: wrapping http.NoBody in an xhttp.Body yields a
		// non-nil, non-NoBody reader, which http2.Transport streams as an
		// unknown-length body (empty DATA + END_STREAM) — re-introducing exactly
		// the GET-with-body that the bodyless guard above removed.
		if req.Body != nil && req.Body != http.NoBody {
			bodySize := DefaultBodySize
			if opts := h.recorderOptions; opts != nil && opts.MaxBodySize > 0 {
				bodySize = opts.MaxBodySize
			}
			if bodySize > MaxBodySize {
				bodySize = MaxBodySize
			}

			reqBody = xhttp.NewBodyWithTail(req.Body, bodySize, TailBodySize)
			req.Body = reqBody
		}
	}

	// Middleware request hook (HTTP/2 path): can block or rewrite before upstream
	if mwHook := GlobalMitmRequestMiddlewareHook; mwHook != nil {
		containerName := string(xctx.ClientIDFromContext(r.Context()))
		if containerName == "" {
			containerName = ro.ClientID
		}
		if mwErr := mwHook(r.Context(), req, containerName); mwErr != nil {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("Request denied by middleware"))
			return
		}
	}

	// Credential substitution: swap placeholders with real credentials (HTTP/2 path).
	// Headers were already cloned for storage, so this only affects the upstream request.
	var subInfo *CredentialSubstitutionInfo
	if credSub := getGlobalCredentialSubstituter(); credSub != nil {
		subInfo = credSub(req)
	}

	resp, err := h.transport.RoundTrip(req.WithContext(r.Context()))
	if reqBody != nil {
		ro.HTTP.Request.Body = reqBody.Content()
		ro.HTTP.Request.ContentLength = reqBody.Length()
	}
	if err != nil {
		log.Error(err)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer resp.Body.Close()

	ro.HTTP.StatusCode = resp.StatusCode
	ro.HTTP.Response.Header = resp.Header
	ro.HTTP.Response.ContentLength = resp.ContentLength

	if log.IsLevelEnabled(logger.TraceLevel) {
		dump, _ := httputil.DumpResponse(resp, false)
		log.Trace(string(dump))
	}

	var respBody *xhttp.Body
	if h2CaptureBody {
		bodySize := DefaultBodySize
		if opts := h.recorderOptions; opts != nil && opts.MaxBodySize > 0 {
			bodySize = opts.MaxBodySize
		}
		if bodySize > MaxBodySize {
			bodySize = MaxBodySize
		}
		respBody = xhttp.NewBody(resp.Body, bodySize)
		resp.Body = respBody
	}

	// Middleware response hook (HTTP/2 path): can block or rewrite before client sees it
	if mwRespHook := GlobalMitmResponseHook; mwRespHook != nil {
		containerName := string(xctx.ClientIDFromContext(r.Context()))
		if containerName == "" {
			containerName = ro.ClientID
		}
		mwInfo := HTTPRoundTripInfo{
			RequestID:       requestID,
			Host:            r.Host,
			Method:          r.Method,
			URI:             r.RequestURI,
			Proto:           r.Proto,
			StatusCode:      resp.StatusCode,
			RequestHeaders:  ro.HTTP.Request.Header,
			ResponseHeaders: resp.Header,
			ContainerName:   containerName,
			DurationMs:      time.Since(ro.Time).Milliseconds(),
		}
		if reqBody != nil {
			mwInfo.RequestBody = reqBody.Content()
		}
		if respBody != nil {
			bodyBuf := new(bytes.Buffer)
			bodyBuf.ReadFrom(resp.Body)
			mwInfo.ResponseBody = respBody.Content()
			resp.Body = io.NopCloser(bodyBuf)
			resp.ContentLength = int64(bodyBuf.Len())
		}
		if decision := mwRespHook(r.Context(), mwInfo); decision != nil {
			if decision.Block {
				status := decision.StatusCode
				if status == 0 {
					status = http.StatusBadGateway
				}
				w.WriteHeader(status)
				w.Write([]byte(decision.BlockBody))
				return
			}
			if decision.NewStatusCode != 0 {
				resp.StatusCode = decision.NewStatusCode
			}
			if decision.NewBody != nil {
				resp.Body = io.NopCloser(bytes.NewReader(decision.NewBody))
				resp.ContentLength = int64(len(decision.NewBody))
				resp.Header.Del("Content-Encoding")
				resp.Header.Del("Transfer-Encoding")
				resp.Header.Set("Content-Length", fmt.Sprint(len(decision.NewBody)))
			}
			for k, v := range decision.NewHeaders {
				resp.Header[k] = v
			}
		}
	}

	h.setHeader(w, resp.Header)
	w.WriteHeader(resp.StatusCode)

	// emit builds and fires a round-trip snapshot with the request/response
	// content captured so far. phase is "" for the normal single completed
	// round-trip (unchanged behavior), or "update"/"final" for streaming capture.
	// RequestID is stable across a stream so consumers can correlate the interim
	// snapshots with the final one.
	emit := func(phase string) {
		if h.onHTTPRoundTrip == nil && GlobalHTTPRoundTripHook == nil {
			return
		}
		containerName := string(xctx.ClientIDFromContext(r.Context()))
		if containerName == "" {
			containerName = ro.ClientID
		}
		info := HTTPRoundTripInfo{
			RequestID:       requestID,
			Host:            r.Host,
			Method:          r.Method,
			URI:             r.RequestURI,
			Proto:           r.Proto,
			StatusCode:      resp.StatusCode,
			RequestHeaders:  ro.HTTP.Request.Header,
			ResponseHeaders: ro.HTTP.Response.Header,
			ContainerName:   containerName,
			DurationMs:      time.Since(ro.Time).Milliseconds(),
			Phase:           phase,
		}
		if subInfo != nil {
			info.SubstitutedCredentials = subInfo.Labels
			info.SessionID = subInfo.SessionID
		}
		if reqBody != nil {
			info.RequestBody = reqBody.Content()
			info.RequestBodyTail = reqBody.Tail()
		}
		if respBody != nil {
			info.ResponseBody = respBody.Content()
		}
		if h.onHTTPRoundTrip != nil {
			h.onHTTPRoundTrip(info)
		}
		if GlobalHTTPRoundTripHook != nil {
			GlobalHTTPRoundTripHook(info)
		}
	}

	// Relay the response to the client. With streaming capture enabled, copy
	// chunk-by-chunk (flushing each so the client sees a live stream) and emit an
	// interim snapshot on the configured cadence — this is what captures a
	// long-lived response whose round-trip never completes. Otherwise fall back to
	// the original single copy + single completed emit (byte-for-byte unchanged).
	finalPhase := ""
	if h.streamCaptureInterval > 0 {
		finalPhase = "final"
		copyStreamingBody(w, resp.Body, h.streamCaptureInterval, func() { emit("update") })
	} else {
		io.Copy(w, resp.Body)
	}

	if respBody != nil {
		ro.HTTP.Response.Body = respBody.Content()
		ro.HTTP.Response.ContentLength = respBody.Length()
	}
	emit(finalPhase)
}

// copyStreamingBody relays body to w one chunk at a time, flushing after each
// write so the client receives a live stream rather than a buffered blob, and
// invokes emitUpdate() no more often than every `interval` (only when data is
// actively flowing). It returns when the body ends or the client write fails.
// Single-goroutine by design: emitUpdate reads the capture buffer that this same
// loop fills, so there is no concurrent access to it.
func copyStreamingBody(w io.Writer, body io.Reader, interval time.Duration, emitUpdate func()) {
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	last := time.Now()
	for {
		n, rerr := body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			if time.Since(last) >= interval {
				emitUpdate()
				last = time.Now()
			}
		}
		if rerr != nil {
			return
		}
	}
}

func (h *h2Handler) setHeader(w http.ResponseWriter, header http.Header) {
	for k, v := range header {
		for i := range v {
			w.Header().Add(k, v[i])
		}
	}
}

// forgeLeaf mints a leaf for serverName with the configured organization
// (default "GOST") and CRL URL.
func (h *Sniffer) forgeLeaf(serverName string) (*tls_util.LeafCert, error) {
	org := h.LeafOrganization
	if org == "" {
		org = "GOST"
	}
	return tls_util.GenerateLeaf(serverName, tls_util.LeafOptions{Organization: org, CRLURL: h.LeafCRLURL},
		7*24*time.Hour, h.Certificate, h.PrivateKey)
}
