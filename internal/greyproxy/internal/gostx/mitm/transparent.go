// Package mitm is a thin, management-plane-free seam over greyproxy's TLS
// interception core (the sniffing.Sniffer engine). It exists so that callers
// outside internal/gostx — notably the module-root engine facade embedded in
// Greywatch — can drive transparent MITM without importing the double-internal
// sniffing package directly, and without reimplementing the proxy engine.
//
// It deliberately exposes only its own plain types (Config, Transaction), so
// consumers never name an internal/gostx/internal/... type. cmd/greyproxy does
// not use this package; it keeps its existing CONNECT-based handler path.
package mitm

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	sniffing "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/util/sniffing"
	tls_util "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/util/tls"
	xlogger "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/logger"
	xrecorder "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/recorder"
)

// Transaction is one decrypted HTTP round-trip observed during interception: a
// flattened, internal-free view of the sniffer's round-trip info. The metadata
// fields are always set; the captured fields (headers/body) are populated only
// when Config.Capture enables them, already redacted and size-capped at this
// boundary so raw secrets / oversized blobs never propagate to callers.
type Transaction struct {
	Host       string
	Method     string
	URI        string
	Proto      string
	StatusCode int
	DurationMs int64

	// RequestID correlates this round-trip across hooks and (downstream) with a
	// stored row. Always set.
	RequestID string
	// RequestHeaders / ResponseHeaders are populated when Capture.Headers is on,
	// with Capture.RedactHeaders removed. nil when capture is off.
	RequestHeaders  http.Header
	ResponseHeaders http.Header
	// RequestBody is populated when Capture.Bodies is on and the request's
	// Content-Type is allowlisted, truncated to Capture.MaxBodyBytes. nil
	// otherwise. The body is captured as it appears on the wire (any
	// Content-Encoding left intact); the store tier decodes it for display.
	RequestBody []byte
	// RequestBodyTruncated reports that RequestBody was cut to the cap.
	RequestBodyTruncated bool
	// RequestBodyTail is the final bytes (≤ Capture.TailBodyBytes) of a request
	// body that overflowed the cap, captured so end-of-body metadata (e.g. an
	// LLM client's conversation id) survives truncation. nil when the body fit
	// the cap or was Content-Encoded (a mid-stream slice of a compressed body
	// is undecodable).
	RequestBodyTail []byte
	// ResponseBody is populated when Capture.Bodies is on and the response's
	// Content-Type is allowlisted, truncated to Capture.MaxBodyBytes. nil
	// otherwise. Gated independently of the request body by the response's own
	// Content-Type (a JSON request may draw an event-stream reply, and vice versa).
	ResponseBody []byte
	// ResponseBodyTruncated reports that ResponseBody was cut to the cap.
	ResponseBodyTruncated bool
	// Phase is "" for a completed non-streaming round-trip. With streaming
	// capture on, interim snapshots carry "update" and the terminal one "final"
	// (same RequestID) so the store can collapse them to one growing row.
	Phase string

	// Dissected is whatever Capture.Dissect returned for this round-trip, nil
	// when no hook is set or it declined. It is deliberately untyped here: this
	// package knows about HTTP, not about conversations, and the caller that
	// installs the hook is the one that knows what came back.
	Dissected any
}

// DissectInput is one round-trip's RECORDED bodies, handed to Capture.Dissect
// before the size caps are applied.
//
// Before, not after, is the entire point. The bodies that leave here are cut to
// Capture.MaxBodyBytes (256 KiB by default) because that is what is affordable to
// ship and store; the recorder holds far more (2 MiB plus a rolling tail), and a
// caller that wants to parse the round-trip should parse what was actually seen.
// The slices alias the recorder's buffers and must not be retained past the call.
//
// Bodies arrive as they appeared on the wire, still Content-Encoded — decode them
// (see the httpbody package) before parsing.
type DissectInput struct {
	URL, Method, Host string
	RequestHeaders    http.Header
	ResponseHeaders   http.Header
	RequestBody       []byte
	RequestBodyTail   []byte
	ResponseBody      []byte
	Timestamp         time.Time
	DurationMs        int64
	// Phase mirrors Transaction.Phase, so a hook can tell an interim snapshot of
	// a streaming response from the terminal one.
	Phase string
}

// DissectFunc parses a round-trip's recorded bodies into whatever the caller
// wants on Transaction.Dissected. Returning nil means "nothing to attach".
type DissectFunc func(DissectInput) any

// DefaultMaxBodyBytes caps a captured request body when CaptureConfig.MaxBodyBytes
// is unset. Bodies are the bulk of the data and arrive over a size-bounded wire
// and into a column store, so the cap is deliberately modest.
const DefaultMaxBodyBytes = 256 * 1024 // 256 KiB

// DefaultTailBodyBytes caps the captured request-body tail when
// CaptureConfig.TailBodyBytes is unset. Sized so the constant post-messages
// suffix of a Claude Code request (~77 KiB of tool catalog + metadata) plus a
// useful slice of the newest turn fits.
const DefaultTailBodyBytes = 128 * 1024 // 128 KiB

// defaultRedactHeaders are stripped from captured headers unless the caller
// overrides the set. These carry bearer tokens / session cookies whose plaintext
// must never land in storage.
var defaultRedactHeaders = []string{"Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie"}

// defaultBodyContentTypes gates request-body capture to textual payloads — the
// ones an operator can actually read — and skips binary/media uploads that would
// only bloat storage. Matched as a case-insensitive prefix of the Content-Type.
var defaultBodyContentTypes = []string{
	"text/",
	"application/json",
	"application/x-www-form-urlencoded",
	"application/xml",
	"application/javascript",
	"application/graphql",
}

// CaptureConfig controls how much of each decrypted round-trip is copied into a
// Transaction. The zero value captures nothing beyond metadata — the historical
// behavior — so callers opt in explicitly.
type CaptureConfig struct {
	// Headers copies request/response headers (with RedactHeaders removed).
	Headers bool
	// Bodies copies the request and response bodies (each capped + content-type
	// gated independently against AllowBodyContentTypes).
	Bodies bool
	// MaxBodyBytes caps each captured body; <= 0 uses DefaultMaxBodyBytes.
	MaxBodyBytes int
	// TailBodyBytes caps the captured tail of an over-cap request body;
	// <= 0 uses DefaultTailBodyBytes.
	TailBodyBytes int
	// RedactHeaders names headers to drop before capture (case-insensitive).
	// nil uses defaultRedactHeaders; an explicit empty slice redacts nothing.
	RedactHeaders []string
	// AllowBodyContentTypes restricts body capture to these Content-Type
	// prefixes (case-insensitive). nil uses defaultBodyContentTypes; an explicit
	// empty slice allows any type (still capped).
	AllowBodyContentTypes []string
	// Dissect, when set, parses each round-trip's RECORDED bodies (pre-cap) and
	// the result is attached to Transaction.Dissected. See DissectFunc.
	Dissect DissectFunc
}

func (c CaptureConfig) enabled() bool { return c.Headers || c.Bodies || c.Dissect != nil }

func (c CaptureConfig) maxBody() int {
	if c.MaxBodyBytes <= 0 {
		return DefaultMaxBodyBytes
	}
	return c.MaxBodyBytes
}

func (c CaptureConfig) tailBytes() int {
	if c.TailBodyBytes <= 0 {
		return DefaultTailBodyBytes
	}
	return c.TailBodyBytes
}

func (c CaptureConfig) redactList() []string {
	if c.RedactHeaders == nil {
		return defaultRedactHeaders
	}
	return c.RedactHeaders
}

func (c CaptureConfig) allowList() []string {
	if c.AllowBodyContentTypes == nil {
		return defaultBodyContentTypes
	}
	return c.AllowBodyContentTypes
}

// redactedClone returns a clone of h with the named headers removed. Returns nil
// for a nil input so an absent header set stays absent rather than becoming {}.
func redactedClone(h http.Header, redact []string) http.Header {
	if h == nil {
		return nil
	}
	out := h.Clone()
	for _, name := range redact {
		out.Del(name) // http.Header.Del canonicalizes, so case doesn't matter
	}
	return out
}

// contentTypeAllowed reports whether ct matches any allowlisted prefix. An empty
// allowlist permits any type.
func contentTypeAllowed(ct string, allow []string) bool {
	if len(allow) == 0 {
		return true
	}
	ct = strings.ToLower(strings.TrimSpace(ct))
	// A missing Content-Type must not silently drop the body: some streaming
	// APIs omit it (e.g. chatgpt.com's /backend-api/codex/responses SSE reply,
	// which sends no Content-Type at all). Capturing an untyped body — still
	// size-capped — is preferable to losing the conversation's response half.
	if ct == "" {
		return true
	}
	for _, p := range allow {
		if strings.HasPrefix(ct, strings.ToLower(p)) {
			return true
		}
	}
	return false
}

// capBody truncates body to max bytes, reporting whether it was cut. A copy is
// returned so the caller never retains the sniffer's backing array.
func capBody(body []byte, max int) ([]byte, bool) {
	if len(body) == 0 {
		return nil, false
	}
	truncated := false
	if len(body) > max {
		body = body[:max]
		truncated = true
	}
	out := make([]byte, len(body))
	copy(out, body)
	return out, truncated
}

// tailBody returns the trailing tailBytes of a request body that overflowed the
// head cap, so the store keeps the END of the body — where e.g. Anthropic puts
// its threading metadata — as well as the head. Returns nil for Content-Encoded
// bodies: a mid-stream slice of a compressed stream cannot be decoded, so
// shipping it would waste wire and storage. The tail may overlap the captured
// head by up to tailBytes for bodies just over the cap — accepted for
// simplicity; the dissector tolerates overlap.
//
// The recorder's ring holds only the bytes PAST its head budget, so a body that
// overflows by a little yields a ring far shorter than the tail budget — a body
// of head+1 yields a ONE-BYTE ring. Treating any non-nil ring as the tail
// therefore threw away the real ending precisely at the boundary this feature
// exists to cover: the threading metadata sits in the last few hundred bytes,
// so the session id was lost and the conversation split again. The head
// recording ends exactly where the ring begins, so an underfilled ring is
// topped up from the end of the head to reach the full budget; the two are
// contiguous, and the result is the true final bytes of the body either way.
func tailBody(info sniffing.HTTPRoundTripInfo, cap CaptureConfig) []byte {
	if enc := strings.ToLower(strings.TrimSpace(info.RequestHeaders.Get("Content-Encoding"))); enc != "" && enc != "identity" {
		return nil
	}
	t := cap.tailBytes()
	ring := info.RequestBodyTail
	if len(ring) >= t {
		return append([]byte(nil), ring[len(ring)-t:]...)
	}
	// Underfilled (or absent) ring: take the rest of the budget from the end of
	// the recorded head, which is the byte range immediately preceding it. With
	// no ring at all this degrades to the old "slice the head" behaviour, which
	// is correct for a body that fit the recorder's budget.
	head := info.RequestBody
	if need := t - len(ring); len(head) > need {
		head = head[len(head)-need:]
	}
	if len(head) == 0 && len(ring) == 0 {
		return nil
	}
	out := make([]byte, 0, len(head)+len(ring))
	out = append(out, head...)
	return append(out, ring...)
}

// Config constructs an Interceptor programmatically (no YAML/viper).
type Config struct {
	// MimicClientHello: upstream handshake copies the client's ClientHello
	// (uTLS).
	MimicClientHello bool
	// CACertPEM and CAKeyPEM are the MITM CA used to forge per-SNI leaves.
	// The CA cert must be trusted by the client for forged leaves to validate.
	CACertPEM []byte
	CAKeyPEM  []byte
	// ReadTimeout bounds reads on the intercepted connection. Defaults to the
	// sniffer default (30s) when zero.
	ReadTimeout time.Duration
	// UpstreamRootCAs overrides the roots used to verify the upstream's
	// certificate. nil uses the system roots (the production default).
	UpstreamRootCAs *x509.CertPool
	// LeafOrganization, when set, is the Organization (O) on forged leaves.
	// Empty keeps greyproxy's default ("GOST"). Set it so intercepted certs
	// don't advertise the proxy.
	LeafOrganization string
	// LeafCRLURL, when set, is the CRL distribution point on forged leaves.
	// Clients that hard-fail revocation need it; the caller
	// serves an empty CRL signed by the CA there.
	LeafCRLURL string
	// Capture controls how much of each round-trip lands in Transaction. Zero
	// value = metadata only.
	Capture CaptureConfig
	// StreamCaptureInterval, when > 0, enables incremental capture of long-lived
	// HTTP/2 responses (see sniffing.Sniffer.StreamCaptureInterval): the response
	// is relayed chunk-by-chunk and OnTransaction fires on this cadence with the
	// content so far, then once at stream end — so a persistent streaming channel
	// whose round-trip never completes (e.g. Cursor's chat) is still captured.
	// 0 (default) keeps the single post-completion emit.
	StreamCaptureInterval time.Duration
}

// DialFunc opens the upstream connection for an intercepted flow. address is
// the SNI-derived "host:port"; a transparent caller that already knows the
// original destination may ignore it and dial that instead.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Interceptor terminates client TLS with a forged leaf, relays to the upstream,
// and reports each decrypted round-trip. It is safe for concurrent use across
// flows; the forged-leaf cache (pool) is shared so leaves are minted once per
// SNI across all flows.
type Interceptor struct {
	cert                  *x509.Certificate
	key                   crypto.PrivateKey
	pool                  tls_util.CertPool
	readTimeout           time.Duration
	upstream              *x509.CertPool
	leafOrg               string
	leafCRL               string
	capture               CaptureConfig
	streamCaptureInterval time.Duration
	mimic                 bool
}

// New builds an Interceptor from in-memory CA material.
func New(cfg Config) (*Interceptor, error) {
	cert, key, err := parseCA(cfg.CACertPEM, cfg.CAKeyPEM)
	if err != nil {
		return nil, err
	}
	if err := checkLeafCRLURL(cfg.LeafCRLURL); err != nil {
		return nil, err
	}
	return &Interceptor{
		cert:                  cert,
		key:                   key,
		pool:                  tls_util.NewMemoryCertPool(),
		readTimeout:           cfg.ReadTimeout,
		upstream:              cfg.UpstreamRootCAs,
		leafOrg:               cfg.LeafOrganization,
		leafCRL:               cfg.LeafCRLURL,
		capture:               cfg.Capture,
		streamCaptureInterval: cfg.StreamCaptureInterval,
		mimic:                 cfg.MimicClientHello,
	}, nil
}

// checkLeafCRLURL rejects a CRL URL that every leaf mint would fail on (the
// extension is an ASCII string) or that no client could fetch, so a bad
// config fails here instead of stopping all interception.
func checkLeafCRLURL(s string) error {
	if s == "" {
		return nil
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return fmt.Errorf("mitm: leaf CRL URL %q: not printable ASCII", s)
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("mitm: leaf CRL URL: %w", err)
	}
	// http only: some clients don't reliably fetch CRLs over https, and
	// an https CRL host would itself go through the MITM.
	if u.Scheme != "http" || u.Host == "" {
		return fmt.Errorf("mitm: leaf CRL URL %q: want an absolute http URL", s)
	}
	// The string goes onto every leaf verbatim, so it must already be a valid
	// URI: one url re-encodes (a space, a quote, ...) is refused.
	if u.String() != s {
		return fmt.Errorf("mitm: leaf CRL URL %q: not a valid URI (want %q)", s, u.String())
	}
	return nil
}

// HandleTLS terminates the TLS connection on client (presenting a forged leaf),
// dials the upstream via dialUpstream, relays decrypted traffic, and invokes
// onTx (if non-nil) once per request. The destination is taken from the
// ClientHello SNI; dialUpstream controls the actual upstream connection. client
// is consumed.
func (i *Interceptor) HandleTLS(ctx context.Context, client net.Conn, dialUpstream DialFunc, onTx func(Transaction)) error {
	s := &sniffing.Sniffer{
		Certificate:           i.cert,
		PrivateKey:            i.key,
		CertPool:              i.pool,
		ReadTimeout:           i.readTimeout,
		UpstreamRootCAs:       i.upstream,
		LeafOrganization:      i.leafOrg,
		LeafCRLURL:            i.leafCRL,
		StreamCaptureInterval: i.streamCaptureInterval,
		MimicClientHello:      i.mimic,
	}
	if onTx != nil {
		cap := i.capture
		if n, _ := ctx.Value(maxBodyKey{}).(int); n > 0 {
			cap.MaxBodyBytes = n
		}
		s.OnHTTPRoundTrip = func(info sniffing.HTTPRoundTripInfo) {
			tx := Transaction{
				Host:       info.Host,
				Method:     info.Method,
				URI:        info.URI,
				Proto:      info.Proto,
				StatusCode: info.StatusCode,
				DurationMs: info.DurationMs,
				RequestID:  info.RequestID,
				Phase:      info.Phase,
			}
			if cap.Headers {
				tx.RequestHeaders = redactedClone(info.RequestHeaders, cap.redactList())
				tx.ResponseHeaders = redactedClone(info.ResponseHeaders, cap.redactList())
			}
			if cap.Dissect != nil {
				// Runs on the RECORDED bodies, before capBody cuts them. The
				// content-type allowlist is not consulted: it exists to keep
				// binary blobs off the wire, and nothing binary leaves here —
				// only whatever the hook chose to return.
				tx.Dissected = cap.Dissect(DissectInput{
					URL:             "https://" + info.Host + info.URI,
					Method:          info.Method,
					Host:            info.Host,
					RequestHeaders:  info.RequestHeaders,
					ResponseHeaders: info.ResponseHeaders,
					RequestBody:     info.RequestBody,
					RequestBodyTail: info.RequestBodyTail,
					ResponseBody:    info.ResponseBody,
					Timestamp:       time.Now(),
					DurationMs:      info.DurationMs,
					Phase:           info.Phase,
				})
			}
			if cap.Bodies {
				if contentTypeAllowed(info.RequestHeaders.Get("Content-Type"), cap.allowList()) {
					tx.RequestBody, tx.RequestBodyTruncated = capBody(info.RequestBody, cap.maxBody())
					if tx.RequestBodyTruncated {
						tx.RequestBodyTail = tailBody(info, cap)
					}
				}
				if contentTypeAllowed(info.ResponseHeaders.Get("Content-Type"), cap.allowList()) {
					tx.ResponseBody, tx.ResponseBodyTruncated = capBody(info.ResponseBody, cap.maxBody())
				}
			}
			onTx(tx)
		}
	}
	return s.HandleTLS(ctx, "tcp", client,
		sniffing.WithDial(dialUpstream),
		sniffing.WithRecorderObject(&xrecorder.HandlerRecorderObject{}),
		sniffing.WithLog(xlogger.Nop()),
	)
}

// parseCA decodes a PEM cert + PEM private key into the forging material.
func parseCA(certPEM, keyPEM []byte) (*x509.Certificate, crypto.PrivateKey, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, nil, errors.New("mitm: CA cert PEM is empty or malformed")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("mitm: parse CA cert: %w", err)
	}

	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, nil, errors.New("mitm: CA key PEM is empty or malformed")
	}
	key, err := parsePrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("mitm: parse CA key: %w", err)
	}
	return cert, key, nil
}

// parsePrivateKey accepts PKCS#8, SEC1 EC, or PKCS#1 RSA DER.
func parsePrivateKey(der []byte) (crypto.PrivateKey, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	return nil, errors.New("unsupported key type (want PKCS#8, SEC1 EC, or PKCS#1)")
}

// TLSFailureHook reports a failed client-side or upstream handshake of an
// intercepted connection.
type TLSFailureHook = sniffing.TLSFailureHook

// WithTLSFailureHook returns ctx carrying hook; HandleTLS calls it.
func WithTLSFailureHook(ctx context.Context, hook TLSFailureHook) context.Context {
	return sniffing.WithTLSFailureHook(ctx, hook)
}

type maxBodyKey struct{}

// WithMaxBodyBytes returns ctx with the capture limit of this connection's
// bodies, in place of CaptureConfig.MaxBodyBytes; n <= 0 changes nothing. The
// recorder keeps sniffing.MaxBodySize at most.
func WithMaxBodyBytes(ctx context.Context, n int) context.Context {
	return context.WithValue(ctx, maxBodyKey{}, n)
}

// TLSInfoHook receives the key exchange of an intercepted connection's
// upstream handshake.
type TLSInfoHook = sniffing.TLSInfoHook

// WithTLSInfoHook returns ctx carrying hook; HandleTLS calls it.
func WithTLSInfoHook(ctx context.Context, hook TLSInfoHook) context.Context {
	return sniffing.WithTLSInfoHook(ctx, hook)
}
