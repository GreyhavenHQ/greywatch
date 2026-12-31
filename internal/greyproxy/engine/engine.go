// Package engine is an importable, management-plane-free facade over the
// GreyProxy proxy core, for embedding the proxy in-process (e.g. inside the
// Greywatch macOS network-extension c-archive) rather than running it as a
// separate listener/daemon.
//
// It deliberately links NONE of the CLI/server machinery (gin, pgx, prometheus,
// viper, kardianos/service, sqlite): a consumer that imports only this package
// pays only for what it uses. It relays connections through a pluggable
// upstream dialer with an event sink, and intercepts TLS (MITM) for the flows
// the caller hands to Handle.
package engine

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/mitm"
)

// Identity is the validated source-binary identity Greywall resolves per flow.
//
// Script is the interpreter-hosted tool's target script path (e.g. the gemini
// CLI's gemini.js under a `node` process). It is populated ONLY when the
// resolved binary is a known interpreter, so a native binary carries "". Unlike
// Path/SigningID/TeamID/CDHash it is derived from argv, which is
// user-controllable — it disambiguates interpreter-hosted tools for the v0
// observe posture but must NOT be trusted for enforcement (see MatchRule.ScriptGlob).
type Identity struct {
	Path      string
	SigningID string
	TeamID    string
	CDHash    string
	Script    string
}

// Flow is one intercepted connection's metadata handed to the engine. Host is
// the sniffed SNI/Host name ("" until sniffed); IP/Port are the destination.
type Flow struct {
	Host     string
	IP       string
	Port     int
	Identity Identity
	// Dialer, when set, opens this flow's upstream
	// connections in place of Config.Dialer (relay and MITM). The host uses it
	// when the connection must leave on the interface the client selected.
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)
	// SessionID, when set, is the source-process tag the host carries onto any
	// MITM Transaction for this flow (so a decrypted transaction correlates to
	// the connection's net event). Opaque to the engine.
	SessionID string
	// LocalCapture reports whether the endpoint's local layer wants the
	// transactions of this flow for a request host. A transaction is
	// reported only when it does; nil means none.
	LocalCapture func(host string) bool
	// OnTLSFailure is called when the MITM's client-side
	// ("client") or upstream ("upstream") handshake fails, with the error.
	OnTLSFailure func(side string, err error)
	// OnTLSAccepted is called when the client accepted the MITM leaf: it
	// sent data on the intercepted connection. At most once.
	OnTLSAccepted func()
	// OnTLSInfo is called once the MITM's upstream
	// handshake succeeded, with its key exchange and the app's offer.
	OnTLSInfo func(*endpointwire.TLSInfo)
	// LocalHold is the local layer's request-level
	// rule check, run in the MITM hold hook. A non-empty ref
	// refuses the request (403) and names the local rule. nil means none.
	LocalHold func(host, method, uri string) (ref string)
}

// Event is a structured record emitted as a flow progresses.
//   - "open"   upstream dialed
//   - "close"  flow ended (carries byte counts)
//   - "error"  dial failed
type Event struct {
	Kind     string
	Host     string
	IP       string
	Port     int
	Identity Identity
	BytesIn  int64  // client -> upstream
	BytesOut int64  // upstream -> client
	Err      string // set when Kind == "error"
}

// Config constructs an Engine programmatically (no YAML/viper).
type Config struct {
	// Dialer opens the upstream connection. Defaults to net.Dialer.DialContext.
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)
	// OnEvent, if set, receives flow events. Must be cheap and non-blocking.
	OnEvent func(Event)
	// Log, if set, receives diagnostic lines. level is "info"|"error".
	Log func(level, msg string)
	// DialTimeout bounds the upstream connect. Defaults to 10s.
	DialTimeout time.Duration

	// MITMCACertPEM and MITMCAKeyPEM, when both non-empty, enable TLS
	// interception for flows routed through Handle. The CA forges per-SNI
	// leaves; clients must trust it. When unset, Handle returns
	// ErrMITMNotConfigured and only passthrough Dial is available.
	MITMCACertPEM []byte
	MITMCAKeyPEM  []byte
	// MITMUpstreamRootCAs overrides the roots used to verify intercepted
	// upstreams. nil uses the system roots (the production default).
	MITMUpstreamRootCAs *x509.CertPool
	// MITMLeafOrg, when set, is the Organization (O) on forged leaf certs.
	// Empty keeps greyproxy's default. Set it so intercepted certs don't
	// advertise the proxy internals.
	MITMLeafOrg string
	// MITMLeafCRLURL, when set, is the CRL distribution point on forged
	// leaves. The endpoint serves an empty CRL signed by the MITM CA there
	// (clients that hard-fail revocation require one).
	MITMLeafCRLURL string
	// OnTransaction, if set, receives one record per decrypted HTTP round-trip
	// from a MITM'd flow that the flow's LocalCapture wants. Must be cheap
	// and non-blocking.
	OnTransaction func(Transaction)
	// MITMCapture controls how much of each decrypted round-trip is surfaced on
	// the Transaction passed to OnTransaction. Zero value = metadata only (the
	// historical behavior); headers/bodies are opt-in, redacted and size-capped
	// at the mitm boundary.
	MITMCapture MITMCaptureConfig
	// MITMStreamCaptureInterval, when > 0, enables incremental capture of
	// long-lived HTTP/2 responses: OnTransaction fires on this cadence with the
	// content captured so far (then once at stream end) instead of only after the
	// response completes. Needed to capture persistent streaming channels whose
	// round-trip never finishes mid-session (e.g. Cursor's Connect-RPC chat).
	// 0 (default) keeps the single post-completion emit.
	MITMStreamCaptureInterval time.Duration
	// MITMMimicClientHello makes the
	// upstream handshake copy the client's own ClientHello (uTLS), so servers
	// that fingerprint TLS see the real client, not Go.
	MITMMimicClientHello bool
	// DissectLLM runs the LLM dissectors over each MITM'd round-trip's RECORDED
	// bodies — before the capture caps — and attaches the result to
	// Transaction.Dissected as *Dissected. Off by default.
	//
	// The caps exist because a body has to be affordable to ship and store; a
	// conversation does not have to be reconstructed from what survived them.
	// Parsing here means the endpoint produces one delta per call, and no
	// transcript has to be re-derived from truncated snapshots of a resent
	// history.
	DissectLLM bool
}

// MITMCaptureConfig mirrors mitm.CaptureConfig at the engine facade so callers
// (e.g. the Greywatch core) configure payload capture without importing the
// internal mitm package. See mitm.CaptureConfig for field semantics and
// defaults.
type MITMCaptureConfig struct {
	Headers               bool
	Bodies                bool
	MaxBodyBytes          int
	RedactHeaders         []string
	AllowBodyContentTypes []string
}

// Engine proxies intercepted flows. Safe for concurrent use across flows.
type Engine struct {
	cfg     Config
	mitm    atomic.Pointer[mitm.Interceptor] // nil unless a MITM CA is configured
	mitmSum atomic.Pointer[[32]byte]         // sha256(cert||key) of the active interceptor's CA
}

// New returns an Engine.
func New(cfg Config) (*Engine, error) {
	if cfg.Dialer == nil {
		var d net.Dialer
		cfg.Dialer = d.DialContext
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	e := &Engine{cfg: cfg}
	if len(cfg.MITMCACertPEM) > 0 && len(cfg.MITMCAKeyPEM) > 0 {
		if err := e.EnableMITM(cfg.MITMCACertPEM, cfg.MITMCAKeyPEM, cfg.MITMUpstreamRootCAs); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// MITM interception (EnableMITM / MITMEnabled / Handle / Transaction) lives in
// engine_mitm.go.

// Close releases engine resources. No-op today.
func (e *Engine) Close() error { return nil }

// Dial opens the upstream for a flow and returns a byte-counting conn the host
// relays through. Every flow is dialed. The returned conn counts the bytes
// and emits "close" with them.
func (e *Engine) Dial(ctx context.Context, f Flow) (net.Conn, error) {
	addr := net.JoinHostPort(f.IP, strconv.Itoa(f.Port))
	dctx, cancel := context.WithTimeout(ctx, e.cfg.DialTimeout)
	c, err := e.flowDialer(f)(dctx, "tcp", addr)
	cancel()
	if err != nil {
		e.logf("error", "dial %s failed: %v", addr, err)
		e.emit(Event{Kind: "error", Host: f.Host, IP: f.IP, Port: f.Port, Identity: f.Identity, Err: err.Error()})
		return nil, err
	}
	e.emit(Event{Kind: "open", Host: f.Host, IP: f.IP, Port: f.Port, Identity: f.Identity})
	return &countedConn{Conn: c, eng: e, flow: f}, nil
}

// flowDialer is the flow's own dialer, or the engine's.
func (e *Engine) flowDialer(f Flow) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if f.Dialer != nil {
		return f.Dialer
	}
	return e.cfg.Dialer
}

// FlowConn is the connection Dial returns. Beyond net.Conn, the host enriches it
// with the destination name and caller identity as they become known.
type FlowConn interface {
	net.Conn
	SetHost(host string)
	SetIdentity(id Identity)
}

// countedConn wraps an upstream conn, tallies bytes, and emits "close" (with
// byte counts). Host/Identity are enriched after the dial.
type countedConn struct {
	net.Conn
	eng       *Engine
	mu        sync.Mutex
	flow      Flow
	in        atomic.Int64 // client -> upstream (Write)
	out       atomic.Int64 // upstream -> client (Read)
	closeOnce sync.Once
}

func (c *countedConn) SetHost(host string) {
	c.mu.Lock()
	c.flow.Host = host
	c.mu.Unlock()
}

func (c *countedConn) SetIdentity(id Identity) {
	c.mu.Lock()
	c.flow.Identity = id
	c.mu.Unlock()
}

func (c *countedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.out.Add(int64(n))
	return n, err
}

func (c *countedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.in.Add(int64(n))
	return n, err
}

func (c *countedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *countedConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		c.mu.Lock()
		f := c.flow
		c.mu.Unlock()
		c.eng.emit(Event{
			Kind: "close", Host: f.Host, IP: f.IP, Port: f.Port, Identity: f.Identity,
			BytesIn: c.in.Load(), BytesOut: c.out.Load(),
		})
	})
	return err
}

func (e *Engine) emit(ev Event) {
	if e.cfg.OnEvent != nil {
		e.cfg.OnEvent(ev)
	}
}

func (e *Engine) logf(level, format string, a ...any) {
	if e.cfg.Log != nil {
		e.cfg.Log(level, fmt.Sprintf(format, a...))
	}
}
