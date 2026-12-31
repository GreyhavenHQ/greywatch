package engine

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"sync/atomic"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx"
	xctx "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/ctx"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/mitm"
)

// ErrMITMNotConfigured is returned by Handle when no MITM CA was provided.
var ErrMITMNotConfigured = errors.New("engine: MITM not configured")

// Transaction is one decrypted HTTP round-trip from a MITM'd flow. The captured fields
// (RequestHeaders/RequestBody/ResponseHeaders/ResponseBody) are populated only
// when Config.MITMCapture enables them — already redacted and size-capped at the
// mitm boundary; nil/empty otherwise.
type Transaction struct {
	Identity   Identity
	Host       string
	Method     string
	URI        string
	Proto      string
	StatusCode int
	DurationMs int64

	RequestID             string
	RequestHeaders        http.Header
	ResponseHeaders       http.Header
	RequestBody           []byte
	RequestBodyTruncated  bool
	RequestBodyTail       []byte // final bytes of an over-cap request body; see mitm.Transaction
	ResponseBody          []byte
	ResponseBodyTruncated bool

	// Dissected is this call's LLM extraction, parsed from the RECORDED bodies
	// (not the capped ones above) when Config.DissectLLM is on and a dissector
	// claimed the request. nil otherwise — most traffic is not an LLM API call.
	Dissected *Dissected

	// Phase is "" for a completed round-trip, or "update"/"final" for the interim
	// and terminal snapshots of a streaming response (same RequestID). Lets the
	// store collapse a streaming turn to one row instead of many.
	Phase string

	// SessionID/DestIP/DestPort are carried from the Flow (not the decrypted
	// request) so a transaction correlates to its connection's net event.
	SessionID string
	DestIP    string
	DestPort  int

	// LocalRule names the local rule behind a
	// request-level deny (the synthetic 403 holdDecision reports); "" on
	// every other transaction.
	LocalRule string
	// TLS is the key exchange of the connection's
	// upstream handshake that carried this request; nil when there was
	// none (a request refused before the upstream was dialed).
	TLS *endpointwire.TLSInfo
}

// EnableMITM turns on TLS interception after construction — e.g. once an
// on-device CA has been generated and trusted. Safe to call concurrently with
// in-flight flows; flows routed through Handle afterwards are intercepted.
// certPEM/keyPEM are the CA that forges per-SNI leaves; upstreamRoots overrides
// the roots used to verify upstreams (nil = system roots).
// Idempotent: re-enabling with the same CA is a no-op, so the forged-leaf cache
// survives (callers may re-invoke this on every reconfigure). A change in
// upstreamRoots alone does not trigger a rebuild — change the CA to force one.
func (e *Engine) EnableMITM(certPEM, keyPEM []byte, upstreamRoots *x509.CertPool) error {
	h := sha256.New()
	h.Write(certPEM)
	h.Write(keyPEM)
	var sum [32]byte
	h.Sum(sum[:0])
	if cur := e.mitmSum.Load(); cur != nil && *cur == sum && e.mitm.Load() != nil {
		return nil // already enabled with this CA; keep the existing leaf cache
	}

	var dissectHook mitm.DissectFunc
	if e.cfg.DissectLLM {
		dissectHook = e.dissectHook
	}
	ic, err := mitm.New(mitm.Config{
		CACertPEM:        certPEM,
		CAKeyPEM:         keyPEM,
		UpstreamRootCAs:  upstreamRoots,
		LeafOrganization: e.cfg.MITMLeafOrg,
		LeafCRLURL:       e.cfg.MITMLeafCRLURL,
		Capture: mitm.CaptureConfig{
			Headers:               e.cfg.MITMCapture.Headers,
			Bodies:                e.cfg.MITMCapture.Bodies,
			MaxBodyBytes:          e.cfg.MITMCapture.MaxBodyBytes,
			RedactHeaders:         e.cfg.MITMCapture.RedactHeaders,
			AllowBodyContentTypes: e.cfg.MITMCapture.AllowBodyContentTypes,
			Dissect:               dissectHook,
		},
		StreamCaptureInterval: e.cfg.MITMStreamCaptureInterval,
		MimicClientHello:      e.cfg.MITMMimicClientHello,
	})
	if err != nil {
		return fmt.Errorf("engine: mitm init: %w", err)
	}
	e.mitm.Store(ic)
	e.mitmSum.Store(&sum)
	return nil
}

// MITMEnabled reports whether a MITM CA is configured (so Handle will work).
func (e *Engine) MITMEnabled() bool { return e.mitm.Load() != nil }

// EnableRequestEnforcement registers the process-global pre-forward MITM hold
// hook that applies the flows' request-level rules (Flow.LocalHold). It keeps
// the gostx dependency inside the engine — the endpoint (a separate module)
// can't import internal/gostx — so callers just invoke this once at startup.
// Re-registering replaces the hook.
func (e *Engine) EnableRequestEnforcement() {
	gostx.SetGlobalMitmHoldHook(e.holdDecision)
}

type localHoldKey struct{}

// holdDecision is the pre-forward hold-hook body. It runs the flow's request
// rule check (Flow.LocalHold, carried in the ctx by Handle). For a deny it
// reports the outcome via OnTransaction (a synthetic 403 transaction — the
// block short-circuits before the real round-trip, so this is the only
// record, with the flow SessionID) and returns ErrRequestDenied so the
// interceptor answers 403. Other requests are forwarded.
func (e *Engine) holdDecision(ctx context.Context, info gostx.MitmRequestHoldInfo) error {
	hold, _ := ctx.Value(localHoldKey{}).(func(host, method, uri string) string)
	if hold == nil {
		return nil
	}
	ref := hold(info.Host, info.Method, info.URI)
	if ref == "" {
		return nil
	}
	if e.cfg.OnTransaction != nil {
		e.cfg.OnTransaction(Transaction{
			Host:       info.Host,
			Method:     info.Method,
			URI:        info.URI,
			StatusCode: http.StatusForbidden,
			SessionID:  info.SessionID,
			LocalRule:  ref,
		})
	}
	return gostx.ErrRequestDenied
}

// Handle routes a flow's client connection through MITM: it terminates
// TLS with the configured CA, dials the flow's upstream, relays decrypted
// traffic, and emits OnTransaction per request that the flow's LocalCapture
// wants. f.Identity should already be resolved. Returns
// ErrMITMNotConfigured if no MITM CA was provided. client is consumed.
// handlePanics counts the panics Handle recovered.
var handlePanics atomic.Uint64

func (e *Engine) Handle(ctx context.Context, client net.Conn, f Flow) (err error) {
	// The TLS and HTTP parsers below read bytes that a local process or a
	// remote server chose. A panic there must end this flow, not the
	// capture process for every user. The caller
	// logs the error.
	defer func() {
		if p := recover(); p != nil {
			_ = client.Close()
			// The stack for the first three and then one in 1000, so input
			// that a process can repeat does not flood the log.
			if n := handlePanics.Add(1); n <= 3 || n%1000 == 0 {
				err = fmt.Errorf("panic %d while handling the flow: %v\n%s", n, p, debug.Stack())
			} else {
				err = fmt.Errorf("panic %d while handling the flow: %v", n, p)
			}
		}
	}()
	ic := e.mitm.Load()
	if ic == nil {
		return ErrMITMNotConfigured
	}
	dial := func(dctx context.Context, network, _ string) (net.Conn, error) {
		addr := net.JoinHostPort(f.IP, strconv.Itoa(f.Port))
		tctx, cancel := context.WithTimeout(dctx, e.cfg.DialTimeout)
		defer cancel()
		return e.flowDialer(f)(tctx, "tcp", addr)
	}

	// This connection's key exchange, from its
	// upstream handshake, rides on each of its transactions.
	var kex atomic.Pointer[endpointwire.TLSInfo]
	var onTx func(mitm.Transaction)
	if e.cfg.OnTransaction != nil {
		onTx = func(t mitm.Transaction) {
			// Per-request host gate: on a keep-alive connection, an
			// individual request to a host the local layer does not want
			// is not reported.
			if f.LocalCapture == nil || !f.LocalCapture(t.Host) {
				return
			}
			e.cfg.OnTransaction(Transaction{
				Identity: f.Identity,
				Host:     t.Host, Method: t.Method, URI: t.URI, Proto: t.Proto,
				StatusCode: t.StatusCode, DurationMs: t.DurationMs,
				RequestID:             t.RequestID,
				RequestHeaders:        t.RequestHeaders,
				ResponseHeaders:       t.ResponseHeaders,
				RequestBody:           t.RequestBody,
				RequestBodyTruncated:  t.RequestBodyTruncated,
				RequestBodyTail:       t.RequestBodyTail,
				ResponseBody:          t.ResponseBody,
				ResponseBodyTruncated: t.ResponseBodyTruncated,
				Dissected:             dissectedOf(t),
				Phase:                 t.Phase,
				SessionID:             f.SessionID,
				DestIP:                f.IP,
				DestPort:              f.Port,
				TLS:                   kex.Load(),
			})
		}
	}
	// Carry the flow session tag so the hold hook can attribute a
	// request-level deny to the originating process (the hook lacks the Flow).
	if f.SessionID != "" {
		ctx = xctx.ContextWithFlowSessionID(ctx, xctx.FlowSessionID(f.SessionID))
	}
	if f.OnTLSFailure != nil {
		ctx = mitm.WithTLSFailureHook(ctx, f.OnTLSFailure)
	}
	if f.OnTLSAccepted != nil {
		ctx = mitm.WithTLSAcceptedHook(ctx, f.OnTLSAccepted)
	}
	if f.OnTLSInfo != nil || onTx != nil {
		ctx = mitm.WithTLSInfoHook(ctx, func(in *endpointwire.TLSInfo) {
			kex.Store(in)
			if f.OnTLSInfo != nil {
				f.OnTLSInfo(in)
			}
		})
	}
	if f.LocalHold != nil {
		ctx = context.WithValue(ctx, localHoldKey{}, f.LocalHold)
	}
	return ic.HandleTLS(ctx, client, dial, onTx)
}

// dissectedOf recovers the typed extraction the dissect hook attached. The mitm
// layer carries it as any — it knows about HTTP, not conversations — so the type
// assertion belongs here, where the hook was installed.
func dissectedOf(t mitm.Transaction) *Dissected {
	d, _ := t.Dissected.(*Dissected)
	return d
}
