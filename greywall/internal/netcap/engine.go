package netcap

import (
	"fmt"
	"net"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/logx"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/mitm"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// caPEM is the app-minted MITM CA handed to the engine in memory.
type caPEM struct{ cert, key []byte }

// captureContentTypes gate captured bodies: text, JSON, and protobuf /
// Connect so gRPC-style agents are captured.
var captureContentTypes = []string{
	"text/", "application/json",
	"application/proto", "application/connect+proto", "application/grpc",
}

// initEngine builds the embedded greyproxy engine with the same capture rails
// as the macOS extension (darwin/core/engine_darwin.go): redacted headers,
// size-capped bodies, protobuf/Connect content types allowed so gRPC-style
// agents are captured, and incremental capture of long-lived h2 streams.
func (c *Capture) initEngine() error {
	dialer := c.opts.Dialer
	if dialer == nil {
		dialer = (&net.Dialer{}).DialContext
	}
	cfg := engine.Config{
		Dialer:      dialer,
		DialTimeout: DialTimeout,
		Log:         func(_, msg string) { logx.Logf(logx.Core, "engine: %s", msg) },
		MITMLeafOrg: "Greywatch",
		MITMCapture: engine.MITMCaptureConfig{
			Headers:               true,
			Bodies:                true,
			AllowBodyContentTypes: captureContentTypes,
		},
		MITMStreamCaptureInterval: 30 * time.Second,
		OnEvent: func(ev engine.Event) {
			if ev.Kind == "error" {
				logx.Logf(logx.Core, "engine dial %s:%d failed: %s", ev.IP, ev.Port, ev.Err)
			}
		},
		OnTransaction: func(tx engine.Transaction) {
			// Tag the transaction for its
			// session's user. A transaction whose session has no local
			// layer, or whose host the layer does not match, is dropped.
			local := c.httpLocalTag(tx.SessionID, tx.Host)
			if local == nil {
				return
			}
			logx.Logf(logx.Profile, "captured (local profile %q) %s https://%s%s -> %d",
				local.Profile, tx.Method, tx.Host, tx.URI, tx.StatusCode)
			if tx.LocalRule != "" { // a request the local layer refused
				local.Result, local.Rule = engine.ResultDeny, tx.LocalRule
			}
			local.TLS = tx.TLS // device-only
			c.sink.HTTPTxn(txnFrame(tx, local))
		},
	}
	if c.opts.ConfigureEngine != nil {
		c.opts.ConfigureEngine(&cfg)
	}
	e, err := engine.New(cfg)
	if err != nil {
		return fmt.Errorf("engine init: %w", err)
	}
	// The MITM hold hook: it runs the local layer's request rules
	// (Flow.LocalHold) on intercepted flows.
	e.EnableRequestEnforcement()
	c.eng = e
	return nil
}

// txnFrame is the frame of one decrypted request, tagged for its user.
func txnFrame(tx engine.Transaction, local *endpointwire.LocalTag) endpointwire.HTTPTxnFrame {
	return endpointwire.HTTPTxnFrame{
		TS:        time.Now().UnixMilli(),
		Kind:      endpointwire.HTTPTxnKind,
		SessionID: tx.SessionID,
		Local:     local,
		Payload: endpointwire.HTTPTxnPayload{
			RequestID:            tx.RequestID,
			Method:               tx.Method,
			Host:                 tx.Host,
			URI:                  tx.URI,
			Proto:                tx.Proto,
			StatusCode:           tx.StatusCode,
			DurationMs:           tx.DurationMs,
			DestIP:               tx.DestIP,
			DestPort:             tx.DestPort,
			RequestHeaders:       map[string][]string(tx.RequestHeaders),
			ResponseHeaders:      map[string][]string(tx.ResponseHeaders),
			RequestBody:          tx.RequestBody,
			RequestBodyTruncated: tx.RequestBodyTruncated,
			// The end of a cut request: the session id of a long Claude Code
			// conversation and its newest turns are there.
			RequestBodyTail:       tx.RequestBodyTail,
			ResponseBody:          tx.ResponseBody,
			ResponseBodyTruncated: tx.ResponseBodyTruncated,
		},
	}
}

// SetMITMCA hands the engine the daemon-minted CA (cert + key PEM). Call before
// EnableMITM.
func (c *Capture) SetMITMCA(certPEM, keyPEM []byte) {
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return
	}
	c.mitmCA.Store(&caPEM{cert: certPEM, key: keyPEM})
}

// EnableMITM turns on TLS interception for the flows a local profile wants. The caller must
// have installed trust for the CA first, or forged leaves won't validate.
// Idempotent.
func (c *Capture) EnableMITM() error {
	ca := c.mitmCA.Load()
	if ca == nil {
		return fmt.Errorf("mitm: CA not set")
	}
	if err := c.eng.EnableMITM(ca.cert, ca.key, nil); err != nil { // nil = system roots for upstreams
		return err
	}
	if !c.mitmAllowed.Swap(true) { // trust loops re-enable periodically; log transitions only
		logx.Logf(logx.Core, "mitm: interception enabled")
	}
	return nil
}

// MITMRunning reports whether the engine is actually intercepting.
func (c *Capture) MITMRunning() bool {
	return c.mitmAllowed.Load() && c.eng != nil && c.eng.MITMEnabled()
}

// ReloadBypass (re)reads the cert-pinned host bypass list. A missing file
// yields an empty list (nothing bypassed).
func (c *Capture) ReloadBypass(path string) {
	c.bypass.Store(mitm.LoadBypass(path))
}

// DisableMITM stops new interception and closes flows signed with revoked trust.
func (c *Capture) DisableMITM() {
	c.mitmGate.Lock()
	defer c.mitmGate.Unlock()
	c.mitmAllowed.Store(false)
	for _, f := range c.snapshotFlows() {
		if f.intercepting.Load() {
			f.close()
		}
	}
}
