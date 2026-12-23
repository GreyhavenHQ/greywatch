package engine

import (
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx"
)

// A flow is reported when the local layer's gate wants its host; without the
// gate (or with a gate that says no) it stays unreported.
func TestLocalCaptureGate(t *testing.T) {
	req := "GET /v1/x HTTP/1.1\r\nHost: svc.test.internal\r\nConnection: close\r\n\r\n"

	txs := captureRoundTrips(t, MITMCaptureConfig{Headers: true, Bodies: true}, req, upstreamTLSEcho, nil, func(f *Flow) {
		f.LocalCapture = nil
	})
	if len(txs) != 0 {
		t.Fatalf("no gate: %d transactions, want 0", len(txs))
	}
	txs = captureRoundTrips(t, MITMCaptureConfig{Headers: true, Bodies: true}, req, upstreamTLSEcho, nil, func(f *Flow) {
		f.LocalCapture = func(host string) bool { return host == "svc.test.internal" }
	})
	if len(txs) != 1 || txs[0].Host != "svc.test.internal" || txs[0].Identity.Path != "/usr/bin/curl" {
		t.Fatalf("local gate: %+v", txs)
	}
	txs = captureRoundTrips(t, MITMCaptureConfig{Headers: true, Bodies: true}, req, upstreamTLSEcho, nil, func(f *Flow) {
		f.LocalCapture = func(string) bool { return false }
	})
	if len(txs) != 0 {
		t.Fatalf("gate says no: %d transactions", len(txs))
	}
}

// The local layer's request rule refuses a request on an intercepted flow:
// the 403 is reported with the local rule's ref. A request the rule passes is
// forwarded.
func TestLocalHold(t *testing.T) {
	req := "DELETE /v1/x HTTP/1.1\r\nHost: svc.test.internal\r\nConnection: close\r\n\r\n"
	enable := func(e *Engine) {
		e.EnableRequestEnforcement()
		t.Cleanup(func() { gostx.SetGlobalMitmHoldHook(nil) })
	}
	hold := func(f *Flow) {
		f.LocalHold = func(_, method, _ string) string {
			if method == "DELETE" {
				return "local:p/0"
			}
			return ""
		}
	}
	txs := captureRoundTrips(t, MITMCaptureConfig{Headers: true}, req, upstreamTLSEcho, nil, hold, enable)
	if len(txs) != 1 || txs[0].StatusCode != 403 || txs[0].LocalRule != "local:p/0" {
		t.Fatalf("local deny: %+v", txs)
	}

	get := "GET /v1/x HTTP/1.1\r\nHost: svc.test.internal\r\nConnection: close\r\n\r\n"
	txs = captureRoundTrips(t, MITMCaptureConfig{Headers: true}, get, upstreamTLSEcho, nil, hold, enable)
	if len(txs) != 1 || txs[0].StatusCode != 200 || txs[0].LocalRule != "" {
		t.Fatalf("passed request: %+v", txs)
	}
}
