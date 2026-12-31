package engine

import (
	"strings"
	"testing"
)

const wsUpgrade = "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
	"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"

// Codex's WebSocket upgrade is answered with 426 and not sent to the
// server (Codex then uses the POST at once); the answer is recorded.
func TestCodexWebSocketUpgradeRefused(t *testing.T) {
	raw := strings.Replace(strings.Replace(wsUpgrade, "%s", "/backend-api/codex/responses?x=1", 1), "%s", "chatgpt.com", 1)
	tx := captureRoundTrip(t, MITMCaptureConfig{}, raw)
	// The test's server answers 200 to all: a 426 is the proxy's answer.
	if tx.StatusCode != 426 || tx.Method != "GET" || tx.Host != "chatgpt.com" {
		t.Fatalf("transaction = %d %s %s", tx.StatusCode, tx.Method, tx.Host)
	}
}

// Any other WebSocket upgrade, and a request of that path that is no
// upgrade, go to the server as before.
func TestOtherUpgradesNotRefused(t *testing.T) {
	for _, raw := range []string{
		strings.Replace(strings.Replace(wsUpgrade, "%s", "/backend-api/other", 1), "%s", "chatgpt.com", 1),
		strings.Replace(strings.Replace(wsUpgrade, "%s", "/backend-api/codex/responses", 1), "%s", "svc.test.internal", 1),
		"POST /backend-api/codex/responses HTTP/1.1\r\nHost: chatgpt.com\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
		// A path that only starts the same.
		strings.Replace(strings.Replace(wsUpgrade, "%s", "/backend-api/codex/responses-preview", 1), "%s", "chatgpt.com", 1),
		strings.Replace(strings.Replace(wsUpgrade, "%s", "/backend-api/codex/responses/compact", 1), "%s", "chatgpt.com", 1),
		// No WebSocket upgrade: not a GET, and no Connection: Upgrade.
		"POST /backend-api/codex/responses HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 2\r\n\r\n{}",
		"GET /backend-api/codex/responses HTTP/1.1\r\nHost: chatgpt.com\r\nUpgrade: websocket\r\nConnection: close\r\n\r\n",
	} {
		tx := captureRoundTrip(t, MITMCaptureConfig{}, raw)
		if tx.StatusCode != 200 {
			t.Fatalf("%q: status %d", strings.SplitN(raw, "\r\n", 2)[0], tx.StatusCode)
		}
	}
}
