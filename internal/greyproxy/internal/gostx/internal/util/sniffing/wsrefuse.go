package sniffing

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	xctx "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/ctx"
	xrecorder "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/recorder"
)

// WebSocket upgrades that are refused.
//
// Codex sends a turn on a WebSocket when it can, else as a POST with an SSE
// answer. Under interception the WebSocket never works: its library
// (tungstenite) counts the reads of the handshake answer as a guard against
// slow senders, and the relayed 101 arrives in too many small pieces
// ("Attack attempt detected"). Codex tries the upgrade again for about 20 s
// (it shows "Reconnecting"), and only then uses the POST. The frames of a
// WebSocket are also not recorded (Sniffer.Websocket is off), so a working
// one would hide the conversation.
//
// Codex has a rule for a server without the WebSocket: an answer 426
// Upgrade Required to the upgrade makes it use the POST for the rest of
// the session, at once. So the upgrade of the paths below is answered with
// 426 here and never sent to the server.
//
// A program that has no such rule would lose its WebSocket: add a path
// only for a client that is known to have one. The path is exact: another
// endpoint that starts the same can have a client without the rule.
var refusedUpgrades = []struct{ host, path string }{
	{"chatgpt.com", "/backend-api/codex/responses"},
}

// refusesUpgrade reports whether a WebSocket upgrade of host and path is
// answered with 426.
func refusesUpgrade(host, path string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, r := range refusedUpgrades {
		if host == r.host && path == r.path {
			return true
		}
	}
	return false
}

// refuseUpgrade answers a WebSocket upgrade with 426 and reports it as a
// round trip (the record of why the program used another transport). The
// answer is one write: the client's library counts the reads. The error is
// that of the write: the client then did not get the answer (the round trip
// is reported all the same, the upgrade was not sent on).
func (h *Sniffer) refuseUpgrade(ctx context.Context, rw io.Writer, req *http.Request, ro *xrecorder.HandlerRecorderObject, requestID string) error {
	const body = "WebSocket not available through Greywatch; use HTTP.\n"
	resp := &http.Response{
		StatusCode: http.StatusUpgradeRequired,
		Proto:      req.Proto,
		ProtoMajor: req.ProtoMajor,
		ProtoMinor: req.ProtoMinor,
		Header: http.Header{
			"Content-Type": {"text/plain; charset=utf-8"},
			// RFC 9110 7.8: an answer with Upgrade has the Upgrade
			// connection option too.
			"Connection": {"Upgrade, close"},
			// RFC 9110 15.5.22: a 426 names the protocol to use.
			"Upgrade":             {"HTTP/1.1"},
			"X-Greywatch-Refused": {"websocket"},
		},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
	// The handler record (ro.Record) has the answer's status too.
	ro.HTTP.StatusCode = resp.StatusCode
	bw := bufio.NewWriter(rw)
	err := resp.Write(bw)
	if err == nil {
		err = bw.Flush()
	}
	if err != nil {
		err = fmt.Errorf("refuse the WebSocket upgrade of %s%s: %w", req.Host, req.URL.Path, err)
	}

	if h.OnHTTPRoundTrip == nil && GlobalHTTPRoundTripHook == nil {
		return err
	}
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
	if h.OnHTTPRoundTrip != nil {
		h.OnHTTPRoundTrip(info)
	}
	if GlobalHTTPRoundTripHook != nil {
		GlobalHTTPRoundTripHook(info)
	}
	return err
}
