package main

import (
	"context"
	"encoding/json"
	"net"
	"strconv"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// proxyEngine is the embedded GreyProxy engine. It dials the upstream of each
// flow and intercepts the flows the local layer wants. Built in gw_init.
var proxyEngine *engine.Engine

func initEngine() {
	e, err := engine.New(engine.Config{
		Log:         func(_, msg string) { logf(catCore, "engine: %s", msg) },
		MITMLeafOrg: "Greywatch",
		// Upstream connections end when the network leaves them behind
		// (upstream_darwin.go).
		Dialer: dialTracked,
		// Capture the decrypted request (redacted headers + size-capped) so
		// OnTransaction can hand it to the host. Rails are applied in the engine;
		// capture rides MITM being enabled. The allowlist adds the protobuf /
		// Connect-RPC content types (beyond the text/ + json defaults) so
		// gRPC-style agents are captured too — Cursor's chat is
		// application/connect+proto on /agent.v1.AgentService/Run, dropped as a
		// non-textual body otherwise. Bytes are captured raw (a dissector decodes
		// them for display).
		MITMCapture: engine.MITMCaptureConfig{
			Headers: true,
			Bodies:  true,
			AllowBodyContentTypes: []string{
				"text/", "application/json",
				"application/proto", "application/connect+proto", "application/grpc",
			},
		},
		// Incrementally capture long-lived HTTP/2 responses so a turn that streams
		// for minutes over one h2 stream is captured mid-flight, not only when it
		// completes. Each interim emit carries the FULL accumulated body, so a
		// short cadence is pure write amplification with no gain — 30s balances
		// liveness against that.
		// Turns that complete quickly emit just the final snapshot, unaffected.
		MITMStreamCaptureInterval: 30 * time.Second,
		// The upstream handshake copies the client's
		// ClientHello, so fingerprinting edges see the real client.
		MITMMimicClientHello: true,
		// Dissect LLM calls here, at the MITM boundary, where the recorded body
		// is still whole. A frame keeps only the 256 KiB head plus a 128 KiB
		// tail of the body, and once a conversation outgrows the cap no
		// snapshot parses at all. Parsing here gives one delta per call.
		DissectLLM: true,
		OnEvent: func(ev engine.Event) {
			if ev.Kind == "error" {
				logf(catCore, "engine dial %s:%d failed: %s", ev.IP, ev.Port, ev.Err)
			}
		},
		OnTransaction: onTransaction,
	})
	if err != nil {
		logf(catCore, "engine init failed: %v", err)
		return
	}
	proxyEngine = e
	// Register the request hold hook (URL/method deny on intercepted flows).
	// The engine owns the gostx wiring; a request the flow's local rules
	// refuse (Flow.LocalHold) gets a 403.
	e.EnableRequestEnforcement()
	logf(catCore, "embedded greyproxy engine ready")
}

// dialUpstream opens the upstream connection through the embedded engine.
// Falls back to a direct dial if the engine isn't initialized (fail-open).
func (fs *flowState) dialUpstream() (net.Conn, error) {
	if e := proxyEngine; e != nil {
		return e.Dial(context.Background(), engine.Flow{IP: fs.dstIP, Port: fs.dstPort, Dialer: dialerFor(fs.boundIf)})
	}
	address := net.JoinHostPort(fs.dstIP, strconv.Itoa(fs.dstPort))
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	return dialOn(ctx, "tcp", address, fs.boundIf)
}

// setUpstream stores the upstream conn under the flow lock. The pumps read
// fs.upstream directly (safe via the goroutine-start edge); the identity
// goroutine may read it concurrently via enrichUpstreamIdentity, so this writes
// under the lock. It reports false, and closes c, if the flow closed during
// the dial: the close found no upstream to close.
func (fs *flowState) setUpstream(c net.Conn) bool {
	fs.mu.Lock()
	fs.upstream = c
	fs.mu.Unlock()
	select {
	case <-fs.done: // closed before the Store above, or the close also closes c
		_ = c.Close()
		return false
	default:
		return true
	}
}

// closeUpstream closes the upstream conn, if there is one (the close paths:
// fs.done is closed first, so a dial that ends later closes its own conn in
// setUpstream). The field stays set: the pumps read it without the lock.
func (fs *flowState) closeUpstream() {
	if c := fs.upstreamConn(); c != nil {
		_ = c.Close()
	}
}

// dropUpstream closes and forgets the upstream conn. Only for a flow the
// engine intercepts, before a pump starts: the engine dials its own upstream.
func (fs *flowState) dropUpstream() {
	fs.mu.Lock()
	c := fs.upstream
	fs.upstream = nil
	fs.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

func (fs *flowState) upstreamConn() net.Conn {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.upstream
}

// enrichUpstreamHost attaches the sniffed destination name to the engine flow
// (no-op on the direct-dial fallback).
func (fs *flowState) enrichUpstreamHost(host string) {
	if host == "" {
		return
	}
	if c, ok := fs.upstreamConn().(engine.FlowConn); ok {
		c.SetHost(host)
	}
}

// enrichUpstreamIdentity attaches the resolved caller identity to the engine
// flow.
func (fs *flowState) enrichUpstreamIdentity(p appProfile) {
	if c, ok := fs.upstreamConn().(engine.FlowConn); ok {
		c.SetIdentity(p.engineIdentity())
	}
}

// engineIdentity maps a resolved profile to the engine's identity type.
func (p appProfile) engineIdentity() engine.Identity {
	return engine.Identity{
		Path:      strOr(p.Path),
		SigningID: strOr(p.SigningID),
		TeamID:    strOr(p.TeamID),
		CDHash:    strOr(p.Cdhash),
		Script:    strOr(p.Script),
	}
}

// dissectedFrame converts the engine's extraction into its wire form. nil in,
// nil out — most captured traffic is not an LLM call.
//
// Turns are marshalled here rather than carried as a typed field so
// endpointwire stays the stdlib-only leaf both modules pin: the conversation
// shape lives in convo, and the wire contract just moves its bytes.
func dissectedFrame(d *engine.Dissected) *endpointwire.Dissected {
	if d == nil {
		return nil
	}
	out := &endpointwire.Dissected{
		Provider:       d.Provider,
		ConversationID: d.ConversationID,
		Model:          d.Model,
		ClientHint:     d.ClientHint,
		Subthread:      d.Subthread,
		Ephemeral:      d.Ephemeral,
		PerTurn:        d.PerTurn,
		MessageCount:   d.MessageCount,
		ToolNames:      d.ToolNames,
		HasError:       d.HasError,
		InputTokens:    d.InputTokens,
		OutputTokens:   d.OutputTokens,
		SystemText:     d.SystemText,
		// The build that produced this extraction.
		DissectorVersion: d.DissectorVersion,
	}
	if len(d.Turns) > 0 {
		b, err := json.Marshal(d.Turns)
		if err != nil {
			// A delta we cannot encode is dropped, not fatal: the call still
			// ships with its scalars and its bodies.
			logf(catProfile, "dissected turns encode failed for %s: %v", d.Provider, err)
			return out
		}
		out.Turns = b
	}
	return out
}

// onTransaction buffers one decrypted transaction as an HTTP frame for the
// host (engine Config.OnTransaction).
func onTransaction(tx engine.Transaction) {
	logf(catProfile, "http %s https://%s%s -> %d", tx.Method, tx.Host, tx.URI, tx.StatusCode)
	// Buffer a seq-less HTTP frame for the app to stamp + store (mirrors the
	// net-event path). Headers/body are already redacted + capped by the
	// engine.
	// The frame is tagged when the local layer matched the transaction's
	// host. A transaction of a host no profile matched is dropped: every
	// stored frame has an owner.
	local := httpLocalTag(tx.SessionID, tx.Host)
	if local == nil {
		return
	}
	// A request the local layer refused.
	if tx.LocalRule != "" {
		local.Result, local.Rule = engine.ResultDeny, tx.LocalRule
	}
	local.TLS = tx.TLS // the key exchange, device-only
	if d := tx.Dissected; d != nil {
		// The prompt-cache split, device-only.
		local.Cache = endpointwire.CacheOf(d.CacheReadTokens, d.CacheWriteTokens)
	}
	appendHTTPTxn(endpointwire.HTTPTxnFrame{
		TS:        time.Now().UnixMilli(),
		Kind:      endpointwire.HTTPTxnKind,
		SessionID: tx.SessionID,
		Local:     local,
		Payload: endpointwire.HTTPTxnPayload{
			RequestID:             tx.RequestID,
			Method:                tx.Method,
			Host:                  tx.Host,
			URI:                   tx.URI,
			Proto:                 tx.Proto,
			StatusCode:            tx.StatusCode,
			DurationMs:            tx.DurationMs,
			DestIP:                tx.DestIP,
			DestPort:              tx.DestPort,
			RequestHeaders:        map[string][]string(tx.RequestHeaders),
			ResponseHeaders:       map[string][]string(tx.ResponseHeaders),
			RequestBody:           tx.RequestBody,
			RequestBodyTruncated:  tx.RequestBodyTruncated,
			RequestBodyTail:       tx.RequestBodyTail,
			ResponseBody:          tx.ResponseBody,
			ResponseBodyTruncated: tx.ResponseBodyTruncated,
			Dissected:             dissectedFrame(tx.Dissected),
		},
	})
}
