package engine

import (
	"net/http"
	"strings"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/convo"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/dissector"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/httpbody"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/mitm"
)

// RoundTrip is one captured HTTP round-trip to parse. Bodies are as they
// appeared on the wire (still Content-Encoded); RequestBodyTail is the final
// bytes of an over-cap request body, empty when the body fit or was compressed.
type RoundTrip struct {
	URL, Method, Host string
	RequestHeaders    http.Header
	ResponseHeaders   http.Header
	RequestBody       []byte
	RequestBodyTail   []byte
	ResponseBody      []byte
	Timestamp         time.Time
	DurationMs        int64
}

// dissectHook adapts the mitm capture hook onto DissectRoundTrip. It is
// installed only when Config.DissectLLM is set, and it runs on the RECORDED
// bodies — before the capture caps, which is the whole reason the endpoint
// dissects at all.
func (e *Engine) dissectHook(in mitm.DissectInput) any {
	d := e.DissectRoundTrip(RoundTrip{
		URL: in.URL, Method: in.Method, Host: in.Host,
		RequestHeaders: in.RequestHeaders, ResponseHeaders: in.ResponseHeaders,
		RequestBody: in.RequestBody, RequestBodyTail: in.RequestBodyTail, ResponseBody: in.ResponseBody,
		Timestamp: in.Timestamp, DurationMs: in.DurationMs,
	})
	if d == nil {
		return nil // typed-nil in an interface is not nil; return the untyped one
	}
	return d
}

// DissectRoundTrip parses one captured round-trip into the call's delta plus the
// device's content-flag verdict, or nil when no dissector claims it — the common
// case, since most monitored traffic is not an LLM API call.
//
// Exported because not every capture path goes through the MITM interceptor: the
// QUIC/HTTP-3 path reconstructs round-trips itself and feeds the same frame
// buffer, and it must produce the same extraction rather than a second one that
// can drift.
//
// A stored body is cut to the capture cap, and a request routinely runs to
// megabytes. Parsing at capture, where the body is whole, gives one complete
// delta per call.
func (e *Engine) DissectRoundTrip(in RoundTrip) *Dissected {
	// Bodies are recorded as they appeared on the wire, so a compressed one has
	// to be decoded or it looks like garbage to the dissectors.
	req := bodyForDissect(in.RequestBody, in.RequestHeaders.Get("Content-Encoding"))
	respBody := bodyForDissect(in.ResponseBody, in.ResponseHeaders.Get("Content-Encoding"))
	reqTail := dissectTail(in.RequestBody, in.RequestBodyTail,
		in.RequestHeaders.Get("Content-Encoding"), httpbody.MaxDecodedBytes, mitm.DefaultTailBodyBytes)
	d := dissector.Route(dissector.RouteInput{
		URL: in.URL, Method: in.Method, Host: in.Host,
		RequestHeaders: in.RequestHeaders, RequestBody: req,
	})
	if d == nil {
		return nil
	}
	res, err := d.Extract(dissector.ExtractionInput{
		URL:             in.URL,
		Method:          in.Method,
		Host:            in.Host,
		RequestBody:     req,
		RequestBodyTail: reqTail,
		ResponseBody:    respBody,
		RequestCT:       in.RequestHeaders.Get("Content-Type"),
		ResponseCT:      in.ResponseHeaders.Get("Content-Type"),
		RequestHeaders:  in.RequestHeaders,
		Timestamp:       in.Timestamp,
		DurationMs:      in.DurationMs,
	})
	if err != nil || res == nil {
		return nil
	}

	call := convo.Summarize(res)
	// Keep the delta uncut; the display budget belongs to whatever renders it.
	call.Turns = convo.Uncut(call.Turns)

	out := &Dissected{Call: call, DissectorVersion: dissector.Version}
	if call.Ephemeral {
		// A side-call (Codex's title generator) is not part of the
		// conversation: its turns would render as a duplicate prompt.
		out.Turns, out.SystemText = nil, ""
	}
	return out
}

// Dissected is what the engine attaches to Transaction.Dissected: the call's
// extraction.
type Dissected struct {
	convo.Call
	// DissectorVersion is the extraction behaviour of this build
	// (dissector.Version), which tells an extraction produced before a
	// parsing fix from one produced after it.
	DissectorVersion int
}

// bodyForDissect returns the bytes a dissector should parse.
//
// An identity-encoded body — the overwhelmingly common case for a request — is
// already what the parser wants, so it is passed through rather than copied.
// That matters because this runs on EVERY monitored request, not only LLM ones:
// decoding before routing meant copying a whole captured body just to discover
// that nothing claimed it.
//
// The returned slice may alias the recorder's buffer, which mitm.DissectInput
// says must not be retained past the call. Nothing does: the dissectors decode
// into fresh values (json.Unmarshal allocates its own strings) and convo.Uncut
// copies what it keeps, so no extraction holds a reference once this returns.
func bodyForDissect(body []byte, contentEncoding string) []byte {
	if len(body) == 0 {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(contentEncoding)) {
	case "", "identity":
		if len(body) > httpbody.MaxDecodedBytes {
			return body[:httpbody.MaxDecodedBytes]
		}
		return body
	}
	// Compressed: decode, bounded, so a compression bomb cannot take the
	// extension down with it.
	decoded, _ := httpbody.Decode(body, contentEncoding, httpbody.MaxDecodedBytes)
	return []byte(decoded)
}

// dissectTail returns the final t bytes of a request body the dissector will
// see cut — the bytes a Claude Code body keeps its newest prompt and session id
// in — or nil when nothing is cut.
//
// The recorder's ring is not that tail by itself: it holds only the bytes PAST
// the recorder's 2 MiB head, so a body between the dissect cap and 2 MiB has no
// ring at all, and one just over 2 MiB has a ring of a few bytes. Both lost the
// ending. The head recording ends exactly where the ring begins, so the tail is
// the end of head+ring, topped up from the head when the ring is short.
//
// Only identity-encoded bodies have a tail: a mid-stream slice of a compressed
// stream is undecodable.
func dissectTail(body, ring []byte, contentEncoding string, cut, t int) []byte {
	switch strings.ToLower(strings.TrimSpace(contentEncoding)) {
	case "", "identity":
	default:
		return nil
	}
	if len(ring) == 0 && len(body) <= cut {
		return nil
	}
	if len(ring) >= t {
		return append([]byte(nil), ring[len(ring)-t:]...)
	}
	head := body
	if need := t - len(ring); len(head) > need {
		head = head[len(head)-need:]
	}
	out := make([]byte, 0, len(head)+len(ring))
	out = append(out, head...)
	return append(out, ring...)
}
