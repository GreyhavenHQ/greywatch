package main

import (
	"encoding/json"
	"unicode/utf8"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/convo"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

// sealHeadroom is what a frame may still grow by after it leaves here: the
// app stamps the seq and, under a sealing policy, replaces the bodies and the
// delta with a ciphertext envelope (key ids, wrapped CEK, nonce, grant wraps).
const sealHeadroom = 32 << 10

// frameBudget is the largest frame fitFrame lets through. A var so tests can
// shrink it without moving a megabyte per case.
var frameBudget = endpointwire.MaxFrameBytes - sealHeadroom

// fitFrame cuts a frame until it fits the wire's frame limit, and reports
// whether it had to.
//
// A frame over the limit is refused, so an oversized one is lost whole. The
// body caps alone keep a frame under the limit; what pushes one
// over is the delta, which is uncut by design (a turn can carry a whole file)
// and stacks on top of the capped bodies. Cutting here keeps the call, and keeps
// the most useful part of it:
//
//   - A dissected call's delta is its transcript, and the bodies are only a
//     fallback — so the tail, then the response, then the request
//     body go first, and the delta is cut only when bodies alone cannot make room.
//   - An undissected call has no delta; its tail carries the threading metadata
//     a reader salvages, so the tail goes last.
//
// Sizes are measured as the frame will ship: bodies are base64 on the wire
// either way, while a sealed frame additionally base64-encodes the delta inside
// its ciphertext.
func fitFrame(f *endpointwire.HTTPTxnFrame) bool {
	if roughSize(f) <= frameBudget {
		return false // the common case never marshals
	}
	if shippedSize(f) <= frameBudget {
		return false
	}
	p := &f.Payload
	// Each cut is sized AFTER its truncation flag is set: the flag is itself a
	// few dozen bytes of JSON, enough to leave a frame cut to the exact byte
	// just over budget.
	excess := func() int { return shippedSize(f) - frameBudget }
	cutReq := func() {
		p.RequestBodyTruncated = true
		p.RequestBody = cutHead(p.RequestBody, excess())
	}
	cutResp := func() {
		p.ResponseBodyTruncated = true
		p.ResponseBody = cutHead(p.ResponseBody, excess())
	}
	dropTail := func() { p.RequestBodyTail = cutTail(p.RequestBodyTail, excess()) }
	steps := []func(){cutResp, cutReq, dropTail}
	if p.Dissected != nil && len(p.Dissected.Turns) > 0 {
		steps = []func(){dropTail, cutResp, cutReq}
	}
	for _, step := range steps {
		step()
		if excess() <= 0 {
			return true
		}
	}
	// The system prompt is already capped at the display budget, so this is
	// a few KB at most — but it is scaffolding, and gives way before the delta.
	if d := p.Dissected; d != nil && d.SystemText != "" {
		d.SystemText = ""
		if excess() <= 0 {
			return true
		}
	}
	if d := p.Dissected; d != nil && len(d.Turns) > 0 {
		var turns []convo.Turn
		if json.Unmarshal(d.Turns, &turns) != nil {
			d.Turns = nil
			return true
		}
		for limit := 64 << 10; ; limit /= 2 {
			if limit < 256 {
				d.Turns = nil // nothing useful survives; the scalars still ship
				break
			}
			b, err := json.Marshal(capTurns(turns, limit))
			if err != nil {
				d.Turns = nil
				break
			}
			d.Turns = b
			if shippedSize(f) <= frameBudget {
				break
			}
		}
	}
	return true
}

// roughSize is a cheap upper bound on shippedSize: base64 for every body and
// the delta, worst-case JSON escaping for the headers, slack for the rest.
func roughSize(f *endpointwire.HTTPTxnFrame) int {
	p := &f.Payload
	n := len(p.RequestBody) + len(p.RequestBodyTail) + len(p.ResponseBody)
	if p.Dissected != nil {
		n += len(p.Dissected.Turns) + len(p.Dissected.SystemText)*6 // worst-case JSON escaping
	}
	n = n/3*4 + 4
	h := len(p.URI) + len(p.Host)
	for _, hs := range []map[string][]string{p.RequestHeaders, p.ResponseHeaders} {
		for k, vs := range hs {
			h += len(k) + 8
			for _, v := range vs {
				h += len(v) + 4
			}
		}
	}
	return n + 6*h + 8<<10
}

// shippedSize is the frame's size on the wire, counting the base64 a seal
// would add to the delta.
func shippedSize(f *endpointwire.HTTPTxnFrame) int {
	b, err := json.Marshal(f)
	if err != nil {
		return 0
	}
	n := len(b)
	if d := f.Payload.Dissected; d != nil {
		n += (len(d.Turns) + len(d.SystemText) + 2) / 3
	}
	return n
}

// rawCut is how many raw bytes of a base64-encoded field free over wire bytes.
// A non-positive over cuts nothing.
func rawCut(over int) int {
	if over <= 0 {
		return 0
	}
	return over/4*3 + 3
}

// cutHead keeps the front of b, shortened by enough to free over wire bytes.
func cutHead(b []byte, over int) []byte {
	if n := rawCut(over); len(b) > n {
		return b[:len(b)-n]
	}
	return nil
}

// cutTail keeps the END of b — the tail's whole value is its final bytes.
func cutTail(b []byte, over int) []byte {
	if n := rawCut(over); len(b) > n {
		return b[n:]
	}
	return nil
}

// frameCutMarker ends a string fitFrame shortened, so a reader can tell a cut
// from a turn that really ended there.
const frameCutMarker = " …[cut to fit the frame limit]"

// capTurns returns turns with every string capped at limit bytes.
func capTurns(turns []convo.Turn, limit int) []convo.Turn {
	out := make([]convo.Turn, len(turns))
	for i, t := range turns {
		t.Text = capString(t.Text, limit)
		t.Thinking = capString(t.Thinking, limit)
		if len(t.Tools) > 0 {
			tools := make([]convo.ToolCall, len(t.Tools))
			for j, tc := range t.Tools {
				tc.Summary = capString(tc.Summary, limit)
				tc.Input = capString(tc.Input, limit)
				tc.Result = capString(tc.Result, limit)
				tools[j] = tc
			}
			t.Tools = tools
		}
		out[i] = t
	}
	return out
}

func capString(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + frameCutMarker
}
