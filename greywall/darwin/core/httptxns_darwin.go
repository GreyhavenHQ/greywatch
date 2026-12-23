package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"bytes"
	"encoding/json"
	"sync"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

// Decrypted HTTP transactions buffer in memory until the app drains them over
// the provider-message channel (gw_drain_http_txns), exactly like net events and
// discovered profiles: a root system extension can't write the user's app-group
// container, so it can't own the on-disk store or the durable seq. The app
// drains these seq-less frames, stamps the durable seq, and stores them.
//
// Bounded by BYTES, not frame count: unlike net events (tiny, fixed-size), each
// HTTP frame carries redacted headers plus a request and response body each
// capped at 256 KiB (2 MiB with the largest body limit), so a count cap of a few
// thousand would let the buffer reach gigabytes between two polls — fatal in a
// jetsam-managed root system extension. We instead keep the running byte total
// under httpTxnBufMaxBytes, dropping the oldest frames until a newly-appended
// one fits. On overflow the drops are logged on the next drain. The budget does
// not grow with the body limit: at 2 MiB about 11 full frames fit.
// At-most-once across this hop — a dropped poll reply loses the frames it
// carried, which the wire contract allows ("gaps are allowed").
// var (not const) so tests can shrink the budget without moving tens of MiB.
var httpTxnBufMaxBytes = 48 << 20 // 48 MiB across all buffered frames

var (
	httpTxnBufMu    sync.Mutex
	httpTxnBuf      []endpointwire.HTTPTxnFrame
	httpTxnBufBytes int // running sum of frameSize over httpTxnBuf
	httpTxnBufDrops int
)

// frameSize is the approximate resident size of a buffered frame — dominated by
// the request body, plus header bytes. Used to bound the buffer by memory.
//
// Every payload field that can carry bulk MUST be counted here: the budget is
// enforced against this number, so a field frameSize cannot see is memory the
// budget cannot bound. RequestBodyTail adds up to quicTailCap on top of an
// already over-cap request body, which is why an over-cap burst is exactly the
// case the budget exists for.
func frameSize(f endpointwire.HTTPTxnFrame) int {
	n := len(f.Payload.RequestBody) + len(f.Payload.RequestBodyTail) +
		len(f.Payload.ResponseBody) + len(f.Payload.URI) + len(f.Payload.Host)
	if d := f.Payload.Dissected; d != nil {
		// The extraction is derived from a body that may be far larger than the
		// capped copy above — a long conversation's delta is small, but a turn
		// carrying a whole file's contents is not — so it has to be counted or
		// the budget cannot bound it.
		n += len(d.Turns) + len(d.SystemText) + len(d.Provider) + len(d.ConversationID) + len(d.Model)
	}
	for k, vs := range f.Payload.RequestHeaders {
		n += len(k)
		for _, v := range vs {
			n += len(v)
		}
	}
	for k, vs := range f.Payload.ResponseHeaders {
		n += len(k)
		for _, v := range vs {
			n += len(v)
		}
	}
	return n
}

// appendHTTPTxn buffers a seq-less HTTP-transaction frame for the next drain,
// evicting the oldest frames if needed to stay under the byte budget.
func appendHTTPTxn(f endpointwire.HTTPTxnFrame) {
	if fitFrame(&f) {
		logf(catProfile, "http-txn %s %s%s cut to fit the %d-byte frame limit", f.Payload.Method, f.Payload.Host, f.Payload.URI, endpointwire.MaxFrameBytes)
	}
	size := frameSize(f)
	httpTxnBufMu.Lock()
	defer httpTxnBufMu.Unlock()
	// Drop oldest until the newcomer fits. Keep at least itself even if a single
	// frame exceeds the budget (a frame holds endpointwire.MaxFrameBytes at
	// most, well under any sane budget, but be defensive).
	for len(httpTxnBuf) > 0 && httpTxnBufBytes+size > httpTxnBufMaxBytes {
		httpTxnBufBytes -= frameSize(httpTxnBuf[0])
		httpTxnBuf = httpTxnBuf[1:] // drop oldest
		httpTxnBufDrops++
	}
	httpTxnBuf = append(httpTxnBuf, f)
	httpTxnBufBytes += size
}

// drainHTTPTxns returns the buffered frames as NDJSON and clears the buffer.
// Returns nil when empty. The frames carry seq 0; the app stamps the durable
// seq at ingest.
func drainHTTPTxns() []byte {
	httpTxnBufMu.Lock()
	frames := httpTxnBuf
	drops := httpTxnBufDrops
	httpTxnBuf = nil
	httpTxnBufBytes = 0
	httpTxnBufDrops = 0
	httpTxnBufMu.Unlock()

	if drops > 0 {
		logf(catProfile, "http-txn buffer overflowed; dropped %d frame(s) before drain", drops)
	}
	if len(frames) == 0 {
		return nil
	}
	var buf bytes.Buffer
	for _, f := range frames {
		b, err := json.Marshal(f)
		if err != nil {
			continue
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// gw_drain_http_txns returns the buffered decrypted HTTP transactions as NDJSON
// (one seq-less frame per line) and clears the buffer. The app polls this over
// the provider-message channel, stamps the durable seq, and stores them.
// Returns NULL when empty. Free the result with gw_free.
//
//export gw_drain_http_txns
func gw_drain_http_txns() *C.char {
	b := drainHTTPTxns()
	if len(b) == 0 {
		return nil
	}
	return C.CString(string(b))
}
