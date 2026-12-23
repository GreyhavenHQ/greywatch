package main

/*
#include <stdint.h>
*/
import "C"

import (
	"sync"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

// HTTP-transaction ingest. Like the net events, the network extension hands
// its HTTP frames to the host app over the provider-message channel, and the
// host app stores them.
//
// httpMu serializes ingest, so the frames of two batches do not mix.
var httpMu sync.Mutex

// httpSink, when set, returns the sink for one batch (nil: none). Called
// with httpMu held.
var httpSink func() *frameSink[endpointwire.HTTPTxnFrame]

// endpoint_http_txns_ingest takes the extension's drained HTTP frames
// (NDJSON, one per line) and stores them.
//
//export endpoint_http_txns_ingest
func endpoint_http_txns_ingest(buf *C.uint8_t, length C.int) {
	if buf == nil || length <= 0 {
		return
	}
	data := C.GoBytes(unsafe.Pointer(buf), length)
	if err := ingestHTTPTxns(data); err != nil {
		endpointLogf("http ingest: %v", err)
	}
}

// ingestHTTPTxns hands every frame to the local store (in clear:
// the local writer seals it with the store's key), then to the sink when
// there is one. An unparseable frame is skipped and logged.
func ingestHTTPTxns(ndjson []byte) error {
	httpMu.Lock()
	defer httpMu.Unlock()
	var sink *frameSink[endpointwire.HTTPTxnFrame]
	if httpSink != nil {
		sink = httpSink()
	}
	if err := sink.begin(); err != nil {
		return err
	}
	defer sink.end()
	return scanFrames(ndjson, "http", func(fr endpointwire.HTTPTxnFrame, line []byte) error {
		toLocalHTTP(fr)
		return sink.put(fr, line)
	})
}
