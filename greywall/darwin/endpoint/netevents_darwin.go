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

// Net-event ingest. The network extension is a root process and cannot write
// the user's files, so it hands its net-event frames to the host app over
// the provider-message channel, and the host app stores them.
//
// netMu serializes ingest, so the frames of two batches do not mix.
var netMu sync.Mutex

// netSink, when set, returns the sink for one batch (nil: none). Called with
// netMu held.
var netSink func() *frameSink[endpointwire.NetEventFrame]

// endpoint_net_events_ingest takes the extension's drained net-event frames
// (NDJSON, one per line) and stores them.
//
//export endpoint_net_events_ingest
func endpoint_net_events_ingest(buf *C.uint8_t, length C.int) {
	if buf == nil || length <= 0 {
		return
	}
	data := C.GoBytes(unsafe.Pointer(buf), length)
	if err := ingestNetEvents(data); err != nil {
		endpointLogf("net ingest: %v", err)
	}
}

// ingestNetEvents hands every frame to the local store, then to
// the sink when there is one. A frame that fails to parse is skipped and
// logged.
func ingestNetEvents(ndjson []byte) error {
	netMu.Lock()
	defer netMu.Unlock()
	var sink *frameSink[endpointwire.NetEventFrame]
	if netSink != nil {
		sink = netSink()
	}
	if err := sink.begin(); err != nil {
		return err
	}
	defer sink.end()
	return scanFrames(ndjson, "net", func(fr endpointwire.NetEventFrame, line []byte) error {
		toLocalNet(fr)
		return sink.put(fr, line)
	})
}
