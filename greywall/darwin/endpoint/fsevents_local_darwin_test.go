package main

import (
	"encoding/json"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

// localOnly takes away the sinks of the three frame kinds for the test, so
// ingest has the local store only.
func localOnly(t *testing.T) {
	t.Helper()
	fsMu.Lock()
	netMu.Lock()
	httpMu.Lock()
	origFs, origNet, origHTTP := fsSink, netSink, httpSink
	fsSink, netSink, httpSink = nil, nil, nil
	httpMu.Unlock()
	netMu.Unlock()
	fsMu.Unlock()
	t.Cleanup(func() {
		fsMu.Lock()
		netMu.Lock()
		httpMu.Lock()
		fsSink, netSink, httpSink = origFs, origNet, origHTTP
		httpMu.Unlock()
		netMu.Unlock()
		fsMu.Unlock()
	})
}

// testIncarnation is a fixed incarnation id for tests that don't care about
// incarnation changes (see TestDedupeDrainHeader* for those cases).
const testIncarnation = "test-incarnation-0000"

// seqlessFsFrame is what the ES extension hands the app over XPC: a complete
// frame except for seq, which only the app can stamp durably.
func seqlessFsFrame(path, op, access string) []byte {
	f := endpointwire.FsEventFrame{
		Kind: endpointwire.FsEventKind, SessionID: "uuid:1:0",
		TS: 1700000000000,
		Payload: endpointwire.FsEventPayload{
			Path: path, Op: op, Access: access, Result: "observe",
		},
	}
	b, _ := json.Marshal(f)
	return append(b, '\n')
}

// withDrainHeader prepends the {drain_id, incarnation} header line every real
// drained batch carries (see esfcore's drainBatch), so ingest tests exercise
// the actual wire shape. Each call site uses a distinct drainID so sequential
// batches within one test aren't mistaken for redeliveries of each other.
func withDrainHeader(drainID uint64, frames []byte) []byte {
	hdr, _ := json.Marshal(drainHeader{DrainID: drainID, Incarnation: testIncarnation})
	return append(append(hdr, '\n'), frames...)
}

// Ingest with no local store open is a clear error: the batch is not acked.
func TestIngestFsEventsBeforeStart(t *testing.T) {
	localOnly(t)

	if err := ingestFsEvents(withDrainHeader(1, seqlessFsFrame("/repo/a.go", "open", "read"))); err == nil {
		t.Fatal("ingest before start should error")
	}
}

// After the local store stops, fs ingest refuses the
// batch (the extension keeps it and retries); it does not ack and drop it.
func TestIngestFsEventsAfterLocalStopErrors(t *testing.T) {
	localOnly(t)

	startTestLocal(t)
	endpoint_local_stop()
	if err := ingestFsEvents(withDrainHeader(1, seqlessFsFrame("/repo/a.go", "open", "read"))); err == nil {
		t.Fatal("ingest after local stop should error")
	}
}
