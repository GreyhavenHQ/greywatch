package main

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/keylog"
)

// ingestTLSChunks runs on the host app's thread (cgo
// export endpoint_tls_chunks_ingest). A panic in the collector (here its
// audit callback, inside Ingest with the collector's lock held) ends that
// connection only: the call returns, the next frame is still ingested, and
// the collector's lock is free.
func TestIngestTLSChunksRecovers(t *testing.T) {
	col := keylog.NewCollector(filepath.Join(t.TempDir(), "keylog.txt"), nil, func(audit.Event) { panic("report fault") })
	keylogMu.Lock()
	old := keylogCol
	keylogCol = col
	keylogMu.Unlock()
	t.Cleanup(func() {
		keylogMu.Lock()
		keylogCol = old
		keylogMu.Unlock()
	})
	var nd []byte
	for _, f := range []endpointwire.TLSChunkFrame{
		{ConnID: "bad", Seq: 1, Data: []byte{1}}, // no start: the collector reports, the report panics
		{ConnID: "good", Data: []byte{0x16, 0x03, 0x01}},
	} {
		b, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		nd = append(append(nd, b...), '\n')
	}
	ingestTLSChunks(nd) // must return
	if col.Len() != 2 {
		t.Fatalf("collector holds %d connections, want 2 (the next frame was not ingested)", col.Len())
	}
	if p, _ := col.Safe("", col.Sweep); p != nil { // the lock is free
		t.Fatalf("sweep: %v", p)
	}
}
