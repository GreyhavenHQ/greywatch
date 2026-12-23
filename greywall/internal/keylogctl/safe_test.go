package keylogctl

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/keylog"
)

// A panic in a collector step is recovered
// in the collector's goroutine; a frame's panic ends that connection's
// decryption (audited), and the collector goes on.
func TestSafeStep(t *testing.T) {
	var mu sync.Mutex
	var evs []audit.Event
	col := keylog.NewCollector(filepath.Join(t.TempDir(), "keylog.txt"), nil, func(e audit.Event) {
		mu.Lock()
		evs = append(evs, e)
		mu.Unlock()
	})
	ku := &user{path: "test", col: col}
	col.Ingest(endpointwire.TLSChunkFrame{ConnID: "c1", Host: "a.test", Data: []byte{0x16, 0x03, 0x01}})

	ku.safe("c1", func() { panic("ingest fault") })
	ku.safe("", func() { panic("sweep fault") }) // no connection to end
	ku.safe("c1", func() { col.Ingest(endpointwire.TLSChunkFrame{ConnID: "c1", Seq: 1, Data: []byte{1}}) })

	mu.Lock()
	defer mu.Unlock()
	if len(evs) != 1 || evs[0].Reason != audit.KeylogError || evs[0].Host != "a.test" {
		t.Fatalf("audit %+v", evs)
	}
	if col.Len() != 1 {
		t.Fatalf("collector holds %d connections", col.Len())
	}
}
