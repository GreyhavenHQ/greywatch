package main

/*
#include <stdint.h>
*/
import "C"

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

// Filesystem-event ingest, the peer of the net-event ingest
// (netevents_darwin.go). The EndpointSecurity system extension is a root
// process and cannot write the user's files, so it hands its fs frames to
// the host app over XPC, and the host app stores them.
//
// fsMu serializes ingest, so the frames of two batches do not mix.
//
// The extension redelivers an un-acked batch unchanged on every drain (see
// esfcore's drainBatch). If the app stores a batch but stops before it acks,
// the redelivery must be recognized and skipped, not stored again. The
// watermark file records the (incarnation, drain_id) of the last batch
// stored; it is in the store folder (localDrainPath).
var fsMu sync.Mutex

// fsSink, when set, returns the sink for one batch (nil: none) and the
// watermark file that goes with it. Called with fsMu held.
var fsSink func() (sink *frameSink[endpointwire.FsEventFrame], drainPath string)

// drainHeader is the line the ES extension prepends to every drained batch —
// the peer of esfcore's drainHeader. (Incarnation, DrainID) is stable across
// repeated redeliveries of the same un-acked batch.
type drainHeader struct {
	DrainID     uint64 `json:"drain_id"`
	Incarnation string `json:"incarnation"`
}

// dedupeDrainHeader reports whether hdr is the SAME batch already recorded in
// prev — i.e. a redelivery of an already-stored batch after a lost ack — so
// ingestFsEvents can skip storing it again (the caller still acks so the
// extension stops redelivering). A zero prev (nothing persisted yet, e.g. a
// fresh install) never matches, so the very first batch is always stored.
// Pure function: no I/O, easy to exhaust every case in a unit test.
func dedupeDrainHeader(prev, hdr drainHeader) bool {
	return prev.Incarnation != "" && prev == hdr
}

// loadDrainWatermark reads the persisted watermark, or the zero value if it's
// missing or malformed (treated as "nothing persisted yet" rather than an
// error).
func loadDrainWatermark(path string) drainHeader {
	b, err := os.ReadFile(path) //nolint:gosec // fixed app-group path, not user input
	if err != nil {
		return drainHeader{}
	}
	var wm drainHeader
	if err := json.Unmarshal(b, &wm); err != nil {
		return drainHeader{}
	}
	return wm
}

// saveDrainWatermark persists wm via write-tmp-then-rename, so a crash
// mid-write never leaves a half-written watermark file to misparse on the
// next load.
func saveDrainWatermark(path string, wm drainHeader) error {
	b, err := json.Marshal(wm)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// endpoint_fs_events_ingest takes the ES extension's drained batch (a
// {drain_id, incarnation} header line followed by fs-event frames, NDJSON)
// and stores the frames. Returns 1 on success, 0 on failure (also when the
// local store is not open) — the bridge only sends gwfs_ack_events when this
// returns 1, so a failed ingest leaves the batch pending and the extension
// keeps redelivering it.
//
//export endpoint_fs_events_ingest
func endpoint_fs_events_ingest(buf *C.uint8_t, length C.int) C.int {
	if buf == nil || length <= 0 {
		return 0
	}
	data := C.GoBytes(unsafe.Pointer(buf), length)
	if err := ingestFsEvents(data); err != nil {
		endpointLogf("fs ingest: %v", err)
		return 0
	}
	return 1
}

// splitDrainHeader separates ndjson's leading {drain_id, incarnation} header
// line from the frames that follow, reporting whether one was actually
// present. A real header from esfcore's drainBatch ALWAYS carries a non-empty
// incarnation (a fresh UUID per extension start, "unavailable" at worst — see
// esfcore's newIncarnationID — never ""), so that's the signal used to tell a
// genuine header apart from an ORDINARY FRAME that happens to decode into the
// same two-field struct with both left zero (neither "drain_id" nor
// "incarnation" appears in an FsEventFrame). When no header is found, `body`
// is the ENTIRE input, unmodified — see ingestFsEvents for why that matters:
// naively treating an old (pre-drain-header) extension's first frame as a
// bogus header would silently eat it every batch, and naively erroring out
// on a single-line legacy batch (no "\n" to split on) would refuse the
// batch outright and livelock the redelivery loop.
func splitDrainHeader(ndjson []byte) (hdr drainHeader, body []byte, hadHeader bool) {
	headerLine, rest, ok := bytes.Cut(ndjson, []byte("\n"))
	if !ok {
		headerLine, rest = ndjson, nil
	}
	var h drainHeader
	if err := json.Unmarshal(bytes.TrimSpace(headerLine), &h); err == nil && h.Incarnation != "" {
		return h, rest, true
	}
	return drainHeader{}, ndjson, false
}

// ingestFsEvents splits off the leading {drain_id, incarnation} header line
// (if present — see splitDrainHeader), then hands each remaining frame to
// the local store, and to the sink when there is one. An
// unparseable frame is skipped and logged.
//
// If the header matches the persisted watermark — the extension redelivering
// an already-stored batch because the app's ack was lost (e.g. a crash
// between store and ack) — the batch is recognized and returns success
// WITHOUT storing it again. The watermark is persisted only AFTER the frames
// below are handed over, so a crash before that point leaves it unchanged and
// the next redelivery is (correctly) not deduped — at-least-once, never
// at-most-once.
//
// A HEADERLESS batch (extension/app version skew: an old extension that
// predates the drain-header protocol) is stored anyway, at-most-once: there
// is no drain_id to persist a watermark for or to dedupe a redelivery
// against, so it's ingested unconditionally and left un-acked by the caller
// (endpoint_fs_events_ingest returns success regardless; the drain/ack seam
// — EndpointSecurityBridge.swift's drain() — is what decides whether to send
// gwfs_ack_events, and skips it here rather than dropping the batch, which is
// what used to happen). The opposite skew (a NEW extension talking to an OLD
// app that doesn't know about drain_id/ack at all) has no code seam on this
// side to fix — that pairing needs the app upgraded.
func ingestFsEvents(ndjson []byte) error {
	fsMu.Lock()
	defer fsMu.Unlock()
	var sink *frameSink[endpointwire.FsEventFrame]
	drainPath := ""
	if fsSink != nil {
		sink, drainPath = fsSink()
	}
	if sink == nil {
		localMu.Lock()
		drainPath = localDrainPath
		localMu.Unlock()
		if drainPath == "" {
			return fmt.Errorf("%s; dropping %d byte(s)", noFsStore, len(ndjson))
		}
	}

	hdr, body, hadHeader := splitDrainHeader(ndjson)
	if hadHeader && dedupeDrainHeader(loadDrainWatermark(drainPath), hdr) {
		return nil // already stored this batch; redelivered after a lost ack
	}

	if err := sink.begin(); err != nil {
		return err
	}
	defer sink.end()
	err := scanFrames(body, "fs", func(fr endpointwire.FsEventFrame, line []byte) error {
		// A process identity line, local only.
		if fr.Kind == procLineKind {
			toLocalProcLine(line)
			return nil
		}
		toLocalFs(fr)
		return sink.put(fr, line)
	})
	if err != nil {
		return err
	}

	if !hadHeader {
		endpointLogf("fs ingest: headerless (legacy) batch of %d byte(s) stored without a drain watermark", len(ndjson))
		return nil
	}

	// Persist the watermark only now that the frames are handed over. A
	// failure here is logged, not returned: the frames are already stored
	// (the goal of this call), and returning an error would block the ack,
	// which would make the extension redeliver this exact batch forever. The
	// only cost of a failed write is that THIS ONE redelivery (if it happens
	// before the app's next successful watermark write) is stored as a
	// duplicate — acceptable under at-least-once, and strictly better than an
	// infinite redelivery loop.
	if err := saveDrainWatermark(drainPath, hdr); err != nil {
		endpointLogf("fs ingest: watermark persist failed: %v", err)
	}
	return nil
}

// noFsStore is why an fs batch is refused: nothing can store it.
var noFsStore = "no local store"
