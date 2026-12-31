package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/api"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
	"github.com/GreyhavenHQ/greywatch/internal/local/writer"
)

// The host app writes every captured
// frame to the local store.

var (
	localMu     sync.Mutex
	localStore  *store.Store
	localWriter *writer.Writer
	localCancel context.CancelFunc
	// localDrainPath records the last fs drain batch written, so a batch the
	// ES extension redelivers after a lost ack is not stored twice.
	localDrainPath string
	// localStoreDir holds the store and the learned MITM bypass file.
	localStoreDir string
	// localKey seals the store's content columns. The host
	// holds only its public key; the private key stays in the Keychain.
	localKey *seal.BoxKey
	// localKeys is the store's keyring; localKey is in it.
	localKeys *seal.Keyring
)

// localExt lets another file of this package add to the local store and its
// unlock. Every field can be nil.
var localExt struct {
	// keyring gets the store's keyring before the store opens.
	keyring func(keys *seal.Keyring)
	// opened runs after endpoint_local_start opened the store; stateDir is
	// the folder above the store folder.
	opened func(st *store.Store, stateDir string)
	// unlocked is one more condition of isUnlocked.
	unlocked func() bool
	// unlock gets the host's unlock reply after the store's key opened; it
	// runs with unlockedMu held.
	unlock func(reply []byte)
	// lock runs when the store's key is locked, with unlockedMu held.
	lock func()
	// mode is the mode the local API reports.
	mode func(stateDir string) string
}

// endpoint_local_start opens the local store under storeDir and starts its
// writer. pub is the 32-byte X25519 public key of the store's sealing key;
// its private key stays in the Keychain behind a user-presence check
// and reaches the API only through the unlock callback.
// Idempotent. Returns NULL on success or a malloc'd error.
//
//export endpoint_local_start
func endpoint_local_start(storeDir *C.char, pub *C.uchar, pubLen C.int) *C.char {
	if err := startLocal(C.GoString(storeDir), C.GoBytes(unsafe.Pointer(pub), pubLen)); err != nil {
		return C.CString(err.Error())
	}
	if localExt.opened != nil {
		localMu.Lock()
		st, dir := localStore, localStoreDir
		localMu.Unlock()
		if st != nil {
			localExt.opened(st, filepath.Dir(dir))
		}
	}
	return nil
}

func startLocal(storeDir string, pub []byte) error {
	localMu.Lock()
	defer localMu.Unlock()
	if localWriter != nil {
		return nil
	}
	if storeDir == "" {
		return fmt.Errorf("storeDir is required")
	}
	key, err := seal.NewBoxKey(pub)
	if err != nil {
		return fmt.Errorf("sealing key: %w", err)
	}
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		return err
	}
	keys := seal.NewKeyring(key)
	if localExt.keyring != nil {
		localExt.keyring(keys)
	}
	st, err := store.Open(storeDir, store.Options{Keys: keys})
	if err != nil {
		return err
	}
	// Greywatch's own programs are dropped only when signed by this host
	// app's team (/Applications is writable by the admin
	// group). An unsigned build has none, and its programs are recorded.
	writer.SetSelfTeam(selfTeam())
	w, err := writer.New(st, writer.Options{
		OnError: func(err error) { endpointLogf("local store: %v", err) },
		OnFlush: notifyAPI,    // the local API's live stream
		Alive:   sessionAlive, // infers the exits the capture lost
		OnInferred: func(scan store.LostExits, took time.Duration) {
			endpointLogf("local store: lost exits: %d candidates, %d gone, %d inferred, %d deferred, scan %v",
				scan.Candidates, scan.Gone, len(scan.Exits), scan.Deferred, took.Round(time.Millisecond))
		},
	})
	if err != nil {
		_ = st.Close()
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	go w.Run(ctx)
	auditClosedDrops(w)
	localStore, localWriter, localCancel, localKey, localKeys = st, w, cancel, key, keys
	localDrainPath = filepath.Join(storeDir, "fs.drain")
	localStoreDir = storeDir
	endpointLogf("local store open at %s, sealing to %s", storeDir, key.ID())
	return nil
}

// endpoint_local_stop flushes and closes the local store (app quit).
//
//export endpoint_local_stop
func endpoint_local_stop() {
	stopKeylog()
	localMu.Lock()
	w, st, cancel := localWriter, localStore, localCancel
	localWriter, localStore, localCancel = nil, nil, nil
	// No store: fs ingest must refuse (so the extension retries), not ack a
	// batch it cannot write.
	localDrainPath = ""
	localMu.Unlock()
	if w == nil {
		return
	}
	w.Close()
	cancel()
	_ = st.Close()
}

func currentWriter() *writer.Writer {
	localMu.Lock()
	defer localMu.Unlock()
	return localWriter
}

// selfUID is this host app's user. The extensions serve every user of the
// Mac and the first host app to poll drains all of them.
var selfUID = uint32(os.Getuid())

// otherUserFrames counts frames dropped because they belong to another user.
var otherUserFrames atomic.Int64

// ownFrame reports whether a frame belongs in this user's store: untagged
// (no owner recorded), from an extension that does not set the uid (0), or
// tagged with this user's uid. Another user's frame is dropped,
// so it never lands in this user's store.
func ownFrame(t *endpointwire.LocalTag) bool {
	if t == nil || t.UID == 0 || t.UID == selfUID {
		return true
	}
	if n := otherUserFrames.Add(1); n == 1 || n%1000 == 0 {
		endpointLogf("local store: dropped %d frame(s) of other users (uid %d)", n, t.UID)
	}
	return false
}

// closedDrops counts frames and audit events drained from the extensions
// while the local store was closed (no key, waiting for the recovery code,
// failed, or stopped): the poll drains the extensions' buffers whether or not
// a store is open. The count is audited when the store opens.
var closedDrops atomic.Int64

// writerOrCount returns the local writer, or nil after counting one item
// lost because the store is closed.
func writerOrCount() *writer.Writer {
	if w := currentWriter(); w != nil {
		return w
	}
	if n := closedDrops.Add(1); n == 1 || n%1000 == 0 {
		endpointLogf("local store closed: %d drained frame(s) not stored", n)
	}
	return nil
}

// auditClosedDrops records, in a store that just opened, how many items were
// lost while it was closed.
func auditClosedDrops(w *writer.Writer) {
	if n := closedDrops.Swap(0); n > 0 {
		w.Audit(audit.Event{
			TS: time.Now().UnixMilli(), Reason: audit.WriteFailed, Count: n,
			Detail: "local store was closed (no key, recovery pending, or failed): drained frames and audit events not stored",
		})
	}
}

// toLocal hands a copy of each of this user's frames to the local writer.
// The writer never blocks; a full queue is counted in its stats.
func toLocalNet(fr endpointwire.NetEventFrame) {
	if !ownFrame(fr.Local) {
		return
	}
	if w := writerOrCount(); w != nil {
		w.Net(fr)
	}
}

func toLocalFs(fr endpointwire.FsEventFrame) {
	if !ownFrame(fr.Local) {
		return
	}
	if w := writerOrCount(); w != nil {
		w.Fs(fr)
	}
}

func toLocalHTTP(fr endpointwire.HTTPTxnFrame) {
	if !ownFrame(fr.Local) {
		return
	}
	if w := writerOrCount(); w != nil {
		w.HTTP(fr)
	}
}

// endpoint_audit_ingest takes an extension's drained audit events (NDJSON)
// and queues them for the local store. A no-op without a local
// store.
//
//export endpoint_audit_ingest
func endpoint_audit_ingest(buf *C.uint8_t, length C.int) {
	if buf == nil || length <= 0 {
		return
	}
	ingestAudit(C.GoBytes(unsafe.Pointer(buf), length))
}

func ingestAudit(ndjson []byte) {
	w := currentWriter()
	if w == nil {
		if t := bytes.TrimSpace(ndjson); len(t) > 0 {
			closedDrops.Add(int64(bytes.Count(t, []byte("\n")) + 1))
		}
		return
	}
	for _, line := range bytes.Split(ndjson, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var e audit.Event
		if err := json.Unmarshal(line, &e); err != nil {
			endpointLogf("audit ingest: skipping unparseable line: %v", err)
			continue
		}
		switch {
		case e.Reason == audit.BypassLearned && (e.Code == bypass.CodeLearned || e.Code == bypass.CodeRetried):
			// A new entry, or an entry after a retry that the program
			// rejected (learned again as of then).
			le := bypass.ParseDetail(e.Detail)
			le.Exe, le.Host, le.Since = e.Exe, e.Host, e.TS
			persistLearned(le)
			if e.Code == bypass.CodeLearned {
				// Tell the desktop app (not after each rejected retry).
				postNotice(api.Notice{TS: e.TS, Kind: "bypass_learned", Exe: e.Exe, Host: e.Host, Reason: string(le.Reason), Vars: le.Vars})
			}
		case e.Reason == audit.BypassLearned && e.Code == bypass.CodeEnded:
			// A retry showed that the program accepts interception again.
			// The event can come after the event of a new entry of the
			// pair: that one stays (its time is not before the removal).
			forgetLearned(e.Exe, e.Host, bypass.ParseEnded(e.Detail))
		}
		w.Audit(e)
	}
}

// learnedFile is the persisted learned MITM bypass; the app sends it with the
// local-layer push, so an extension restart keeps what it learned.
func learnedFile() string {
	localMu.Lock()
	defer localMu.Unlock()
	if localStoreDir == "" {
		return ""
	}
	return filepath.Join(localStoreDir, "learned-bypass.json")
}

func persistLearned(e bypass.Entry) { writeLearned(e, false) }

// forgetLearned removes an entry from the persisted learned bypass, when it
// was learned before at (unix ms; 0: whenever).
func forgetLearned(exe, host string, at int64) {
	writeLearned(bypass.Entry{Exe: exe, Host: host, Since: at}, true)
}

// writeLearned merges e into the file, or removes the entry of e's
// (program, host) that was learned before e.Since.
func writeLearned(e bypass.Entry, remove bool) {
	p := learnedFile()
	if p == "" || e.Exe == "" || e.Host == "" {
		return
	}
	var have []bypass.Entry
	if b, err := os.ReadFile(p); err == nil { //nolint:gosec // the store's own file
		_ = json.Unmarshal(b, &have)
	}
	var add []bypass.Entry
	if remove {
		have = bypass.Without(have, e.Exe, e.Host, e.Since)
	} else {
		add = []bypass.Entry{e}
	}
	out, err := json.Marshal(bypass.Merge(have, add, time.Now()))
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err == nil {
		_ = os.Rename(tmp, p)
	}
}
