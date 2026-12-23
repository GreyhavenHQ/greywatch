package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef void (*gw_settings_changed_cb)(void);
static void gw_invoke_settings_changed(gw_settings_changed_cb cb) { cb(); }
*/
import "C"

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/panics"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/api"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
	"github.com/GreyhavenHQ/greywatch/internal/local/keylog"
)

// The host side of the
// key-log tier. The key file is ~/.greywatch/keylog.txt (0600). With the
// switch on, the app sets SSLKEYLOGFILE / NODE_OPTIONS for the session and
// tells the NE to record; the collector here decrypts the NE's chunks into
// local-only HTTP frames.

var (
	keylogMu   sync.Mutex
	keylogCol  *keylog.Collector
	keylogStop chan struct{}

	settingsCB    C.gw_settings_changed_cb
	settingsCBSet bool
)

// keylogInterval is how often the key file is read (and emptied).
const keylogInterval = 2 * time.Second

// keylogPath is where the apps write their keys: ~/.greywatch/keylog.txt.
// Not in the app-group container (other apps' access to it is restricted),
// and no spaces: NODE_OPTIONS is split on whitespace.
func keylogPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".greywatch", "keylog.txt")
}

// legacyKeylogPath is where 6a.3 first put the file (removed on apply).
func legacyKeylogPath() string {
	localMu.Lock()
	defer localMu.Unlock()
	if localStoreDir == "" {
		return ""
	}
	return filepath.Join(localStoreDir, "keylog.txt")
}

// endpoint_keylog_apply brings the key-log tier in line with the stored
// setting. On: creates the key file and starts the collector; returns the
// key file path (malloc'd) for SSLKEYLOGFILE. Off: stops the collector and
// deletes the file; returns NULL.
//
//export endpoint_keylog_apply
func endpoint_keylog_apply() *C.char {
	p, on := applyKeylog()
	if !on {
		return nil
	}
	return C.CString(p)
}

func applyKeylog() (string, bool) {
	localMu.Lock()
	st := localStore
	localMu.Unlock()
	path := keylogPath()
	if st == nil || path == "" {
		return "", false
	}
	on := st.Settings().KeylogCapture
	if old := legacyKeylogPath(); old != "" {
		_ = os.Remove(old)
	}
	keylogMu.Lock()
	defer keylogMu.Unlock()
	if !on {
		if keylogStop != nil {
			close(keylogStop)
			keylogStop, keylogCol = nil, nil
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			endpointLogf("key log: remove %s: %v", path, err)
		}
		return "", false
	}
	if err := makeKeyFile(path); err != nil {
		endpointLogf("key log: %v", err)
		return "", false
	}
	if keylogCol == nil {
		keylogCol = keylog.NewCollector(path, toLocalHTTP, func(e audit.Event) {
			if w := currentWriter(); w != nil {
				w.Audit(e)
			}
		})
		keylogStop = make(chan struct{})
		go keylogLoop(keylogCol, keylogStop)
		endpointLogf("key log: on (%s)", path)
	}
	return path, true
}

// makeKeyFile creates the key file and its folder, owner-only. Neither may
// be a symlink: the collector reads and empties the file, so a link would
// make it empty another file.
func makeKeyFile(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		return fmt.Errorf("%s is not a folder", dir)
	}
	_ = os.Chmod(dir, 0o700)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // the host's own key file
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return f.Chmod(0o600)
}

// stopKeylog stops the collector and deletes the key file (the store is
// closing: app quit). With no host to read and empty it, keys must not pile
// up on disk; the app unsets the session variables (KeylogEnv.suspend) and
// the next start applies the setting again.
func stopKeylog() {
	keylogMu.Lock()
	defer keylogMu.Unlock()
	if keylogStop != nil {
		close(keylogStop)
		keylogStop, keylogCol = nil, nil
	}
	if p := keylogPath(); p != "" {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			endpointLogf("key log: remove %s: %v", p, err)
		}
	}
}

// endpoint_keylog_path returns the key file path (malloc'd), on or off, so
// the app can tell its own session variables from someone else's.
//
//export endpoint_keylog_path
func endpoint_keylog_path() *C.char {
	p := keylogPath()
	if p == "" {
		return nil
	}
	return C.CString(p)
}

// logKeylogPanic logs a collector step's recovered panic, if any, with the
// stack Safe took where it recovered.
func logKeylogPanic(p any, stack []byte) {
	if p != nil {
		panics.LogStack("key log", "step skipped", p, stack)
	}
}

func keylogLoop(c *keylog.Collector, stop chan struct{}) {
	t := time.NewTicker(keylogInterval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			// Safe: a panic reading the key file or sweeping ends no more
			// than this step.
			logKeylogPanic(c.Safe("", c.ReadKeys))
			logKeylogPanic(c.Safe("", c.Sweep))
		}
	}
}

// endpoint_tls_chunks_ingest takes the NE's recorded TLS chunks (NDJSON
// TLSChunkFrames). Dropped while the key log is off.
//
//export endpoint_tls_chunks_ingest
func endpoint_tls_chunks_ingest(buf *C.uint8_t, length C.int) {
	if buf == nil || length <= 0 {
		return
	}
	ingestTLSChunks(C.GoBytes(unsafe.Pointer(buf), length))
}

func ingestTLSChunks(ndjson []byte) {
	keylogMu.Lock()
	c := keylogCol
	keylogMu.Unlock()
	if c == nil {
		return
	}
	// One line per frame; a frame carries at most one 64 KiB chunk
	// (base64), so 4 MiB is far above any real line.
	sc := bufio.NewScanner(bytes.NewReader(ndjson))
	sc.Buffer(make([]byte, 0, 256<<10), 4<<20)
	for sc.Scan() {
		var f endpointwire.TLSChunkFrame
		if err := json.Unmarshal(sc.Bytes(), &f); err != nil {
			endpointLogf("key log: skipping unparseable chunk: %v", err)
			continue
		}
		// Another user's TLS bytes are never decrypted here.
		if !ownFrame(f.Local) {
			continue
		}
		// Safe: this runs on the host app's thread (cgo); a panic in the
		// TLS or HTTP parsing ends this connection, not the app.
		logKeylogPanic(c.Safe(f.ConnID, func() { c.Ingest(f) }))
	}
	if err := sc.Err(); err != nil {
		endpointLogf("key log: rest of a chunk batch dropped: %v", err)
	}
}

// endpoint_set_settings_changed_cb registers the host sink called after the
// desktop app changed the key-log switch or the certificate-variables
// switch (the app re-applies the session environment and tells the NE).
//
//export endpoint_set_settings_changed_cb
func endpoint_set_settings_changed_cb(cb C.gw_settings_changed_cb) {
	apiMu.Lock()
	settingsCB, settingsCBSet = cb, cb != nil
	apiMu.Unlock()
}

func settingsChanged() {
	apiMu.Lock()
	cb, ok := settingsCB, settingsCBSet
	apiMu.Unlock()
	if ok {
		C.gw_invoke_settings_changed(cb)
	}
}

// learnedEntries reads the persisted learned bypass (for GET /v1/bypass).
func learnedEntries() []bypass.Entry {
	p := learnedFile()
	if p == "" {
		return nil
	}
	b, err := os.ReadFile(p) //nolint:gosec // the store's own file
	if err != nil {
		return nil
	}
	var out []bypass.Entry
	_ = json.Unmarshal(b, &out)
	return out
}

// postNotice sends a notice to the desktop app's live stream.
func postNotice(n api.Notice) {
	apiMu.Lock()
	s := apiServer
	apiMu.Unlock()
	if s != nil {
		s.PostNotice(n)
	}
}
