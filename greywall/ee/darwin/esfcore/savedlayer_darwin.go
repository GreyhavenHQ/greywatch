package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// The extension keeps
// each user's last local layer in its own storage (root only) and applies
// it when it starts. Before, after a restart the built-in rule that
// guards ee/local-layer.json was not in force until the user's GreywatchEE
// pushed the layer again, so a program that started first (a LaunchAgent)
// could write the file directly.

// layerStoreDir is where the layers are kept: a fixed folder (the
// extension runs as root, not sandboxed, maybe without $HOME); only root
// and administrators can write under /Library. Tests set it.
var layerStoreDir = func() string {
	return "/Library/Application Support/co.greywatch.esf/layers"
}

// ownStoreDir reports whether dir is a real folder (not a link) owned by
// this process's user, so a folder someone else made is not trusted.
func ownStoreDir(dir string) bool {
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(sys.Uid) == os.Geteuid()
}

// maxSavedLayers bounds the files read at start (one per user).
const maxSavedLayers = 64

// saveLayer keeps uid's pushed layer for the next start.
func saveLayer(uid uint32, data []byte) error {
	dir := layerStoreDir()
	if dir == "" {
		return errors.New("no storage folder")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if !ownStoreDir(dir) {
		return errors.New("storage folder is not the extension's own")
	}
	tmp, err := os.CreateTemp(dir, ".layer-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp.Name())
		return errors.Join(werr, cerr)
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, strconv.FormatUint(uint64(uid), 10)+".json"))
}

// savedLayers reads the kept layers by uid (bad files are skipped).
func savedLayers() map[uint32][]byte {
	dir := layerStoreDir()
	if dir == "" || !ownStoreDir(dir) {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := map[uint32][]byte{}
	for _, e := range ents {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		uid, err := strconv.ParseUint(name, 10, 32)
		if !ok || err != nil || !e.Type().IsRegular() || len(out) >= maxSavedLayers {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || len(data) > 8<<20 {
			continue
		}
		out[uint32(uid)] = data
	}
	return out
}

// restoreMissingLayers applies the kept layer of each user that has no
// layer in memory (the late start, esfcore_darwin.go: pushes can come
// before it). A pushed layer is newer than the kept one and stays.
func restoreMissingLayers() int {
	layerMu.Lock()
	defer layerMu.Unlock()
	n := 0
	for uid, data := range savedLayers() {
		if localLayers.Get(uid) == nil && applyLocalLayer(uid, data) == nil {
			n++
		}
	}
	return n
}

// restoreLayers applies the kept layers (at start, before any push). A
// layer that does not parse any more is skipped; the next push replaces it.
func restoreLayers() int {
	n := 0
	for uid, data := range savedLayers() {
		if applyLocalLayer(uid, data) == nil {
			n++
		}
	}
	return n
}
