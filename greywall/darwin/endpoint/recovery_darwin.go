package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
)

// The store key's recovery file. The host
// generates the recovery code, shows it once, and keeps it nowhere.

func recoveryPath(storeDir string) string { return filepath.Join(storeDir, "recovery.json") }

// endpoint_local_recovery_write seals the store's private key under code
// into <storeDir>/recovery.json. Returns NULL or a malloc'd error.
//
//export endpoint_local_recovery_write
func endpoint_local_recovery_write(storeDir *C.char, priv *C.uchar, privLen C.int, code *C.char) *C.char {
	dir := C.GoString(storeDir)
	key := C.GoBytes(unsafe.Pointer(priv), privLen)
	defer clear(key)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return C.CString(err.Error())
	}
	if err := seal.WriteRecovery(recoveryPath(dir), key, C.GoString(code)); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

// endpoint_local_recovery_exists returns 1 when <storeDir>/recovery.json
// exists.
//
//export endpoint_local_recovery_exists
func endpoint_local_recovery_exists(storeDir *C.char) C.int {
	if _, err := os.Stat(recoveryPath(C.GoString(storeDir))); err == nil {
		return 1
	}
	return 0
}

// endpoint_local_recovery_open opens the recovery file with code and copies
// the private key into out (cap bytes). Returns the key length, 0 for a
// wrong code, or -1 for any other error.
//
//export endpoint_local_recovery_open
func endpoint_local_recovery_open(storeDir, code *C.char, out *C.uchar, outCap C.int) C.int {
	priv, _, err := seal.ReadRecovery(recoveryPath(C.GoString(storeDir)), C.GoString(code))
	defer clear(priv)
	switch {
	case errors.Is(err, seal.ErrRecoveryCode):
		return 0
	case err != nil:
		endpointLogf("local store recovery: %v", err)
		return -1
	case len(priv) > int(outCap):
		return -1
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), len(priv)), priv)
	return C.int(len(priv))
}

// endpoint_local_recovery_retire keeps the recovery file of a key the user
// chose not to restore under its key id (recovery-<id>.json), so the old
// rows can still be opened later with that code. Returns NULL or a malloc'd
// error.
//
//export endpoint_local_recovery_retire
func endpoint_local_recovery_retire(storeDir *C.char) *C.char {
	if err := retireRecovery(C.GoString(storeDir)); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

func retireRecovery(dir string) error {
	cur := recoveryPath(dir)
	id, err := seal.RecoveryKeyID(cur)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	dst := filepath.Join(dir, fmt.Sprintf("recovery-%s.json", strings.ReplaceAll(id, ":", "-")))
	return os.Rename(cur, dst)
}
