// Package deviceca binds the interception CA to the operating system identity.
package deviceca

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/mitm"
)

// Ensure rotates a copied or legacy CA before recording the current machine ID.
// Images must also reset machine-id and omit all daemon state before cloning.
func Ensure(dir, machineIDPath string, logf func(string, ...any)) ([]byte, []byte, error) {
	id, err := os.ReadFile(machineIDPath) //nolint:gosec // system-owned path supplied by the daemon
	if err != nil {
		return nil, nil, err
	}
	identity := strings.TrimSpace(string(id))
	if len(identity) != 32 || strings.Trim(identity, "0123456789abcdef") != "" {
		return nil, nil, errors.New("CA: valid machine-id required")
	}
	// Version the marker so legacy unconstrained CAs rotate once.
	marker := filepath.Join(dir, "mitm-ca.machine-id")
	want := "v1:" + identity + "\n"
	prior, err := os.ReadFile(marker) //nolint:gosec // root-owned state path
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	if string(prior) != want {
		if logf != nil {
			logf("CA identity changed or unrecorded; rotating local CA")
		}
		for _, name := range []string{mitm.CACertFile, mitm.CAKeyFile} {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, nil, fmt.Errorf("rotate CA: %w", err)
			}
		}
	}
	cert, key, err := mitm.EnsureCA(dir, logf)
	if err != nil {
		return nil, nil, err
	}
	if string(prior) != want {
		if err := os.WriteFile(marker+".tmp", []byte(want), 0o600); err != nil { //nolint:gosec // fixed marker in root-owned state directory
			return nil, nil, err
		}
		if err := os.Rename(marker+".tmp", marker); err != nil {
			return nil, nil, err
		}
	}
	return cert, key, nil
}
