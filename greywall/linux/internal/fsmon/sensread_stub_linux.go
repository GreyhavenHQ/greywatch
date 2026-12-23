//go:build linux && !(386 || amd64 || arm64)

package fsmon

import "errors"

const sensEventType = 4

// The sensitive-read program is built for x86 and arm64 only
// (sensread_linux.go); elsewhere the source is off.

const (
	maskSensRead      uint64 = 1 << 48
	maskSensReadWrite uint64 = 1 << 49
	maskSens                 = maskSensRead | maskSensReadWrite
)

type sensReader struct {
	kind    string
	running bool
}

func openSensReader(any) (*sensReader, error) {
	return nil, errors.New("not built for this architecture")
}

func (r *sensReader) close()                        {}
func (r *sensReader) handleRaw(*Monitor, []byte)    {}
func (r *sensReader) run(*Monitor, <-chan struct{}) {}
func (r *sensReader) requestRefresh()               {}
func (r *sensReader) wants(string) bool             { return false }
func (r *sensReader) status() (string, uint64, uint64) {
	return "", 0, 0
}
