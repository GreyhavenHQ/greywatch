//go:build !linux && !(darwin && cgo)

package usage

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// Self samples this process's CPU time; the memory is not known here.
func Self(name string) (Sample, error) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return Sample{}, errors.New("getrusage: " + err.Error())
	}
	return Sample{
		Name: name, PID: os.Getpid(), At: time.Now(),
		CPU: time.Duration(ru.Utime.Nano() + ru.Stime.Nano()),
	}, nil
}
