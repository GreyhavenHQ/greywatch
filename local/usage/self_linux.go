package usage

import (
	"bytes"
	"os"
	"strconv"
	"syscall"
	"time"
)

// Self samples this process: CPU from getrusage, the resident set from
// /proc/self/statm.
func Self(name string) (Sample, error) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return Sample{}, err
	}
	s := Sample{
		Name: name, PID: os.Getpid(), At: time.Now(),
		CPU: time.Duration(ru.Utime.Nano() + ru.Stime.Nano()),
	}
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return s, err
	}
	f := bytes.Fields(b)
	if len(f) < 2 {
		return s, nil
	}
	pages, err := strconv.ParseUint(string(f[1]), 10, 64)
	if err != nil {
		return s, err
	}
	s.Mem = pages * uint64(os.Getpagesize())
	return s, nil
}
