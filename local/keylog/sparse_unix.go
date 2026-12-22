//go:build unix

package keylog

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// seekData returns the first data offset at or after off (skipping a sparse
// hole), and noData when there is only a hole up to the end. Where the file
// system cannot tell, it returns off.
func seekData(f *os.File, off int64) (d int64, noData bool) {
	d, err := unix.Seek(int(f.Fd()), off, unix.SEEK_DATA)
	if errors.Is(err, unix.ENXIO) {
		return off, true
	}
	if err != nil {
		return off, false
	}
	return d, false
}

// allocated is the file's size on disk (its blocks).
func allocated(st os.FileInfo) int64 {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return sys.Blocks * 512
	}
	return st.Size()
}
