//go:build linux

package catrust

import "golang.org/x/sys/unix"

func filesystemWritable(path string) bool {
	var fs unix.Statfs_t
	return unix.Statfs(path, &fs) == nil && fs.Flags&unix.ST_RDONLY == 0
}
