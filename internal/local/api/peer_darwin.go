package api

import (
	"net"

	"golang.org/x/sys/unix"
)

// peerUID is the connecting process's effective uid (LOCAL_PEERCRED).
func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var serr error
	if err := raw.Control(func(fd uintptr) {
		var cred *unix.Xucred
		cred, serr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if serr == nil {
			uid = cred.Uid
		}
	}); err != nil {
		return 0, err
	}
	return uid, serr
}

// peerExe: the connecting program is not recorded on this system (macOS
// admits only Greywatch's own programs).
func peerExe(*net.UnixConn) string { return "" }
