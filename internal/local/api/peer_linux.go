package api

import (
	"net"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// peerUID is the connecting process's uid (SO_PEERCRED).
func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var serr error
	if err := raw.Control(func(fd uintptr) {
		var cred *unix.Ucred
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if serr == nil {
			uid = cred.Uid
		}
	}); err != nil {
		return 0, err
	}
	return uid, serr
}

// peerExe is the executable of the connecting process, "" when it is not
// known (nil, the process is gone). The pid is the one that connected
// (SO_PEERCRED); the path is read now, so it is a record, not a check.
func peerExe(c *net.UnixConn) string {
	if c == nil {
		return ""
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return ""
	}
	var pid int32
	if err := raw.Control(func(fd uintptr) {
		if cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			pid = cred.Pid
		}
	}); err != nil || pid <= 0 {
		return ""
	}
	exe, err := os.Readlink("/proc/" + strconv.Itoa(int(pid)) + "/exe")
	if err != nil {
		return ""
	}
	return exe
}
