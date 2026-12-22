package main

import (
	"sync"

	"golang.org/x/sys/unix"
)

// bootSessionUUID returns the kernel's per-boot session UUID
// (sysctl kern.bootsessionuuid), the prefix of every session_id. It is stable
// for the life of a boot and changes on reboot, which is exactly what keeps a
// reused pid from colliding with a process from a previous boot when events
// are grouped by session. Read once and cached; an empty string if the sysctl is unavailable
// (the session_id still carries pid:pidversion, just without the boot prefix).
var bootSessionUUID = sync.OnceValue(func() string {
	uuid, err := unix.Sysctl("kern.bootsessionuuid")
	if err != nil {
		return ""
	}
	return uuid
})
