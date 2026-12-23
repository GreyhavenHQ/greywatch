package main

import (
	"fmt"
	"syscall"
)

// readBootSessionUUID returns kern.bootsessionuuid — stable for the life of a
// boot. It prefixes session_id so a pid reused across reboots can't collide with
// an earlier boot's process tag. Empty on the (unexpected) sysctl failure; the
// session_id is opaque to readers, so an empty prefix degrades to pid:pidversion
// rather than breaking ingest.
func readBootSessionUUID() string {
	uuid, err := syscall.Sysctl("kern.bootsessionuuid")
	if err != nil {
		return ""
	}
	return uuid
}

// sessionID builds the boot_session_uuid:pid:pidversion process tag the wire
// contract specifies — the same shape the net stream emits, so a device's fs and
// net events group by the same session key.
func sessionID(boot string, pid int32, pidversion uint32) string {
	return fmt.Sprintf("%s:%d:%d", boot, pid, pidversion)
}
