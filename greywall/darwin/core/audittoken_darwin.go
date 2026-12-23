package main

import "encoding/binary"

// auditTokenIDs extracts the pid and pidversion from a kernel audit_token_t.
//
// audit_token_t is `struct { unsigned int val[8]; }`; libbsm defines
// audit_token_to_pid as val[5] and audit_token_to_pidversion as val[7], each a
// host-order 32-bit word (little-endian on every Apple platform). Together they
// form a reuse-safe process identity — the pidversion disambiguates a recycled
// pid — which is why the session_id carries both. Returns zeros for a short or
// absent token (the leaf is then merely unidentified, not misattributed).
func auditTokenIDs(token []byte) (pid int, pidVersion uint32) {
	if len(token) < 32 {
		return 0, 0
	}
	pid = int(int32(binary.LittleEndian.Uint32(token[20:24]))) //nolint:gosec // pid is a signed 32-bit value (pid_t); the reinterpret is intentional — val[5]
	pidVersion = binary.LittleEndian.Uint32(token[28:32])      // val[7]
	return pid, pidVersion
}
