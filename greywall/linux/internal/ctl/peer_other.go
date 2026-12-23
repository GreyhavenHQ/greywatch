//go:build !linux

package ctl

import "net"

// Unsupported platforms cannot authenticate Unix peers. Fail closed.
func peerUID(net.Conn) int { return -1 }
